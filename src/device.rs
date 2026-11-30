//! Async multi-peer WireGuard `Device` engine (`device/` + `uapi.go` + Hiddify `h_handshake_rebind.go`
//! + `timer_pause.go` parity):
//! - Full `Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s` initiator & responder;
//! - `current` / `previous` / `next` `Keypair` rotation & `IndexTable`;
//! - `CookieCheckerCore` + `CookieGeneratorCore` + `Ratelimiter` DoS cookie replies;
//! - `AllowedIpsCore` LPM outbound routing & inbound cryptokey source filtering;
//! - Staged outbound packet queue per peer flushed upon handshake completion;
//! - Keepalive, `PersistentKeepalive`, `RekeyAfterTime` / `RejectAfterTime`, and Hiddify SPEC 041
//!   automatic socket `rebind()` after `EARLY_REBIND_ATTEMPTS = 3` unanswered initiations;
//! - WireGuard cross-platform UAPI `ipc_set` & `ipc_get`.

use std::collections::{HashMap, VecDeque};
use std::fmt::Write as _;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU16, AtomicU32, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use getrandom::getrandom;
use parking_lot::{Mutex, RwLock};
use sing::{CancelToken, PauseManager};

use crate::allowedips::{parse_cidr_prefix, AllowedIpsCore};
use crate::bind::WgBind;
use crate::cookie::{CookieCheckerCore, CookieGeneratorCore};
use crate::hook::{StandardWireGuardHook, WireGuardHook};
use crate::noise::{
    consume_initiation_stage1, consume_initiation_stage2, consume_response, create_initiation,
    create_response, derive_session_keys, is_zero,
};
use crate::noise_kdf::{x25519_public_key, x25519_shared_secret};
use crate::ratelimiter::Ratelimiter;
use crate::replay::ReplayFilter;
use crate::tai64n;
use crate::transport::WgAead;
use crate::tun_dev::WgTun;
use crate::{
    EARLY_REBIND_ATTEMPTS, KEEPALIVE_TIMEOUT, MESSAGE_COOKIE_REPLY_TYPE, MESSAGE_INITIATION_SIZE,
    MESSAGE_INITIATION_TYPE, MESSAGE_RESPONSE_SIZE, MESSAGE_RESPONSE_TYPE, MESSAGE_TRANSPORT_TYPE,
    REJECT_AFTER_MESSAGES, REJECT_AFTER_TIME, REKEY_AFTER_MESSAGES, REKEY_AFTER_TIME,
    REKEY_ATTEMPT_TIME, REKEY_TIMEOUT, STAGED_QUEUE_CAPACITY,
};

fn unix_now_parts() -> (i64, u32, i64) {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::ZERO);
    let secs = dur.as_secs() as i64;
    let nanos = dur.subsec_nanos();
    let total_ns = secs
        .saturating_mul(1_000_000_000)
        .saturating_add(nanos as i64);
    (secs, nanos, total_ns)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum HandshakePhase {
    Zeroed,
    InitiationCreated,
    InitiationConsumed,
    ResponseCreated,
}

struct PeerHandshake {
    phase: HandshakePhase,
    local_index: u32,
    remote_index: u32,
    remote_static: [u8; 32],
    precomputed_ss: [u8; 32],
    preshared_key: [u8; 32],
    local_ephemeral: [u8; 32],
    remote_ephemeral: [u8; 32],
    chain_key: [u8; 32],
    hash: [u8; 32],
    last_timestamp: [u8; 12],
    last_sent_initiation: Option<Instant>,
    unanswered_initiations: u32,
    cycle_started: Option<Instant>,
}

pub struct Keypair {
    pub send: WgAead,
    pub receive: WgAead,
    pub replay_filter: Mutex<ReplayFilter>,
    pub send_nonce: AtomicU64,
    pub is_initiator: bool,
    pub created: Instant,
    pub local_index: u32,
    pub remote_index: u32,
}

#[derive(Default)]
struct KeypairSlots {
    current: Option<Arc<Keypair>>,
    previous: Option<Arc<Keypair>>,
    next: Option<Arc<Keypair>>,
}

struct Peer {
    id: u64,
    public_key: [u8; 32],
    endpoint: RwLock<Option<SocketAddr>>,
    handshake: Mutex<PeerHandshake>,
    keypairs: RwLock<KeypairSlots>,
    cookie_gen: Mutex<CookieGeneratorCore>,
    staged_packets: Mutex<VecDeque<Vec<u8>>>,
    persistent_keepalive_secs: AtomicU16,
    tx_bytes: AtomicU64,
    rx_bytes: AtomicU64,
    last_handshake_nano: AtomicI64,
    last_sent_packet: Mutex<Option<Instant>>,
    last_recv_data: Mutex<Option<Instant>>,
    need_passive_keepalive: AtomicBool,
}

impl Peer {
    fn new(
        id: u64,
        public_key: [u8; 32],
        local_static_priv: &[u8; 32],
        preshared_key: [u8; 32],
        endpoint: Option<SocketAddr>,
        persistent_keepalive: u16,
    ) -> Self {
        let precomputed_ss = if is_zero(local_static_priv) {
            [0u8; 32]
        } else {
            x25519_shared_secret(local_static_priv, &public_key).unwrap_or([0u8; 32])
        };
        let mut cg = CookieGeneratorCore::new();
        cg.init(&public_key);
        Self {
            id,
            public_key,
            endpoint: RwLock::new(endpoint),
            handshake: Mutex::new(PeerHandshake {
                phase: HandshakePhase::Zeroed,
                local_index: 0,
                remote_index: 0,
                remote_static: public_key,
                precomputed_ss,
                preshared_key,
                local_ephemeral: [0u8; 32],
                remote_ephemeral: [0u8; 32],
                chain_key: [0u8; 32],
                hash: [0u8; 32],
                last_timestamp: [0u8; 12],
                last_sent_initiation: None,
                unanswered_initiations: 0,
                cycle_started: None,
            }),
            keypairs: RwLock::new(KeypairSlots::default()),
            cookie_gen: Mutex::new(cg),
            staged_packets: Mutex::new(VecDeque::new()),
            persistent_keepalive_secs: AtomicU16::new(persistent_keepalive),
            tx_bytes: AtomicU64::new(0),
            rx_bytes: AtomicU64::new(0),
            last_handshake_nano: AtomicI64::new(0),
            last_sent_packet: Mutex::new(None),
            last_recv_data: Mutex::new(None),
            need_passive_keepalive: AtomicBool::new(false),
        }
    }

    fn session_stale(&self) -> bool {
        let kp = self.keypairs.read();
        let Some(cur) = &kp.current else {
            return true;
        };
        cur.created.elapsed() > REJECT_AFTER_TIME
    }
}

#[derive(Clone)]
struct IndexEntry {
    peer_id: u64,
    keypair: Option<Arc<Keypair>>,
}

struct StaticIdentity {
    private_key: [u8; 32],
    public_key: [u8; 32],
}

#[derive(Default)]
pub struct DeviceOptions {
    pub hook: Option<Arc<dyn WireGuardHook>>,
    pub pause_manager: Option<PauseManager>,
    pub under_load: bool,
}

pub struct Device {
    tun: Arc<dyn WgTun>,
    bind: Arc<dyn WgBind>,
    hook: Arc<dyn WireGuardHook>,
    pause_manager: Option<PauseManager>,
    identity: RwLock<StaticIdentity>,
    cookie_checker: Mutex<CookieCheckerCore>,
    ratelimiter: Ratelimiter,
    under_load: AtomicBool,
    configured_port: AtomicU16,
    fwmark: AtomicU32,
    next_peer_id: AtomicU64,
    peers_by_id: RwLock<HashMap<u64, Arc<Peer>>>,
    peers_by_pk: RwLock<HashMap<[u8; 32], Arc<Peer>>>,
    index_table: RwLock<HashMap<u32, IndexEntry>>,
    allowed_ips: RwLock<AllowedIpsCore>,
    last_rebind_ns: AtomicI64,
    rebind_count: AtomicU64,
    cancel: CancelToken,
}

impl Device {
    pub fn new(tun: Arc<dyn WgTun>, bind: Arc<dyn WgBind>, options: DeviceOptions) -> Arc<Self> {
        let hook = options
            .hook
            .unwrap_or_else(|| Arc::new(StandardWireGuardHook::new()));
        Arc::new(Self {
            tun,
            bind,
            hook,
            pause_manager: options.pause_manager,
            identity: RwLock::new(StaticIdentity {
                private_key: [0u8; 32],
                public_key: [0u8; 32],
            }),
            cookie_checker: Mutex::new(CookieCheckerCore::new()),
            ratelimiter: Ratelimiter::new(),
            under_load: AtomicBool::new(options.under_load),
            configured_port: AtomicU16::new(0),
            fwmark: AtomicU32::new(0),
            next_peer_id: AtomicU64::new(1),
            peers_by_id: RwLock::new(HashMap::new()),
            peers_by_pk: RwLock::new(HashMap::new()),
            index_table: RwLock::new(HashMap::new()),
            allowed_ips: RwLock::new(AllowedIpsCore::new()),
            last_rebind_ns: AtomicI64::new(0),
            rebind_count: AtomicU64::new(0),
            cancel: CancelToken::new(),
        })
    }

    /// Starts the async TUN outbound loop, UDP bind inbound loop, and WireGuard timer tick loop.
    pub fn start(self: &Arc<Self>) {
        let dev_tx = Arc::clone(self);
        tokio::spawn(async move {
            dev_tx.tun_outbound_loop().await;
        });

        let dev_rx = Arc::clone(self);
        tokio::spawn(async move {
            dev_rx.bind_inbound_loop().await;
        });

        let dev_tm = Arc::clone(self);
        tokio::spawn(async move {
            dev_tm.timers_loop().await;
        });
    }

    pub async fn close(&self) -> io::Result<()> {
        self.cancel.cancel();
        let _ = self.tun.close().await;
        self.bind.close().await
    }

    pub fn hook(&self) -> &Arc<dyn WireGuardHook> {
        &self.hook
    }

    pub fn bind(&self) -> &Arc<dyn WgBind> {
        &self.bind
    }

    pub fn rebind_count(&self) -> u64 {
        self.rebind_count.load(Ordering::Acquire)
    }

    pub fn set_under_load(&self, under_load: bool) {
        self.under_load.store(under_load, Ordering::Release);
    }

    pub fn set_private_key(&self, sk: [u8; 32]) {
        let pk = if is_zero(&sk) {
            [0u8; 32]
        } else {
            x25519_public_key(&sk)
        };
        *self.identity.write() = StaticIdentity {
            private_key: sk,
            public_key: pk,
        };
        self.cookie_checker.lock().init(&pk);
        let peers: Vec<Arc<Peer>> = self.peers_by_id.read().values().cloned().collect();
        for peer in peers {
            let mut hs = peer.handshake.lock();
            hs.precomputed_ss = if is_zero(&sk) {
                [0u8; 32]
            } else {
                x25519_shared_secret(&sk, &peer.public_key).unwrap_or([0u8; 32])
            };
        }
    }

    pub fn public_key(&self) -> [u8; 32] {
        self.identity.read().public_key
    }

    fn alloc_index(&self, peer_id: u64) -> u32 {
        let mut table = self.index_table.write();
        loop {
            let mut b = [0u8; 4];
            let _ = getrandom(&mut b);
            let idx = u32::from_le_bytes(b);
            if idx != 0 && !table.contains_key(&idx) {
                table.insert(
                    idx,
                    IndexEntry {
                        peer_id,
                        keypair: None,
                    },
                );
                return idx;
            }
        }
    }

    fn release_keypair_index(&self, kp: Option<Arc<Keypair>>) {
        if let Some(k) = kp {
            self.index_table.write().remove(&k.local_index);
        }
    }

    fn remove_peer_by_pk(&self, pk: &[u8; 32]) {
        if let Some(peer) = self.peers_by_pk.write().remove(pk) {
            self.peers_by_id.write().remove(&peer.id);
            self.allowed_ips.write().remove_by_peer(peer.id);
            self.index_table
                .write()
                .retain(|_, entry| entry.peer_id != peer.id);
        }
    }

    fn clear_peers(&self) {
        self.peers_by_pk.write().clear();
        self.peers_by_id.write().clear();
        self.allowed_ips.write().clear();
        self.index_table.write().clear();
    }

    /// Applies a WireGuard cross-platform UAPI configuration string (`IpcSetOperation` parity).
    pub fn ipc_set(&self, config: &str) -> Result<(), String> {
        struct PendingPeer {
            pk: [u8; 32],
            remove: bool,
            update_only: bool,
            preshared_key: Option<[u8; 32]>,
            endpoint: Option<SocketAddr>,
            persistent_keepalive: Option<u16>,
            replace_allowed_ips: bool,
            allowed_ips: Vec<(IpAddr, u8)>,
        }

        let commit_peer = |dev: &Self, p: PendingPeer| -> Result<(), String> {
            if p.remove {
                dev.remove_peer_by_pk(&p.pk);
                return Ok(());
            }
            let existing = dev.peers_by_pk.read().get(&p.pk).cloned();
            let peer = match existing {
                Some(ep) => {
                    if let Some(psk) = p.preshared_key {
                        ep.handshake.lock().preshared_key = psk;
                    }
                    if let Some(sa) = p.endpoint {
                        *ep.endpoint.write() = Some(sa);
                    }
                    if let Some(ka) = p.persistent_keepalive {
                        ep.persistent_keepalive_secs.store(ka, Ordering::Release);
                    }
                    ep
                }
                None => {
                    if p.update_only {
                        return Ok(());
                    }
                    let id = dev.next_peer_id.fetch_add(1, Ordering::Relaxed);
                    let sk = dev.identity.read().private_key;
                    let created = Arc::new(Peer::new(
                        id,
                        p.pk,
                        &sk,
                        p.preshared_key.unwrap_or([0u8; 32]),
                        p.endpoint,
                        p.persistent_keepalive.unwrap_or(0),
                    ));
                    dev.peers_by_id.write().insert(id, Arc::clone(&created));
                    dev.peers_by_pk.write().insert(p.pk, Arc::clone(&created));
                    created
                }
            };
            if p.replace_allowed_ips {
                dev.allowed_ips.write().remove_by_peer(peer.id);
            }
            if !p.allowed_ips.is_empty() {
                let mut trie = dev.allowed_ips.write();
                for (ip, cidr) in p.allowed_ips {
                    trie.insert_cidr(ip, cidr, peer.id);
                }
            }
            Ok(())
        };

        let mut in_device = true;
        let mut cur_peer: Option<PendingPeer> = None;

        for raw_line in config.lines() {
            let line = raw_line.trim();
            if line.is_empty() {
                break;
            }
            let (key, value) = line
                .split_once('=')
                .ok_or_else(|| format!("uapi: invalid line {line:?}"))?;
            if key == "public_key" {
                in_device = false;
                if let Some(prev) = cur_peer.take() {
                    commit_peer(self, prev)?;
                }
                let pk = decode_hex_32(value)?;
                cur_peer = Some(PendingPeer {
                    pk,
                    remove: false,
                    update_only: false,
                    preshared_key: None,
                    endpoint: None,
                    persistent_keepalive: None,
                    replace_allowed_ips: false,
                    allowed_ips: Vec::new(),
                });
                continue;
            }

            if in_device {
                match key {
                    "private_key" => {
                        let sk = decode_hex_32(value)?;
                        self.set_private_key(sk);
                    }
                    "listen_port" => {
                        let port: u16 = value
                            .parse()
                            .map_err(|e| format!("uapi: invalid listen_port: {e}"))?;
                        self.configured_port.store(port, Ordering::Release);
                    }
                    "fwmark" => {
                        let mark: u32 = value
                            .parse()
                            .map_err(|e| format!("uapi: invalid fwmark: {e}"))?;
                        self.fwmark.store(mark, Ordering::Release);
                    }
                    "replace_peers" => {
                        if value == "true" {
                            self.clear_peers();
                        }
                    }
                    _ => {
                        if !self.hook.handle_uapi_device_line(key, value)? {
                            return Err(format!("uapi: unknown device key {key}"));
                        }
                    }
                }
            } else {
                let p = cur_peer
                    .as_mut()
                    .ok_or_else(|| "uapi: peer key without public_key".to_string())?;
                match key {
                    "remove" => p.remove = value == "true",
                    "update_only" => p.update_only = value == "true",
                    "preshared_key" => p.preshared_key = Some(decode_hex_32(value)?),
                    "endpoint" => {
                        let sa: SocketAddr = value
                            .parse()
                            .map_err(|e| format!("uapi: invalid endpoint {value}: {e}"))?;
                        p.endpoint = Some(sa);
                    }
                    "persistent_keepalive_interval" => {
                        let ka: u16 = value
                            .parse()
                            .map_err(|e| format!("uapi: invalid keepalive {value}: {e}"))?;
                        p.persistent_keepalive = Some(ka);
                    }
                    "replace_allowed_ips" => p.replace_allowed_ips = value == "true",
                    "allowed_ip" => {
                        p.allowed_ips.push(parse_cidr_prefix(value)?);
                    }
                    "protocol_version" => {
                        if value != "1" {
                            return Err(format!("uapi: unsupported protocol_version {value}"));
                        }
                    }
                    _ => return Err(format!("uapi: unknown peer key {key}")),
                }
            }
        }

        if let Some(last) = cur_peer.take() {
            commit_peer(self, last)?;
        }
        Ok(())
    }

    /// Exports current device and peer state in WireGuard UAPI `get=1` text format (`IpcGetOperation` parity).
    pub fn ipc_get(&self) -> String {
        let mut out = String::new();
        let sk = self.identity.read().private_key;
        if !is_zero(&sk) {
            let _ = writeln!(out, "private_key={}", hex::encode(sk));
        }
        let port = self.bind.local_port();
        if port != 0 {
            let _ = writeln!(out, "listen_port={port}");
        }
        let fwmark = self.fwmark.load(Ordering::Acquire);
        if fwmark != 0 {
            let _ = writeln!(out, "fwmark={fwmark}");
        }
        self.hook.append_uapi_get(&mut out);

        let peers: Vec<Arc<Peer>> = self.peers_by_id.read().values().cloned().collect();
        let trie = self.allowed_ips.read();
        for peer in peers {
            let _ = writeln!(out, "public_key={}", hex::encode(peer.public_key));
            let psk = peer.handshake.lock().preshared_key;
            let _ = writeln!(out, "preshared_key={}", hex::encode(psk));
            let _ = writeln!(out, "protocol_version=1");
            if let Some(ep) = *peer.endpoint.read() {
                let _ = writeln!(out, "endpoint={ep}");
            }
            let nano = peer.last_handshake_nano.load(Ordering::Acquire);
            let secs = nano / 1_000_000_000;
            let nsec = nano % 1_000_000_000;
            let _ = writeln!(out, "last_handshake_time_sec={secs}");
            let _ = writeln!(out, "last_handshake_time_nsec={nsec}");
            let _ = writeln!(out, "tx_bytes={}", peer.tx_bytes.load(Ordering::Relaxed));
            let _ = writeln!(out, "rx_bytes={}", peer.rx_bytes.load(Ordering::Relaxed));
            let ka = peer.persistent_keepalive_secs.load(Ordering::Acquire);
            if ka != 0 {
                let _ = writeln!(out, "persistent_keepalive_interval={ka}");
            }
            for (ip, cidr) in trie.entries_for_peer(peer.id) {
                let _ = writeln!(out, "allowed_ip={ip}/{cidr}");
            }
        }
        out
    }

    async fn tun_outbound_loop(&self) {
        loop {
            let pkt = tokio::select! {
                _ = self.cancel.cancelled() => break,
                res = self.tun.read_ip_packet() => {
                    match res {
                        Ok(p) => p,
                        Err(_) => break,
                    }
                }
            };
            if pkt.is_empty() {
                continue;
            }
            let Some(dst_ip) = parse_ip_destination(&pkt) else {
                continue;
            };
            let peer_id = self.allowed_ips.read().lookup_ip(dst_ip);
            if peer_id == 0 {
                continue;
            }
            let Some(peer) = self.peers_by_id.read().get(&peer_id).cloned() else {
                continue;
            };
            let _ = self.send_ip_to_peer(&peer, pkt).await;
        }
    }

    async fn send_ip_to_peer(&self, peer: &Arc<Peer>, ip_packet: Vec<u8>) -> io::Result<()> {
        let current_kp = peer.keypairs.read().current.clone();
        if let Some(kp) = current_kp
            && kp.created.elapsed() <= REJECT_AFTER_TIME
        {
            let nonce = kp.send_nonce.fetch_add(1, Ordering::Relaxed);
            if nonce < REJECT_AFTER_MESSAGES {
                self.transmit_transport(peer, &kp, nonce, &ip_packet).await?;
                if nonce >= REKEY_AFTER_MESSAGES
                    || (kp.is_initiator && kp.created.elapsed() >= REKEY_AFTER_TIME)
                {
                    let _ = self.send_handshake_initiation(peer, false).await;
                }
                return Ok(());
            }
        }

        // Stage packet and initiate handshake
        {
            let mut q = peer.staged_packets.lock();
            if q.len() >= STAGED_QUEUE_CAPACITY {
                q.pop_front();
            }
            q.push_back(ip_packet);
        }
        self.send_handshake_initiation(peer, false).await
    }

    async fn transmit_transport(
        &self,
        peer: &Arc<Peer>,
        kp: &Keypair,
        nonce: u64,
        ip_packet: &[u8],
    ) -> io::Result<()> {
        let Some(endpoint) = *peer.endpoint.read() else {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "wireguard peer has no endpoint",
            ));
        };
        let wire_type = self.hook.pick_wire_msg_type(MESSAGE_TRANSPORT_TYPE);
        let wg_pkt = kp
            .send
            .encrypt_transport(wire_type, kp.remote_index, nonce, ip_packet, self.tun.mtu())
            .map_err(io::Error::other)?;
        let raw_wire = self
            .hook
            .wrap_wire_packet(MESSAGE_TRANSPORT_TYPE, endpoint, &wg_pkt)?;
        self.bind.send_to(&raw_wire, endpoint).await?;
        peer.tx_bytes
            .fetch_add(raw_wire.len() as u64, Ordering::Relaxed);
        *peer.last_sent_packet.lock() = Some(Instant::now());
        peer.need_passive_keepalive.store(false, Ordering::Release);
        Ok(())
    }

    async fn send_handshake_initiation(
        &self,
        peer: &Arc<Peer>,
        force: bool,
    ) -> io::Result<()> {
        let Some(endpoint) = *peer.endpoint.read() else {
            return Ok(());
        };
        let (now_secs, now_nanos, now_ns) = unix_now_parts();
        let local_static_pub = self.identity.read().public_key;

        let mut init_pkt = {
            let mut hs = peer.handshake.lock();
            if !force
                && let Some(last) = hs.last_sent_initiation
                && last.elapsed() < REKEY_TIMEOUT
            {
                return Ok(());
            }
            if hs.cycle_started.is_none() {
                hs.cycle_started = Some(Instant::now());
                hs.unanswered_initiations = 0;
            }
            hs.unanswered_initiations += 1;
            if hs.local_index != 0 {
                self.index_table.write().remove(&hs.local_index);
                hs.local_index = 0;
            }
            let created = create_initiation(
                &local_static_pub,
                &hs.remote_static,
                &hs.precomputed_ss,
                now_secs,
                now_nanos,
            )
            .map_err(io::Error::other)?;
            let local_idx = self.alloc_index(peer.id);
            hs.local_index = local_idx;
            hs.local_ephemeral = created.local_ephemeral;
            hs.chain_key = created.chain_key;
            hs.hash = created.hash;
            hs.phase = HandshakePhase::InitiationCreated;
            hs.last_sent_initiation = Some(Instant::now());

            let wire_type = self.hook.pick_wire_msg_type(MESSAGE_INITIATION_TYPE);
            let mut pkt = [0u8; MESSAGE_INITIATION_SIZE];
            pkt[0..4].copy_from_slice(&wire_type.to_le_bytes());
            pkt[4..8].copy_from_slice(&local_idx.to_le_bytes());
            pkt[8..40].copy_from_slice(&created.ephemeral_pub);
            pkt[40..88].copy_from_slice(&created.enc_static);
            pkt[88..116].copy_from_slice(&created.enc_timestamp);
            pkt
        };

        peer.cookie_gen.lock().add_macs(&mut init_pkt, now_ns);

        // Send any configured pre-handshake noise / AmneziaWG Jc / I1..I5 CPS packets!
        let pre_packets = self.hook.pre_handshake_packets(now_secs)?;
        for mut pre in pre_packets {
            if !pre.no_modify {
                self.hook.modify_pre_handshake_packet(endpoint, &mut pre.data);
            }
            let _ = self.bind.send_to(&pre.data, endpoint).await;
            if !pre.delay_after.is_zero() {
                tokio::time::sleep(pre.delay_after).await;
            }
        }

        let raw_wire = self
            .hook
            .wrap_wire_packet(MESSAGE_INITIATION_TYPE, endpoint, &init_pkt)?;
        self.bind.send_to(&raw_wire, endpoint).await?;
        peer.tx_bytes
            .fetch_add(raw_wire.len() as u64, Ordering::Relaxed);
        *peer.last_sent_packet.lock() = Some(Instant::now());
        Ok(())
    }

    async fn bind_inbound_loop(&self) {
        loop {
            let (raw_pkt, src_addr) = tokio::select! {
                _ = self.cancel.cancelled() => break,
                res = self.bind.recv_from() => {
                    match res {
                        Ok(pair) => pair,
                        Err(_) => {
                            if self.cancel.is_cancelled() {
                                break;
                            }
                            tokio::time::sleep(Duration::from_millis(100)).await;
                            continue;
                        }
                    }
                }
            };

            let Some((canonical_type, wg_pkt)) = self.hook.unwrap_wire_packet(&raw_pkt) else {
                continue;
            };

            match canonical_type {
                MESSAGE_TRANSPORT_TYPE => {
                    self.handle_inbound_transport(wg_pkt, src_addr, raw_pkt.len())
                        .await;
                }
                MESSAGE_INITIATION_TYPE => {
                    self.handle_inbound_initiation(wg_pkt, src_addr, raw_pkt.len())
                        .await;
                }
                MESSAGE_RESPONSE_TYPE => {
                    self.handle_inbound_response(wg_pkt, src_addr, raw_pkt.len())
                        .await;
                }
                MESSAGE_COOKIE_REPLY_TYPE => {
                    self.handle_inbound_cookie_reply(wg_pkt);
                }
                _ => {}
            }
        }
    }

    async fn handle_inbound_transport(
        &self,
        wg_pkt: Vec<u8>,
        src_addr: SocketAddr,
        wire_len: usize,
    ) {
        let receiver_idx = u32::from_le_bytes([wg_pkt[4], wg_pkt[5], wg_pkt[6], wg_pkt[7]]);
        let Some(entry) = self.index_table.read().get(&receiver_idx).cloned() else {
            return;
        };
        let Some(kp) = entry.keypair else {
            return;
        };
        if kp.created.elapsed() > REJECT_AFTER_TIME {
            return;
        }
        let Some(peer) = self.peers_by_id.read().get(&entry.peer_id).cloned() else {
            return;
        };
        let Ok((counter, inner_ip)) = kp.receive.decrypt_transport(&wg_pkt) else {
            return;
        };
        if !kp
            .replay_filter
            .lock()
            .validate_counter(counter, REJECT_AFTER_MESSAGES)
        {
            return;
        }

        // Promote `next` -> `current` if responder received first confirmed transport packet!
        {
            let mut slots = peer.keypairs.write();
            if slots
                .next
                .as_ref()
                .is_some_and(|next_kp| Arc::ptr_eq(next_kp, &kp))
            {
                let old_prev = slots.previous.take();
                self.release_keypair_index(old_prev);
                slots.previous = slots.current.take();
                slots.current = slots.next.take();
            }
        }

        // Roaming endpoint update & rx stats
        *peer.endpoint.write() = Some(src_addr);
        peer.rx_bytes.fetch_add(wire_len as u64, Ordering::Relaxed);

        if inner_ip.is_empty() {
            // Keepalive packet
            return;
        }

        // Cryptokey source IP validation (`allowed_ips.lookup_ip(src_ip) == peer.id`)
        let Some(src_ip) = parse_ip_source(&inner_ip) else {
            return;
        };
        if self.allowed_ips.read().lookup_ip(src_ip) != peer.id {
            return;
        }

        *peer.last_recv_data.lock() = Some(Instant::now());
        peer.need_passive_keepalive.store(true, Ordering::Release);
        let _ = self.tun.write_ip_packet(inner_ip).await;
    }

    async fn handle_inbound_initiation(
        &self,
        wg_pkt: Vec<u8>,
        src_addr: SocketAddr,
        wire_len: usize,
    ) {
        if !self.cookie_checker.lock().check_mac1(&wg_pkt) {
            return;
        }
        let (_, _, now_ns) = unix_now_parts();
        if self.under_load.load(Ordering::Acquire) {
            let src_bytes = socket_addr_cookie_bytes(src_addr);
            if !self.cookie_checker.lock().check_mac2(&wg_pkt, &src_bytes, now_ns) {
                let sender_idx = u32::from_le_bytes([wg_pkt[4], wg_pkt[5], wg_pkt[6], wg_pkt[7]]);
                let wire_type = self.hook.pick_wire_msg_type(MESSAGE_COOKIE_REPLY_TYPE);
                let reply_res = self.cookie_checker.lock().create_reply(
                    &wg_pkt,
                    sender_idx,
                    wire_type,
                    &src_bytes,
                    now_ns,
                );
                if let Ok(reply) = reply_res
                    && let Ok(wrapped) =
                        self.hook
                            .wrap_wire_packet(MESSAGE_COOKIE_REPLY_TYPE, src_addr, &reply)
                {
                    let _ = self.bind.send_to(&wrapped, src_addr).await;
                }
                return;
            }
            let ip_bytes = match src_addr.ip() {
                IpAddr::V4(v4) => v4.octets().to_vec(),
                IpAddr::V6(v6) => v6.octets().to_vec(),
            };
            if !self.ratelimiter.allow(&ip_bytes, now_ns).0 {
                return;
            }
        }

        let sender_idx = u32::from_le_bytes([wg_pkt[4], wg_pkt[5], wg_pkt[6], wg_pkt[7]]);
        let mut eph_pub = [0u8; 32];
        eph_pub.copy_from_slice(&wg_pkt[8..40]);
        let mut enc_static = [0u8; 48];
        enc_static.copy_from_slice(&wg_pkt[40..88]);
        let mut enc_ts = [0u8; 28];
        enc_ts.copy_from_slice(&wg_pkt[88..116]);

        let (local_sk, local_pk) = {
            let id = self.identity.read();
            (id.private_key, id.public_key)
        };
        let Ok(st1) = consume_initiation_stage1(&local_sk, &local_pk, &eph_pub, &enc_static) else {
            return;
        };
        let Some(peer) = self.peers_by_pk.read().get(&st1.peer_pk).cloned() else {
            return;
        };

        let resp_wire = {
            let mut hs = peer.handshake.lock();
            let Ok(st2) = consume_initiation_stage2(
                &st1.chain_key,
                &st1.hash,
                &hs.precomputed_ss,
                &enc_ts,
            ) else {
                return;
            };
            if hs.last_timestamp != [0u8; 12] && !tai64n::after(&st2.timestamp, &hs.last_timestamp)
            {
                return;
            }
            hs.last_timestamp = st2.timestamp;
            hs.remote_index = sender_idx;
            hs.remote_ephemeral = eph_pub;
            hs.chain_key = st2.chain_key;
            hs.hash = st2.hash;
            hs.phase = HandshakePhase::InitiationConsumed;

            if hs.local_index != 0 {
                self.index_table.write().remove(&hs.local_index);
                hs.local_index = 0;
            }
            let local_idx = self.alloc_index(peer.id);
            let Ok(resp) = create_response(
                &hs.chain_key,
                &hs.hash,
                &hs.remote_ephemeral,
                &hs.remote_static,
                &hs.preshared_key,
            ) else {
                self.index_table.write().remove(&local_idx);
                return;
            };
            hs.local_index = local_idx;
            hs.local_ephemeral = resp.local_ephemeral;
            hs.chain_key = resp.chain_key;
            hs.hash = resp.hash;
            hs.phase = HandshakePhase::ResponseCreated;

            let wire_type = self.hook.pick_wire_msg_type(MESSAGE_RESPONSE_TYPE);
            let mut pkt = [0u8; MESSAGE_RESPONSE_SIZE];
            pkt[0..4].copy_from_slice(&wire_type.to_le_bytes());
            pkt[4..8].copy_from_slice(&local_idx.to_le_bytes());
            pkt[8..12].copy_from_slice(&sender_idx.to_le_bytes());
            pkt[12..44].copy_from_slice(&resp.ephemeral_pub);
            pkt[44..60].copy_from_slice(&resp.enc_empty);
            pkt
        };

        *peer.endpoint.write() = Some(src_addr);
        peer.rx_bytes.fetch_add(wire_len as u64, Ordering::Relaxed);

        let mut resp_pkt = resp_wire;
        peer.cookie_gen.lock().add_macs(&mut resp_pkt, now_ns);
        self.begin_symmetric_session(&peer, false, now_ns);

        if let Ok(wrapped) = self
            .hook
            .wrap_wire_packet(MESSAGE_RESPONSE_TYPE, src_addr, &resp_pkt)
            && self.bind.send_to(&wrapped, src_addr).await.is_ok()
        {
            peer.tx_bytes
                .fetch_add(wrapped.len() as u64, Ordering::Relaxed);
            *peer.last_sent_packet.lock() = Some(Instant::now());
        }
    }

    async fn handle_inbound_response(
        &self,
        wg_pkt: Vec<u8>,
        src_addr: SocketAddr,
        wire_len: usize,
    ) {
        if !self.cookie_checker.lock().check_mac1(&wg_pkt) {
            return;
        }
        let (_, _, now_ns) = unix_now_parts();
        let sender_idx = u32::from_le_bytes([wg_pkt[4], wg_pkt[5], wg_pkt[6], wg_pkt[7]]);
        let receiver_idx = u32::from_le_bytes([wg_pkt[8], wg_pkt[9], wg_pkt[10], wg_pkt[11]]);

        let Some(entry) = self.index_table.read().get(&receiver_idx).cloned() else {
            return;
        };
        let Some(peer) = self.peers_by_id.read().get(&entry.peer_id).cloned() else {
            return;
        };

        let local_sk = self.identity.read().private_key;
        let mut re_pub = [0u8; 32];
        re_pub.copy_from_slice(&wg_pkt[12..44]);
        let mut enc_empty = [0u8; 16];
        enc_empty.copy_from_slice(&wg_pkt[44..60]);

        {
            let mut hs = peer.handshake.lock();
            if hs.phase != HandshakePhase::InitiationCreated || hs.local_index != receiver_idx {
                return;
            }
            let Ok(consumed) = consume_response(
                &hs.chain_key,
                &hs.hash,
                &hs.local_ephemeral,
                &local_sk,
                &hs.preshared_key,
                &re_pub,
                &enc_empty,
            ) else {
                return;
            };
            hs.chain_key = consumed.chain_key;
            hs.hash = consumed.hash;
            hs.remote_index = sender_idx;
            hs.unanswered_initiations = 0;
            hs.cycle_started = None;
        }

        *peer.endpoint.write() = Some(src_addr);
        peer.rx_bytes.fetch_add(wire_len as u64, Ordering::Relaxed);
        self.begin_symmetric_session(&peer, true, now_ns);

        // Drain all staged IP packets; if none were queued, send a keepalive to confirm keys on responder!
        let mut drained = Vec::new();
        {
            let mut q = peer.staged_packets.lock();
            while let Some(pkt) = q.pop_front() {
                drained.push(pkt);
            }
        }
        if drained.is_empty() {
            let current_kp = peer.keypairs.read().current.clone();
            if let Some(kp) = current_kp {
                let nonce = kp.send_nonce.fetch_add(1, Ordering::Relaxed);
                let _ = self.transmit_transport(&peer, &kp, nonce, &[]).await;
            }
        } else {
            for pkt in drained {
                let _ = self.send_ip_to_peer(&peer, pkt).await;
            }
        }
    }

    fn handle_inbound_cookie_reply(&self, wg_pkt: Vec<u8>) {
        let receiver_idx = u32::from_le_bytes([wg_pkt[4], wg_pkt[5], wg_pkt[6], wg_pkt[7]]);
        let Some(entry) = self.index_table.read().get(&receiver_idx).cloned() else {
            return;
        };
        let Some(peer) = self.peers_by_id.read().get(&entry.peer_id).cloned() else {
            return;
        };
        let (_, _, now_ns) = unix_now_parts();
        let _ = peer.cookie_gen.lock().consume_reply_packet(&wg_pkt, now_ns);
    }

    fn begin_symmetric_session(&self, peer: &Arc<Peer>, is_initiator: bool, now_ns: i64) {
        let (local_idx, remote_idx, send_key, recv_key) = {
            let mut hs = peer.handshake.lock();
            let (sk, rk) = derive_session_keys(&hs.chain_key, is_initiator);
            let li = hs.local_index;
            let ri = hs.remote_index;
            hs.local_index = 0;
            hs.chain_key = [0u8; 32];
            hs.hash = [0u8; 32];
            hs.local_ephemeral = [0u8; 32];
            hs.phase = HandshakePhase::Zeroed;
            (li, ri, sk, rk)
        };

        let kp = Arc::new(Keypair {
            send: WgAead::new(&send_key),
            receive: WgAead::new(&recv_key),
            replay_filter: Mutex::new(ReplayFilter::new()),
            send_nonce: AtomicU64::new(0),
            is_initiator,
            created: Instant::now(),
            local_index: local_idx,
            remote_index: remote_idx,
        });

        self.index_table.write().insert(
            local_idx,
            IndexEntry {
                peer_id: peer.id,
                keypair: Some(Arc::clone(&kp)),
            },
        );

        let mut slots = peer.keypairs.write();
        if is_initiator {
            let old_prev = slots.previous.take();
            self.release_keypair_index(old_prev);
            if let Some(next_kp) = slots.next.take() {
                let old_cur = slots.current.take();
                self.release_keypair_index(old_cur);
                slots.previous = Some(next_kp);
            } else {
                slots.previous = slots.current.take();
            }
            slots.current = Some(kp);
        } else {
            let old_next = slots.next.take();
            self.release_keypair_index(old_next);
            let old_prev = slots.previous.take();
            self.release_keypair_index(old_prev);
            slots.next = Some(kp);
        }
        peer.last_handshake_nano.store(now_ns, Ordering::Release);
    }

    async fn maybe_rebind_after_failed_handshake(&self) {
        let (_, _, now_ns) = unix_now_parts();
        let last = self.last_rebind_ns.load(Ordering::Acquire);
        if last != 0
            && Duration::from_nanos((now_ns.saturating_sub(last)).max(0) as u64) < REKEY_ATTEMPT_TIME
        {
            return;
        }
        if self
            .last_rebind_ns
            .compare_exchange(last, now_ns, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return;
        }
        let port = self.configured_port.load(Ordering::Acquire);
        if self.bind.rebind(port).await.is_ok() {
            self.rebind_count.fetch_add(1, Ordering::AcqRel);
        }
    }

    async fn timers_loop(&self) {
        let mut ticker = tokio::time::interval(Duration::from_millis(500));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                _ = self.cancel.cancelled() => break,
                _ = ticker.tick() => {}
            }

            if let Some(pm) = &self.pause_manager
                && pm.is_paused()
            {
                let _ = pm.wait_active(&self.cancel).await;
                if self.cancel.is_cancelled() {
                    break;
                }
            }

            let (_, _, now_ns) = unix_now_parts();
            self.ratelimiter.cleanup(now_ns);

            let peers: Vec<Arc<Peer>> = self.peers_by_id.read().values().cloned().collect();
            for peer in peers {
                self.tick_peer(&peer).await;
            }
        }
    }

    async fn tick_peer(&self, peer: &Arc<Peer>) {
        // 1. Handshake retry & Hiddify SPEC 041 early/cycle-end rebind
        let (should_retry, trigger_rebind) = {
            let mut hs = peer.handshake.lock();
            if hs.phase == HandshakePhase::InitiationCreated {
                if let Some(cycle) = hs.cycle_started
                    && cycle.elapsed() >= REKEY_ATTEMPT_TIME
                {
                    hs.phase = HandshakePhase::Zeroed;
                    hs.cycle_started = None;
                    hs.unanswered_initiations = 0;
                    peer.staged_packets.lock().clear();
                    (false, true)
                } else if hs
                    .last_sent_initiation
                    .is_some_and(|t| t.elapsed() >= REKEY_TIMEOUT)
                {
                    let early_rebind =
                        hs.unanswered_initiations >= EARLY_REBIND_ATTEMPTS && peer.session_stale();
                    (true, early_rebind)
                } else {
                    (false, false)
                }
            } else {
                (false, false)
            }
        };

        if trigger_rebind {
            self.maybe_rebind_after_failed_handshake().await;
        }
        if should_retry {
            let _ = self.send_handshake_initiation(peer, true).await;
        }

        // 2. Passive keepalive (10s after receiving data without sending any packet) & PersistentKeepalive
        let ka_secs = peer.persistent_keepalive_secs.load(Ordering::Acquire);
        let last_sent_elapsed = peer
            .last_sent_packet
            .lock()
            .map(|t| t.elapsed())
            .unwrap_or(Duration::MAX);

        let need_persistent = ka_secs > 0 && last_sent_elapsed >= Duration::from_secs(ka_secs as u64);
        let need_passive = peer.need_passive_keepalive.load(Ordering::Acquire)
            && peer
                .last_recv_data
                .lock()
                .is_some_and(|t| t.elapsed() >= KEEPALIVE_TIMEOUT);

        if need_persistent || need_passive {
            let current_kp = peer.keypairs.read().current.clone();
            if let Some(kp) = current_kp {
                if kp.created.elapsed() <= REJECT_AFTER_TIME {
                    let nonce = kp.send_nonce.fetch_add(1, Ordering::Relaxed);
                    let _ = self.transmit_transport(peer, &kp, nonce, &[]).await;
                } else if need_persistent {
                    let _ = self.send_handshake_initiation(peer, false).await;
                }
            } else if need_persistent {
                let _ = self.send_handshake_initiation(peer, false).await;
            }
        }
    }
}

fn decode_hex_32(hex_str: &str) -> Result<[u8; 32], String> {
    let bytes = hex::decode(hex_str.trim()).map_err(|e| format!("invalid hex key: {e}"))?;
    bytes
        .try_into()
        .map_err(|_| "expected 32-byte (64 hex char) key".to_string())
}

fn socket_addr_cookie_bytes(sa: SocketAddr) -> Vec<u8> {
    let mut out = Vec::with_capacity(18);
    match sa.ip() {
        IpAddr::V4(v4) => out.extend_from_slice(&v4.octets()),
        IpAddr::V6(v6) => out.extend_from_slice(&v6.octets()),
    }
    out.extend_from_slice(&sa.port().to_le_bytes());
    out
}

pub fn parse_ip_destination(pkt: &[u8]) -> Option<IpAddr> {
    if pkt.is_empty() {
        return None;
    }
    match pkt[0] >> 4 {
        4 if pkt.len() >= 20 => Some(IpAddr::V4(Ipv4Addr::new(
            pkt[16], pkt[17], pkt[18], pkt[19],
        ))),
        6 if pkt.len() >= 40 => {
            let mut b = [0u8; 16];
            b.copy_from_slice(&pkt[24..40]);
            Some(IpAddr::V6(Ipv6Addr::from(b)))
        }
        _ => None,
    }
}

pub fn parse_ip_source(pkt: &[u8]) -> Option<IpAddr> {
    if pkt.is_empty() {
        return None;
    }
    match pkt[0] >> 4 {
        4 if pkt.len() >= 20 => Some(IpAddr::V4(Ipv4Addr::new(
            pkt[12], pkt[13], pkt[14], pkt[15],
        ))),
        6 if pkt.len() >= 40 => {
            let mut b = [0u8; 16];
            b.copy_from_slice(&pkt[8..24]);
            Some(IpAddr::V6(Ipv6Addr::from(b)))
        }
        _ => None,
    }
}
