//! Pluggable WireGuard wire-framing & pre-handshake obfuscation hook (`WireGuardHook`):
//! cleanly separates pre-`mac1` message-type selection (AmneziaWG `H1`–`H4`) from post-`mac1`
//! wire framing (Cloudflare WARP `reserved` bytes `[1..4]`, AmneziaWG `S1`–`S4` header junk,
//! ChaCha20 header protection, and `random_trailers`) and pre-handshake noise packets
//! (Hiddify `FakePacketOptions` and AmneziaWG `Jc`/`I1`–`I5` CPS tags).

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::time::Duration;

use parking_lot::RwLock;

use crate::hiddify::FakePacketOptions;
use crate::{
    MESSAGE_COOKIE_REPLY_SIZE, MESSAGE_COOKIE_REPLY_TYPE, MESSAGE_INITIATION_SIZE,
    MESSAGE_INITIATION_TYPE, MESSAGE_RESPONSE_SIZE, MESSAGE_RESPONSE_TYPE,
    MESSAGE_TRANSPORT_MIN_SIZE, MESSAGE_TRANSPORT_TYPE,
};

#[derive(Clone, Debug)]
pub struct PreHandshakePacket {
    pub data: Vec<u8>,
    /// When `true`, sent directly on the bind without passing through `apply_post_noise_modify`
    /// (preserving Hiddify `FakePacket.NoModify` so WARP `reserved` bytes aren't stamped into QUIC/DNS noise).
    pub no_modify: bool,
    pub delay_after: Duration,
}

pub trait WireGuardHook: Send + Sync + 'static {
    /// Selects the 32-bit little-endian `Type` field written into `wg_packet[0..4]` *before* `mac1` is computed.
    fn pick_wire_msg_type(&self, canonical_type: u32) -> u32 {
        canonical_type
    }

    /// Generates fake/junk/CPS packets to transmit immediately before a Handshake Initiation.
    fn pre_handshake_packets(&self, _now_unix: i64) -> io::Result<Vec<PreHandshakePacket>> {
        Ok(Vec::new())
    }

    /// Applies endpoint-level modification (such as WARP `reserved` bytes) to a pre-handshake packet
    /// when `no_modify == false`.
    fn modify_pre_handshake_packet(&self, _endpoint: SocketAddr, packet: &mut [u8]) {
        let _ = packet;
    }

    /// Wraps an already-MACed WireGuard message (`148B` init, `92B` resp, `64B` cookie, or `>=32B` transport)
    /// into its final UDP datagram wire representation.
    fn wrap_wire_packet(
        &self,
        _canonical_type: u32,
        _endpoint: SocketAddr,
        wg_packet: &[u8],
    ) -> io::Result<Vec<u8>> {
        Ok(wg_packet.to_vec())
    }

    /// Classifies and unwraps an inbound UDP datagram into `(canonical_msg_type, wg_packet)`
    /// ready for `CheckMAC1` / Noise / `WgAead` processing, or returns `None` to silently drop junk.
    fn unwrap_wire_packet(&self, raw_packet: &[u8]) -> Option<(u32, Vec<u8>)> {
        if raw_packet.len() < 16 {
            return None;
        }
        let msg_type = u32::from_le_bytes([
            raw_packet[0],
            raw_packet[1],
            raw_packet[2],
            raw_packet[3],
        ]);
        match msg_type {
            MESSAGE_INITIATION_TYPE if raw_packet.len() == MESSAGE_INITIATION_SIZE => {
                Some((MESSAGE_INITIATION_TYPE, raw_packet.to_vec()))
            }
            MESSAGE_RESPONSE_TYPE if raw_packet.len() == MESSAGE_RESPONSE_SIZE => {
                Some((MESSAGE_RESPONSE_TYPE, raw_packet.to_vec()))
            }
            MESSAGE_COOKIE_REPLY_TYPE if raw_packet.len() == MESSAGE_COOKIE_REPLY_SIZE => {
                Some((MESSAGE_COOKIE_REPLY_TYPE, raw_packet.to_vec()))
            }
            MESSAGE_TRANSPORT_TYPE if raw_packet.len() >= MESSAGE_TRANSPORT_MIN_SIZE => {
                Some((MESSAGE_TRANSPORT_TYPE, raw_packet.to_vec()))
            }
            _ => None,
        }
    }

    /// Optional UAPI device-level extension key handler; returns `Ok(true)` if consumed.
    fn handle_uapi_device_line(&self, _key: &str, _value: &str) -> Result<bool, String> {
        Ok(false)
    }

    /// Appends any extension UAPI fields to `ipc_get` output.
    fn append_uapi_get(&self, _out: &mut String) {}
}

/// Default WireGuard hook supporting Cloudflare WARP `reserved` bytes (`[1..4]`, global + per-endpoint)
/// and Hiddify `FakePacketOptions` pre-handshake noise!
#[derive(Default)]
pub struct StandardWireGuardHook {
    default_reserved: RwLock<[u8; 3]>,
    endpoint_reserved: RwLock<HashMap<SocketAddr, [u8; 3]>>,
    fake_packets: RwLock<FakePacketOptions>,
}

impl StandardWireGuardHook {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_reserved_and_noise(reserved: [u8; 3], fake_packets: FakePacketOptions) -> Self {
        Self {
            default_reserved: RwLock::new(reserved),
            endpoint_reserved: RwLock::new(HashMap::new()),
            fake_packets: RwLock::new(fake_packets),
        }
    }

    pub fn set_default_reserved(&self, reserved: [u8; 3]) {
        *self.default_reserved.write() = reserved;
    }

    pub fn set_endpoint_reserved(&self, endpoint: SocketAddr, reserved: [u8; 3]) {
        self.endpoint_reserved.write().insert(endpoint, reserved);
    }

    pub fn set_fake_packet_options(&self, opts: FakePacketOptions) {
        *self.fake_packets.write() = opts;
    }

    fn reserved_for(&self, endpoint: SocketAddr) -> [u8; 3] {
        self.endpoint_reserved
            .read()
            .get(&endpoint)
            .copied()
            .unwrap_or_else(|| *self.default_reserved.read())
    }
}

impl WireGuardHook for StandardWireGuardHook {
    fn pre_handshake_packets(&self, now_unix: i64) -> io::Result<Vec<PreHandshakePacket>> {
        let opts = self.fake_packets.read().clone();
        if !opts.enabled {
            return Ok(Vec::new());
        }
        let built = opts
            .build(now_unix as u32)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        Ok(built
            .into_iter()
            .map(|p| PreHandshakePacket {
                data: p.data,
                no_modify: p.no_modify,
                delay_after: p.delay,
            })
            .collect())
    }

    fn modify_pre_handshake_packet(&self, endpoint: SocketAddr, packet: &mut [u8]) {
        if packet.len() >= 4 {
            let r = self.reserved_for(endpoint);
            if r != [0, 0, 0] {
                packet[1..4].copy_from_slice(&r);
            }
        }
    }

    fn wrap_wire_packet(
        &self,
        _canonical_type: u32,
        endpoint: SocketAddr,
        wg_packet: &[u8],
    ) -> io::Result<Vec<u8>> {
        let mut out = wg_packet.to_vec();
        if out.len() >= 4 {
            let r = self.reserved_for(endpoint);
            if r != [0, 0, 0] {
                out[1..4].copy_from_slice(&r);
            }
        }
        Ok(out)
    }

    fn unwrap_wire_packet(&self, raw_packet: &[u8]) -> Option<(u32, Vec<u8>)> {
        if raw_packet.len() < 16 {
            return None;
        }
        let mut pkt = raw_packet.to_vec();
        // Zero WARP reserved bytes `[1..4]` before CheckMAC1 / header parsing (`client_bind.go:119`).
        pkt[1] = 0;
        pkt[2] = 0;
        pkt[3] = 0;
        let msg_type = u32::from_le_bytes([pkt[0], pkt[1], pkt[2], pkt[3]]);
        match msg_type {
            MESSAGE_INITIATION_TYPE if pkt.len() == MESSAGE_INITIATION_SIZE => {
                Some((MESSAGE_INITIATION_TYPE, pkt))
            }
            MESSAGE_RESPONSE_TYPE if pkt.len() == MESSAGE_RESPONSE_SIZE => {
                Some((MESSAGE_RESPONSE_TYPE, pkt))
            }
            MESSAGE_COOKIE_REPLY_TYPE if pkt.len() == MESSAGE_COOKIE_REPLY_SIZE => {
                Some((MESSAGE_COOKIE_REPLY_TYPE, pkt))
            }
            MESSAGE_TRANSPORT_TYPE if pkt.len() >= MESSAGE_TRANSPORT_MIN_SIZE => {
                Some((MESSAGE_TRANSPORT_TYPE, pkt))
            }
            _ => None,
        }
    }
}
