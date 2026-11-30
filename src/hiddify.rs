//! Hiddify WireGuard noise presets, QUIC Initial RFC 9000/9001 packet builder,
//! `Range` JSON serde, `FakePacketOptions`, and `WgProbeState` (`hiddify/` package parity).

use std::fmt;
use std::time::Duration;

use aes::cipher::{BlockEncrypt, KeyInit};
use aes::Aes128;
use aes_gcm::aead::AeadInPlace;
use aes_gcm::Aes128Gcm;
use blake2::digest::Mac;
use blake2::{Blake2s256, Blake2sMac, Digest};
use chacha20poly1305::ChaCha20Poly1305;
use getrandom::getrandom;
use hkdf::Hkdf;
use hmac::SimpleHmac;
use rand_core::OsRng;
use serde::{de, Deserialize, Deserializer, Serialize, Serializer};
use sha2::Sha256;
use x25519_dalek::{PublicKey, StaticSecret};

use crate::{WG_MAC1_LABEL, WG_NOISE_PROLOGUE, WG_NOISE_PROTOCOL_NAME};

type Blake2sMac128 = Blake2sMac<blake2::digest::consts::U16>;
type HmacBlake2s = SimpleHmac<Blake2s256>;

pub const WG_SENDER_INDEX: u32 = 28;
pub const TAI64N_BASE: u64 = 4_611_686_018_427_387_914;

pub const NOISE_MODE_RAW: &str = "raw";
pub const NOISE_MODE_QUIC: &str = "quic";
pub const QUIC_MIN_INITIAL_SIZE: usize = 1200;
pub const QUIC_PACKET_NUMBER_LEN: usize = 4;
pub const DEFAULT_QUIC_SERVER_NAME: &str = "www.google.com";

pub const QUIC_V1_INITIAL_SALT: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c,
    0xad, 0xcc, 0xbb, 0x7f, 0x0a,
];

const ALPHANUMERIC: &[u8; 62] =
    b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
const DIGITS: &[u8; 10] = b"0123456789";

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Range {
    pub from: i32,
    pub to: i32,
}

impl Range {
    pub const fn new(from: i32, to: i32) -> Self {
        Self { from, to }
    }

    pub fn rand(self) -> i32 {
        rand_between(self.from as i64, self.to as i64) as i32
    }
}

impl Serialize for Range {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if self.from == 0 && self.to == 0 {
            serializer.serialize_str("")
        } else {
            serializer.serialize_str(&format!("{}-{}", self.from, self.to))
        }
    }
}

impl<'de> Deserialize<'de> for Range {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Repr {
            Str(String),
            Int(i32),
            Obj { from: i32, to: i32 },
        }
        let parsed = match Repr::deserialize(deserializer)? {
            Repr::Str(s) => {
                if s.is_empty() {
                    Self { from: 0, to: 0 }
                } else if let Some((a, b)) = s.split_once('-') {
                    let from: i32 = a.parse().map_err(de::Error::custom)?;
                    let to: i32 = b.parse().map_err(de::Error::custom)?;
                    Self { from, to }
                } else {
                    let v: i32 = s.parse().map_err(de::Error::custom)?;
                    Self { from: v, to: v }
                }
            }
            Repr::Int(v) => Self { from: v, to: v },
            Repr::Obj { from, to } => Self { from, to },
        };
        if parsed.from > parsed.to {
            return Err(de::Error::custom("invalid range"));
        }
        Ok(parsed)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FakePacketOptions {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub count: Range,
    #[serde(default)]
    pub size: Range,
    #[serde(default)]
    pub delay: Range,
    #[serde(default)]
    pub mode: String,
    #[serde(default)]
    pub packets: Vec<String>,
    #[serde(default)]
    pub sni: String,
    #[serde(default)]
    pub header: Vec<u8>,
    #[serde(default)]
    pub no_modify: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FakePacket {
    pub data: Vec<u8>,
    pub no_modify: bool,
    pub delay: Duration,
}

#[derive(Clone, Debug)]
pub struct NoisePreset {
    pub name: &'static str,
    pub noise: FakePacketOptions,
}

pub fn noise_presets() -> Vec<NoisePreset> {
    vec![
        NoisePreset {
            name: "xray-random",
            noise: FakePacketOptions {
                mode: NOISE_MODE_RAW.to_string(),
                count: Range::new(5, 5),
                size: Range::new(5, 10),
                delay: Range::new(2, 5),
                ..FakePacketOptions::default()
            },
        },
        NoisePreset {
            name: "quic",
            noise: FakePacketOptions {
                mode: NOISE_MODE_QUIC.to_string(),
                count: Range::new(2, 4),
                delay: Range::new(10, 30),
                ..FakePacketOptions::default()
            },
        },
        NoisePreset {
            name: "dns-google",
            noise: FakePacketOptions {
                packets: vec![
                    "<r 2><b 0x0100000100000000000106676f6f676c6503636f6d00000100010000291000000000000000>".to_string(),
                    "<r 2><b 0x0100000100000000000106676f6f676c6503636f6d00001c00010000291000000000000000>".to_string(),
                    "<r 2><b 0x0100000100000000000106676f6f676c6503636f6d000041000100002904d0000000000000>".to_string(),
                ],
                mode: NOISE_MODE_RAW.to_string(),
                count: Range::new(6, 6),
                size: Range::new(56, 160),
                ..FakePacketOptions::default()
            },
        },
        NoisePreset {
            name: "dns-cloudflare",
            noise: FakePacketOptions {
                packets: vec![
                    "<r 2><b 0x010000010000000000010a636c6f7564666c61726503636f6d000001000100002904d0000000000000>".to_string(),
                    "<r 2><b 0x010000010000000000010a636c6f7564666c61726503636f6d00001c000100002904d0000000000000>".to_string(),
                ],
                mode: NOISE_MODE_RAW.to_string(),
                count: Range::new(9, 9),
                size: Range::new(81, 224),
                ..FakePacketOptions::default()
            },
        },
        NoisePreset {
            name: "dns-www-cloudflare",
            noise: FakePacketOptions {
                packets: vec![
                    "<r 2><b 0x01000001000000000001037777770a636c6f7564666c61726503636f6d000001000100002904d0000000000000>".to_string(),
                    "<r 2><b 0x01000001000000000001037777770a636c6f7564666c61726503636f6d00001c00010000291000000000000000>".to_string(),
                ],
                mode: NOISE_MODE_RAW.to_string(),
                count: Range::new(6, 6),
                size: Range::new(43, 109),
                ..FakePacketOptions::default()
            },
        },
        NoisePreset {
            name: "quic-mimic",
            noise: FakePacketOptions {
                packets: vec![
                    "<b 0xc30000000108f9a15db6b62f2eca00004102a86db502291b19dedd8bae27fc40532582410069940fe6d06c77e2312ea305087f47592f26b626d87812ce68e2ae6fdeac49f3137eb88bbaa540b7de515deb24733a58af75f03acc9dd676ac9a7ee96ea837006e8ed1a0d110adc21be31caf11d83a4ec7fbe330b944ee4b278783551a1090c8d38f142e9ee102442cd8e1210a5fcf727222887cf1d7b47c536083ed4644569bdeefa8388efbc80a7a86a7b526273f43d3063df805db3a5aa8d4a35e9a097f32bd1eb4770ce59a589694016d0d14baeb2c415b50b04d06f06e0ea0626678accbfda916a61d3f623cfd5286d8723a8c946ab1ab2541ef0a1c959e96bc9accbb5a598bc2722ffdc391c5c35ef91c06fb><r 934>".to_string(),
                    "<b 0x47e4a9a16a11ea385d><r 29>".to_string(),
                ],
                mode: NOISE_MODE_RAW.to_string(),
                count: Range::new(4, 4),
                size: Range::new(60, 199),
                ..FakePacketOptions::default()
            },
        },
        NoisePreset {
            name: "sip",
            noise: FakePacketOptions {
                packets: vec![
                    "<b 0x494e56495445207369703a6672616e6b407369702e6578616d706c652e6f7267205349502f322e300d0a5669613a205349502f322e302f55445020706331372e736f667470686f6e652e6578616d706c652e6e65743b6272616e63683d7a39684734624b446b366f536e54327839377a384279620d0a4d61782d466f7277617264733a2036390d0a546f3a204672616e6b203c7369703a6672616e6b407369702e6578616d706c652e6f72673e0d0a46726f6d3a204572696e203c7369703a6572696e40736f667470686f6e652e6578616d706c652e6e65743e3b7461673d35353531323230380d0a43616c6c2d49443a203238643533656365616438613430306240706331372e736f667470686f6e652e6578616d706c652e6e65740d0a435365713a2036363038333720494e564954450d0a436f6e746163743a203c7369703a6572696e40706331372e736f667470686f6e652e6578616d706c652e6e65743e0d0a436f6e74656e742d547970653a206170706c69636174696f6e2f7364700d0a436f6e74656e742d4c656e6774683a20300d0a0d0a>".to_string(),
                    "<b 0x5349502f322e302031303020547279696e670d0a5669613a205349502f322e302f55445020706331372e736f667470686f6e652e6578616d706c652e6e65743b6272616e63683d7a39684734624b446b366f536e54327839377a384279620d0a546f3a204672616e6b203c7369703a6672616e6b407369702e6578616d706c652e6f72673e0d0a46726f6d3a204572696e203c7369703a6572696e40736f667470686f6e652e6578616d706c652e6e65743e3b7461673d35353531323230380d0a43616c6c2d49443a203238643533656365616438613430306240706331372e736f667470686f6e652e6578616d706c652e6e65740d0a435365713a2036363038333720494e564954450d0a436f6e74656e742d4c656e6774683a20300d0a0d0a>".to_string(),
                ],
                mode: NOISE_MODE_RAW.to_string(),
                count: Range::new(10, 10),
                size: Range::new(42, 224),
                ..FakePacketOptions::default()
            },
        },
        NoisePreset {
            name: "stun",
            noise: FakePacketOptions {
                packets: vec![
                    "<b 0x000100002112a442><r 12>".to_string(),
                    "<b 0x000100082112a442><r 12><b 0x0024000400000000>".to_string(),
                ],
                mode: NOISE_MODE_RAW.to_string(),
                count: Range::new(4, 4),
                size: Range::new(40, 120),
                ..FakePacketOptions::default()
            },
        },
    ]
}

pub fn noise_preset_by_name(name: &str) -> Option<NoisePreset> {
    let mut norm = name.trim().to_ascii_lowercase();
    norm = match norm.as_str() {
        "dns" => "dns-google".to_string(),
        "random" => "xray-random".to_string(),
        _ => norm,
    };
    noise_presets().into_iter().find(|p| p.name == norm)
}

impl FakePacketOptions {
    pub fn quic_server_name(&self) -> &str {
        if self.sni.is_empty() {
            DEFAULT_QUIC_SERVER_NAME
        } else {
            &self.sni
        }
    }

    pub fn with_preset(&self) -> Self {
        if self.mode == NOISE_MODE_RAW {
            return self.clone();
        }
        let Some(preset) = noise_preset_by_name(&self.mode) else {
            return self.clone();
        };
        let mut noise = preset.noise;
        noise.enabled = self.enabled;
        if self.count.to != 0 {
            noise.count = self.count;
        }
        if self.size.to != 0 {
            noise.size = self.size;
        }
        if self.delay.to != 0 {
            noise.delay = self.delay;
        }
        if !self.sni.is_empty() {
            noise.sni = self.sni.clone();
        }
        noise.packets.extend_from_slice(&self.packets);
        noise.no_modify = self.no_modify;
        noise
    }

    pub fn validate(&self, now_unix: u32) -> Result<(), String> {
        let expanded = self.with_preset();
        for tmpl in &expanded.packets {
            let _ = expand_packet(tmpl, now_unix)?;
        }
        Ok(())
    }

    pub fn build(&self, now_unix: u32) -> Result<Vec<FakePacket>, String> {
        let o = self.with_preset();
        if !o.enabled {
            return Ok(Vec::new());
        }
        let tmpl_refs: Vec<&str> = o.packets.iter().map(|s| s.as_str()).collect();
        let built = build_fake_packets(
            true,
            o.count.from,
            o.count.to,
            o.size.from,
            o.size.to,
            o.delay.from,
            o.delay.to,
            &o.mode,
            &tmpl_refs,
            &o.sni,
            &o.header,
            o.no_modify,
            now_unix,
        )?;
        Ok(built
            .into_iter()
            .map(|p| FakePacket {
                data: p.data,
                no_modify: p.no_modify,
                delay: Duration::from_millis(p.delay_ms.max(0) as u64),
            })
            .collect())
    }
}

fn mix_hash_ip(h: &mut [u8; 32], data: &[u8]) {
    let mut hasher = Blake2s256::new();
    hasher.update(*h);
    hasher.update(data);
    *h = hasher.finalize().into();
}

fn hkdf_blake2s_2(ck: &[u8; 32], ikm: &[u8]) -> ([u8; 32], [u8; 32]) {
    let mut extract = <HmacBlake2s as Mac>::new_from_slice(ck).expect("32B HMAC key");
    Mac::update(&mut extract, ikm);
    let temp_key: [u8; 32] = extract.finalize().into_bytes().into();

    let mut m1 = <HmacBlake2s as Mac>::new_from_slice(&temp_key).expect("32B HMAC key");
    Mac::update(&mut m1, &[0x01]);
    let out1: [u8; 32] = m1.finalize().into_bytes().into();

    let mut m2 = <HmacBlake2s as Mac>::new_from_slice(&temp_key).expect("32B HMAC key");
    Mac::update(&mut m2, &out1);
    Mac::update(&mut m2, &[0x02]);
    let out2: [u8; 32] = m2.finalize().into_bytes().into();

    (out1, out2)
}

fn hkdf_blake2s_3(ck: &[u8; 32], ikm: &[u8]) -> ([u8; 32], [u8; 32], [u8; 32]) {
    let mut extract = <HmacBlake2s as Mac>::new_from_slice(ck).expect("32B HMAC key");
    Mac::update(&mut extract, ikm);
    let temp_key: [u8; 32] = extract.finalize().into_bytes().into();

    let mut m1 = <HmacBlake2s as Mac>::new_from_slice(&temp_key).expect("32B HMAC key");
    Mac::update(&mut m1, &[0x01]);
    let out1: [u8; 32] = m1.finalize().into_bytes().into();

    let mut m2 = <HmacBlake2s as Mac>::new_from_slice(&temp_key).expect("32B HMAC key");
    Mac::update(&mut m2, &out1);
    Mac::update(&mut m2, &[0x02]);
    let out2: [u8; 32] = m2.finalize().into_bytes().into();

    let mut m3 = <HmacBlake2s as Mac>::new_from_slice(&temp_key).expect("32B HMAC key");
    Mac::update(&mut m3, &out2);
    Mac::update(&mut m3, &[0x03]);
    let out3: [u8; 32] = m3.finalize().into_bytes().into();

    (out1, out2, out3)
}

fn x25519_dh(priv_bytes: &[u8; 32], pub_bytes: &[u8; 32]) -> Result<[u8; 32], String> {
    let secret = StaticSecret::from(*priv_bytes);
    let public = PublicKey::from(*pub_bytes);
    let shared = secret.diffie_hellman(&public);
    if !shared.was_contributory() {
        return Err("non-contributory X25519 shared secret".to_string());
    }
    Ok(shared.to_bytes())
}

pub fn wg_derive_public_key(private_key: &[u8]) -> Result<[u8; 32], String> {
    let priv_arr: [u8; 32] = private_key
        .try_into()
        .map_err(|_| "WARP scanner: invalid private key".to_string())?;
    let secret = StaticSecret::from(priv_arr);
    let public = PublicKey::from(&secret);
    Ok(public.to_bytes())
}

/// Stateful WireGuard Noise_IKpsk2 initiator handshake state for WARP / endpoint probing.
pub struct WgProbeState {
    ck: [u8; 32],
    h: [u8; 32],
    static_priv: [u8; 32],
    ephemeral_priv: [u8; 32],
}

impl WgProbeState {
    pub fn initiate(
        static_priv: &[u8; 32],
        static_pub: &[u8; 32],
        peer_pub: &[u8; 32],
        now_unix: i64,
        now_nanos: u32,
    ) -> Result<(Self, [u8; 148]), String> {
        let eph_secret = StaticSecret::random_from_rng(OsRng);
        let eph_pub = PublicKey::from(&eph_secret);
        Self::initiate_with_ephemeral(
            static_priv,
            static_pub,
            peer_pub,
            &eph_secret.to_bytes(),
            &eph_pub.to_bytes(),
            now_unix,
            now_nanos,
        )
    }

    pub fn initiate_with_ephemeral(
        static_priv: &[u8; 32],
        static_pub: &[u8; 32],
        peer_pub: &[u8; 32],
        eph_priv: &[u8; 32],
        eph_pub: &[u8; 32],
        now_unix: i64,
        now_nanos: u32,
    ) -> Result<(Self, [u8; 148]), String> {
        let mut ck: [u8; 32] = Blake2s256::digest(WG_NOISE_PROTOCOL_NAME).into();
        let mut h = ck;
        mix_hash_ip(&mut h, WG_NOISE_PROLOGUE);
        mix_hash_ip(&mut h, peer_pub);
        mix_hash_ip(&mut h, eph_pub);
        let (next_ck, _) = hkdf_blake2s_2(&ck, eph_pub);
        ck = next_ck;

        let es = x25519_dh(eph_priv, peer_pub)?;
        let (next_ck, k_es) = hkdf_blake2s_2(&ck, &es);
        ck = next_ck;

        let mut enc_static = Vec::with_capacity(48);
        enc_static.extend_from_slice(static_pub);
        let cipher_s = ChaCha20Poly1305::new((&k_es).into());
        cipher_s
            .encrypt_in_place(&[0u8; 12].into(), &h, &mut enc_static)
            .map_err(|_| "encrypt static key failed".to_string())?;
        mix_hash_ip(&mut h, &enc_static);

        let ss = x25519_dh(static_priv, peer_pub)?;
        let (next_ck, k_ss) = hkdf_blake2s_2(&ck, &ss);
        ck = next_ck;

        let mut tai64n = [0u8; 12];
        let secs = TAI64N_BASE.wrapping_add(now_unix as u64);
        tai64n[0..8].copy_from_slice(&secs.to_be_bytes());
        tai64n[8..12].copy_from_slice(&now_nanos.to_be_bytes());

        let mut enc_timestamp = Vec::with_capacity(28);
        enc_timestamp.extend_from_slice(&tai64n);
        let cipher_ts = ChaCha20Poly1305::new((&k_ss).into());
        cipher_ts
            .encrypt_in_place(&[0u8; 12].into(), &h, &mut enc_timestamp)
            .map_err(|_| "encrypt timestamp failed".to_string())?;
        mix_hash_ip(&mut h, &enc_timestamp);

        let mut pkt = [0u8; 148];
        pkt[0] = 1;
        pkt[4..8].copy_from_slice(&WG_SENDER_INDEX.to_le_bytes());
        pkt[8..40].copy_from_slice(eph_pub);
        pkt[40..88].copy_from_slice(&enc_static);
        pkt[88..116].copy_from_slice(&enc_timestamp);

        let mut mac1_key_hasher = Blake2s256::new();
        mac1_key_hasher.update(WG_MAC1_LABEL);
        mac1_key_hasher.update(peer_pub);
        let mac1_key: [u8; 32] = mac1_key_hasher.finalize().into();

        let mut mac =
            <Blake2sMac128 as Mac>::new_from_slice(&mac1_key).expect("32B BLAKE2s-128 key");
        Mac::update(&mut mac, &pkt[0..116]);
        let mac1_bytes = mac.finalize().into_bytes();
        pkt[116..132].copy_from_slice(&mac1_bytes);

        Ok((
            Self {
                ck,
                h,
                static_priv: *static_priv,
                ephemeral_priv: *eph_priv,
            },
            pkt,
        ))
    }

    pub fn verify_response(&mut self, packet: &[u8]) -> Result<bool, String> {
        if packet.len() != 92
            || packet[0] != 2
            || u32::from_le_bytes([packet[8], packet[9], packet[10], packet[11]]) != WG_SENDER_INDEX
        {
            return Ok(false);
        }
        let re_pub: [u8; 32] = packet[12..44].try_into().unwrap();
        let enc_empty = &packet[44..60];

        let mut ck = self.ck;
        let mut h = self.h;
        mix_hash_ip(&mut h, &re_pub);
        let (next_ck, _) = hkdf_blake2s_2(&ck, &re_pub);
        ck = next_ck;

        let ee = x25519_dh(&self.ephemeral_priv, &re_pub)?;
        let (next_ck, _) = hkdf_blake2s_2(&ck, &ee);
        ck = next_ck;

        let se = x25519_dh(&self.static_priv, &re_pub)?;
        let (next_ck, _) = hkdf_blake2s_2(&ck, &se);
        ck = next_ck;

        let psk = [0u8; 32];
        let (next_ck, temp_h, k_psk) = hkdf_blake2s_3(&ck, &psk);
        ck = next_ck;
        mix_hash_ip(&mut h, &temp_h);

        let mut buf = enc_empty.to_vec();
        let cipher = ChaCha20Poly1305::new((&k_psk).into());
        cipher
            .decrypt_in_place(&[0u8; 12].into(), &h, &mut buf)
            .map_err(|_| "invalid handshake response: AEAD open failed".to_string())?;
        mix_hash_ip(&mut h, enc_empty);

        self.ck = ck;
        self.h = h;
        Ok(true)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuicKeys {
    pub key: [u8; 16],
    pub iv: [u8; 12],
    pub hp: [u8; 16],
}

fn hkdf_expand_label<const N: usize>(secret: &[u8], label: &str) -> [u8; N] {
    let hk = Hkdf::<Sha256>::from_prk(secret).expect("valid HKDF PRK");
    let full_label_len = 6 + label.len();
    let mut info = Vec::with_capacity(4 + full_label_len);
    info.extend_from_slice(&(N as u16).to_be_bytes());
    info.push(full_label_len as u8);
    info.extend_from_slice(b"tls13 ");
    info.extend_from_slice(label.as_bytes());
    info.push(0);
    let mut out = [0u8; N];
    hk.expand(&info, &mut out).expect("valid HKDF expand length");
    out
}

pub fn quic_client_initial_keys(destination_id: &[u8]) -> QuicKeys {
    let (prk, _) = Hkdf::<Sha256>::extract(Some(&QUIC_V1_INITIAL_SALT), destination_id);
    let client_secret: [u8; 32] = hkdf_expand_label(&prk, "client in");
    QuicKeys {
        key: hkdf_expand_label(&client_secret, "quic key"),
        iv: hkdf_expand_label(&client_secret, "quic iv"),
        hp: hkdf_expand_label(&client_secret, "quic hp"),
    }
}

pub fn quic_header_mask(hp: &[u8], sample: &[u8]) -> Result<[u8; 16], String> {
    let hp_key: &[u8; 16] = hp
        .try_into()
        .map_err(|_| format!("crypto/aes: invalid key size {}", hp.len()))?;
    if sample.len() < 16 {
        return Err("crypto/aes: input not full block".to_string());
    }
    let cipher = Aes128::new(hp_key.into());
    let mut block = aes::Block::clone_from_slice(&sample[..16]);
    cipher.encrypt_block(&mut block);
    Ok(block.into())
}

fn push_quic_varint(dst: &mut Vec<u8>, value: u64) {
    if value < (1 << 6) {
        dst.push(value as u8);
    } else if value < (1 << 14) {
        dst.extend_from_slice(&(0x4000u16 | (value as u16)).to_be_bytes());
    } else if value < (1 << 30) {
        dst.extend_from_slice(&(0x8000_0000u32 | (value as u32)).to_be_bytes());
    } else {
        dst.extend_from_slice(&(0xc000_0000_0000_0000u64 | value).to_be_bytes());
    }
}

fn quic_crypto_frame(data: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(2 + 4 + data.len());
    frame.push(0x06);
    frame.push(0x00);
    push_quic_varint(&mut frame, data.len() as u64);
    frame.extend_from_slice(data);
    frame
}

fn quic_client_hello(sni: &str, source_id: &[u8]) -> Result<Vec<u8>, String> {
    if sni.len() > 65530 {
        return Err("QUIC Initial too large".to_string());
    }
    let mut random = [0u8; 32];
    getrandom(&mut random).map_err(|e| format!("getrandom: {e}"))?;
    let mut private = [0u8; 32];
    getrandom(&mut private).map_err(|e| format!("getrandom: {e}"))?;
    let secret = StaticSecret::from(private);
    let public = PublicKey::from(&secret);

    let mut extensions = Vec::with_capacity(256);
    let mut push_ext = |kind: u16, data: &[u8]| {
        extensions.extend_from_slice(&kind.to_be_bytes());
        extensions.extend_from_slice(&(data.len() as u16).to_be_bytes());
        extensions.extend_from_slice(data);
    };

    if !sni.is_empty() {
        let sni_bytes = sni.as_bytes();
        let name_len = 1 + 2 + sni_bytes.len();
        if name_len > u16::MAX as usize {
            return Err("QUIC Initial too large".to_string());
        }
        let mut sni_ext = Vec::with_capacity(2 + name_len);
        sni_ext.extend_from_slice(&(name_len as u16).to_be_bytes());
        sni_ext.push(0);
        sni_ext.extend_from_slice(&(sni_bytes.len() as u16).to_be_bytes());
        sni_ext.extend_from_slice(sni_bytes);
        push_ext(0, &sni_ext);
    }

    push_ext(10, &[0, 4, 0x00, 0x1d, 0x00, 0x17]);
    push_ext(
        13,
        &[
            0, 12, 0x04, 0x03, 0x08, 0x04, 0x04, 0x01, 0x05, 0x03, 0x08, 0x05, 0x05, 0x01,
        ],
    );
    push_ext(16, &[0, 3, 2, b'h', b'3']);
    push_ext(43, &[2, 0x03, 0x04]);
    push_ext(45, &[1, 1]);

    let mut key_share = Vec::with_capacity(38);
    key_share.extend_from_slice(&(36u16).to_be_bytes());
    key_share.extend_from_slice(&[0x00, 0x1d, 0, 32]);
    key_share.extend_from_slice(public.as_bytes());
    push_ext(51, &key_share);

    let mut params = Vec::with_capacity(64);
    let mut push_varint_param = |id: u64, val: u64| {
        let mut v = Vec::with_capacity(8);
        push_quic_varint(&mut v, val);
        push_quic_varint(&mut params, id);
        push_quic_varint(&mut params, v.len() as u64);
        params.extend_from_slice(&v);
    };
    push_varint_param(0x01, 30000);
    push_varint_param(0x03, 1472);
    push_varint_param(0x04, 15_728_640);
    push_varint_param(0x05, 6_291_456);
    push_varint_param(0x06, 6_291_456);
    push_varint_param(0x07, 6_291_456);
    push_varint_param(0x08, 100);
    push_varint_param(0x09, 103);
    push_quic_varint(&mut params, 0x0f);
    push_quic_varint(&mut params, source_id.len() as u64);
    params.extend_from_slice(source_id);
    push_ext(0x39, &params);

    if extensions.len() > u16::MAX as usize {
        return Err("QUIC Initial too large".to_string());
    }

    let mut body = Vec::with_capacity(64 + extensions.len());
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(&random);
    body.push(0);
    body.extend_from_slice(&[0, 6, 0x13, 0x01, 0x13, 0x02, 0x13, 0x03]);
    body.extend_from_slice(&[1, 0]);
    body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    body.extend_from_slice(&extensions);

    let body_len = body.len();
    let mut hello = Vec::with_capacity(4 + body_len);
    hello.push(1);
    hello.push(((body_len >> 16) & 0xff) as u8);
    hello.push(((body_len >> 8) & 0xff) as u8);
    hello.push((body_len & 0xff) as u8);
    hello.extend_from_slice(&body);
    Ok(hello)
}

fn protect_quic_initial(
    keys: &QuicKeys,
    header: &[u8],
    pn_offset: usize,
    payload: &[u8],
) -> Result<Vec<u8>, String> {
    let aead = Aes128Gcm::new((&keys.key).into());
    let mut nonce = keys.iv;
    let pn_bytes = &header[pn_offset..pn_offset + QUIC_PACKET_NUMBER_LEN];
    for i in 0..QUIC_PACKET_NUMBER_LEN {
        nonce[12 - QUIC_PACKET_NUMBER_LEN + i] ^= pn_bytes[i];
    }

    let mut packet = Vec::with_capacity(header.len() + payload.len() + 16);
    packet.extend_from_slice(header);
    let mut ct = payload.to_vec();
    aead.encrypt_in_place((&nonce).into(), header, &mut ct)
        .map_err(|_| "AES-GCM encrypt failed".to_string())?;
    packet.extend_from_slice(&ct);

    let sample = &packet[pn_offset + 4..pn_offset + 4 + 16];
    let mask = quic_header_mask(&keys.hp, sample)?;
    packet[0] ^= mask[0] & 0x0f;
    for i in 0..QUIC_PACKET_NUMBER_LEN {
        packet[pn_offset + i] ^= mask[1 + i];
    }
    Ok(packet)
}

fn quic_initial_packet(
    keys: &QuicKeys,
    destination_id: &[u8],
    source_id: &[u8],
    packet_number: u32,
    mut frames: Vec<u8>,
) -> Result<Vec<u8>, String> {
    let mut header = Vec::with_capacity(32);
    header.extend_from_slice(&[0xc0 | ((QUIC_PACKET_NUMBER_LEN - 1) as u8), 0, 0, 0, 1]);
    header.push(destination_id.len() as u8);
    header.extend_from_slice(destination_id);
    header.push(source_id.len() as u8);
    header.extend_from_slice(source_id);
    header.push(0);

    let fixed = header.len() + 2 + QUIC_PACKET_NUMBER_LEN + 16;
    if QUIC_MIN_INITIAL_SIZE > fixed + frames.len() {
        frames.resize(QUIC_MIN_INITIAL_SIZE - fixed, 0);
    }
    let length = QUIC_PACKET_NUMBER_LEN + frames.len() + 16;
    if length >= (1 << 14) {
        return Err("QUIC Initial too large".to_string());
    }
    header.extend_from_slice(&(0x4000u16 | (length as u16)).to_be_bytes());
    let pn_offset = header.len();
    header.extend_from_slice(&packet_number.to_be_bytes());
    protect_quic_initial(keys, &header, pn_offset, &frames)
}

pub fn quic_initial_packets(sni: &str, count: isize) -> Result<Vec<Vec<u8>>, String> {
    if count <= 0 {
        return Ok(Vec::new());
    }
    let count = count as usize;
    let mut dcid = [0u8; 8];
    let mut scid = [0u8; 8];
    getrandom(&mut dcid).map_err(|e| format!("getrandom: {e}"))?;
    getrandom(&mut scid).map_err(|e| format!("getrandom: {e}"))?;

    let hello = quic_client_hello(sni, &scid)?;
    let keys = quic_client_initial_keys(&dcid);
    let mut packets = Vec::with_capacity(count);
    for pn in 0..count {
        let frames = if pn == 0 {
            quic_crypto_frame(&hello)
        } else {
            vec![0x01]
        };
        packets.push(quic_initial_packet(&keys, &dcid, &scid, pn as u32, frames)?);
    }
    Ok(packets)
}

fn random_bytes(n: usize) -> Vec<u8> {
    let mut out = vec![0u8; n];
    if n > 0 {
        let _ = getrandom(&mut out);
    }
    out
}

pub fn rand_between(mut from: i64, mut to: i64) -> i64 {
    if from == to {
        return from;
    }
    if from > to {
        std::mem::swap(&mut from, &mut to);
    }
    let span = (to as i128 - from as i128 + 1) as u128;
    let limit = u128::MAX - (u128::MAX % span);
    let mut buf = [0u8; 16];
    loop {
        if getrandom(&mut buf).is_err() {
            return from;
        }
        let v = u128::from_be_bytes(buf);
        if v < limit {
            return (from as i128 + (v % span) as i128) as i64;
        }
    }
}

fn go_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\x07' => out.push_str("\\a"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\x0b' => out.push_str("\\v"),
            c if (c as u32) < 0x20 || c as u32 == 0x7f => {
                let _ = fmt::Write::write_fmt(&mut out, format_args!("\\x{:02x}", c as u32));
            }
            c if c.is_control() => {
                let _ = fmt::Write::write_fmt(&mut out, format_args!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

pub fn expand_packet(template: &str, now_unix: u32) -> Result<Vec<u8>, String> {
    let mut packet = Vec::new();
    let mut remaining = template;
    loop {
        let Some(start) = remaining.find('<') else {
            let trimmed = remaining.trim();
            if !trimmed.is_empty() {
                return Err(format!("text outside a tag: {}", go_quote(trimmed)));
            }
            break;
        };
        let before = remaining[..start].trim();
        if !before.is_empty() {
            return Err(format!("text outside a tag: {}", go_quote(before)));
        }
        let after_lt = &remaining[start..];
        let Some(end) = after_lt.find('>') else {
            return Err(format!("missing > in {}", go_quote(after_lt)));
        };
        let inner = &after_lt[1..end];
        remaining = &after_lt[end + 1..];

        let mut fields = inner.split_whitespace();
        let Some(tag_name) = fields.next() else {
            return Err("empty tag".to_string());
        };
        let value = fields.next().unwrap_or("");

        let parse_size = || -> Result<usize, String> {
            match value.parse::<i64>() {
                Ok(n) if (0..=65535).contains(&n) => Ok(n as usize),
                _ => Err(format!(
                    "<{tag_name}> needs a length from 0 to 65535, not {}",
                    go_quote(value)
                )),
            }
        };

        match tag_name {
            "b" => {
                let hex_str = value.strip_prefix("0x").unwrap_or(value);
                let hex_str = hex_str.strip_prefix("0X").unwrap_or(hex_str);
                let data = hex::decode(hex_str).map_err(|e| format!("<b> needs hex bytes: {e}"))?;
                packet.extend_from_slice(&data);
            }
            "r" => {
                let n = parse_size()?;
                packet.extend_from_slice(&random_bytes(n));
            }
            "rc" | "rd" => {
                let n = parse_size()?;
                let charset: &[u8] = if tag_name == "rd" {
                    DIGITS
                } else {
                    ALPHANUMERIC
                };
                for b in random_bytes(n) {
                    packet.push(charset[(b as usize) % charset.len()]);
                }
            }
            "t" => {
                packet.extend_from_slice(&now_unix.to_be_bytes());
            }
            "qi" => {
                let sni = if value.is_empty() {
                    DEFAULT_QUIC_SERVER_NAME
                } else {
                    value
                };
                let initials = quic_initial_packets(sni, 1)?;
                packet.extend_from_slice(&initials[0]);
            }
            _ => return Err(format!("unknown tag <{tag_name}>")),
        }
    }
    if packet.is_empty() {
        return Err("empty packet".to_string());
    }
    Ok(packet)
}

#[derive(Clone, Debug)]
pub struct BuiltFakePacket {
    pub data: Vec<u8>,
    pub no_modify: bool,
    pub delay_ms: i64,
}

fn knocker_packet(header: &[u8], payload: &[u8]) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(6 + 8 + 4 + payload.len());
    if !header.is_empty() {
        let idx = rand_between(0, (header.len() - 1) as i64) as usize;
        pkt.extend_from_slice(&[header[idx], 0x00, 0x00, 0x00, 0x01, 0x08]);
    } else {
        pkt.extend_from_slice(&[0x00, 0x00, 0x00, 0x01, 0x08]);
    }
    pkt.extend_from_slice(&random_bytes(8));
    pkt.extend_from_slice(&[0x00, 0x00, 0x44, 0xd0]);
    pkt.extend_from_slice(payload);
    pkt
}

#[allow(clippy::too_many_arguments)]
pub fn build_fake_packets(
    enabled: bool,
    count_from: i32,
    count_to: i32,
    size_from: i32,
    size_to: i32,
    delay_from: i32,
    delay_to: i32,
    mode: &str,
    templates: &[&str],
    sni: &str,
    header: &[u8],
    no_modify: bool,
    now_unix: u32,
) -> Result<Vec<BuiltFakePacket>, String> {
    if !enabled {
        return Ok(Vec::new());
    }
    let sample_delay = || rand_between(delay_from as i64, delay_to as i64);
    let mut packets = Vec::new();
    for tmpl in templates {
        let data = expand_packet(tmpl, now_unix)?;
        packets.push(BuiltFakePacket {
            data,
            no_modify: true,
            delay_ms: sample_delay(),
        });
    }
    if count_to == 0 || (size_to == 0 && mode != NOISE_MODE_QUIC) {
        return Ok(packets);
    }
    let count = rand_between(count_from as i64, count_to as i64);
    if count <= 0 {
        if let Some(last) = packets.last_mut() {
            last.delay_ms = 0;
        }
        return Ok(packets);
    }
    let quic_packets = if mode == NOISE_MODE_QUIC {
        let q_sni = if sni.is_empty() {
            DEFAULT_QUIC_SERVER_NAME
        } else {
            sni
        };
        quic_initial_packets(q_sni, count as isize)?
    } else {
        Vec::new()
    };

    let mut quic_iter = quic_packets.into_iter();
    for _ in 0..(count as usize) {
        let delay_ms = sample_delay();
        let (data, pkt_no_modify) = match mode {
            NOISE_MODE_QUIC => (quic_iter.next().unwrap_or_default(), true),
            NOISE_MODE_RAW => {
                let sz = rand_between(size_from as i64, size_to as i64).max(0) as usize;
                (random_bytes(sz), true)
            }
            _ => {
                let sz = rand_between(size_from as i64, size_to as i64).max(0) as usize;
                (knocker_packet(header, &random_bytes(sz)), no_modify)
            }
        };
        packets.push(BuiltFakePacket {
            data,
            no_modify: pkt_no_modify,
            delay_ms,
        });
    }
    if let Some(last) = packets.last_mut() {
        last.delay_ms = 0;
    }
    Ok(packets)
}
