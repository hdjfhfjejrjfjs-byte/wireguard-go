#![forbid(unsafe_code)]
//! `wireguard-rs` — Pure-Rust Tokio async WireGuard engine with pluggable obfuscation hooks,
//! Hiddify fake-packet presets, QUIC Initial RFC 9000/9001 packet builder, and UAPI over `sing`.

use std::time::Duration;

pub mod allowedips;
pub mod awg_tags;
pub mod bind;
pub mod cookie;
pub mod device;
pub mod hiddify;
pub mod hook;
pub mod noise;
pub mod noise_kdf;
pub mod obf;
pub mod ratelimiter;
pub mod replay;
pub mod tai64n;
pub mod transport;
pub mod tun_dev;

pub use allowedips::{parse_cidr_prefix, AllowedIpsCore};
pub use bind::{SingDialerBind, UdpSocketBind, VirtualUdpBind, VirtualUdpNetwork, WgBind};
pub use device::{parse_ip_destination, parse_ip_source, Device, DeviceOptions, Keypair};
pub use hiddify::{
    build_fake_packets, expand_packet, noise_preset_by_name, noise_presets, quic_initial_packets,
    wg_derive_public_key, FakePacket, FakePacketOptions, NoisePreset, Range, WgProbeState,
};
pub use hook::{PreHandshakePacket, StandardWireGuardHook, WireGuardHook};
pub use tun_dev::{ChannelTun, ChannelTunHandle, WgTun};

pub const WG_NOISE_PROTOCOL_NAME: &[u8] = b"Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s";
pub const WG_NOISE_PROLOGUE: &[u8] = b"WireGuard v1 zx2c4 Jason@zx2c4.com";
pub const WG_MAC1_LABEL: &[u8] = b"mac1----";

pub const MESSAGE_INITIATION_TYPE: u32 = 1;
pub const MESSAGE_RESPONSE_TYPE: u32 = 2;
pub const MESSAGE_COOKIE_REPLY_TYPE: u32 = 3;
pub const MESSAGE_TRANSPORT_TYPE: u32 = 4;

pub const MESSAGE_INITIATION_SIZE: usize = 148;
pub const MESSAGE_RESPONSE_SIZE: usize = 92;
pub const MESSAGE_COOKIE_REPLY_SIZE: usize = 64;
pub const MESSAGE_TRANSPORT_HEADER_SIZE: usize = 16;
pub const MESSAGE_TRANSPORT_MIN_SIZE: usize = 32;

pub const REKEY_AFTER_MESSAGES: u64 = 1 << 60;
pub const REJECT_AFTER_MESSAGES: u64 = u64::MAX - (1 << 13);
pub const REKEY_AFTER_TIME: Duration = Duration::from_secs(120);
pub const REJECT_AFTER_TIME: Duration = Duration::from_secs(180);
pub const REKEY_ATTEMPT_TIME: Duration = Duration::from_secs(90);
pub const REKEY_TIMEOUT: Duration = Duration::from_secs(5);
pub const KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(10);

pub const EARLY_REBIND_ATTEMPTS: u32 = 3;
pub const STAGED_QUEUE_CAPACITY: usize = 128;
