use blake2::digest::Mac;
use blake2::{Blake2s256, Blake2sMac, Digest};
use chacha20poly1305::aead::{AeadInPlace, KeyInit};
use chacha20poly1305::XChaCha20Poly1305;
use getrandom::getrandom;

type Blake2sMac128 = Blake2sMac<blake2::digest::consts::U16>;

const WG_LABEL_MAC1: &[u8] = b"mac1----";
const WG_LABEL_COOKIE: &[u8] = b"cookie--";
pub const COOKIE_REFRESH_NS: i64 = 120 * 1_000_000_000;

fn ct_eq_16(a: &[u8], b: &[u8]) -> bool {
    if a.len() != 16 || b.len() != 16 {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..16 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

fn blake2s_256_pair(label: &[u8], pk: &[u8; 32]) -> [u8; 32] {
    let mut h = Blake2s256::new();
    h.update(label);
    h.update(pk);
    h.finalize().into()
}

fn blake2s_128_mac(key: &[u8], msg: &[u8]) -> [u8; 16] {
    let mut m = <Blake2sMac128 as Mac>::new_from_slice(key).expect("blake2s128 key");
    Mac::update(&mut m, msg);
    m.finalize().into_bytes().into()
}

pub struct CookieCheckerCore {
    mac1_key: [u8; 32],
    mac2_secret: [u8; 32],
    mac2_secret_set_ns: i64,
    mac2_enc_key: [u8; 32],
}

impl Default for CookieCheckerCore {
    fn default() -> Self {
        Self::new()
    }
}

impl CookieCheckerCore {
    pub fn new() -> Self {
        Self {
            mac1_key: [0u8; 32],
            mac2_secret: [0u8; 32],
            mac2_secret_set_ns: 0,
            mac2_enc_key: [0u8; 32],
        }
    }

    pub fn init(&mut self, pk: &[u8; 32]) {
        self.mac1_key = blake2s_256_pair(WG_LABEL_MAC1, pk);
        self.mac2_enc_key = blake2s_256_pair(WG_LABEL_COOKIE, pk);
        self.mac2_secret_set_ns = 0;
    }

    pub fn check_mac1(&self, msg: &[u8]) -> bool {
        if msg.len() < 32 {
            return false;
        }
        let smac2 = msg.len() - 16;
        let smac1 = smac2 - 16;
        let mac1 = blake2s_128_mac(&self.mac1_key, &msg[..smac1]);
        ct_eq_16(&mac1, &msg[smac1..smac2])
    }

    pub fn check_mac2(&self, msg: &[u8], src: &[u8], now_ns: i64) -> bool {
        if msg.len() < 16
            || self.mac2_secret_set_ns == 0
            || now_ns - self.mac2_secret_set_ns > COOKIE_REFRESH_NS
        {
            return false;
        }
        let cookie = blake2s_128_mac(&self.mac2_secret, src);
        let smac2 = msg.len() - 16;
        let mac2 = blake2s_128_mac(&cookie, &msg[..smac2]);
        ct_eq_16(&mac2, &msg[smac2..])
    }

    pub fn create_reply(
        &mut self,
        msg: &[u8],
        receiver_index: u32,
        wire_msg_type: u32,
        src: &[u8],
        now_ns: i64,
    ) -> Result<[u8; 64], String> {
        if msg.len() < 32 {
            return Err("message too short".to_string());
        }
        if self.mac2_secret_set_ns == 0 || now_ns - self.mac2_secret_set_ns > COOKIE_REFRESH_NS {
            getrandom(&mut self.mac2_secret).map_err(|e| e.to_string())?;
            self.mac2_secret_set_ns = now_ns;
        }
        let cookie = blake2s_128_mac(&self.mac2_secret, src);
        let smac2 = msg.len() - 16;
        let smac1 = smac2 - 16;
        let mut nonce = [0u8; 24];
        getrandom(&mut nonce).map_err(|e| e.to_string())?;
        let cipher = XChaCha20Poly1305::new((&self.mac2_enc_key).into());
        let mut enc_cookie = [0u8; 32];
        enc_cookie[..16].copy_from_slice(&cookie);
        let tag = cipher
            .encrypt_in_place_detached((&nonce).into(), &msg[smac1..smac2], &mut enc_cookie[..16])
            .map_err(|_| "xchacha20poly1305 seal failed".to_string())?;
        enc_cookie[16..32].copy_from_slice(&tag);

        let mut reply = [0u8; 64];
        reply[0..4].copy_from_slice(&wire_msg_type.to_le_bytes());
        reply[4..8].copy_from_slice(&receiver_index.to_le_bytes());
        reply[8..32].copy_from_slice(&nonce);
        reply[32..64].copy_from_slice(&enc_cookie);
        Ok(reply)
    }
}

pub struct CookieGeneratorCore {
    mac1_key: [u8; 32],
    cookie: [u8; 16],
    cookie_set_ns: i64,
    has_last_mac1: bool,
    last_mac1: [u8; 16],
    enc_key: [u8; 32],
}

impl Default for CookieGeneratorCore {
    fn default() -> Self {
        Self::new()
    }
}

impl CookieGeneratorCore {
    pub fn new() -> Self {
        Self {
            mac1_key: [0u8; 32],
            cookie: [0u8; 16],
            cookie_set_ns: 0,
            has_last_mac1: false,
            last_mac1: [0u8; 16],
            enc_key: [0u8; 32],
        }
    }

    pub fn init(&mut self, pk: &[u8; 32]) {
        self.mac1_key = blake2s_256_pair(WG_LABEL_MAC1, pk);
        self.enc_key = blake2s_256_pair(WG_LABEL_COOKIE, pk);
        self.cookie_set_ns = 0;
    }

    pub fn consume_reply_packet(&mut self, packet64: &[u8], now_ns: i64) -> bool {
        if packet64.len() != 64 || !self.has_last_mac1 {
            return false;
        }
        let mut nonce = [0u8; 24];
        nonce.copy_from_slice(&packet64[8..32]);
        let mut enc_cookie = [0u8; 32];
        enc_cookie.copy_from_slice(&packet64[32..64]);
        self.consume_reply(&nonce, &enc_cookie, now_ns)
    }

    pub fn consume_reply(&mut self, nonce: &[u8; 24], enc_cookie: &[u8; 32], now_ns: i64) -> bool {
        if !self.has_last_mac1 {
            return false;
        }
        let cipher = XChaCha20Poly1305::new((&self.enc_key).into());
        let mut plain = [0u8; 16];
        plain.copy_from_slice(&enc_cookie[..16]);
        let tag = (&enc_cookie[16..32]).into();
        if cipher
            .decrypt_in_place_detached(nonce.into(), &self.last_mac1, &mut plain, tag)
            .is_err()
        {
            return false;
        }
        self.cookie = plain;
        self.cookie_set_ns = now_ns;
        true
    }

    pub fn add_macs(&mut self, msg: &mut [u8], now_ns: i64) {
        if msg.len() < 32 {
            return;
        }
        let smac2 = msg.len() - 16;
        let smac1 = smac2 - 16;
        let mac1 = blake2s_128_mac(&self.mac1_key, &msg[..smac1]);
        msg[smac1..smac2].copy_from_slice(&mac1);
        self.last_mac1 = mac1;
        self.has_last_mac1 = true;

        if self.cookie_set_ns == 0 || now_ns - self.cookie_set_ns > COOKIE_REFRESH_NS {
            return;
        }
        let mac2 = blake2s_128_mac(&self.cookie, &msg[..smac2]);
        msg[smac2..].copy_from_slice(&mac2);
    }
}
