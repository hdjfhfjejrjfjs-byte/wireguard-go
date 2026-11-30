use chacha20poly1305::aead::{AeadInPlace, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Nonce, Tag};

pub const AEAD_NONCE_SIZE: usize = 12;
pub const AEAD_TAG_SIZE: usize = 16;
pub const PADDING_MULTIPLE: usize = 16;
pub const MESSAGE_TRANSPORT_HEADER_SIZE: usize = 16;

#[inline]
pub fn calculate_padding_size(packet_size: usize, mtu: usize) -> usize {
    let mut last_unit = packet_size;
    if mtu == 0 {
        return ((last_unit + PADDING_MULTIPLE - 1) & !(PADDING_MULTIPLE - 1)) - last_unit;
    }
    if last_unit > mtu {
        last_unit %= mtu;
    }
    let mut padded_size = (last_unit + PADDING_MULTIPLE - 1) & !(PADDING_MULTIPLE - 1);
    if padded_size > mtu {
        padded_size = mtu;
    }
    padded_size - last_unit
}

pub struct WgAead {
    cipher: ChaCha20Poly1305,
}

impl WgAead {
    pub fn new(key: &[u8; 32]) -> Self {
        Self {
            cipher: ChaCha20Poly1305::new(key.into()),
        }
    }

    pub fn seal_in_place(
        &self,
        nonce: &[u8; AEAD_NONCE_SIZE],
        aad: &[u8],
        buf: &mut [u8],
        plaintext_len: usize,
    ) -> Result<usize, &'static str> {
        if buf.len() < plaintext_len + AEAD_TAG_SIZE {
            return Err("destination buffer too small");
        }
        let tag = self
            .cipher
            .encrypt_in_place_detached(Nonce::from_slice(nonce), aad, &mut buf[..plaintext_len])
            .map_err(|_| "chacha20poly1305 seal failed")?;
        buf[plaintext_len..plaintext_len + AEAD_TAG_SIZE].copy_from_slice(&tag);
        Ok(plaintext_len + AEAD_TAG_SIZE)
    }

    pub fn open_in_place(
        &self,
        nonce: &[u8; AEAD_NONCE_SIZE],
        aad: &[u8],
        buf: &mut [u8],
        ciphertext_len: usize,
    ) -> Result<usize, &'static str> {
        if ciphertext_len < AEAD_TAG_SIZE || buf.len() < ciphertext_len {
            return Err("ciphertext too short");
        }
        let plain_len = ciphertext_len - AEAD_TAG_SIZE;
        let mut tag_bytes = [0u8; AEAD_TAG_SIZE];
        tag_bytes.copy_from_slice(&buf[plain_len..ciphertext_len]);
        let tag = Tag::from_slice(&tag_bytes);
        self.cipher
            .decrypt_in_place_detached(Nonce::from_slice(nonce), aad, &mut buf[..plain_len], tag)
            .map_err(|_| "chacha20poly1305 open failed")?;
        Ok(plain_len)
    }

    /// Safe transport frame encryption: builds `[wire_msg_type(4B LE), remote_index(4B LE), counter(8B LE), sealed_padded_payload]`.
    pub fn encrypt_transport(
        &self,
        wire_msg_type: u32,
        remote_index: u32,
        counter: u64,
        ip_packet: &[u8],
        mtu: usize,
    ) -> Result<Vec<u8>, &'static str> {
        let pad = if ip_packet.is_empty() {
            0
        } else {
            calculate_padding_size(ip_packet.len(), mtu)
        };
        let padded_len = ip_packet.len() + pad;
        let total = MESSAGE_TRANSPORT_HEADER_SIZE + padded_len + AEAD_TAG_SIZE;
        let mut out = vec![0u8; total];
        out[0..4].copy_from_slice(&wire_msg_type.to_le_bytes());
        out[4..8].copy_from_slice(&remote_index.to_le_bytes());
        out[8..16].copy_from_slice(&counter.to_le_bytes());
        if !ip_packet.is_empty() {
            out[16..16 + ip_packet.len()].copy_from_slice(ip_packet);
        }
        let mut nonce12 = [0u8; AEAD_NONCE_SIZE];
        nonce12[4..12].copy_from_slice(&counter.to_le_bytes());
        self.seal_in_place(&nonce12, &[], &mut out[16..], padded_len)?;
        Ok(out)
    }

    /// Safe transport frame decryption: returns `(counter, unpadded_ip_payload)` (empty vec for keepalive).
    pub fn decrypt_transport(&self, wg_packet: &[u8]) -> Result<(u64, Vec<u8>), &'static str> {
        if wg_packet.len() < MESSAGE_TRANSPORT_HEADER_SIZE + AEAD_TAG_SIZE {
            return Err("transport packet too short");
        }
        let counter = u64::from_le_bytes([
            wg_packet[8],
            wg_packet[9],
            wg_packet[10],
            wg_packet[11],
            wg_packet[12],
            wg_packet[13],
            wg_packet[14],
            wg_packet[15],
        ]);
        let mut body = wg_packet[16..].to_vec();
        let body_len = body.len();
        let mut nonce12 = [0u8; AEAD_NONCE_SIZE];
        nonce12[4..12].copy_from_slice(&counter.to_le_bytes());
        let plain_len = self.open_in_place(&nonce12, &[], &mut body, body_len)?;
        body.truncate(plain_len);
        if body.is_empty() {
            return Ok((counter, body));
        }
        // Trim WireGuard 16-byte padding using the inner IPv4/IPv6 total length header!
        let actual_ip_len = match body[0] >> 4 {
            4 => {
                if body.len() < 20 {
                    return Err("truncated ipv4 packet");
                }
                u16::from_be_bytes([body[2], body[3]]) as usize
            }
            6 => {
                if body.len() < 40 {
                    return Err("truncated ipv6 packet");
                }
                40 + (u16::from_be_bytes([body[4], body[5]]) as usize)
            }
            _ => return Err("unknown inner ip version"),
        };
        if actual_ip_len > body.len() {
            return Err("inner ip total length exceeds decrypted payload");
        }
        body.truncate(actual_ip_len);
        Ok((counter, body))
    }
}
