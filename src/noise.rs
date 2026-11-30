use blake2::{Blake2s256, Digest};
use chacha20poly1305::aead::{AeadInPlace, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Nonce, Tag};
use getrandom::getrandom;

use crate::noise_kdf::{kdf1, kdf2, kdf3, x25519_public_key, x25519_shared_secret};
use crate::tai64n;
use crate::{WG_NOISE_PROLOGUE, WG_NOISE_PROTOCOL_NAME};

pub const ZERO_NONCE: [u8; 12] = [0u8; 12];

pub fn initial_chain_key() -> [u8; 32] {
    Blake2s256::digest(WG_NOISE_PROTOCOL_NAME).into()
}

pub fn initial_hash() -> [u8; 32] {
    let ck = initial_chain_key();
    mix_hash(&ck, WG_NOISE_PROLOGUE)
}

pub fn mix_hash(h: &[u8; 32], data: &[u8]) -> [u8; 32] {
    let mut hasher = Blake2s256::new();
    hasher.update(h);
    hasher.update(data);
    hasher.finalize().into()
}

pub fn mix_key(ck: &[u8; 32], data: &[u8]) -> [u8; 32] {
    kdf1(ck, data)
}

pub fn clamp_private_key(sk: &mut [u8; 32]) {
    sk[0] &= 248;
    sk[31] = (sk[31] & 127) | 64;
}

pub fn random_private_key() -> Result<[u8; 32], String> {
    let mut sk = [0u8; 32];
    getrandom(&mut sk).map_err(|e| e.to_string())?;
    clamp_private_key(&mut sk);
    Ok(sk)
}

pub fn is_zero(b: &[u8]) -> bool {
    let mut acc = 0u8;
    for &x in b {
        acc |= x;
    }
    acc == 0
}

fn aead_seal_zero_nonce(key: &[u8; 32], aad: &[u8], plaintext: &[u8]) -> Vec<u8> {
    let cipher = ChaCha20Poly1305::new(key.into());
    let mut buf = plaintext.to_vec();
    let tag = cipher
        .encrypt_in_place_detached(Nonce::from_slice(&ZERO_NONCE), aad, &mut buf)
        .expect("chacha20poly1305 seal");
    buf.extend_from_slice(&tag);
    buf
}

fn aead_open_zero_nonce(
    key: &[u8; 32],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, &'static str> {
    if ciphertext.len() < 16 {
        return Err("ciphertext too short");
    }
    let split = ciphertext.len() - 16;
    let mut buf = ciphertext[..split].to_vec();
    let tag = Tag::from_slice(&ciphertext[split..]);
    let cipher = ChaCha20Poly1305::new(key.into());
    cipher
        .decrypt_in_place_detached(Nonce::from_slice(&ZERO_NONCE), aad, &mut buf, tag)
        .map_err(|_| "aead authentication failed")?;
    Ok(buf)
}

pub struct InitiationCreated {
    pub local_ephemeral: [u8; 32],
    pub ephemeral_pub: [u8; 32],
    pub enc_static: [u8; 48],
    pub enc_timestamp: [u8; 28],
    pub chain_key: [u8; 32],
    pub hash: [u8; 32],
}

pub fn create_initiation(
    local_static_pub: &[u8; 32],
    remote_static_pub: &[u8; 32],
    precomputed_ss: &[u8; 32],
    now_secs: i64,
    now_nanos: u32,
) -> Result<InitiationCreated, String> {
    if is_zero(precomputed_ss) {
        return Err("invalid public key".to_string());
    }
    let mut hash = initial_hash();
    let mut chain_key = initial_chain_key();
    let local_ephemeral = random_private_key()?;
    let ephemeral_pub = x25519_public_key(&local_ephemeral);

    hash = mix_hash(&hash, remote_static_pub);
    chain_key = mix_key(&chain_key, &ephemeral_pub);
    hash = mix_hash(&hash, &ephemeral_pub);

    let ss = x25519_shared_secret(&local_ephemeral, remote_static_pub).map_err(|e| e.to_string())?;
    let (ck, key) = kdf2(&chain_key, &ss);
    chain_key = ck;

    let enc_static_vec = aead_seal_zero_nonce(&key, &hash, local_static_pub);
    let mut enc_static = [0u8; 48];
    enc_static.copy_from_slice(&enc_static_vec);
    hash = mix_hash(&hash, &enc_static);

    let (ck, key) = kdf2(&chain_key, precomputed_ss);
    chain_key = ck;
    let ts = tai64n::stamp(now_secs, now_nanos);
    let enc_ts_vec = aead_seal_zero_nonce(&key, &hash, &ts);
    let mut enc_timestamp = [0u8; 28];
    enc_timestamp.copy_from_slice(&enc_ts_vec);
    hash = mix_hash(&hash, &enc_timestamp);

    Ok(InitiationCreated {
        local_ephemeral,
        ephemeral_pub,
        enc_static,
        enc_timestamp,
        chain_key,
        hash,
    })
}

pub struct InitiationStage1 {
    pub peer_pk: [u8; 32],
    pub chain_key: [u8; 32],
    pub hash: [u8; 32],
}

pub fn consume_initiation_stage1(
    local_static_priv: &[u8; 32],
    local_static_pub: &[u8; 32],
    ephemeral_pub: &[u8; 32],
    enc_static: &[u8; 48],
) -> Result<InitiationStage1, &'static str> {
    let mut hash = mix_hash(&initial_hash(), local_static_pub);
    hash = mix_hash(&hash, ephemeral_pub);
    let mut chain_key = mix_key(&initial_chain_key(), ephemeral_pub);

    let ss = x25519_shared_secret(local_static_priv, ephemeral_pub)?;
    let (ck, key) = kdf2(&chain_key, &ss);
    chain_key = ck;

    let pk_vec = aead_open_zero_nonce(&key, &hash, enc_static)?;
    let mut peer_pk = [0u8; 32];
    peer_pk.copy_from_slice(&pk_vec);
    hash = mix_hash(&hash, enc_static);

    Ok(InitiationStage1 {
        peer_pk,
        chain_key,
        hash,
    })
}

pub struct InitiationStage2 {
    pub timestamp: [u8; 12],
    pub chain_key: [u8; 32],
    pub hash: [u8; 32],
}

pub fn consume_initiation_stage2(
    chain_key: &[u8; 32],
    hash: &[u8; 32],
    precomputed_ss: &[u8; 32],
    enc_timestamp: &[u8; 28],
) -> Result<InitiationStage2, &'static str> {
    if is_zero(precomputed_ss) {
        return Err("invalid public key");
    }
    let (ck, key) = kdf2(chain_key, precomputed_ss);
    let ts_vec = aead_open_zero_nonce(&key, hash, enc_timestamp)?;
    let mut timestamp = [0u8; 12];
    timestamp.copy_from_slice(&ts_vec);
    let new_hash = mix_hash(hash, enc_timestamp);
    Ok(InitiationStage2 {
        timestamp,
        chain_key: ck,
        hash: new_hash,
    })
}

pub struct ResponseCreated {
    pub local_ephemeral: [u8; 32],
    pub ephemeral_pub: [u8; 32],
    pub enc_empty: [u8; 16],
    pub chain_key: [u8; 32],
    pub hash: [u8; 32],
}

pub fn create_response(
    chain_key_in: &[u8; 32],
    hash_in: &[u8; 32],
    remote_ephemeral: &[u8; 32],
    remote_static: &[u8; 32],
    psk: &[u8; 32],
) -> Result<ResponseCreated, String> {
    let local_ephemeral = random_private_key()?;
    let ephemeral_pub = x25519_public_key(&local_ephemeral);

    let mut hash = mix_hash(hash_in, &ephemeral_pub);
    let mut chain_key = mix_key(chain_key_in, &ephemeral_pub);

    let ss_ee = x25519_shared_secret(&local_ephemeral, remote_ephemeral).map_err(|e| e.to_string())?;
    chain_key = mix_key(&chain_key, &ss_ee);

    let ss_es = x25519_shared_secret(&local_ephemeral, remote_static).map_err(|e| e.to_string())?;
    chain_key = mix_key(&chain_key, &ss_es);

    let (ck, tau, key) = kdf3(&chain_key, psk);
    chain_key = ck;
    hash = mix_hash(&hash, &tau);

    let enc_empty_vec = aead_seal_zero_nonce(&key, &hash, &[]);
    let mut enc_empty = [0u8; 16];
    enc_empty.copy_from_slice(&enc_empty_vec);
    hash = mix_hash(&hash, &enc_empty);

    Ok(ResponseCreated {
        local_ephemeral,
        ephemeral_pub,
        enc_empty,
        chain_key,
        hash,
    })
}

pub struct ResponseConsumed {
    pub chain_key: [u8; 32],
    pub hash: [u8; 32],
}

pub fn consume_response(
    chain_key_in: &[u8; 32],
    hash_in: &[u8; 32],
    local_ephemeral: &[u8; 32],
    local_static_priv: &[u8; 32],
    psk: &[u8; 32],
    remote_ephemeral: &[u8; 32],
    enc_empty: &[u8; 16],
) -> Result<ResponseConsumed, &'static str> {
    let mut hash = mix_hash(hash_in, remote_ephemeral);
    let mut chain_key = mix_key(chain_key_in, remote_ephemeral);

    let ss_ee = x25519_shared_secret(local_ephemeral, remote_ephemeral)?;
    chain_key = mix_key(&chain_key, &ss_ee);

    let ss_se = x25519_shared_secret(local_static_priv, remote_ephemeral)?;
    chain_key = mix_key(&chain_key, &ss_se);

    let (ck, tau, key) = kdf3(&chain_key, psk);
    chain_key = ck;
    hash = mix_hash(&hash, &tau);

    let _ = aead_open_zero_nonce(&key, &hash, enc_empty)?;
    hash = mix_hash(&hash, enc_empty);

    Ok(ResponseConsumed { chain_key, hash })
}

pub fn derive_session_keys(chain_key: &[u8; 32], is_initiator: bool) -> ([u8; 32], [u8; 32]) {
    let (k1, k2) = kdf2(chain_key, &[]);
    if is_initiator {
        (k1, k2)
    } else {
        (k2, k1)
    }
}
