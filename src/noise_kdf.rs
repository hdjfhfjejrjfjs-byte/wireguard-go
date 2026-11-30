use blake2::digest::Mac;
use blake2::Blake2s256;
use hmac::SimpleHmac;
use x25519_dalek::{PublicKey, StaticSecret};

type HmacBlake2s = SimpleHmac<Blake2s256>;

pub fn hmac1(key: &[u8], in0: &[u8]) -> [u8; 32] {
    let mut mac = <HmacBlake2s as Mac>::new_from_slice(key).expect("hmac blake2s");
    Mac::update(&mut mac, in0);
    mac.finalize().into_bytes().into()
}

pub fn hmac2(key: &[u8], in0: &[u8], in1: &[u8]) -> [u8; 32] {
    let mut mac = <HmacBlake2s as Mac>::new_from_slice(key).expect("hmac blake2s");
    Mac::update(&mut mac, in0);
    Mac::update(&mut mac, in1);
    mac.finalize().into_bytes().into()
}

pub fn kdf1(key: &[u8], input: &[u8]) -> [u8; 32] {
    let prk = hmac1(key, input);
    hmac1(&prk, &[0x01])
}

pub fn kdf2(key: &[u8], input: &[u8]) -> ([u8; 32], [u8; 32]) {
    let prk = hmac1(key, input);
    let t0 = hmac1(&prk, &[0x01]);
    let t1 = hmac2(&prk, &t0, &[0x02]);
    (t0, t1)
}

pub fn kdf3(key: &[u8], input: &[u8]) -> ([u8; 32], [u8; 32], [u8; 32]) {
    let prk = hmac1(key, input);
    let t0 = hmac1(&prk, &[0x01]);
    let t1 = hmac2(&prk, &t0, &[0x02]);
    let t2 = hmac2(&prk, &t1, &[0x03]);
    (t0, t1, t2)
}

pub fn x25519_shared_secret(sk: &[u8; 32], pk: &[u8; 32]) -> Result<[u8; 32], &'static str> {
    let secret = StaticSecret::from(*sk);
    let public = PublicKey::from(*pk);
    let shared = secret.diffie_hellman(&public);
    if !shared.was_contributory() {
        return Err("invalid public key");
    }
    Ok(shared.to_bytes())
}

pub fn x25519_public_key(sk: &[u8; 32]) -> [u8; 32] {
    let secret = StaticSecret::from(*sk);
    PublicKey::from(&secret).to_bytes()
}
