pub const TIMESTAMP_SIZE: usize = 12;
pub const BASE: u64 = 0x4000_0000_0000_000a;
pub const WHITENER_MASK: u32 = (1 << 24) - 1;

pub fn stamp(unix_secs: i64, nanos: u32) -> [u8; TIMESTAMP_SIZE] {
    let mut out = [0u8; TIMESTAMP_SIZE];
    let secs = BASE.wrapping_add(unix_secs as u64);
    let nano = nanos & !WHITENER_MASK;
    out[..8].copy_from_slice(&secs.to_be_bytes());
    out[8..12].copy_from_slice(&nano.to_be_bytes());
    out
}

pub fn after(t1: &[u8; TIMESTAMP_SIZE], t2: &[u8; TIMESTAMP_SIZE]) -> bool {
    t1 > t2
}
