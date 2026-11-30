use std::collections::HashMap;
use parking_lot::Mutex;

pub const PACKETS_PER_SECOND: i64 = 20;
pub const PACKETS_BURSTABLE: i64 = 5;
pub const GARBAGE_COLLECT_TIME_NS: i64 = 1_000_000_000;
pub const PACKET_COST: i64 = 1_000_000_000 / PACKETS_PER_SECOND;
pub const MAX_TOKENS: i64 = PACKET_COST * PACKETS_BURSTABLE;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum IpKey {
    V4([u8; 4]),
    V6([u8; 16]),
}

impl IpKey {
    fn from_bytes(ip: &[u8]) -> Option<Self> {
        match ip.len() {
            4 => Some(Self::V4([ip[0], ip[1], ip[2], ip[3]])),
            16 => {
                let mut arr = [0u8; 16];
                arr.copy_from_slice(ip);
                Some(Self::V6(arr))
            }
            _ => None,
        }
    }
}

struct Entry {
    last_time_ns: i64,
    tokens: i64,
}

pub struct Ratelimiter {
    table: Mutex<HashMap<IpKey, Entry>>,
}

impl Default for Ratelimiter {
    fn default() -> Self {
        Self::new()
    }
}

impl Ratelimiter {
    pub fn new() -> Self {
        Self {
            table: Mutex::new(HashMap::new()),
        }
    }

    pub fn reset(&self) {
        self.table.lock().clear();
    }

    pub fn allow(&self, ip: &[u8], now_ns: i64) -> (bool, bool) {
        let Some(key) = IpKey::from_bytes(ip) else {
            return (false, false);
        };
        let mut table = self.table.lock();
        if let Some(entry) = table.get_mut(&key) {
            let delta = now_ns.saturating_sub(entry.last_time_ns);
            entry.tokens = entry.tokens.saturating_add(delta).min(MAX_TOKENS);
            entry.last_time_ns = now_ns;
            if entry.tokens > PACKET_COST {
                entry.tokens -= PACKET_COST;
                (true, false)
            } else {
                (false, false)
            }
        } else {
            table.insert(
                key,
                Entry {
                    last_time_ns: now_ns,
                    tokens: MAX_TOKENS - PACKET_COST,
                },
            );
            (true, table.len() == 1)
        }
    }

    pub fn cleanup(&self, now_ns: i64) -> bool {
        let mut table = self.table.lock();
        table.retain(|_, entry| now_ns.saturating_sub(entry.last_time_ns) <= GARBAGE_COLLECT_TIME_NS);
        table.is_empty()
    }
}
