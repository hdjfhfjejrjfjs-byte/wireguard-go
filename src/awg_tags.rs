use getrandom::getrandom;

use crate::hiddify::{quic_initial_packets, DEFAULT_QUIC_SERVER_NAME};

const ALPHANUMERIC: &[u8; 62] =
    b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
const DIGITS: &[u8; 10] = b"0123456789";

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TagOp {
    Bytes(Vec<u8>),
    Counter,
    Timestamp,
    Random(usize),
    RandomChars(usize),
    RandomDigits(usize),
    QuicInitial(String),
    WaitTimeoutMs(u32),
}

#[derive(Clone, Debug)]
pub struct TagPacketSpec {
    pub raw: String,
    pub ops: Vec<TagOp>,
    pub packet_size: usize,
}

/// Parses an AmneziaWG magic header (`H1`–`H4`) value, accepting either a single `u32` (`"12345"`)
/// or an inclusive range (`"100-200"`).
pub fn parse_magic_header(spec: &str) -> Result<(u32, u32), String> {
    let trimmed = spec.trim();
    if let Some((min_s, max_s)) = trimmed.split_once('-') {
        let min: u32 = min_s
            .trim()
            .parse()
            .map_err(|e| format!("parse min {min_s}: {e}"))?;
        let max: u32 = max_s
            .trim()
            .parse()
            .map_err(|e| format!("parse max {max_s}: {e}"))?;
        if min > max {
            return Err(format!("min ({min}) cannot be greater than max ({max})"));
        }
        Ok((min, max))
    } else {
        let val: u32 = trimmed
            .parse()
            .map_err(|e| format!("invalid magic header {trimmed}: {e}"))?;
        Ok((val, val))
    }
}

fn hex_to_bytes(raw: &str) -> Result<Vec<u8>, String> {
    let trimmed = raw
        .strip_prefix("0x")
        .or_else(|| raw.strip_prefix("0X"))
        .ok_or_else(|| format!("not correct hex: {raw}"))?;
    let owned;
    let hex_str = if !trimmed.len().is_multiple_of(2) {
        owned = format!("0{trimmed}");
        owned.as_str()
    } else {
        trimmed
    };
    hex::decode(hex_str).map_err(|e| format!("invalid hex byte: {raw} ({e})"))
}

fn parse_single_tag(seg: &str) -> Result<(&str, &str), String> {
    let gt = seg
        .find('>')
        .ok_or_else(|| format!("ill formatted input: {seg}"))?;
    let inner = &seg[..gt];
    let mut name_end = 0;
    for (i, ch) in inner.char_indices() {
        if ch.is_ascii_alphabetic() {
            name_end = i + ch.len_utf8();
        } else {
            break;
        }
    }
    if name_end == 0 {
        return Err(format!("invalid tag: {seg}"));
    }
    let name = &inner[..name_end];
    let rest = &inner[name_end..];
    let param = if rest.is_empty() {
        ""
    } else if rest.chars().next().is_some_and(|c| c.is_ascii_whitespace()) {
        rest.trim()
    } else {
        return Err(format!("invalid tag: {seg}"));
    };
    Ok((name, param))
}

pub fn parse_tag_spec(input: &str) -> Result<TagPacketSpec, String> {
    let parts: Vec<&str> = input.split('<').collect();
    if parts.len() <= 1 {
        return Err(format!("empty input: {input}"));
    }
    let mut seen_counter = false;
    let mut seen_timestamp = false;
    let mut ops = Vec::with_capacity(parts.len() - 1);
    let mut packet_size = 0usize;

    for seg in &parts[1..] {
        if seg.len() <= 1 {
            return Err(format!("empty tag in input: {input}"));
        }
        if seg.matches('>').count() != 1 {
            return Err(format!("ill formatted input: {input}"));
        }
        let (name, param) = parse_single_tag(seg)?;
        match name {
            "b" => {
                let bytes = hex_to_bytes(param)?;
                packet_size += bytes.len();
                ops.push(TagOp::Bytes(bytes));
            }
            "c" => {
                if seen_counter {
                    return Err("tag c needs to be unique".to_string());
                }
                if !param.is_empty() {
                    return Err(format!("packet counter param needs to be empty: {param}"));
                }
                seen_counter = true;
                packet_size += 8;
                ops.push(TagOp::Counter);
            }
            "t" => {
                if seen_timestamp {
                    return Err("tag t needs to be unique".to_string());
                }
                if !param.is_empty() {
                    return Err(format!("timestamp param needs to be empty: {param}"));
                }
                seen_timestamp = true;
                packet_size += 8;
                ops.push(TagOp::Timestamp);
            }
            "r" | "rc" | "rd" => {
                let size: i32 = param
                    .parse()
                    .map_err(|e| format!("random packet parse int: {e}"))?;
                if size < 0 {
                    return Err("random packet size must be non-negative".to_string());
                }
                if size > 65535 {
                    return Err("random packet size must be <= 65535".to_string());
                }
                let sz = size as usize;
                packet_size += sz;
                match name {
                    "r" => ops.push(TagOp::Random(sz)),
                    "rc" => ops.push(TagOp::RandomChars(sz)),
                    _ => ops.push(TagOp::RandomDigits(sz)),
                }
            }
            "qi" => {
                let sni = if param.is_empty() {
                    DEFAULT_QUIC_SERVER_NAME.to_string()
                } else {
                    param.to_string()
                };
                let _ = quic_initial_packets(&sni, 1)?;
                packet_size += 1200;
                ops.push(TagOp::QuicInitial(sni));
            }
            "wt" => {
                let timeout: i32 = param
                    .parse()
                    .map_err(|e| format!("timeout parse int: {e}"))?;
                if !(0..=5000).contains(&timeout) {
                    return Err("timeout must be in 0..=5000ms".to_string());
                }
                ops.push(TagOp::WaitTimeoutMs(timeout as u32));
            }
            other => {
                return Err(format!("invalid tag: {other}"));
            }
        }
    }

    Ok(TagPacketSpec {
        raw: input.to_string(),
        ops,
        packet_size,
    })
}

impl TagPacketSpec {
    pub fn generate(&self, counter: u64, now_unix: i64) -> Result<(Vec<u8>, u32), String> {
        let mut out = Vec::with_capacity(self.packet_size);
        let mut total_wait_ms = 0u32;
        for op in &self.ops {
            match op {
                TagOp::Bytes(b) => out.extend_from_slice(b),
                TagOp::Counter => out.extend_from_slice(&counter.to_be_bytes()),
                TagOp::Timestamp => out.extend_from_slice(&(now_unix as u64).to_be_bytes()),
                TagOp::Random(n) => {
                    let start = out.len();
                    out.resize(start + *n, 0);
                    let _ = getrandom(&mut out[start..]);
                }
                TagOp::RandomChars(n) => {
                    let mut tmp = vec![0u8; *n];
                    let _ = getrandom(&mut tmp);
                    for b in tmp {
                        out.push(ALPHANUMERIC[(b as usize) % ALPHANUMERIC.len()]);
                    }
                }
                TagOp::RandomDigits(n) => {
                    let mut tmp = vec![0u8; *n];
                    let _ = getrandom(&mut tmp);
                    for b in tmp {
                        out.push(DIGITS[(b as usize) % DIGITS.len()]);
                    }
                }
                TagOp::QuicInitial(sni) => {
                    let pkts = quic_initial_packets(sni, 1)?;
                    out.extend_from_slice(&pkts[0]);
                }
                TagOp::WaitTimeoutMs(ms) => {
                    total_wait_ms = total_wait_ms.saturating_add(*ms);
                }
            }
        }
        Ok((out, total_wait_ms))
    }
}

pub fn generate_random_junk(count: usize, min_size: usize, max_size: usize) -> Vec<Vec<u8>> {
    if count == 0 {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(count);
    let span = max_size.saturating_sub(min_size);
    for _ in 0..count {
        let sz = if span == 0 {
            min_size
        } else {
            let mut r = [0u8; 8];
            let _ = getrandom(&mut r);
            min_size + ((u64::from_le_bytes(r) % (span as u64 + 1)) as usize)
        };
        let mut buf = vec![0u8; sz];
        if sz > 0 {
            let _ = getrandom(&mut buf);
        }
        out.push(buf);
    }
    out
}

pub fn generate_random_bytes(size: usize) -> Vec<u8> {
    let mut buf = vec![0u8; size];
    if size > 0 {
        let _ = getrandom(&mut buf);
    }
    buf
}
