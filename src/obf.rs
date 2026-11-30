use base64::engine::general_purpose::STANDARD_NO_PAD;
use base64::Engine;
use getrandom::getrandom;

use crate::hiddify::{quic_initial_packets, QUIC_MIN_INITIAL_SIZE};

const CHARS52: &[u8; 52] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
const DIGITS10: &[u8; 10] = b"0123456789";

enum ObfElem {
    Bytes(Vec<u8>),
    Data,
    DataSize(usize),
    DataString,
    Rand(usize),
    RandChars(usize),
    RandDigits(usize),
    Timestamp,
    QuicInitial(String),
}

impl ObfElem {
    fn obfuscated_len(&self, src_len: usize) -> usize {
        match self {
            ObfElem::Bytes(b) => b.len(),
            ObfElem::Data => src_len,
            ObfElem::DataSize(n) => *n,
            ObfElem::DataString => base64::encoded_len(src_len, false).unwrap_or(0),
            ObfElem::Rand(n) | ObfElem::RandChars(n) | ObfElem::RandDigits(n) => *n,
            ObfElem::Timestamp => 4,
            ObfElem::QuicInitial(_) => QUIC_MIN_INITIAL_SIZE,
        }
    }

    fn deobfuscated_len(&self, dynamic_len: usize) -> usize {
        match self {
            ObfElem::Data => dynamic_len,
            ObfElem::DataString => (dynamic_len * 3) / 4,
            _ => 0,
        }
    }

    fn obfuscate(&self, dst: &mut [u8], src: &[u8], now_unix: u32) {
        match self {
            ObfElem::Bytes(b) => dst.copy_from_slice(b),
            ObfElem::Data => dst.copy_from_slice(src),
            ObfElem::DataSize(n) => {
                let mut v = src.len();
                for i in (0..*n).rev() {
                    dst[i] = (v & 0xFF) as u8;
                    v >>= 8;
                }
            }
            ObfElem::DataString => {
                let encoded = STANDARD_NO_PAD.encode(src);
                dst.copy_from_slice(encoded.as_bytes());
            }
            ObfElem::Rand(n) => {
                let _ = getrandom(&mut dst[..*n]);
            }
            ObfElem::RandChars(n) => {
                let _ = getrandom(&mut dst[..*n]);
                for b in &mut dst[..*n] {
                    *b = CHARS52[(*b as usize) % 52];
                }
            }
            ObfElem::RandDigits(n) => {
                let _ = getrandom(&mut dst[..*n]);
                for b in &mut dst[..*n] {
                    *b = DIGITS10[(*b as usize) % 10];
                }
            }
            ObfElem::Timestamp => {
                dst[..4].copy_from_slice(&now_unix.to_be_bytes());
            }
            ObfElem::QuicInitial(sni) => match quic_initial_packets(sni, 1) {
                Ok(pkts) if pkts.len() == 1 && pkts[0].len() == QUIC_MIN_INITIAL_SIZE => {
                    dst[..QUIC_MIN_INITIAL_SIZE].copy_from_slice(&pkts[0]);
                }
                _ => {
                    let _ = getrandom(&mut dst[..QUIC_MIN_INITIAL_SIZE]);
                }
            },
        }
    }

    fn deobfuscate(&self, dst: &mut [u8], src: &[u8]) -> bool {
        match self {
            ObfElem::Bytes(b) => src.len() >= b.len() && &src[..b.len()] == b.as_slice(),
            ObfElem::Data => {
                dst.copy_from_slice(src);
                true
            }
            ObfElem::DataSize(_) => true,
            ObfElem::DataString => {
                if let Ok(dec) = STANDARD_NO_PAD.decode(src) {
                    let n = dec.len().min(dst.len());
                    dst[..n].copy_from_slice(&dec[..n]);
                }
                true
            }
            ObfElem::Rand(_) | ObfElem::Timestamp | ObfElem::QuicInitial(_) => true,
            ObfElem::RandChars(n) => src[..*n].iter().all(|&b| char::from(b).is_alphabetic()),
            ObfElem::RandDigits(n) => src[..*n].iter().all(|&b| char::from(b).is_ascii_digit()),
        }
    }
}

pub struct ObfChain {
    elems: Vec<ObfElem>,
}

fn parse_hex_bytes(val: &str) -> Result<Vec<u8>, String> {
    let val = val.strip_prefix("0x").unwrap_or(val);
    if val.is_empty() {
        return Err("empty argument".to_string());
    }
    if !val.len().is_multiple_of(2) {
        return Err("odd amount of symbols".to_string());
    }
    hex::decode(val).map_err(|e| e.to_string())
}

impl ObfChain {
    pub fn parse(spec: &str) -> Result<Option<Self>, String> {
        let mut elems = Vec::new();
        let mut errs = Vec::new();
        let mut rem = spec;

        while let Some(start) = rem.find('<') {
            let Some(end_rel) = rem[start..].find('>') else {
                return Err("missing enclosing >".to_string());
            };
            let end = start + end_rel;
            let tag = &rem[start + 1..end];
            rem = &rem[end + 1..];

            let mut parts = tag.split_whitespace();
            let Some(key) = parts.next() else {
                errs.push("empty tag".to_string());
                continue;
            };
            let val = parts.next().unwrap_or("");

            let built = match key {
                "b" => parse_hex_bytes(val).map(ObfElem::Bytes),
                "t" => Ok(ObfElem::Timestamp),
                "r" => val
                    .parse::<usize>()
                    .map(ObfElem::Rand)
                    .map_err(|e| e.to_string()),
                "rc" => val
                    .parse::<usize>()
                    .map(ObfElem::RandChars)
                    .map_err(|e| e.to_string()),
                "rd" => val
                    .parse::<usize>()
                    .map(ObfElem::RandDigits)
                    .map_err(|e| e.to_string()),
                "d" => Ok(ObfElem::Data),
                "ds" => Ok(ObfElem::DataString),
                "dz" => val
                    .parse::<usize>()
                    .map(ObfElem::DataSize)
                    .map_err(|e| e.to_string()),
                "qi" => {
                    if val.is_empty() {
                        Err("a server name is required".to_string())
                    } else {
                        quic_initial_packets(val, 1).map(|_| ObfElem::QuicInitial(val.to_string()))
                    }
                }
                _ => {
                    errs.push(format!("unknown tag <{key}>"));
                    continue;
                }
            };
            match built {
                Ok(e) => elems.push(e),
                Err(e) => errs.push(format!("failed to build <{key}>: {e}")),
            }
        }

        if !errs.is_empty() {
            return Err(errs.join("\n"));
        }
        if elems.is_empty() {
            return Ok(None);
        }
        Ok(Some(Self { elems }))
    }

    pub fn obfuscated_len(&self, n: usize) -> usize {
        self.elems.iter().map(|e| e.obfuscated_len(n)).sum()
    }

    pub fn deobfuscated_len(&self, n: usize) -> usize {
        let fixed = self.obfuscated_len(0);
        let dynamic_len = n.saturating_sub(fixed);
        self.elems.iter().map(|e| e.deobfuscated_len(dynamic_len)).sum()
    }

    pub fn obfuscate(&self, dst: &mut [u8], src: &[u8], now_unix: u32) {
        let mut written = 0usize;
        for e in &self.elems {
            let obf_len = e.obfuscated_len(src.len());
            e.obfuscate(&mut dst[written..written + obf_len], src, now_unix);
            written += obf_len;
        }
    }

    pub fn deobfuscate(&self, dst: &mut [u8], src: &[u8]) -> bool {
        let fixed = self.obfuscated_len(0);
        if src.len() < fixed {
            return false;
        }
        let dynamic_len = src.len() - fixed;
        let mut written = 0usize;
        let mut read = 0usize;
        for e in &self.elems {
            let deobf_len = e.deobfuscated_len(dynamic_len);
            let obf_len = e.obfuscated_len(deobf_len);
            if read + obf_len > src.len() || written + deobf_len > dst.len() {
                return false;
            }
            if !e.deobfuscate(
                &mut dst[written..written + deobf_len],
                &src[read..read + obf_len],
            ) {
                return false;
            }
            written += deobf_len;
            read += obf_len;
        }
        true
    }
}
