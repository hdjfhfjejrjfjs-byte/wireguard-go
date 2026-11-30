use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[derive(Clone, Debug)]
struct TrieNode {
    peer_id: u64,
    bits: [u8; 16],
    addr_len: u8,
    cidr: u8,
    bit_at_byte: u8,
    bit_at_shift: u8,
    children: [Option<Box<TrieNode>>; 2],
}

fn mask_bits(ip: &[u8], cidr: u8) -> [u8; 16] {
    let mut out = [0u8; 16];
    let len = ip.len();
    out[..len].copy_from_slice(ip);
    let full_bytes = (cidr / 8) as usize;
    let rem_bits = cidr % 8;
    if full_bytes < len {
        if rem_bits > 0 {
            let mask = !((1u8 << (8 - rem_bits)) - 1);
            out[full_bytes] &= mask;
            for b in &mut out[full_bytes + 1..len] {
                *b = 0;
            }
        } else {
            for b in &mut out[full_bytes..len] {
                *b = 0;
            }
        }
    }
    out
}

#[inline]
fn common_bits(a: &[u8], b: &[u8], len: usize) -> u8 {
    if len == 4 {
        let x = u32::from_be_bytes([a[0], a[1], a[2], a[3]])
            ^ u32::from_be_bytes([b[0], b[1], b[2], b[3]]);
        x.leading_zeros() as u8
    } else {
        let hi_a = u64::from_be_bytes(a[0..8].try_into().unwrap());
        let hi_b = u64::from_be_bytes(b[0..8].try_into().unwrap());
        let x = hi_a ^ hi_b;
        if x != 0 {
            return x.leading_zeros() as u8;
        }
        let lo_a = u64::from_be_bytes(a[8..16].try_into().unwrap());
        let lo_b = u64::from_be_bytes(b[8..16].try_into().unwrap());
        64 + (lo_a ^ lo_b).leading_zeros() as u8
    }
}

impl TrieNode {
    fn new(ip: &[u8], cidr: u8, peer_id: u64) -> Box<Self> {
        let addr_len = ip.len() as u8;
        let bits = mask_bits(ip, cidr);
        Box::new(Self {
            peer_id,
            bits,
            addr_len,
            cidr,
            bit_at_byte: cidr / 8,
            bit_at_shift: 7 - (cidr % 8),
            children: [None, None],
        })
    }

    #[inline]
    fn choose(&self, ip: &[u8]) -> usize {
        ((ip[self.bit_at_byte as usize] >> self.bit_at_shift) & 1) as usize
    }
}

fn insert_node(slot: &mut Option<Box<TrieNode>>, ip: &[u8], cidr: u8, peer_id: u64) {
    let Some(mut cur) = slot.take() else {
        *slot = Some(TrieNode::new(ip, cidr, peer_id));
        return;
    };
    let len = ip.len();
    let cb = common_bits(&cur.bits, ip, len);
    if cur.cidr <= cidr && cb >= cur.cidr {
        if cur.cidr == cidr {
            cur.peer_id = peer_id;
            *slot = Some(cur);
            return;
        }
        let dir = cur.choose(ip);
        insert_node(&mut cur.children[dir], ip, cidr, peer_id);
        *slot = Some(cur);
        return;
    }

    if cb >= cidr {
        let mut new_node = TrieNode::new(ip, cidr, peer_id);
        let dir = new_node.choose(&cur.bits[..len]);
        new_node.children[dir] = Some(cur);
        *slot = Some(new_node);
        return;
    }

    let mut parent = TrieNode::new(ip, cb, 0);
    let new_leaf = TrieNode::new(ip, cidr, peer_id);
    let cur_dir = parent.choose(&cur.bits[..len]);
    let new_dir = 1 - cur_dir;
    parent.children[cur_dir] = Some(cur);
    parent.children[new_dir] = Some(new_leaf);
    *slot = Some(parent);
}

fn remove_exact(slot: &mut Option<Box<TrieNode>>, ip: &[u8], cidr: u8, peer_id: u64) {
    let Some(mut cur) = slot.take() else {
        return;
    };
    let len = ip.len();
    let cb = common_bits(&cur.bits, ip, len);
    if cur.cidr > cidr || cb < cur.cidr {
        *slot = Some(cur);
        return;
    }
    if cur.cidr == cidr {
        if cur.peer_id == peer_id {
            cur.peer_id = 0;
        }
    } else {
        let dir = cur.choose(ip);
        remove_exact(&mut cur.children[dir], ip, cidr, peer_id);
    }
    *slot = collapse_if_redundant(cur);
}

fn remove_peer_rec(slot: &mut Option<Box<TrieNode>>, peer_id: u64) {
    let Some(mut cur) = slot.take() else {
        return;
    };
    if cur.peer_id == peer_id {
        cur.peer_id = 0;
    }
    remove_peer_rec(&mut cur.children[0], peer_id);
    remove_peer_rec(&mut cur.children[1], peer_id);
    *slot = collapse_if_redundant(cur);
}

fn collapse_if_redundant(mut node: Box<TrieNode>) -> Option<Box<TrieNode>> {
    if node.peer_id != 0 {
        return Some(node);
    }
    match (node.children[0].take(), node.children[1].take()) {
        (None, None) => None,
        (Some(only), None) | (None, Some(only)) => Some(only),
        (Some(l), Some(r)) => {
            node.children[0] = Some(l);
            node.children[1] = Some(r);
            Some(node)
        }
    }
}

fn lookup_rec(mut node: Option<&TrieNode>, ip: &[u8]) -> u64 {
    let len = ip.len();
    let max_byte = len as u8;
    let mut found = 0u64;
    while let Some(cur) = node {
        if common_bits(&cur.bits, ip, len) < cur.cidr {
            break;
        }
        if cur.peer_id != 0 {
            found = cur.peer_id;
        }
        if cur.bit_at_byte == max_byte {
            break;
        }
        let dir = cur.choose(ip);
        node = cur.children[dir].as_deref();
    }
    found
}

fn collect_peer_entries(node: Option<&TrieNode>, peer_id: u64, out: &mut Vec<(IpAddr, u8)>) {
    let Some(cur) = node else {
        return;
    };
    if cur.peer_id == peer_id {
        let addr = if cur.addr_len == 4 {
            IpAddr::V4(Ipv4Addr::new(
                cur.bits[0],
                cur.bits[1],
                cur.bits[2],
                cur.bits[3],
            ))
        } else {
            IpAddr::V6(Ipv6Addr::from(cur.bits))
        };
        out.push((addr, cur.cidr));
    }
    collect_peer_entries(cur.children[0].as_deref(), peer_id, out);
    collect_peer_entries(cur.children[1].as_deref(), peer_id, out);
}

#[derive(Default)]
pub struct AllowedIpsCore {
    ipv4: Option<Box<TrieNode>>,
    ipv6: Option<Box<TrieNode>>,
}

impl AllowedIpsCore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert_cidr(&mut self, addr: IpAddr, cidr: u8, peer_id: u64) {
        match addr {
            IpAddr::V4(v4) => self.insert(&v4.octets(), cidr.min(32), peer_id),
            IpAddr::V6(v6) => self.insert(&v6.octets(), cidr.min(128), peer_id),
        }
    }

    pub fn insert(&mut self, ip: &[u8], cidr: u8, peer_id: u64) {
        if ip.len() == 4 {
            insert_node(&mut self.ipv4, ip, cidr, peer_id);
        } else if ip.len() == 16 {
            insert_node(&mut self.ipv6, ip, cidr, peer_id);
        }
    }

    pub fn remove(&mut self, ip: &[u8], cidr: u8, peer_id: u64) {
        if ip.len() == 4 {
            remove_exact(&mut self.ipv4, ip, cidr, peer_id);
        } else if ip.len() == 16 {
            remove_exact(&mut self.ipv6, ip, cidr, peer_id);
        }
    }

    pub fn remove_by_peer(&mut self, peer_id: u64) {
        remove_peer_rec(&mut self.ipv4, peer_id);
        remove_peer_rec(&mut self.ipv6, peer_id);
    }

    pub fn lookup(&self, ip: &[u8]) -> u64 {
        if ip.len() == 4 {
            lookup_rec(self.ipv4.as_deref(), ip)
        } else if ip.len() == 16 {
            lookup_rec(self.ipv6.as_deref(), ip)
        } else {
            0
        }
    }

    pub fn lookup_ip(&self, ip: IpAddr) -> u64 {
        match ip {
            IpAddr::V4(v4) => self.lookup(&v4.octets()),
            IpAddr::V6(v6) => self.lookup(&v6.octets()),
        }
    }

    pub fn entries_for_peer(&self, peer_id: u64) -> Vec<(IpAddr, u8)> {
        let mut out = Vec::new();
        collect_peer_entries(self.ipv4.as_deref(), peer_id, &mut out);
        collect_peer_entries(self.ipv6.as_deref(), peer_id, &mut out);
        out
    }

    pub fn clear(&mut self) {
        self.ipv4 = None;
        self.ipv6 = None;
    }
}

pub fn parse_cidr_prefix(spec: &str) -> Result<(IpAddr, u8), String> {
    let (ip_str, cidr_str) = spec
        .split_once('/')
        .ok_or_else(|| format!("missing /prefix in allowed_ip: {spec}"))?;
    let ip: IpAddr = ip_str
        .parse()
        .map_err(|e| format!("invalid IP {ip_str}: {e}"))?;
    let cidr: u8 = cidr_str
        .parse()
        .map_err(|e| format!("invalid prefix {cidr_str}: {e}"))?;
    let max_cidr = if ip.is_ipv4() { 32 } else { 128 };
    if cidr > max_cidr {
        return Err(format!("prefix /{cidr} exceeds max /{max_cidr}"));
    }
    Ok((ip, cidr))
}
