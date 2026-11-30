const BLOCK_BIT_LOG: u64 = 6;
const BLOCK_BITS: u64 = 1 << BLOCK_BIT_LOG;
const RING_BLOCKS: usize = 1 << 7;
const WINDOW_SIZE: u64 = ((RING_BLOCKS as u64) - 1) * BLOCK_BITS;
const BLOCK_MASK: usize = RING_BLOCKS - 1;
const BIT_MASK: u64 = BLOCK_BITS - 1;

#[derive(Clone, Debug)]
pub struct ReplayFilter {
    last: u64,
    ring: [u64; RING_BLOCKS],
}

impl Default for ReplayFilter {
    fn default() -> Self {
        Self::new()
    }
}

impl ReplayFilter {
    pub fn new() -> Self {
        Self {
            last: 0,
            ring: [0u64; RING_BLOCKS],
        }
    }

    pub fn reset(&mut self) {
        self.last = 0;
        self.ring[0] = 0;
    }

    pub fn validate_counter(&mut self, counter: u64, limit: u64) -> bool {
        if counter >= limit {
            return false;
        }
        let index_block = counter >> BLOCK_BIT_LOG;
        if counter > self.last {
            let current = self.last >> BLOCK_BIT_LOG;
            let diff = (index_block - current).min(RING_BLOCKS as u64);
            for i in (current + 1)..=(current + diff) {
                self.ring[(i as usize) & BLOCK_MASK] = 0;
            }
            self.last = counter;
        } else if self.last - counter > WINDOW_SIZE {
            return false;
        }
        let slot = (index_block as usize) & BLOCK_MASK;
        let bit = counter & BIT_MASK;
        let old = self.ring[slot];
        let new = old | (1u64 << bit);
        self.ring[slot] = new;
        old != new
    }
}
