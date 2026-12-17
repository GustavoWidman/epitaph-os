//! One bitmap per GiB. Each superblock has its own copy. Retired runs stay
//! allocated until the next checkpoint has finished allocating its nodes.

use super::*;

const GROUP: u32 = 1 << 18;
const MAP: u32 = GROUP / 8 / BLOCK as u32;

pub(super) struct Space {
    maps: Vec<Vec<u8>>,
    end: u32,
    cursor: u32,
    retired: Vec<(u32, u32)>,
}

impl Space {
    pub fn new(end: u32) -> Result<Self> {
        // A tail shorter than both copies of its map cannot hold data.
        let tail = end.saturating_sub(BASE) % GROUP;
        let end = if tail <= 2 * MAP { end - tail } else { end };
        let mut maps = Vec::new();
        for start in (BASE..end).step_by(GROUP as usize) {
            let len = GROUP.min(end - start);
            let mut map = vec![0; GROUP as usize / 8];
            for i in (2 * MAP)..len {
                map[i as usize / 8] |= 1 << (i % 8);
            }
            maps.push(map);
        }
        if end < BASE + 2 * MAP + 4 {
            return Err(Error::Full);
        }
        Ok(Self {
            maps,
            end,
            cursor: BASE,
            retired: Vec::new(),
        })
    }

    fn location(block: u32) -> (usize, usize, u8) {
        let i = block - BASE;
        ((i / GROUP) as usize, (i % GROUP / 8) as usize, 1 << (i % 8))
    }

    fn free(&self, block: u32) -> bool {
        let (group, byte, mask) = Self::location(block);
        self.maps[group][byte] & mask != 0
    }

    pub fn claim(&mut self, block: u32, count: u32) -> Result<()> {
        if block < BASE || block > self.end || count > self.end - block {
            return Err(Error::Corrupt);
        }
        for i in block..block + count {
            let (group, byte, mask) = Self::location(i);
            if self.maps[group][byte] & mask == 0 {
                return Err(Error::Corrupt);
            }
            self.maps[group][byte] &= !mask;
        }
        self.cursor = block + count;
        Ok(())
    }

    pub fn allocate(&mut self, count: u32) -> Result<u32> {
        for range in [self.cursor..self.end, BASE..self.end] {
            let mut run = 0;
            for i in range {
                run = if self.free(i) { run + 1 } else { 0 };
                if run == count {
                    let block = i + 1 - count;
                    self.claim(block, count)?;
                    return Ok(block);
                }
            }
        }
        Err(Error::Full)
    }

    pub fn retire(&mut self, block: u32, count: u32) {
        self.retired.push((block, count));
    }

    pub fn save(&mut self, disk: &mut impl Device, slot: u32, header: &mut Vec<u8>) -> Result<()> {
        for (block, count) in self.retired.drain(..) {
            for i in block..block + count {
                let (group, byte, mask) = Self::location(i);
                self.maps[group][byte] |= mask;
            }
        }
        for (i, map) in self.maps.iter().enumerate() {
            disk.write(BASE + i as u32 * GROUP + slot * MAP, map)?;
            header.extend(crc(map).to_le_bytes());
        }
        Ok(())
    }

    pub fn load(&mut self, disk: &mut impl Device, slot: u32, header: &mut &[u8]) -> Result<()> {
        for (i, map) in self.maps.iter_mut().enumerate() {
            disk.read(BASE + i as u32 * GROUP + slot * MAP, map)?;
            if crc(map) != u32le(header)? {
                return Err(Error::Corrupt);
            }
        }
        Ok(())
    }
}
