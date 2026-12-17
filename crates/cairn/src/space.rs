//! Each bitmap page and each index page has two homes. A parent points
//! at the live copy. Only the root pointer changes in the superblock.
use super::*;

const GROUP: u32 = 1 << 18;
pub(super) const MAP: u32 = 9; // eight bitmap pages and room for one index page
const PAGES: usize = 8;
const FANOUT: usize = BLOCK / 8;

#[derive(Clone, Copy, Default)]
struct Link {
    block: u32,
    sum: u32,
}

impl Link {
    fn read(input: &mut &[u8]) -> Result<Self> {
        Ok(Self {
            block: u32le(input)?,
            sum: u32le(input)?,
        })
    }

    fn encode(self, out: &mut Vec<u8>) {
        out.extend(self.block.to_le_bytes());
        out.extend(self.sum.to_le_bytes());
    }

    fn load(self, disk: &mut impl Device, home: u32, page: &mut [u8]) -> Result<()> {
        if self.block != home && self.block != home + 1 {
            return Err(Error::Corrupt);
        }
        disk.read(self.block, page)?;
        if crc(page) != self.sum {
            return Err(Error::Corrupt);
        }
        Ok(())
    }

    fn save(&mut self, disk: &mut impl Device, home: u32, page: &[u8]) -> Result<()> {
        self.block = home + u32::from(self.block == home);
        self.sum = crc(page);
        disk.write(self.block, page)
    }
}

// Level zero points at the bitmaps. Index pages are numbered in order,
// starting with the parents of the bitmaps, one pair per group.
struct Level {
    links: Vec<Link>,
    first: u32,
}

impl Level {
    fn home(&self, i: usize) -> u32 {
        if self.first == 0 {
            BASE + (i / PAGES) as u32 * GROUP + 2 * (i % PAGES) as u32
        } else {
            BASE + (self.first - 1 + i as u32) * GROUP + 16
        }
    }
}

pub(super) struct Space {
    maps: Vec<Vec<u8>>,
    levels: Vec<Level>,
    originals: BTreeMap<usize, Vec<u8>>,
    end: u32,
    cursor: u32,
    retired: Vec<(u32, u32)>,
}

impl Space {
    pub fn new(end: u32) -> Result<Self> {
        let tail = end.saturating_sub(BASE) % GROUP;
        let end = if tail <= 2 * MAP { end - tail } else { end };
        if end < BASE + 2 * MAP + tree::NODE_BLOCKS {
            return Err(Error::Full);
        }
        let mut maps = Vec::new();
        for start in (BASE..end).step_by(GROUP as usize) {
            let len = GROUP.min(end - start) as usize;
            let mut map = vec![0; PAGES * BLOCK];
            map[..len / 8].fill(255);
            if !len.is_multiple_of(8) {
                map[len / 8] = (1 << (len % 8)) - 1;
            }
            map[..2].fill(0);
            map[2] &= !3;
            maps.push(map);
        }
        let mut n = maps.len() * PAGES;
        let mut levels = Vec::new();
        let mut first = 0;
        loop {
            levels.push(Level {
                links: vec![Link::default(); n],
                first,
            });
            if n == 1 {
                break;
            }
            first = if first == 0 { 1 } else { first + n as u32 };
            n = n.div_ceil(FANOUT);
        }
        Ok(Self {
            maps,
            levels,
            originals: BTreeMap::new(),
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

    fn page(&self, i: usize) -> &[u8] {
        &self.maps[i / PAGES][i % PAGES * BLOCK..][..BLOCK]
    }

    fn mark(&mut self, block: u32, count: u32, free: bool) {
        let (group, byte, _) = Self::location(block);
        let (_, last, _) = Self::location(block + count - 1);
        for n in byte / BLOCK..=last / BLOCK {
            let i = group * PAGES + n;
            self.originals
                .entry(i)
                .or_insert_with(|| self.maps[group][n * BLOCK..][..BLOCK].to_vec());
        }
        for b in block..block + count {
            let (_, at, mask) = Self::location(b);
            if free {
                self.maps[group][at] |= mask;
            } else {
                self.maps[group][at] &= !mask;
            }
        }
    }

    pub fn validate(&self, block: u32, count: u32) -> Result<()> {
        let offset = block.checked_sub(BASE).ok_or(Error::Corrupt)? % GROUP;
        if offset < 2 * MAP
            || count == 0
            || count > GROUP - offset
            || count > self.end.saturating_sub(block)
        {
            return Err(Error::Corrupt);
        }
        Ok(())
    }

    pub fn claim(&mut self, block: u32, count: u32) -> Result<()> {
        self.validate(block, count)?;
        if (block..block + count).any(|b| !self.free(b)) {
            return Err(Error::Corrupt);
        }
        self.mark(block, count, false);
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

    pub fn release(&mut self, block: u32, count: u32) {
        self.mark(block, count, true);
    }

    pub fn retire(&mut self, block: u32, count: u32) -> Result<()> {
        self.validate(block, count)?;
        self.retired.push((block, count));
        Ok(())
    }

    pub fn save(&mut self, disk: &mut impl Device, header: &mut Vec<u8>) -> Result<()> {
        while let Some((block, count)) = self.retired.pop() {
            self.release(block, count);
        }
        let mut dirty: Vec<_> = if self.levels[0].links[0].block == 0 {
            self.originals.clear();
            (0..self.maps.len() * PAGES).collect()
        } else {
            core::mem::take(&mut self.originals)
                .into_iter()
                .filter_map(|(i, old)| (old != self.page(i)).then_some(i))
                .collect()
        };
        let mut buf = Vec::with_capacity(BLOCK);
        for depth in 0..self.levels.len() {
            let (below, level) = self.levels.split_at_mut(depth);
            let level = &mut level[0];
            for i in &mut dirty {
                let home = level.home(*i);
                let data = if let Some(children) = below.last() {
                    buf.clear();
                    for link in children.links[*i * FANOUT..].iter().take(FANOUT) {
                        link.encode(&mut buf);
                    }
                    buf.resize(BLOCK, 0);
                    &buf[..]
                } else {
                    &self.maps[*i / PAGES][*i % PAGES * BLOCK..][..BLOCK]
                };
                level.links[*i].save(disk, home, data)?;
                *i /= FANOUT;
            }
            dirty.dedup();
        }
        self.levels.last().unwrap().links[0].encode(header);
        Ok(())
    }

    pub fn load(&mut self, disk: &mut impl Device, header: &mut &[u8]) -> Result<()> {
        self.levels.last_mut().unwrap().links[0] = Link::read(header)?;
        let mut buf = vec![0; BLOCK];
        for depth in (0..self.levels.len()).rev() {
            let (below, level) = self.levels.split_at_mut(depth);
            let level = &level[0];
            for (i, link) in level.links.iter().enumerate() {
                if let Some(children) = below.last_mut() {
                    link.load(disk, level.home(i), &mut buf)?;
                    let mut input = &buf[..];
                    for child in children.links[i * FANOUT..].iter_mut().take(FANOUT) {
                        *child = Link::read(&mut input)?;
                    }
                    if input.iter().any(|&v| v != 0) {
                        return Err(Error::Corrupt);
                    }
                } else {
                    let page = &mut self.maps[i / PAGES][i % PAGES * BLOCK..][..BLOCK];
                    link.load(disk, level.home(i), &mut buf)?;
                    // `Space::new` sets bits only for non-reserved blocks within the volume.
                    if buf
                        .iter()
                        .zip(page.iter())
                        .any(|(&got, &allowed)| got & !allowed != 0)
                    {
                        return Err(Error::Corrupt);
                    }
                    page.copy_from_slice(&buf);
                }
            }
        }
        Ok(())
    }
}
