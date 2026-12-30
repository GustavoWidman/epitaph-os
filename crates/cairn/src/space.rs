//! Each bitmap page and each index page has two homes. A parent points
//! at the live copy. Only the root pointer changes in the superblock.
use super::*;

const GROUP: u32 = 1 << 18;
pub(super) const MAP: u32 = 9; // eight bitmap pages and room for one index page
const PAGES: usize = 8;
/// The blocks that a bitmap page describes. A trim goes through them one
/// region at a time.
pub(super) const REGION: u32 = 8 * BLOCK as u32;
const FANOUT: usize = BLOCK / 8;
/// A shorter run than asked for is taken once a whole group has nothing
/// better than this many blocks or more to offer.
const ENOUGH: u32 = 16;
/// How many bitmaps or index pages a mount reads at once.
const READ: usize = 256;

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

    /// Reads the pages that the links of this level say, as many at once as
    /// `buf` has blocks, and gives those that are good to `each`.
    fn read(
        &self,
        disk: &mut impl Device,
        buf: &mut [u8],
        mut each: impl FnMut(usize, &[u8]) -> Result<()>,
    ) -> Result<()> {
        let at_once = buf.len() / BLOCK;
        for (first, links) in (0..).step_by(at_once).zip(self.links.chunks(at_once)) {
            let mut places = Vec::with_capacity(links.len());
            for ((i, link), page) in (first..).zip(links).zip(buf.chunks_mut(BLOCK)) {
                let home = self.home(i);
                if link.block != home && link.block != home + 1 {
                    return Err(Error::Corrupt);
                }
                places.push((link.block, page));
            }
            disk.read_each(&mut places)?;
            for ((i, link), (_, got)) in (first..).zip(links).zip(&places) {
                if crc(got) != link.sum {
                    return Err(Error::Corrupt);
                }
                each(i, got)?;
            }
        }
        Ok(())
    }
}

pub(super) struct Space {
    maps: Vec<Vec<u8>>,
    levels: Vec<Level>,
    originals: BTreeMap<usize, Vec<u8>>,
    end: u32,
    cursor: u32,
    nodes: u32,
    retired: Vec<(u32, u32)>,
    /// What the checkpoint under way sets free. The bitmaps in memory have it
    /// as used until its superblock is durable, those that it wrote as free.
    freed: Vec<(u32, u32)>,
    /// Free blocks in the bitmaps, in all and of each group.
    free: u32,
    groups: Vec<u32>,
    /// Places for a node: four free blocks in a row, the first a multiple
    /// of four from the start of its group.
    places: u32,
    /// Blocks of `retired`.
    leaving: u32,
    total: u32,
    /// Free runs that a trim has. The bitmaps in memory have them as used,
    /// those on the disk as free.
    held: Vec<(u32, u32)>,
    /// How often blocks became free.
    releases: u64,
    regions: Vec<Region>,
}

/// What a trim knows of a region.
#[derive(Clone, Copy, Default)]
struct Region {
    /// The release that last set blocks of it free, counted from 1.
    freed: u64,
    /// The shortest run that a trim of it since then looked for.
    least: Option<u32>,
}

/// How many places for a node eight bytes of a bitmap have.
fn places(bytes: u64) -> u32 {
    let pairs = bytes & bytes >> 1;
    (pairs & pairs >> 2 & 0x1111_1111_1111_1111).count_ones()
}

impl Space {
    pub fn new(end: u32) -> Result<Self> {
        let tail = end.saturating_sub(BASE) % GROUP;
        let end = if tail <= 2 * MAP { end - tail } else { end };
        if end < LEAST_BLOCKS {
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
        let mut space = Self {
            maps,
            levels,
            originals: BTreeMap::new(),
            end,
            cursor: BASE,
            nodes: BASE,
            retired: Vec::new(),
            freed: Vec::new(),
            free: 0,
            groups: Vec::new(),
            places: 0,
            leaving: 0,
            total: 0,
            held: Vec::new(),
            releases: 0,
            regions: Vec::new(),
        };
        space.regions = vec![Region::default(); space.maps.len() * PAGES];
        space.count();
        space.total = space.free;
        Ok(space)
    }

    /// Counts what the bitmaps have free.
    fn count(&mut self) {
        self.places = 0;
        self.groups.clear();
        for map in &self.maps {
            let mut free = 0;
            for &bytes in map.as_chunks().0 {
                let bytes = u64::from_ne_bytes(bytes);
                free += bytes.count_ones();
                self.places += places(bytes);
            }
            self.groups.push(free);
        }
        self.free = self.groups.iter().sum();
    }

    /// Blocks that data and nodes can have in an empty volume.
    pub fn total(&self) -> u32 {
        self.total
    }

    /// Blocks that are free, or will be once a checkpoint is durable or a
    /// trim gives them back.
    pub fn unused(&self) -> u32 {
        let runs = self.held.iter().chain(&self.freed);
        let taken: u32 = runs.map(|&(_, count)| count).sum();
        self.free.saturating_add(taken).saturating_add(self.leaving)
    }

    /// The end of what the bitmaps describe.
    pub fn end(&self) -> u32 {
        self.end
    }

    pub fn free(&self) -> u32 {
        self.free
    }

    /// Places for nodes that are free.
    pub fn places(&self) -> u32 {
        self.places
    }

    /// Blocks that data can have now if `keep` places stay for nodes.
    pub fn room(&self, keep: u32) -> u32 {
        self.free - 4 * self.places.min(keep)
    }

    fn location(block: u32) -> (usize, usize, u8) {
        let i = block - BASE;
        ((i / GROUP) as usize, (i % GROUP / 8) as usize, 1 << (i % 8))
    }

    fn is_free(&self, block: u32) -> bool {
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
        let first = (block - BASE) % GROUP;
        for at in byte..=last {
            // The bits of this byte that belong to the run.
            let start = first.saturating_sub(8 * at as u32).min(8);
            let end = (first + count - 8 * at as u32).min(8);
            let mask = ((1u16 << end) - (1u16 << start)) as u8;
            let byte = &mut self.maps[group][at];
            let old = *byte;
            *byte = if free { old | mask } else { old & !mask };
            let (had, has) = (old.count_ones(), byte.count_ones());
            self.free = self.free + has - had;
            self.groups[group] = self.groups[group] + has - had;
            self.places = self.places + places((*byte).into()) - places(old.into());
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

    /// Whether a node may start at `block`.
    pub fn validate_node(&self, block: u32) -> Result<()> {
        self.validate(block, tree::NODE_BLOCKS)?;
        if !(block - BASE).is_multiple_of(tree::NODE_BLOCKS) {
            return Err(Error::Corrupt);
        }
        Ok(())
    }

    pub fn claim(&mut self, block: u32, count: u32) -> Result<()> {
        self.validate(block, count)?;
        if (block..block + count).any(|b| !self.is_free(b)) {
            return Err(Error::Corrupt);
        }
        self.mark(block, count, false);
        self.cursor = block + count;
        Ok(())
    }

    /// The first run of `count` free blocks of a group from `from` on, or
    /// else the longest one.
    fn longest(&self, group: usize, from: u32, count: u32) -> (u32, u32) {
        let map = &self.maps[group];
        let mut best = (0, 0);
        let mut run = 0;
        let mut at = from;
        let end = GROUP.min(self.end - BASE - group as u32 * GROUP);
        while at < end {
            let byte = map[at as usize / 8];
            if byte == 0 {
                run = 0;
                at = (at / 8 + 1) * 8;
                continue;
            }
            run = if byte & (1 << (at % 8)) != 0 {
                run + 1
            } else {
                0
            };
            at += 1;
            if run > best.1 {
                best = (at - run, run);
                if run == count {
                    break;
                }
            }
        }
        best
    }

    /// Takes up to `count` consecutive blocks for data and leaves `keep`
    /// places for nodes. Succeeds while [`room`](Self::room) is not zero.
    pub fn allocate(&mut self, count: u32, keep: u32) -> Result<(u32, u32)> {
        // Runs shorter than a place stay for `scrap`, so that what grows a
        // block at a time is not split over them.
        let want = count.max(4);
        // A run breaks a place at each end and those in between.
        if self.places < keep.saturating_add(count / 4 + 2) {
            return self.scrap(count, keep);
        }
        let groups = self.maps.len();
        let start = (self.cursor.min(self.end - 1) - BASE) / GROUP;
        let mut best = (0, 0);
        for i in 0..=groups {
            let group = (start as usize + i) % groups;
            if self.groups[group] == 0 {
                continue;
            }
            let from = if i == 0 {
                self.cursor.min(self.end - 1) - BASE - start * GROUP
            } else {
                0
            };
            let (at, len) = self.longest(group, from, want);
            if len > best.1 {
                best = (BASE + group as u32 * GROUP + at, len);
            }
            // The first look only had what comes after the cursor.
            if best.1 == want || (i != 0 && best.1 >= want.min(ENOUGH)) {
                break;
            }
        }
        let (block, len) = (best.0, best.1.min(count));
        if len == 0 {
            return Err(Error::Full);
        }
        self.claim(block, len)?;
        Ok((block, len))
    }

    /// Takes blocks that are no place for a node, or a place more than the
    /// `keep` that have to stay.
    fn scrap(&mut self, count: u32, keep: u32) -> Result<(u32, u32)> {
        let whole = self.places > keep;
        let mut place = None;
        let start = (self.cursor.min(self.end - 1) - BASE) as usize / 8;
        let bytes = (self.end - BASE).div_ceil(8) as usize;
        for i in 0..bytes {
            let at = (start + i) % bytes;
            let byte = self.maps[at / (GROUP as usize / 8)][at % (GROUP as usize / 8)];
            for half in 0..2 {
                let bits = byte >> (4 * half) & 15;
                let base = BASE + 8 * at as u32 + 4 * half;
                match bits {
                    0 => {}
                    15 => {
                        if whole {
                            place.get_or_insert(base);
                        }
                    }
                    _ => {
                        let first = bits.trailing_zeros();
                        let len = (bits >> first).trailing_ones().min(count);
                        self.claim(base + first, len)?;
                        return Ok((base + first, len));
                    }
                }
            }
        }
        let block = place.ok_or(Error::Full)?;
        let len = count.min(4);
        self.claim(block, len)?;
        Ok((block, len))
    }

    /// Takes a place for a node.
    pub fn place(&mut self) -> Result<u32> {
        const BYTES: usize = GROUP as usize / 8;
        let bytes = (self.end - BASE).div_ceil(8) as usize;
        let start = (self.nodes - BASE) as usize / 8 % bytes;
        let mut i = 0;
        while i < bytes && self.places != 0 {
            let at = (start + i) % bytes;
            let byte = self.maps[at / BYTES][at % BYTES];
            if places(byte.into()) == 0 {
                i += 1;
                continue;
            }
            let block = BASE + 8 * at as u32 + if byte & 15 == 15 { 0 } else { 4 };
            self.mark(block, tree::NODE_BLOCKS, false);
            self.nodes = block;
            return Ok(block);
        }
        Err(Error::Full)
    }

    pub fn release(&mut self, block: u32, count: u32) {
        self.releases += 1;
        let (first, last) = (Self::region(block), Self::region(block + count - 1));
        self.regions[first..=last].fill(Region {
            freed: self.releases,
            least: None,
        });
        self.mark(block, count, true);
    }

    fn region(block: u32) -> usize {
        ((block - BASE) / REGION) as usize
    }

    pub fn starts_region(&self, block: u32) -> bool {
        (block - BASE).is_multiple_of(REGION)
    }

    /// Where the region of `block` ends.
    pub fn region_end(&self, block: u32) -> u32 {
        let left = REGION - (block - BASE) % REGION;
        block + left.min(self.end - block)
    }

    /// The first run of free blocks from `from` to the end of its region.
    pub fn free_run(&self, from: u32) -> Option<(u32, u32)> {
        let end = self.region_end(from);
        // The bits from `at` to the end of a byte.
        let bits = |at: u32| {
            let (group, byte, _) = Self::location(at);
            self.maps[group][byte] >> ((at - BASE) % 8)
        };
        let next_byte = |at: u32| at + 8 - (at - BASE) % 8;
        let mut start = from;
        while bits(start) == 0 {
            start = next_byte(start);
            if start >= end {
                return None;
            }
        }
        start += bits(start).trailing_zeros();
        let mut at = start;
        // No bit past the end is set.
        while at < end {
            let next = next_byte(at);
            at += bits(at).trailing_ones();
            if at != next {
                break;
            }
        }
        Some((start, at - start))
    }

    /// Takes free `runs` out of reach until [`give_back`](Self::give_back).
    pub fn hold(&mut self, runs: Vec<(u32, u32)>) {
        for &(block, count) in &runs {
            self.mark(block, count, false);
        }
        self.held = runs;
    }

    pub fn held(&self) -> &[(u32, u32)] {
        &self.held
    }

    pub fn is_holding(&self) -> bool {
        !self.held.is_empty()
    }

    pub fn give_back(&mut self) {
        for (block, count) in core::mem::take(&mut self.held) {
            self.mark(block, count, true);
        }
    }

    pub fn releases(&self) -> u64 {
        self.releases
    }

    /// Whether a trim that leaves alone runs shorter than `least` has nothing
    /// to do in the region of `block`.
    pub fn is_trimmed(&self, block: u32, least: u32) -> bool {
        let trimmed = self.regions[Self::region(block)].least;
        trimmed.is_some_and(|trimmed| trimmed <= least)
    }

    /// Remembers that a trim went through the region of `block`, which began
    /// after `began` releases and left alone runs shorter than `least`.
    pub fn trimmed(&mut self, block: u32, began: u64, least: u32) {
        let region = &mut self.regions[Self::region(block)];
        if region.freed <= began {
            region.least = Some(region.least.map_or(least, |old| old.min(least)));
        }
    }

    pub fn retire(&mut self, block: u32, count: u32) -> Result<()> {
        self.validate(block, count)?;
        // Nobody gives up a block twice before a checkpoint. A forged log
        // may, and could keep a mount busy with it for hours.
        let leaving = self.leaving.saturating_add(count);
        if leaving > self.total {
            return Err(Error::Corrupt);
        }
        self.retired.push((block, count));
        self.leaving = leaving;
        Ok(())
    }

    /// How many bytes [`save`](Self::save) takes at most after places for up to
    /// `nodes` nodes, and for the `obsolete` ones to be [retired](Self::retire).
    pub fn memory_to_save(&self, nodes: usize, obsolete: &[u32]) -> usize {
        const COPY: usize = size_of::<(usize, Vec<u8>)>() + BLOCK + 64;
        let all = self.maps.len() * PAGES;
        let mut copied = vec![0u64; all.div_ceil(64)];
        let page = |block| {
            let (group, byte, _) = Self::location(block);
            group * PAGES + byte / BLOCK
        };
        let gone = obsolete.iter().map(|&block| (block, tree::NODE_BLOCKS));
        for (block, count) in (self.retired.iter().chain(&self.held).copied()).chain(gone) {
            for page in page(block)..=page(block + count - 1) {
                copied[page / 64] |= 1 << (page % 64);
            }
        }
        // As `place` finds them. It takes no page that is not here if a trim
        // gives some back before.
        let from = self.nodes.min(self.end - 1) - BASE;
        let (first, skipped) = (page(BASE + from), from as usize / 8 % BLOCK);
        let mut found = 0;
        for i in 0..all {
            if found >= nodes {
                break;
            }
            let page = (first + i) % all;
            let bytes = &self.page(page)[if i == 0 { skipped } else { 0 }..];
            let new: u32 = bytes.iter().map(|&byte| places(byte.into())).sum();
            if new != 0 {
                copied[page / 64] |= 1 << (page % 64);
                found += new as usize;
            }
        }
        // The rest of the first page is the last place to look.
        if found < nodes {
            copied[first / 64] |= 1 << (first % 64);
        }
        for page in self.originals.keys() {
            copied[page / 64] &= !(1 << (page % 64));
        }
        let copies: u32 = copied.iter().map(|pages| pages.count_ones()).sum();
        let runs = self.retired.len() + obsolete.len();
        // The list of runs may move while it grows. An index page is made in a
        // buffer.
        copies as usize * COPY + 3 * runs * size_of::<(u32, u32)>() + BLOCK
    }

    /// Writes the bitmaps of a new root. What it sets free comes with
    /// [`free_saved`](Self::free_saved) once it is durable.
    pub fn save(&mut self, disk: &mut impl Device, header: &mut Vec<u8>) -> Result<()> {
        let freed = core::mem::take(&mut self.retired);
        self.leaving = 0;
        // The new root has as free what a trim has too. All of that stays out
        // of reach.
        let held = core::mem::take(&mut self.held);
        for &(block, count) in held.iter().chain(&freed) {
            self.mark(block, count, true);
        }
        self.write(disk, header)?;
        self.hold(held);
        for &(block, count) in &freed {
            self.mark(block, count, false);
        }
        self.freed = freed;
        Ok(())
    }

    /// The root that [`save`](Self::save) wrote is durable, so what it set
    /// free can be used.
    pub fn free_saved(&mut self) {
        for (block, count) in core::mem::take(&mut self.freed) {
            self.release(block, count);
        }
    }

    fn write(&mut self, disk: &mut impl Device, header: &mut Vec<u8>) -> Result<()> {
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

    /// Reads the bitmaps, [`READ`] of them at once if there is memory for that,
    /// after the pages above them that say where they are.
    pub fn load(&mut self, disk: &mut impl Device, header: &mut &[u8]) -> Result<()> {
        self.levels.last_mut().unwrap().links[0] = Link::read(header)?;
        let mut buf = self.room_to_read()?;
        for depth in (0..self.levels.len()).rev() {
            let (below, level) = self.levels.split_at_mut(depth);
            level[0].read(disk, &mut buf, |i, got| {
                let Some(children) = below.last_mut() else {
                    let page = &mut self.maps[i / PAGES][i % PAGES * BLOCK..][..BLOCK];
                    // `Space::new` sets bits only for non-reserved blocks
                    // within the volume.
                    let mut bytes = got.iter().zip(page.iter());
                    if bytes.any(|(&got, &allowed)| got & !allowed != 0) {
                        return Err(Error::Corrupt);
                    }
                    page.copy_from_slice(got);
                    return Ok(());
                };
                let mut input = got;
                for child in children.links[i * FANOUT..].iter_mut().take(FANOUT) {
                    *child = Link::read(&mut input)?;
                }
                match input.iter().any(|&v| v != 0) {
                    true => Err(Error::Corrupt),
                    false => Ok(()),
                }
            })?;
        }
        self.count();
        Ok(())
    }

    fn room_to_read(&self) -> Result<Vec<u8>> {
        room(self.levels[0].links.len().min(READ), BLOCK)
    }

    /// Fails unless `header` is that of the bitmaps as [`save`](Self::save)
    /// wrote them last, or [`load`](Self::load) read them, and the disk still
    /// has all of these.
    pub fn check_saved(&self, disk: &mut impl Device, mut header: &[u8]) -> Result<()> {
        let (own, saved) = (
            self.levels.last().unwrap().links[0],
            Link::read(&mut header)?,
        );
        if (own.block, own.sum) != (saved.block, saved.sum) {
            return Err(Error::Corrupt);
        }
        let mut buf = self.room_to_read()?;
        let mut levels = self.levels.iter();
        levels.try_for_each(|level| level.read(disk, &mut buf, |_, _| Ok(())))
    }
}
