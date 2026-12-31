//! The search for free blocks that lie next to each other.
//!
//! [`Filesystem::alloc_run`] looks for a run that holds a whole request, so
//! that a file on a disk whose free blocks are in pieces is in few pieces
//! itself. What it learns of a group, how long its longest run is, spares
//! later searches the group. One search looks at a bounded number of
//! groups, however large the disk, and settles for the longest run it saw.

use alloc::vec::Vec;
use core::ops::Range;

use super::bitmap::{set_bits, Runs};
use crate::superblock::{Group, BG_BLOCK_UNINIT};
use crate::{BlockSource, Error, Filesystem};

/// The bytes of the longest run looked for, as on Linux. A longer request
/// takes all it can use of the run it finds.
const LONGEST_LOOK: u64 = 8 << 20;
/// What one search may cost, in group descriptors: its caller keeps
/// everyone else from the filesystem.
const WORK: u32 = 1024;
/// What a look at a block bitmap counts as.
const BITMAP_WORK: u32 = 64;
/// The bitmaps that one search reads from the disk.
const READS: u32 = 4;

/// Blocks for a file.
pub(super) struct Request {
    /// The block to look from.
    pub(super) goal: u64,
    /// Whether a run that starts at `goal` goes on where the file's last
    /// one ends, which makes a short one as good as any.
    pub(super) joins: bool,
    /// The most blocks to take.
    pub(super) want: u64,
    /// The blocks that the caller will ask for next, to go behind these.
    pub(super) ahead: u64,
}

/// For each group a length that none of its runs of blocks to allocate is
/// longer than. Allocations may leave it too high, and what gives blocks
/// back forgets it, so it is never too low.
pub(super) struct Longest(Vec<u32>);

impl Longest {
    pub(super) fn new(groups: u32) -> Self {
        Self(alloc::vec![u32::MAX; groups as usize])
    }

    /// Makes sure of the memory for `groups` more.
    pub(super) fn make_room(&mut self, groups: usize) -> Result<(), Error> {
        self.0.try_reserve(groups).map_err(|_| Error::NoMemory)
    }

    /// Knows of `groups` groups, as many as there were or more.
    pub(super) fn grow(&mut self, groups: u32) {
        self.0.resize(groups as usize, u32::MAX);
    }

    pub(super) fn forget(&mut self, group: u32) {
        self.0[group as usize] = u32::MAX;
    }

    fn lower(&mut self, group: u32, longest: u32) {
        let bound = &mut self.0[group as usize];
        *bound = longest.min(*bound);
    }

    /// The group that may have the longest run of those with none of `fit`
    /// blocks, if it may be longer than `seen`.
    fn best_below(&self, fit: u32, seen: u32) -> Option<u32> {
        let below = |bound: u32| if bound < fit { bound } else { 0 };
        let best = self.0.iter().copied().map(below).max()?;
        let group = || self.0.iter().position(|&bound| bound == best);
        (best > seen).then(group)?.map(|group| group as u32)
    }
}

/// Blocks `run` of group `group`, counted from its first.
struct Found {
    group: u32,
    run: Range<usize>,
}

struct Search {
    /// The length that ends the search.
    fit: u32,
    work: u32,
    reads: u32,
    longest: Option<Found>,
}

impl Search {
    /// How long the longest run seen is.
    fn seen(&self) -> u32 {
        let longest = self.longest.as_ref();
        longest.map_or(0, |found| found.run.len() as u32)
    }

    /// Whether there is `work` left to do, which this does.
    fn spend(&mut self, work: u32) -> bool {
        let left = self.work.checked_sub(work);
        self.work = left.unwrap_or(0);
        left.is_some()
    }
}

/// What came of a look at a group.
enum Look {
    Fits(Found),
    TooShort,
    /// The search has cost what it may.
    Spent,
}

/// The bits of a block bitmap that a run is looked for in, up to `end`.
struct Bits<'a> {
    words: &'a [[u8; 8]],
    end: usize,
}

impl Bits<'_> {
    fn new(bitmap: &[u8], end: usize) -> Bits<'_> {
        let (words, _) = bitmap.as_chunks();
        Bits { words, end }
    }

    /// The clear bits of word `index`, as ones.
    fn clear(&self, index: usize) -> u64 {
        let left = self.end.saturating_sub(index * 64);
        match self.words.get(index) {
            Some(&word) if left >= 64 => !u64::from_le_bytes(word),
            Some(&word) => !u64::from_le_bytes(word) & ((1 << left) - 1),
            None => 0,
        }
    }

    /// Where the run of clear bits at `start` ends.
    fn run_end(&self, start: usize) -> usize {
        let mut index = start / 64;
        let mut set = !self.clear(index) & (!0 << (start % 64));
        while set == 0 {
            index += 1;
            set = !self.clear(index);
        }
        index * 64 + set.trailing_zeros() as usize
    }

    /// The first bit from `from` on with `len` clear bits, 1 to 64, from it
    /// on.
    fn start_of(&self, from: usize, len: u32) -> Option<usize> {
        let mut before = !0 << (from % 64);
        for index in from / 64..self.end.div_ceil(64) {
            let clear = self.clear(index) & before;
            before = !0;
            if clear == 0 {
                continue;
            }
            let mut starts = u128::from(clear) | u128::from(self.clear(index + 1)) << 64;
            // Each bit left has `held` clear bits from it on.
            let mut held = 1;
            while held < len {
                let more = held.min(len - held);
                starts &= starts >> more;
                held += more;
            }
            if starts as u64 != 0 {
                return Some(index * 64 + (starts as u64).trailing_zeros() as usize);
            }
        }
        None
    }

    /// The first run of at least `len` clear bits from `from` on.
    fn run(&self, mut from: usize, len: usize) -> Option<Range<usize>> {
        loop {
            let start = self.start_of(from, len.clamp(1, 64) as u32)?;
            let end = self.run_end(start);
            if end - start >= len {
                return Some(start..end);
            }
            from = end;
        }
    }
}

impl<S: BlockSource> Filesystem<S> {
    /// Allocates a run of up to `want` blocks, at least one. The search
    /// begins at the goal and goes on through the next groups until a run
    /// holds the request and the blocks ahead of it. When none does, or the
    /// search has cost what it may, it takes the longest it saw. `NoSpace`
    /// when no block is free.
    pub(super) fn alloc_run(&mut self, request: Request) -> Result<(u64, u64), Error> {
        let Request {
            goal,
            joins,
            want,
            ahead,
        } = request;
        let half = u64::from(self.sb.blocks_per_group / 2);
        let fit = want
            .saturating_add(ahead)
            .min(LONGEST_LOOK >> self.sb.block_shift)
            .min(half)
            .min(self.spare_blocks());
        if fit <= 1 {
            return self.alloc_blocks(goal, want);
        }
        self.may_allocate()?;
        let want = want.clamp(1, self.spare_blocks());
        let goal = self.clamp_goal(goal);
        match self.find_run(goal, joins, fit as u32)? {
            Some(Found { group, run }) => {
                let g = self.ready_block_bitmap(group)?;
                let g = g.ok_or(Error::Corrupt("block bitmap"))?;
                let len = want.min(run.len() as u64);
                let start = self.group_first_block(group) + run.start as u64;
                self.take_blocks(group, g, start, len)
            }
            // What the search knows of the groups has no part in whether
            // there is room.
            None => self.first_run(goal, want),
        }
    }

    fn find_run(&mut self, goal: u64, joins: bool, fit: u32) -> Result<Option<Found>, Error> {
        let groups = self.sb.groups;
        let goal_group = self.group_of(goal);
        let mut search = Search {
            fit,
            work: WORK,
            reads: READS,
            longest: None,
        };
        for step in 0..groups {
            let group = (goal_group + step) % groups;
            let joins = joins && step == 0;
            if !joins && self.state()?.longest.0[group as usize] < fit {
                continue;
            }
            let (from, least) = match step {
                0 => (
                    goal - self.group_first_block(group),
                    if joins { 1 } else { fit },
                ),
                _ => (0, fit),
            };
            match self.look(&mut search, group, from as usize, joins, least)? {
                Look::Fits(found) => return Ok(Some(found)),
                Look::TooShort => {}
                Look::Spent => break,
            }
        }
        while let Some(group) = self.state()?.longest.best_below(fit, search.seen()) {
            let least = search.seen() + 1;
            match self.look(&mut search, group, 0, false, least)? {
                Look::Fits(found) => return Ok(Some(found)),
                Look::TooShort => {}
                Look::Spent => break,
            }
        }
        Ok(search.longest)
    }

    /// Looks in group `group`, if it has `least` free blocks, for a run that
    /// ends the search: from bit `from` on, then before it. With `joins` any
    /// run that starts at `from` does.
    fn look(
        &mut self,
        search: &mut Search,
        group: u32,
        from: usize,
        joins: bool,
        least: u32,
    ) -> Result<Look, Error> {
        if !search.spend(1) {
            return Ok(Look::Spent);
        }
        let g = self.group(group)?;
        if g.free_blocks < least {
            self.state()?.longest.lower(group, g.free_blocks);
            return Ok(Look::TooShort);
        }
        if !self.is_at_hand(&g) {
            let Some(reads) = search.reads.checked_sub(1) else {
                return Ok(Look::Spent);
            };
            search.reads = reads;
        }
        if !search.spend(BITMAP_WORK) {
            return Ok(Look::Spent);
        }
        if !self.trusts_blocks(group, &g)? {
            self.state()?.longest.lower(group, 0);
            return Ok(Look::TooShort);
        }
        let bitmap = self.available(group, &g)?;
        let blocks = self.group_blocks(group) as usize;
        let bits = Bits::new(&bitmap, blocks);
        let fit = search.fit as usize;
        let joined = joins.then(|| from..bits.run_end(from));
        let first = joined
            .filter(|run| !run.is_empty())
            .or_else(|| bits.run(from, fit))
            .or_else(|| bits.run(0, fit));
        if let Some(run) = first {
            return Ok(Look::Fits(Found { group, run }));
        }
        let mut longest = 0..0;
        while let Some(run) = bits.run(longest.end, longest.len() + 1) {
            longest = run;
        }
        let len = longest.len() as u32;
        self.state()?.longest.lower(group, len);
        if len > search.seen() {
            search.longest = Some(Found {
                group,
                run: longest,
            });
        }
        Ok(Look::TooShort)
    }

    /// Whether the block bitmap of the group of `g` takes no read from the
    /// disk.
    fn is_at_hand(&self, g: &Group) -> bool {
        let state = self.state.as_ref();
        g.flags & BG_BLOCK_UNINIT != 0
            || state.is_some_and(|state| state.latest(g.block_bitmap).is_some())
            || self
                .source
                .is_at_hand(g.block_bitmap << self.sb.block_shift)
    }

    fn block_bitmap(&self, group: u32, g: &Group) -> Result<Vec<u8>, Error> {
        match g.flags & BG_BLOCK_UNINIT {
            0 => Ok(self.read_block(g.block_bitmap)?.to_vec()),
            _ => Ok(self.initial_block_bitmap(group, g)),
        }
    }

    /// The block bitmap of group `group`, with the blocks set that nobody
    /// may take yet.
    fn available(&self, group: u32, g: &Group) -> Result<Vec<u8>, Error> {
        let mut bitmap = self.block_bitmap(group, g)?;
        let first = self.group_first_block(group);
        let blocks = first..first + u64::from(self.group_blocks(group));
        for run in self
            .uncommitted_frees()
            .flat_map(|runs| runs.within(blocks.clone()))
        {
            let bits = (run.start - first) as usize..(run.end - first) as usize;
            set_bits(&mut bitmap, bits, true);
        }
        Ok(bitmap)
    }

    /// Forgets how long the runs of the groups are that got the blocks of
    /// `freed` back.
    pub(super) fn forget_longest(&mut self, freed: &Runs) {
        for (start, len) in freed.iter() {
            for (group, _) in self.by_group(start, len) {
                if let Some(state) = &mut self.state {
                    state.longest.forget(group);
                }
            }
        }
    }

    /// For each group the length that the search takes no run to be longer
    /// than, and the length of the longest, for tests.
    #[cfg(feature = "craft")]
    pub fn longest_runs(&self) -> Result<Vec<(u32, u32)>, Error> {
        let bounds = &self.state.as_ref().ok_or(Error::Invalid)?.longest.0;
        let mut runs = Vec::new();
        for (group, &bound) in (0..).zip(bounds) {
            let g = self.group(group)?;
            let bitmap = self.block_bitmap(group, &g)?;
            let first = self.group_first_block(group);
            let blocks = self.group_blocks(group) as usize;
            let (mut at, mut longest) = (0, 0);
            while let Some((start, len)) = self.free_run(&bitmap, first, at..blocks, u64::MAX) {
                longest = longest.max(len as u32);
                at = (start + len - first) as usize;
            }
            runs.push((bound, longest));
        }
        Ok(runs)
    }
}

#[cfg(test)]
mod tests {
    use core::ops::Range;

    use super::{set_bits, Bits, Longest};

    /// The first run of at least `len` clear bits, found bit by bit.
    fn slowly(bitmap: &[u8], from: usize, end: usize, len: usize) -> Option<Range<usize>> {
        let mut start = from;
        for at in from..=end {
            if at == end || bitmap[at / 8] & (1 << (at % 8)) != 0 {
                if at - start >= len {
                    return Some(start..at);
                }
                start = at + 1;
            }
        }
        None
    }

    #[test]
    fn runs_of_clear_bits() {
        let mut seed = 1u64;
        let mut below = |limit: usize| {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
            (seed >> 33) as usize % limit
        };
        for round in 0..2000 {
            let mut bitmap = [0u8; 64];
            let longest = [3, 20, 90, 300][round % 4];
            let mut at = below(longest);
            while at < 512 {
                let end = 512.min(at + 1 + below(longest));
                set_bits(&mut bitmap, at..end, true);
                at = end + 1 + below(longest);
            }
            let end = 1 + below(512);
            let from = below(end);
            let bits = Bits::new(&bitmap, end);
            for len in [1, 2, 3, 7, 33, 63, 64, 65, 100, 200] {
                let run = slowly(&bitmap, from, end, len);
                assert_eq!(bits.run(from, len), run, "{len} in {from}..{end}");
            }
        }
    }

    #[test]
    fn the_best_of_the_groups_too_short() {
        let mut longest = Longest::new(4);
        assert_eq!(longest.best_below(10, 0), None);
        longest.lower(1, 5);
        longest.lower(2, 9);
        longest.lower(3, 12);
        assert_eq!(longest.best_below(10, 0), Some(2));
        assert_eq!(longest.best_below(9, 0), Some(1));
        assert_eq!(longest.best_below(10, 9), None);
        longest.lower(2, 20);
        assert_eq!(longest.best_below(10, 0), Some(2));
        longest.forget(2);
        assert_eq!(longest.best_below(10, 0), Some(1));
    }
}
