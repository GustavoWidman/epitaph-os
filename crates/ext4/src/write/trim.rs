//! Telling the device which free blocks hold nothing, for `FITRIM`.
//!
//! A [`Trimming`] goes through a range of the filesystem in steps of a group
//! or less. [`Filesystem::prepare_trim`] takes the free blocks of a step out
//! of the allocator's reach, [`Trim::write`] discards them without the
//! filesystem, and [`Filesystem::finish_trim`] hands them back, as the steps
//! of a commit do. Blocks that a transaction freed which has not committed
//! are not free yet: a crash gives them back to their old owner, contents
//! and all. The commit may still bring them into a later trim.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use super::bitmap::Runs;
use super::InFlight;
use crate::{BlockDevice, BlockSource, Error, Filesystem};

/// The most runs one step discards, so that a commit that waits for it does
/// not wait for thousands of requests in a fragmented group.
const RUNS_AT_ONCE: usize = 256;

/// Which groups have nothing new to discard.
#[derive(Default)]
pub(super) struct Trims {
    /// Commits so far.
    commits: u64,
    groups: BTreeMap<u32, Trimmed>,
}

impl Trims {
    /// Notes that group `group` got free blocks in the last commit counted.
    fn has_more(&mut self, group: u32) {
        let freed = self.commits;
        self.groups.insert(group, Trimmed { freed, least: None });
    }
}

#[derive(Default)]
struct Trimmed {
    /// The commit that last freed blocks of the group, counted from 1.
    freed: u64,
    /// The shortest run a trim of the whole group since then looked for.
    least: Option<u64>,
}

/// A trim of the free blocks of a range, and how far it got.
#[derive(Debug)]
pub struct Trimming {
    /// The next block to look at, and the end of the range.
    next: u64,
    end: u64,
    /// The shortest run of free blocks worth a discard.
    least: u64,
    /// The commits there were when it began with the group that `next` is
    /// in, if it began at the group's start and nothing failed since.
    began: Option<u64>,
    /// Whether the last step ended inside a run or among the runs of a
    /// group, which goes on at `next`.
    inside: bool,
    trimmed: u64,
}

impl Trimming {
    /// The blocks discarded so far.
    pub fn trimmed(&self) -> u64 {
        self.trimmed
    }
}

/// Free blocks to discard, from [`Filesystem::prepare_trim`] or
/// [`Filesystem::next_trim`].
#[derive(Debug)]
pub struct Trim {
    /// Byte offset and length of each run.
    runs: Vec<(u64, u64)>,
    blocks: u64,
    group: u32,
    /// Where the next step goes on.
    next: u64,
    /// Whether the step ends with the group.
    ends: bool,
}

impl Trim {
    /// How many blocks the step discards.
    pub fn blocks(&self) -> u64 {
        self.blocks
    }

    /// Discards the blocks. Like [`Commit::write`](super::Commit::write), it
    /// runs without the filesystem.
    pub fn write<D: BlockDevice>(&self, device: &D) -> Result<(), Error> {
        match self.runs.is_empty() {
            true => Ok(()),
            false => device.discard(&self.runs),
        }
    }
}

impl<S: BlockSource> Filesystem<S> {
    /// Starts a trim of `len` bytes from byte `start` that leaves alone runs
    /// of free blocks shorter than `shortest` bytes, or than `granularity`,
    /// the smallest range the device discards. `None` when nothing in the
    /// range can be discarded. Rounds as Linux does.
    pub fn trim(
        &self,
        start: u64,
        len: u64,
        shortest: u64,
        granularity: u64,
    ) -> Result<Option<Trimming>, Error> {
        let shift = self.sb.block_shift;
        let per_group = u64::from(self.sb.blocks_per_group);
        let first = start >> shift;
        let last = (first + (len >> shift)).saturating_sub(1);
        if shortest >> shift > per_group || first >= self.sb.blocks_count || len >> shift == 0 {
            return Err(Error::Invalid);
        }
        let least = shortest.max(granularity) >> shift;
        let last = last.min(self.sb.blocks_count - 1);
        let base = u64::from(self.sb.first_data_block);
        if least > per_group || last <= base {
            return Ok(None);
        }
        Ok(Some(Trimming {
            next: first.max(base),
            end: last + 1,
            least: least.max(1),
            began: None,
            inside: false,
            trimmed: 0,
        }))
    }

    /// The next step of `trimming`, `None` at its end. One without blocks
    /// needs no discard. The blocks are only free for as long as nobody
    /// changes the filesystem or commits.
    pub fn next_trim(&self, trimming: &Trimming) -> Result<Option<Trim>, Error> {
        if trimming.next >= trimming.end {
            return Ok(None);
        }
        let group = self.group_of(trimming.next);
        let first = self.group_first_block(group);
        let stop = first + u64::from(self.group_blocks(group));
        let mut trim = Trim {
            runs: Vec::new(),
            blocks: 0,
            group,
            next: stop,
            ends: true,
        };
        let g = self.group(group)?;
        let short = u64::from(g.free_blocks) < trimming.least;
        if short || !trimming.inside && self.is_trimmed(group, trimming.least) {
            return Ok(Some(trim));
        }
        let bitmap = self.checked_block_bitmap(group, &g)?;
        let shift = self.sb.block_shift;
        let mut at = trimming.next;
        // A run that starts in the range counts with what it has past it.
        while at < stop.min(trimming.end) {
            let bits = (at - first) as usize..(stop - first) as usize;
            let Some((start, len)) = self.free_run(&bitmap, first, bits, u64::MAX) else {
                break;
            };
            if start >= trimming.end {
                break;
            }
            at = start + len;
            if len < trimming.least {
                continue;
            }
            trim.runs.push((start << shift, len << shift));
            trim.blocks += len;
            if trim.runs.len() == RUNS_AT_ONCE {
                trim.next = at;
                trim.ends = at == stop;
                break;
            }
        }
        Ok(Some(trim))
    }

    /// Takes the next step of `trimming` out: its blocks stay free, but no
    /// call hands them out before [`Filesystem::finish_trim`]. The rules of
    /// [`Commit`](super::Commit) hold: it is the only commit, checkpoint or
    /// trim out until it is finished.
    pub fn prepare_trim(&mut self, trimming: &mut Trimming) -> Result<Option<Trim>, Error> {
        let state = self.state()?;
        if state.in_flight.is_some() {
            return Err(Error::Invalid);
        }
        let commits = state.trims.commits;
        let Some(trim) = self.next_trim(trimming)? else {
            return Ok(None);
        };
        if trimming.next == self.group_first_block(trim.group) {
            trimming.began = Some(commits);
        }
        let shift = self.sb.block_shift;
        let mut held = Runs::default();
        for &(start, len) in &trim.runs {
            held.insert(start >> shift, len >> shift);
        }
        self.state()?.in_flight = Some(InFlight::Trim(held));
        Ok(Some(trim))
    }

    /// Takes back `trim`, a step of `trimming`, with what [`Trim::write`]
    /// returned. The blocks of a step that failed are free as before, and
    /// not counted.
    pub fn finish_trim(
        &mut self,
        trimming: &mut Trimming,
        trim: Trim,
        written: Result<(), Error>,
    ) -> Result<(), Error> {
        let state = self.state.as_mut().ok_or(Error::Invalid)?;
        if !matches!(state.in_flight, Some(InFlight::Trim(_))) {
            return Err(Error::Invalid);
        }
        state.in_flight = None;
        state.longest.forget(trim.group);
        trimming.pass(&trim, written.is_ok());
        let whole = trim.ends && trim.next <= trimming.end;
        if let (true, Some(began)) = (whole, trimming.began) {
            let group = state.trims.groups.entry(trim.group).or_default();
            if group.freed <= began {
                let least = group.least.unwrap_or(u64::MAX).min(trimming.least);
                group.least = Some(least);
            }
        }
        Ok(())
    }

    /// Whether a trim that leaves alone runs shorter than `least` has
    /// nothing to do in group `group`.
    fn is_trimmed(&self, group: u32, least: u64) -> bool {
        let groups = self.state.as_ref().map(|state| &state.trims.groups);
        let trimmed = groups.and_then(|groups| groups.get(&group)?.least);
        trimmed.is_some_and(|trimmed| trimmed <= least)
    }

    /// Counts a commit, which gave the blocks of `freed` back.
    pub(super) fn worth_trimming(&mut self, freed: &Runs) {
        let mut groups = Vec::new();
        for (start, len) in freed.iter() {
            groups.extend(self.by_group(start, len).map(|(group, _)| group));
        }
        groups.dedup();
        let Some(state) = &mut self.state else {
            return;
        };
        state.trims.commits += 1;
        for group in groups {
            state.trims.has_more(group);
        }
    }

    /// Notes that group `group` has more free blocks than somebody may have
    /// seen there: those that make it longer.
    pub(super) fn has_more_free(&mut self, group: u32) {
        if let Some(state) = &mut self.state {
            state.trims.commits += 1;
            state.trims.has_more(group);
            state.longest.forget(group);
        }
    }
}

impl Trimming {
    /// Goes past `trim`, whose blocks the device has discarded if `done`.
    /// For a step of [`Filesystem::next_trim`], which nobody finishes.
    pub fn pass(&mut self, trim: &Trim, done: bool) {
        self.next = trim.next;
        self.inside = !trim.ends;
        match done {
            true => self.trimmed += trim.blocks,
            false => self.began = None,
        }
    }
}
