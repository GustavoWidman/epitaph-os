//! Telling the device which free blocks hold nothing.
//!
//! A trim goes through a range of the volume in steps of a [`REGION`] or
//! less. [`Volume::start_discards`] takes the free runs of a step out of the
//! allocator's reach and has the device discard them, and
//! [`Volume::finish_discards`] hands them back. The volume can change and
//! take checkpoints in between: its last root and the next one both have
//! these blocks as free, so it does not matter to either what becomes of
//! them. Blocks that a file lost since the last checkpoint are not free yet.
//! A power cut gives them back, contents and all, so a trim leaves them
//! alone.
//!
//! What a step has counts as free. A change or a checkpoint that needs these
//! blocks waits until the device is done with them and takes them back.

use super::{space::REGION, *};

/// The most runs of one step, so that a change that has to wait for them does
/// not wait for thousands of requests.
const RUNS_AT_ONCE: usize = 256;

/// A trim of the free blocks of a range, and how far it got.
#[derive(Debug)]
pub struct Trimming {
    /// The next block to look at, and the end of the range.
    next: u32,
    end: u32,
    /// The shortest run of free blocks worth a discard.
    least: u32,
    /// The [`count of releases`](Space::releases) when it began with the
    /// region that `next` is in, if it began at the start of that.
    began: Option<u64>,
    /// Whether the last step ended among the runs of a region.
    inside: bool,
    /// The step under way.
    step: Option<Step>,
    trimmed: u64,
}

#[derive(Debug)]
struct Step {
    blocks: u32,
    /// Where the next step goes on, and whether that is after the region.
    next: u32,
    ends: bool,
}

impl Trimming {
    /// The bytes discarded so far.
    pub fn trimmed(&self) -> u64 {
        self.trimmed * BLOCK as u64
    }
}

impl<D: Device> Volume<D> {
    /// Plans a trim of `len` bytes from byte `start` of the device that
    /// leaves alone runs of free blocks shorter than `shortest` bytes, or
    /// than `granularity`, the smallest range the device discards. `None`
    /// when nothing in the range can be discarded. Takes the same ranges as
    /// ext4 on Linux, with regions in place of block groups.
    pub fn trim(
        &self,
        start: u64,
        len: u64,
        shortest: u64,
        granularity: u64,
    ) -> Result<Option<Trimming>> {
        let blocks = |bytes: u64| bytes / BLOCK as u64;
        let end = u64::from(self.disk.blocks());
        let (first, count) = (blocks(start), blocks(len));
        if blocks(shortest) > u64::from(REGION) || first >= end || count == 0 {
            return Err(Error::Invalid);
        }
        let least = blocks(shortest.max(granularity)).max(1);
        // Both are blocks of the device from here on.
        let end = self.space.end().min(end.min(first + count) as u32);
        let next = BASE.max(first as u32);
        if least > u64::from(REGION) || next >= end {
            return Ok(None);
        }
        Ok(Some(Trimming {
            next,
            end,
            least: least as u32,
            began: None,
            inside: false,
            step: None,
            trimmed: 0,
        }))
    }

    /// Takes the next step of `trimming`: has the device discard some free
    /// runs, which nobody gets before the discards are over. Returns `false`
    /// at the end of the trim. After `true` the caller waits for the device,
    /// for which it needs no volume, and calls
    /// [`finish_discards`](Self::finish_discards) in any case. One trim can
    /// have a step under way.
    pub fn start_discards(&mut self, trimming: &mut Trimming) -> Result<bool> {
        self.writable()?;
        if self.space.is_holding() || trimming.step.is_some() {
            return Err(Error::Invalid);
        }
        let stop = loop {
            if trimming.next >= trimming.end {
                return Ok(false);
            }
            let stop = self.space.region_end(trimming.next);
            if trimming.inside || !self.space.is_trimmed(trimming.next, trimming.least) {
                break stop;
            }
            trimming.next = stop;
        };
        if self.space.starts_region(trimming.next) {
            trimming.began = Some(self.space.releases());
        }
        let mut runs = Vec::new();
        let mut step = Step {
            blocks: 0,
            next: stop,
            ends: true,
        };
        let mut at = trimming.next;
        while let Some((block, count)) = self.space.free_run(at) {
            // A run that starts in the range counts with what it has past it.
            if block >= trimming.end {
                break;
            }
            at = block + count;
            if count >= trimming.least {
                runs.push((block, count));
                step.blocks += count;
            }
            if at == stop {
                break;
            }
            if runs.len() == RUNS_AT_ONCE {
                step.next = at;
                step.ends = false;
                break;
            }
        }
        trimming.step = Some(step);
        if runs.is_empty() {
            return Ok(true);
        }
        self.space.hold(runs);
        if let Err(err) = self.disk.discard(self.space.held()) {
            // The device may have some of them all the same.
            self.settle_discards();
            self.finish_discards(trimming, false);
            return Err(err);
        }
        Ok(true)
    }

    /// Ends the step of `trimming` that is under way, once the device is done
    /// with it. The blocks can be used again whether they were discarded or
    /// not. Only if all are `done`, they count.
    pub fn finish_discards(&mut self, trimming: &mut Trimming, done: bool) {
        self.space.give_back();
        let Some(step) = trimming.step.take() else {
            return;
        };
        if done {
            trimming.trimmed += u64::from(step.blocks);
        } else {
            trimming.began = None;
        }
        // With a range that ends in the region, some runs may be left.
        if let (true, Some(began)) = (step.ends && step.next <= trimming.end, trimming.began) {
            self.space.trimmed(trimming.next, began, trimming.least);
        }
        trimming.next = step.next;
        trimming.inside = !step.ends;
    }

    /// Takes back the blocks that a step of a trim has, as soon as the device
    /// is done with them. The trim goes on after them.
    pub(super) fn settle_discards(&mut self) {
        if self.space.is_holding() {
            self.disk.finish_discards();
            self.space.give_back();
        }
    }
}
