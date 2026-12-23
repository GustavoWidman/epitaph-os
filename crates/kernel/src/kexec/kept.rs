//! The pages of programs that a record names. Each has a reference here, so
//! it stays what it is until the next kernel starts, whatever its owner does.

use alloc::vec::Vec;

use abi::Errno;
use handover::parts::{Owner, Run, RunMarks, Runs};

use super::{
    memory::{make_room, push},
    programs::refused,
};
use crate::{
    mm::{
        frame::{self, FrameState},
        PhysAddr,
    },
    sched::reschedule_if_needed,
};

/// What is at a place that a program can have a page at.
#[derive(Clone, Copy)]
pub enum Page {
    Frame(PhysAddr),
    /// Nothing, and an access faults.
    Guard,
}

/// The pages of each owner are together and in order.
#[derive(Default)]
pub struct Kept(Vec<Runs>);

impl Kept {
    /// Adds the page with the number `page` to those of `owner`, which are all
    /// before it. Nothing goes on into it with `begins`, as when it is the
    /// first of its mapping: a run is in one mapping only.
    pub fn add(&mut self, owner: &Owner, page: u64, what: Page, begins: bool) -> Result<(), Errno> {
        let run = match what {
            Page::Frame(frame) => {
                let info = frame::page_info(frame);
                if (info.state(), info.order()) != (FrameState::Allocated, 0) {
                    return Err(refused(&"a page that is a part of something larger"));
                }
                Run {
                    page,
                    frame: frame.pfn() as u64,
                    count: 1,
                    marks: RunMarks::default(),
                }
            }
            Page::Guard => Run {
                page,
                frame: 0,
                count: 1,
                marks: RunMarks::GUARD,
            },
        };
        let runs = self.with_room(owner, 1)?;
        match runs.last_mut() {
            Some(last) if !begins && goes_on_in(last, &run) => last.count += 1,
            _ => runs.push(run),
        }
        if let Page::Frame(frame) = what {
            frame::page_info(frame).get();
        }
        Ok(())
    }

    /// Has the next `more` pages of `owner` need no memory.
    pub fn make_room(&mut self, owner: &Owner, more: usize) -> Result<(), Errno> {
        self.with_room(owner, more).map(|_| ())
    }

    fn with_room(&mut self, owner: &Owner, more: usize) -> Result<&mut Vec<Run>, Errno> {
        let fits = |last: &Runs| last.owner == *owner && last.runs.len() + more <= Runs::MOST;
        if !self.0.last().is_some_and(fits) {
            let new = Runs {
                owner: owner.clone(),
                runs: Vec::new(),
            };
            push(&mut self.0, new)?;
        }
        let last = self.0.last_mut().expect("one was there or came");
        make_room(&mut last.runs, more)?;
        Ok(&mut last.runs)
    }

    /// The frame, by number, of the page `page` of `owner`.
    pub fn frame_of(&self, owner: &Owner, page: u64) -> Option<u64> {
        let of_owner = self.0.iter().filter(|runs| runs.owner == *owner);
        let run = of_owner.into_iter().find_map(|runs| {
            let after = runs.runs.partition_point(|run| run.page <= page);
            let run = &runs.runs[after.checked_sub(1)?];
            (page - run.page < run.count.into()).then_some(run)
        })?;
        has_frames(run).then(|| run.frame + (page - run.page))
    }

    /// The runs as a record has them, address spaces first. Whoever takes them
    /// has the references.
    pub(super) fn take(&mut self) -> Vec<Runs> {
        let mut runs = core::mem::take(&mut self.0);
        let is_object = |runs: &Runs| match runs.owner {
            Owner::Object(_) => true,
            Owner::Space(_) => false,
        };
        let objects = runs.partition_point(is_object);
        debug_assert!(!runs[objects..].iter().any(is_object), "objects come first");
        runs.rotate_left(objects);
        runs
    }

    /// Has the references that come with `runs`.
    pub(super) fn of(runs: Vec<Runs>) -> Self {
        Self(runs)
    }
}

impl Drop for Kept {
    fn drop(&mut self) {
        for frame in self.0.iter().flat_map(frames_of).flatten() {
            frame::put_frames(PhysAddr::from_pfn(frame as usize));
            reschedule_if_needed();
        }
    }
}

fn goes_on_in(run: &Run, next: &Run) -> bool {
    let count = u64::from(run.count);
    run.count < u32::MAX
        && run.marks == next.marks
        && run.page + count == next.page
        && (!has_frames(run) || run.frame + count == next.frame)
}

/// Whether `run` is no guard.
pub fn has_frames(run: &Run) -> bool {
    !run.marks.contains(RunMarks::GUARD)
}

/// The frames of `runs`, by number.
pub(super) fn frames_of(runs: &Runs) -> impl Iterator<Item = core::ops::Range<u64>> + '_ {
    let runs = runs.runs.iter().filter(|run| has_frames(run));
    runs.map(|run| run.frame..run.frame + u64::from(run.count))
}
