//! Positions on the timelines that share a CPU.
//!
//! A task's position moves on as it runs, the slower the more it weighs, so
//! whoever is furthest behind had the least of what it is due. Positions are
//! in nanoseconds of a task that weighs [`TASK_SHARES`] and may wrap.

use core::sync::atomic::{AtomicI64, AtomicU64, Ordering};

use sched::turn::behind;

use super::TASK_SHARES;

pub(super) fn foremost(a: u64, b: u64) -> u64 {
    if behind(a, b) {
        b
    } else {
        a
    }
}

/// How far behind all others one that slept for long starts, so that it goes
/// before those that run all the time, even one that it took the CPU from.
const HEAD_START: u64 = 1_000_000;

/// Where one starts that was at `position` before it slept and comes back
/// where whoever is furthest behind is at `floor`: no further back than the
/// head start, as sleeping saves nothing up.
pub(super) fn resume(position: u64, floor: u64) -> u64 {
    foremost(position, floor.wrapping_sub(HEAD_START))
}

/// How far `nanos` move one on that weighs `shares`.
pub(super) fn distance(nanos: u64, shares: u32) -> u64 {
    match shares {
        TASK_SHARES => nanos,
        _ => nanos * u64::from(TASK_SHARES) / u64::from(shares.max(1)),
    }
}

/// Where a task is among those it competes with. It changes under the lock of
/// the CPU that the task is on.
#[derive(Debug)]
pub struct Standing {
    position: AtomicU64,
    /// How far it was ahead of the floor of its timeline when it left.
    lead: AtomicI64,
    /// The number of the timeline its position is on.
    timeline: AtomicU64,
}

impl Standing {
    /// The number of no timeline.
    const NOWHERE: u64 = u64::MAX;

    pub const fn new() -> Standing {
        Standing {
            position: AtomicU64::new(0),
            lead: AtomicI64::new(0),
            timeline: AtomicU64::new(Standing::NOWHERE),
        }
    }

    /// Starts where `other` is, so that a task that starts another leaves
    /// nothing of what it ran behind.
    pub fn follow(&self, other: &Standing) {
        let timeline = other.timeline.load(Ordering::Relaxed);
        self.timeline.store(timeline, Ordering::Relaxed);
        self.set_position(other.position());
    }

    /// The task, which is in no queue, weighs `new` and no longer `old`: its
    /// lead is of as much time as before.
    pub fn reweigh(&self, old: u32, new: u32) {
        let lead = i128::from(self.lead.load(Ordering::Relaxed)) * i128::from(old);
        let lead = lead / i128::from(new.max(1));
        self.lead.store(lead as i64, Ordering::Relaxed);
        self.timeline.store(Standing::NOWHERE, Ordering::Relaxed);
    }

    pub(super) fn position(&self) -> u64 {
        self.position.load(Ordering::Relaxed)
    }

    pub(super) fn set_position(&self, position: u64) {
        self.position.store(position, Ordering::Relaxed);
    }

    /// Comes to `timeline`, where whoever is furthest behind is at `floor`.
    /// It is as far ahead of that as it was on another timeline.
    pub(super) fn enter(&self, timeline: u64, floor: u64) {
        let position = match self.timeline.load(Ordering::Relaxed) == timeline {
            true => resume(self.position(), floor),
            false => floor.wrapping_add_signed(self.lead.load(Ordering::Relaxed)),
        };
        self.set_position(position);
        self.timeline.store(timeline, Ordering::Relaxed);
    }

    /// Leaves a timeline where whoever is furthest behind is at `floor`.
    pub(super) fn leave(&self, floor: u64) {
        let lead = self.position().wrapping_sub(floor);
        self.lead.store(lead as i64, Ordering::Relaxed);
    }
}

impl Default for Standing {
    fn default() -> Standing {
        Standing::new()
    }
}
