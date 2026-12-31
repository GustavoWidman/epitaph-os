//! Positions on the timelines that share a CPU, and the tasks that wait on
//! one.
//!
//! A task's position moves on as it runs, the slower the more it weighs, so
//! whoever is furthest behind had the least of what it is due. Positions are
//! in nanoseconds of a task that weighs [`TASK_SHARES`] and may wrap.

use alloc::sync::Arc;
use core::sync::atomic::{AtomicI64, AtomicU64, AtomicU8, Ordering};

use sorted::{Sorted, Turn};

use super::{queue::Task, TASK_SHARES};

/// Whether position `a` is behind `b`.
pub(super) fn behind(a: u64, b: u64) -> bool {
    (a.wrapping_sub(b) as i64) < 0
}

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

/// How a queue counts a task.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub(super) enum Waits {
    /// It does not wait in one.
    No,
    /// It may run on every CPU.
    Anywhere,
    /// It is bound to some CPUs.
    Bound,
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
    /// One of [`Waits`].
    waits: AtomicU8,
}

impl Standing {
    /// The number of no timeline.
    const NOWHERE: u64 = u64::MAX;

    pub const fn new() -> Standing {
        Standing {
            position: AtomicU64::new(0),
            lead: AtomicI64::new(0),
            timeline: AtomicU64::new(Standing::NOWHERE),
            waits: AtomicU8::new(Waits::No as u8),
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

    pub(super) fn waits(&self) -> Waits {
        match self.waits.load(Ordering::Relaxed) {
            waits if waits == Waits::Anywhere as u8 => Waits::Anywhere,
            waits if waits == Waits::Bound as u8 => Waits::Bound,
            _ => Waits::No,
        }
    }

    pub(super) fn set_waits(&self, waits: Waits) {
        self.waits.store(waits as u8, Ordering::Relaxed);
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

/// How far the looks for a task to move have come.
#[derive(Clone, Copy, Debug)]
enum Left {
    All,
    /// Those whose turn is before this one.
    Before(Turn),
    Nothing,
}

/// Tasks that wait, by their turns.
pub(super) struct Waiting<T: Task> {
    tasks: Sorted<T>,
    /// How many have come so far.
    came: u64,
    /// What a [look](Waiting::look) has yet to go over.
    left: Left,
    /// The last one of [`Waiting::next_of_some`], behind which the next look
    /// goes on.
    some: Option<Turn>,
}

impl<T: Task> Waiting<T> {
    pub(super) const fn new() -> Waiting<T> {
        Waiting {
            tasks: Sorted::new(),
            came: 0,
            left: Left::Nothing,
            some: None,
        }
    }

    pub(super) fn is_empty(&self) -> bool {
        self.tasks.is_empty()
    }

    /// The position of the one furthest behind.
    pub(super) fn first(&self) -> Option<u64> {
        self.tasks.first().map(|turn| turn.position)
    }

    /// Adds `task`, which waits nowhere, behind those at `position`.
    pub(super) fn push(&mut self, task: Arc<T>, position: u64) {
        let came = self.came;
        self.came += 1;
        self.tasks.push(task, Turn { position, came });
    }

    pub(super) fn pop(&mut self) -> Option<Arc<T>> {
        self.tasks.pop()
    }

    /// Takes the task whose turn it is at `turn`.
    pub(super) fn take(&mut self, turn: Turn) -> Option<Arc<T>> {
        self.tasks.take(turn)
    }

    /// Takes `task` if it waits here.
    pub(super) fn remove(&mut self, task: &T) -> Option<Arc<T>> {
        self.tasks.remove(task)
    }

    pub(super) fn iter(&self) -> impl Iterator<Item = &T> {
        self.tasks.iter().map(|(_, task)| task)
    }

    /// Goes from the last task to the first, up to [`LOOKS_AT`] with each
    /// `look`, which begins with [`Waiting::some`] and ends with
    /// [`Waiting::end_some`].
    pub(super) fn next_of_some(&self, look: &mut Option<Turn>) -> Option<(Turn, &T)> {
        let next = self.tasks.before(*look);
        *look = next.map(|(turn, _)| turn);
        next
    }

    pub(super) fn some(&self) -> Option<Turn> {
        self.some
    }

    pub(super) fn end_some(&mut self, look: Option<Turn>) {
        // Past the first task the next look starts with the last again.
        self.some = look.filter(|&turn| self.tasks.first() != Some(turn));
    }

    /// Has the next look start with the last task.
    pub(super) fn look_anew(&mut self) {
        self.left = Left::All;
    }

    /// Goes on from the last task to the first, for as many tasks as `looks`
    /// says, which goes down with each. Stops at one that `fits`, whose turn it
    /// returns, and adds the CPUs of the others to `seen`.
    ///
    /// Tasks come and go between two looks, but none that waits gets another
    /// turn. So once a look has come to the first one, `seen` has the CPUs of all
    /// that were there when it began and still are.
    pub(super) fn look(
        &mut self,
        looks: &mut usize,
        seen: &mut u64,
        fits: impl Fn(&T) -> bool,
    ) -> Option<Turn> {
        loop {
            let next = match self.left {
                Left::All => self.tasks.before(None),
                Left::Before(turn) => self.tasks.before(Some(turn)),
                Left::Nothing => None,
            };
            let Some((turn, task)) = next else {
                self.left = Left::Nothing;
                return None;
            };
            if *looks == 0 {
                return None;
            }
            *looks -= 1;
            self.left = Left::Before(turn);
            if fits(task) {
                return Some(turn);
            }
            *seen |= task.cpus();
        }
    }

    /// Whether the looks have come to the first task.
    pub(super) fn is_looked_through(&self) -> bool {
        matches!(self.left, Left::Nothing)
    }
}
