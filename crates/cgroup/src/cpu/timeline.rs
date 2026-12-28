//! Positions on the timelines that share a CPU, and the tasks that wait on
//! one.
//!
//! A task's position moves on as it runs, the slower the more it weighs, so
//! whoever is furthest behind had the least of what it is due. Positions are
//! in nanoseconds of a task that weighs [`TASK_SHARES`] and may wrap.

use alloc::sync::Arc;
use core::sync::atomic::{AtomicI64, AtomicU64, AtomicU8, Ordering};

use paged::Pieces;

use super::{
    queue::{Task, LOOKS_AT},
    TASK_SHARES,
};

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

struct Entry<T> {
    position: u64,
    /// Sets those at one position in the order they came.
    order: u64,
    task: Arc<T>,
}

impl<T> Entry<T> {
    fn goes_before(&self, other: &Entry<T>) -> bool {
        match self.position == other.position {
            true => self.order < other.order,
            false => behind(self.position, other.position),
        }
    }
}

/// The tasks that wait on a timeline: a binary heap, in which no entry goes
/// before the one at half its place.
pub(super) struct Waiting<T> {
    entries: Pieces<Entry<T>>,
    /// How many have come so far.
    came: u64,
    /// How many places, from the first on, a [look](Waiting::look) has yet to
    /// go over.
    left: usize,
    /// The CPUs of those that went from there to a place behind.
    crossed: u64,
}

impl<T: Task> Waiting<T> {
    pub(super) const fn new() -> Waiting<T> {
        Waiting {
            entries: Pieces::new(),
            came: 0,
            left: 0,
            crossed: 0,
        }
    }

    pub(super) fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// The position of the one furthest behind.
    pub(super) fn first(&self) -> Option<u64> {
        self.entries.get(0).map(|entry| entry.position)
    }

    pub(super) fn push(&mut self, task: Arc<T>) {
        self.entries.push(Entry {
            position: task.standing().position(),
            order: self.came,
            task,
        });
        self.came += 1;
        self.rise(self.entries.len() - 1);
    }

    pub(super) fn pop(&mut self) -> Option<Arc<T>> {
        (!self.is_empty()).then(|| self.take(0))
    }

    /// The tasks with their places, in no order but that the last ones are
    /// not next.
    pub(super) fn iter(&self) -> impl DoubleEndedIterator<Item = (usize, &T)> {
        let places = 0..self.entries.len();
        places.map(|place| (place, &*self.entries[place].task))
    }

    /// The part of [`Waiting::iter`] that is the turn of this `look`, of up to
    /// [`LOOKS_AT`] tasks.
    pub(super) fn some(&self, look: usize) -> impl Iterator<Item = (usize, &T)> {
        let parts = self.entries.len().div_ceil(LOOKS_AT).max(1);
        let first = look % parts * LOOKS_AT;
        let places = first..self.entries.len().min(first + LOOKS_AT);
        places.map(|place| (place, &*self.entries[place].task))
    }

    /// Has the next look start with the last place.
    pub(super) fn look_anew(&mut self) {
        self.left = self.entries.len();
        self.crossed = 0;
    }

    /// Goes on from the last place to the first, for as many tasks as `looks`
    /// says, which goes down with each. Stops at one that `fits`, whose place
    /// it returns, and adds the CPUs of the others to `seen`.
    ///
    /// Tasks come and go between two looks. Once a look has come to the first
    /// place, `seen` has the CPUs of all that were there when it began and
    /// still are, whatever place they have by then. One that is taken only
    /// moves others towards the first place, but for the last one, and that was
    /// looked at before any other. One that comes may move another away from
    /// it, which `crossed` is for.
    pub(super) fn look(
        &mut self,
        looks: &mut usize,
        seen: &mut u64,
        fits: impl Fn(&T) -> bool,
    ) -> Option<usize> {
        self.left = self.left.min(self.entries.len());
        while self.left > 0 {
            if *looks == 0 {
                return None;
            }
            *looks -= 1;
            self.left -= 1;
            let task = &self.entries[self.left].task;
            if fits(task) {
                return Some(self.left);
            }
            *seen |= task.cpus();
        }
        *seen |= self.crossed;
        None
    }

    /// Whether the looks have come to the first place.
    pub(super) fn is_looked_through(&self) -> bool {
        self.left == 0
    }

    /// Takes the task at `place`.
    pub(super) fn take(&mut self, place: usize) -> Arc<T> {
        let entry = self.entries.swap_remove(place);
        if place < self.entries.len() {
            self.sink(place);
            self.rise(place);
        }
        entry.task
    }

    fn rise(&mut self, mut place: usize) {
        while place > 0 {
            let above = (place - 1) / 2;
            if !self.entries[place].goes_before(&self.entries[above]) {
                return;
            }
            if above < self.left && self.left <= place {
                self.crossed |= self.entries[above].task.cpus();
            }
            self.entries.swap(place, above);
            place = above;
        }
    }

    fn sink(&mut self, mut place: usize) {
        loop {
            let below = 2 * place + 1;
            let Some(left) = self.entries.get(below) else {
                return;
            };
            let right = self.entries.get(below + 1);
            let first = match right.is_some_and(|right| right.goes_before(left)) {
                true => below + 1,
                false => below,
            };
            if !self.entries[first].goes_before(&self.entries[place]) {
                return;
            }
            self.entries.swap(place, first);
            place = first;
        }
    }
}
