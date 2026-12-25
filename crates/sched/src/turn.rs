//! Tasks that wait for their turn on a CPU, each in one line at a time. The line
//! goes through the tasks themselves, so that making one ready takes no memory.

use alloc::sync::Arc;
use core::cmp::Ordering;

use crate::heap::{Heap, Place};

/// Whether position `a` is behind `b`. Positions may wrap.
pub fn behind(a: u64, b: u64) -> bool {
    (a.wrapping_sub(b) as i64) < 0
}

/// Where a task is in the line it waits in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Turn {
    position: u64,
    /// Sets those at one position in the order they came.
    order: u64,
}

impl Ord for Turn {
    fn cmp(&self, other: &Turn) -> Ordering {
        let compare = |one: u64, other: u64| (one.wrapping_sub(other) as i64).cmp(&0);
        compare(self.position, other.position).then(compare(self.order, other.order))
    }
}

impl PartialOrd for Turn {
    fn partial_cmp(&self, other: &Turn) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// A task that can wait for its turn.
pub trait Waits: Sized {
    /// The task's own place.
    fn place(&self) -> &Place<Self, Turn>;
}

/// The tasks that wait in one line, the one whose position is furthest behind
/// first.
pub struct Waiting<T: Waits> {
    heap: Heap<T, Turn>,
    /// How many have come so far.
    came: u64,
    /// How many of them went before the others at their position.
    preceded: u64,
}

impl<T: Waits> Waiting<T> {
    pub const fn new() -> Waiting<T> {
        Waiting {
            heap: Heap::anonymous(),
            came: 0,
            preceded: 0,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.heap.is_empty()
    }

    pub fn len(&self) -> usize {
        self.heap.len()
    }

    /// The position of the first task.
    pub fn first(&self) -> Option<u64> {
        self.heap.first().map(|turn| turn.position)
    }

    /// Makes `task` wait at `position`, behind those that are there.
    pub fn push(&mut self, task: Arc<T>, position: u64) {
        self.came += 1;
        self.add(task, position, self.came);
    }

    /// Makes `task` wait at `position`, before those that are there.
    pub fn push_first(&mut self, task: Arc<T>, position: u64) {
        self.preceded += 1;
        self.add(task, position, self.preceded.wrapping_neg());
    }

    fn add(&mut self, task: Arc<T>, position: u64, order: u64) {
        self.heap.add(task, T::place, Turn { position, order });
    }

    pub fn pop(&mut self) -> Option<Arc<T>> {
        self.heap.pop_if(|_| true).map(|(_, task)| task)
    }

    /// The tasks, in some order that has the first last.
    pub fn iter(&self) -> impl Iterator<Item = &T> {
        self.heap.iter().map(|task| &**task)
    }

    /// Takes a task that `fits`, and not the first if there is another.
    pub fn take(&mut self, fits: impl Fn(&T) -> bool) -> Option<Arc<T>> {
        let found = self.heap.iter().find(|task| fits(task))?.clone();
        self.heap.remove(found.place())
    }

    /// Takes the first task of those that `fit`, which need not be the last that
    /// was asked about.
    pub fn take_first(&mut self, fits: impl Fn(&T) -> bool) -> Option<Arc<T>> {
        let is_first = self.heap.first_owner().is_some_and(|first| fits(first));
        if is_first {
            return self.pop();
        }
        let mut first: Option<(Turn, &Arc<T>)> = None;
        for (turn, task) in self.heap.keyed_iter() {
            if first.is_none_or(|(first, _)| turn < first) && fits(task) {
                first = Some((turn, task));
            }
        }
        let found = first?.1.clone();
        self.heap.remove(found.place())
    }
}

impl<T: Waits> Default for Waiting<T> {
    fn default() -> Self {
        Self::new()
    }
}
