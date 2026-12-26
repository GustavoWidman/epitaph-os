//! Tasks that wait for their turn on a CPU, each in one line at a time. The line
//! goes through the tasks themselves, so that making one ready takes no memory.

use alloc::sync::Arc;
use core::cmp::Ordering;

use crate::tree::{Place, Tree};

/// Whether position `a` is behind `b`. Positions may wrap.
pub fn behind(a: u64, b: u64) -> bool {
    (a.wrapping_sub(b) as i64) < 0
}

/// Where a task is in the line it waits in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Turn(u64);

impl Ord for Turn {
    fn cmp(&self, other: &Turn) -> Ordering {
        (self.0.wrapping_sub(other.0) as i64).cmp(&0)
    }
}

impl PartialOrd for Turn {
    fn partial_cmp(&self, other: &Turn) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// A task that can wait for its turn.
///
/// # Safety
///
/// Two never have the same task wait at the same time, in whatever line.
pub unsafe trait Waits: Sized {
    /// The task's own place.
    fn place(&self) -> &Place<Self, Turn>;
}

/// The tasks that wait in one line, the one whose position is furthest behind
/// first, and those at one position in the order they came.
pub struct Waiting<T: Waits>(Tree<T, Turn>);

impl<T: Waits> Waiting<T> {
    pub const fn new() -> Waiting<T> {
        Waiting(Tree::anonymous())
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// The position of the first task.
    pub fn first(&self) -> Option<u64> {
        self.0.first().map(|turn| turn.0)
    }

    /// Makes `task` wait at `position`, behind those that are there.
    pub fn push(&mut self, task: Arc<T>, position: u64) {
        // SAFETY: the implementation of `Waits` says so.
        unsafe { self.0.add(task, T::place, Turn(position), false) }
    }

    /// Makes `task` wait at `position`, before those that are there.
    pub fn push_first(&mut self, task: Arc<T>, position: u64) {
        // SAFETY: as above.
        unsafe { self.0.add(task, T::place, Turn(position), true) }
    }

    pub fn pop(&mut self) -> Option<Arc<T>> {
        self.0.pop_if(|_| true).map(|(_, task)| task)
    }

    /// The tasks in order.
    pub fn iter(&self) -> impl Iterator<Item = &T> {
        self.0.iter().map(|task| &**task)
    }

    /// Takes the last task that `fits`.
    pub fn take(&mut self, fits: impl Fn(&T) -> bool) -> Option<Arc<T>> {
        let found = self.0.iter_back().find(|task| fits(task))?.clone();
        self.remove(&found)
    }

    /// Takes the first task that `fits`.
    pub fn take_first(&mut self, fits: impl Fn(&T) -> bool) -> Option<Arc<T>> {
        let found = self.0.iter().find(|task| fits(task))?.clone();
        self.remove(&found)
    }

    /// Takes `task`, if it waits here.
    pub fn remove(&mut self, task: &T) -> Option<Arc<T>> {
        self.0.remove(task.place())
    }
}

impl<T: Waits> Default for Waiting<T> {
    fn default() -> Self {
        Self::new()
    }
}
