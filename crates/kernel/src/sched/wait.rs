use alloc::sync::Arc;
use core::{
    pin::{pin, Pin},
    sync::atomic::{fence, AtomicUsize, Ordering},
    time::Duration,
};

use line::{Line, Place};

use super::{cancel_block, current, fall_asleep, get_up, prepare_to_block, schedule, wake, Task};
use crate::{
    sync::IrqSpinLock,
    time::{self, Instant},
};

/// Tasks waiting for a condition that another task or an interrupt
/// handler makes true. Each has its place on its stack, so a wait never
/// allocates.
pub struct WaitQueue {
    waiters: IrqSpinLock<Line<Arc<Task>>>,
    /// How many tasks `waiters` holds, so a waker that finds none skips
    /// the lock, which masks interrupts.
    queued: AtomicUsize,
}

impl WaitQueue {
    pub const fn new() -> Self {
        Self {
            waiters: IrqSpinLock::new(Line::new()),
            queued: AtomicUsize::new(0),
        }
    }

    /// Blocks until `condition` returns a value, and returns it.
    ///
    /// The condition is checked again after the task is queued, so a waker
    /// that makes it true and then calls `wake_one` or `wake_all` is never
    /// missed. A waker must change the state before it wakes.
    pub fn wait_until<T>(&self, mut condition: impl FnMut() -> Option<T>) -> T {
        if let Some(value) = condition() {
            return value;
        }
        let place = pin!(Place::new());
        let place = place.as_ref();
        loop {
            let task = current();
            self.enqueue(&task, place);
            if let Some(value) = condition() {
                self.remove(place);
                cancel_block(&task);
                return value;
            }
            schedule();
            self.remove(place);
            if let Some(value) = condition() {
                return value;
            }
        }
    }

    /// Like `wait_until`, but gives up at `deadline` and returns `None`
    /// if the condition has not held by then. Without a deadline it waits
    /// as long as `wait_until`.
    pub fn wait_until_deadline<T>(
        &self,
        deadline: Option<Instant>,
        condition: impl FnMut() -> Option<T>,
    ) -> Option<T> {
        self.wait_within(deadline, Duration::ZERO, condition)
    }

    /// `wait_until_deadline` for a wait that may end up to `slack` later, as
    /// [`super::sleep_within`] does.
    pub fn wait_within<T>(
        &self,
        deadline: Option<Instant>,
        slack: Duration,
        mut condition: impl FnMut() -> Option<T>,
    ) -> Option<T> {
        let Some(deadline) = deadline else {
            return Some(self.wait_until(condition));
        };
        if let Some(value) = condition() {
            return Some(value);
        }
        let task = current();
        let place = pin!(Place::new());
        let place = place.as_ref();
        loop {
            if time::now() >= deadline {
                return None;
            }
            self.enqueue(&task, place);
            fall_asleep(&task, deadline, slack);
            if let Some(value) = condition() {
                self.remove(place);
                get_up(&task);
                cancel_block(&task);
                return Some(value);
            }
            schedule();
            self.remove(place);
            get_up(&task);
            if let Some(value) = condition() {
                return Some(value);
            }
        }
    }

    /// Wakes the longest waiter; reports whether there was one.
    pub fn wake_one(&self) -> bool {
        if !self.any_queued() {
            return false;
        }
        let waiter = {
            let mut waiters = self.waiters.lock();
            let waiter = waiters.take_first();
            self.queued.store(waiters.len(), Ordering::Relaxed);
            waiter
        };
        waiter.inspect(wake).is_some()
    }

    /// Wakes every waiter and returns how many there were.
    pub fn wake_all(&self) -> usize {
        if !self.any_queued() {
            return 0;
        }
        let count = self.waiters.lock().len();
        for _ in 0..count {
            let waiter = {
                let mut waiters = self.waiters.lock();
                let waiter = waiters.take_first();
                self.queued.store(waiters.len(), Ordering::Relaxed);
                waiter
            };
            match waiter {
                Some(waiter) => wake(&waiter),
                None => return count,
            }
        }
        count
    }

    /// Queues `task`, in `place`, to block. The fence orders the count before the
    /// waiter checks its condition again, against the one in
    /// [`WaitQueue::any_queued`]: either the waker sees the task queued,
    /// or the task sees the waker's change.
    fn enqueue(&self, task: &Arc<Task>, place: Pin<&Place<Arc<Task>>>) {
        {
            let mut waiters = self.waiters.lock();
            prepare_to_block(task);
            waiters.push(place, task.clone());
            self.queued.store(waiters.len(), Ordering::Relaxed);
        }
        fence(Ordering::SeqCst);
    }

    /// Whether any task may be queued, read after the waker's change.
    pub fn any_queued(&self) -> bool {
        fence(Ordering::SeqCst);
        self.queued.load(Ordering::Relaxed) != 0
    }

    /// Takes the calling task out of the queue, unless a waker did.
    fn remove(&self, place: Pin<&Place<Arc<Task>>>) {
        if place.is_free() {
            return;
        }
        let mut waiters = self.waiters.lock();
        waiters.remove(place);
        self.queued.store(waiters.len(), Ordering::Relaxed);
    }
}

impl Default for WaitQueue {
    fn default() -> Self {
        Self::new()
    }
}
