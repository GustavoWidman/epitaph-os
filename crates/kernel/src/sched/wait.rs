use alloc::{collections::VecDeque, sync::Arc};
use core::{
    sync::atomic::{fence, AtomicUsize, Ordering},
    time::Duration,
};

use super::{cancel_block, current, prepare_to_block, schedule, wake, Sleeper, Task};
use crate::{
    sync::IrqSpinLock,
    time::{self, Instant},
};

/// Tasks waiting for a condition that another task or an interrupt
/// handler makes true.
pub struct WaitQueue {
    waiters: IrqSpinLock<VecDeque<Arc<Task>>>,
    /// How many tasks `waiters` holds, so a waker that finds none skips
    /// the lock, which masks interrupts.
    queued: AtomicUsize,
}

impl WaitQueue {
    pub const fn new() -> Self {
        Self {
            waiters: IrqSpinLock::new(VecDeque::new()),
            queued: AtomicUsize::new(0),
        }
    }

    /// Blocks until `condition` returns a value, and returns it.
    ///
    /// The condition is checked again after the task is queued, so a waker
    /// that makes it true and then calls `wake_one` or `wake_all` is never
    /// missed. A waker must change the state before it wakes.
    pub fn wait_until<T>(&self, mut condition: impl FnMut() -> Option<T>) -> T {
        loop {
            if let Some(value) = condition() {
                return value;
            }
            let task = current();
            self.enqueue(&task);
            if let Some(value) = condition() {
                self.remove(&task);
                cancel_block(&task);
                return value;
            }
            schedule();
            self.remove(&task);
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
        let task = current();
        loop {
            if let Some(value) = condition() {
                return Some(value);
            }
            if time::now() >= deadline {
                return None;
            }
            self.enqueue(&task);
            let sleeper = Sleeper::add(&task, deadline, slack);
            if let Some(value) = condition() {
                self.remove(&task);
                sleeper.remove();
                cancel_block(&task);
                return Some(value);
            }
            schedule();
            self.remove(&task);
            sleeper.remove();
        }
    }

    /// Wakes the longest waiter; reports whether there was one.
    pub fn wake_one(&self) -> bool {
        if !self.any_queued() {
            return false;
        }
        let waiter = {
            let mut waiters = self.waiters.lock();
            let waiter = waiters.pop_front();
            self.queued.store(waiters.len(), Ordering::Relaxed);
            waiter
        };
        waiter.inspect(wake).is_some()
    }

    /// Wakes every waiter and returns how many there were. The queue keeps
    /// its room, so the next wait does not allocate.
    pub fn wake_all(&self) -> usize {
        if !self.any_queued() {
            return 0;
        }
        let count = self.waiters.lock().len();
        for _ in 0..count {
            let waiter = {
                let mut waiters = self.waiters.lock();
                let waiter = waiters.pop_front();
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

    /// Queues `task` to block. The fence orders the count before the
    /// waiter checks its condition again, against the one in
    /// [`WaitQueue::any_queued`]: either the waker sees the task queued,
    /// or the task sees the waker's change.
    fn enqueue(&self, task: &Arc<Task>) {
        {
            let mut waiters = self.waiters.lock();
            prepare_to_block(task);
            waiters.push_back(task.clone());
            self.queued.store(waiters.len(), Ordering::Relaxed);
        }
        fence(Ordering::SeqCst);
    }

    /// Whether any task may be queued, read after the waker's change.
    pub fn any_queued(&self) -> bool {
        fence(Ordering::SeqCst);
        self.queued.load(Ordering::Relaxed) != 0
    }

    fn remove(&self, task: &Arc<Task>) {
        let mut waiters = self.waiters.lock();
        waiters.retain(|waiter| !Arc::ptr_eq(waiter, task));
        self.queued.store(waiters.len(), Ordering::Relaxed);
    }
}

impl Default for WaitQueue {
    fn default() -> Self {
        Self::new()
    }
}
