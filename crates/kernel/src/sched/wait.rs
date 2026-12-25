use alloc::sync::Arc;
use core::{
    ptr,
    sync::atomic::{fence, AtomicUsize, Ordering},
    time::Duration,
};

use ::sched::waiters::{Left, Waiter, Waiters};

use super::{cancel_block, current, fall_asleep, get_up, prepare_to_block, schedule, wake, Task};
use crate::{
    sync::IrqSpinLock,
    time::{self, Instant},
};

/// Tasks waiting for a condition that another task or an interrupt
/// handler makes true.
///
/// The queue goes through the tasks, as whoever begins to wait may be needed
/// by those who free memory. A task is in one line at a time, this or that of
/// a [`vfs::SleepyMutex`]: if the condition itself has it wait for something
/// else, it leaves the queue for that, and then checks the condition again.
pub struct WaitQueue {
    /// Each waits for the address of this.
    waiters: IrqSpinLock<Waiters<Task>>,
    /// How many tasks `waiters` holds, so a waker that finds none skips
    /// the lock, which masks interrupts. Changes under that lock.
    queued: AtomicUsize,
}

impl WaitQueue {
    pub const fn new() -> Self {
        Self {
            waiters: IrqSpinLock::new(Waiters::new()),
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
            fall_asleep(&task, deadline, slack);
            if let Some(value) = condition() {
                self.remove(&task);
                get_up(&task);
                cancel_block(&task);
                return Some(value);
            }
            schedule();
            self.remove(&task);
            get_up(&task);
        }
    }

    /// Wakes the longest waiter; reports whether there was one.
    pub fn wake_one(&self) -> bool {
        if !self.any_queued() {
            return false;
        }
        self.take_first()
            .inspect(|left| wake(&left.waiter))
            .is_some()
    }

    /// Wakes every waiter and returns how many there were. Those that wait
    /// again meanwhile are not among them.
    pub fn wake_all(&self) -> usize {
        if !self.any_queued() {
            return 0;
        }
        let count = self.queued.load(Ordering::Relaxed);
        for _ in 0..count {
            match self.take_first() {
                Some(left) => wake(&left.waiter),
                None => return count,
            }
        }
        count
    }

    fn take_first(&self) -> Option<Left<Task>> {
        let mut waiters = self.waiters.lock();
        let left = waiters.pop()?;
        self.count(|queued| queued - 1);
        Some(left)
    }

    /// The caller has the lock.
    fn count(&self, change: impl FnOnce(usize) -> usize) {
        let queued = self.queued.load(Ordering::Relaxed);
        self.queued.store(change(queued), Ordering::Relaxed);
    }

    /// Queues `task` to block. The fence orders the count before the
    /// waiter checks its condition again, against the one in
    /// [`WaitQueue::any_queued`]: either the waker sees the task queued,
    /// or the task sees the waker's change.
    fn enqueue(&self, task: &Arc<Task>) {
        leave(task);
        {
            let mut waiters = self.waiters.lock();
            prepare_to_block(task);
            waiters.push(task.clone(), ptr::from_ref(self).expose_provenance());
            self.count(|queued| queued + 1);
        }
        fence(Ordering::SeqCst);
    }

    /// Whether any task may be queued, read after the waker's change.
    pub fn any_queued(&self) -> bool {
        fence(Ordering::SeqCst);
        self.queued.load(Ordering::Relaxed) != 0
    }

    /// Takes out `task`, the caller, unless a waker did or it left for
    /// another wait, which is over.
    fn remove(&self, task: &Task) {
        if !task.link().is_in_line() {
            return;
        }
        let left = {
            let mut waiters = self.waiters.lock();
            let left = waiters.remove(task);
            if left.is_some() {
                self.count(|queued| queued - 1);
            }
            left
        };
        drop(left);
    }
}

/// Takes `task`, the caller, out of the queue it is in, if any, so that it can
/// wait for something else.
pub(super) fn leave(task: &Task) {
    if let Some(queue) = task.link().key() {
        // SAFETY: whoever waits for a lock of the VFS checks nothing that
        // could wait. So the task is in a `WaitQueue`, and checks the condition
        // it waits for there: the call that borrows the queue goes on.
        let queue = unsafe { &*ptr::with_exposed_provenance::<WaitQueue>(queue) };
        queue.remove(task);
    }
}

impl Default for WaitQueue {
    fn default() -> Self {
        Self::new()
    }
}
