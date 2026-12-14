use alloc::{collections::VecDeque, sync::Arc};

use super::{cancel_block, current, percpu, prepare_to_block, schedule, wake, Task};
use crate::{
    arch::{CurrentArch, Platform},
    sync::IrqSpinLock,
    time::{self, Instant},
};

/// Tasks waiting for a condition that another task or an interrupt
/// handler makes true.
pub struct WaitQueue {
    waiters: IrqSpinLock<VecDeque<Arc<Task>>>,
}

impl WaitQueue {
    pub const fn new() -> Self {
        Self {
            waiters: IrqSpinLock::new(VecDeque::new()),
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
            {
                let mut waiters = self.waiters.lock();
                prepare_to_block(&task);
                waiters.push_back(task.clone());
            }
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
        mut condition: impl FnMut() -> Option<T>,
    ) -> Option<T> {
        let Some(deadline) = deadline else {
            return Some(self.wait_until(condition));
        };
        let task = current();
        let key = (deadline, task.id());
        let result = loop {
            if let Some(value) = condition() {
                break Some(value);
            }
            if time::now() >= deadline {
                break None;
            }
            {
                let mut waiters = self.waiters.lock();
                prepare_to_block(&task);
                waiters.push_back(task.clone());
            }
            {
                let mut sched = percpu::this().sched.lock();
                sched.sleepers.insert(key, task.clone());
                CurrentArch::arm_timer(sched.next_deadline());
            }
            if let Some(value) = condition() {
                self.remove(&task);
                percpu::this().sched.lock().sleepers.remove(&key);
                cancel_block(&task);
                break Some(value);
            }
            schedule();
            self.remove(&task);
            percpu::this().sched.lock().sleepers.remove(&key);
        };
        result
    }

    /// Wakes the longest waiter; reports whether there was one.
    pub fn wake_one(&self) -> bool {
        let waiter = self.waiters.lock().pop_front();
        waiter.inspect(wake).is_some()
    }

    /// Wakes every waiter and returns how many there were. The queue keeps
    /// its room, so the next wait does not allocate.
    pub fn wake_all(&self) -> usize {
        let count = self.waiters.lock().len();
        for _ in 0..count {
            match self.waiters.lock().pop_front() {
                Some(waiter) => wake(&waiter),
                None => return count,
            }
        }
        count
    }

    fn remove(&self, task: &Arc<Task>) {
        self.waiters
            .lock()
            .retain(|waiter| !Arc::ptr_eq(waiter, task));
    }
}

impl Default for WaitQueue {
    fn default() -> Self {
        Self::new()
    }
}
