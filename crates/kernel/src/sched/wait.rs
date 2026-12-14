use alloc::{collections::VecDeque, sync::Arc};
use core::mem;

use super::{cancel_block, current, prepare_to_block, schedule, wake, Task};
use crate::sync::IrqSpinLock;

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

    /// Wakes the longest waiter; reports whether there was one.
    pub fn wake_one(&self) -> bool {
        let waiter = self.waiters.lock().pop_front();
        waiter.inspect(wake).is_some()
    }

    /// Wakes every waiter and returns how many there were.
    pub fn wake_all(&self) -> usize {
        let waiters = mem::take(&mut *self.waiters.lock());
        waiters.iter().for_each(wake);
        waiters.len()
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
