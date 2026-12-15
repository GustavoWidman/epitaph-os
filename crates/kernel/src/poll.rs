//! Readiness. Every file whose readiness changes owns a `Head`: the
//! watchers of that file, each with the events it asked about. A change
//! calls `notify` with the events it may have made ready, which reaches
//! only the watchers of that file that asked about one of them.
//!
//! A watcher is a task that blocks in `poll`, `select` or a call on the
//! file itself, or an `epoll` interest. A task watches with itself, so a
//! wait allocates nothing once its head has room for it.

use alloc::{sync::Arc, vec::Vec};

use abi::Errno;
use vfs::{same_watcher, PollEvents, PollHead, Watcher};

use crate::{
    process::signal::{self, Restart},
    sched::{self, Task},
    sync::IrqSpinLock,
    time::{
        self,
        wall::{self, Deadline},
        Instant,
    },
};

/// What every watcher hears whether or not it asked.
pub const ALWAYS: PollEvents = PollEvents(PollEvents::ERR.0 | PollEvents::HUP.0);

struct Entry {
    watcher: Arc<dyn Watcher>,
    events: PollEvents,
}

/// The watchers of one file.
pub struct Head {
    watchers: IrqSpinLock<Vec<Entry>>,
}

impl Head {
    pub const fn new() -> Head {
        Head {
            watchers: IrqSpinLock::new(Vec::new()),
        }
    }

    /// `events` may have become ready: wakes the watchers that asked about
    /// any of them. Call it after the change, outside the file's own lock.
    pub fn notify(&self, events: PollEvents) {
        let watchers = self.watchers.lock();
        for entry in watchers.iter() {
            if entry.events.intersects(events) {
                entry.watcher.clone().wake(events);
            }
        }
    }

    /// Blocks the calling user thread until `ready` returns a value, and
    /// checks it again whenever one of `events` is announced. `Ok(None)`
    /// once `deadline` passes; a signal interrupts the wait with `EINTR`,
    /// restarting as `restart` says. A call that must not wait fails with
    /// `EAGAIN`.
    pub fn wait<T>(
        &self,
        events: PollEvents,
        deadline: Option<Instant>,
        restart: Restart,
        ready: impl FnMut() -> Option<T>,
    ) -> Result<Option<T>, Errno> {
        self.wait_as(events, deadline.into(), Some(restart), ready)
    }

    /// [`Self::wait`] for any deadline.
    pub fn wait_until<T>(
        &self,
        events: PollEvents,
        deadline: Deadline,
        restart: Restart,
        ready: impl FnMut() -> Option<T>,
    ) -> Result<Option<T>, Errno> {
        self.wait_as(events, deadline, Some(restart), ready)
    }

    /// `wait` for a kernel thread, which no signal interrupts.
    pub fn wait_kernel<T>(
        &self,
        events: PollEvents,
        deadline: Option<Instant>,
        ready: impl FnMut() -> Option<T>,
    ) -> Option<T> {
        self.wait_as(events, deadline.into(), None, ready)
            .expect("only a signal fails a wait")
    }

    fn wait_as<T>(
        &self,
        events: PollEvents,
        deadline: Deadline,
        restart: Option<Restart>,
        mut ready: impl FnMut() -> Option<T>,
    ) -> Result<Option<T>, Errno> {
        if let Some(value) = ready() {
            return Ok(Some(value));
        }
        if !sched::may_wait() {
            return Err(Errno::EAGAIN);
        }
        let watcher: Arc<dyn Watcher> = sched::current();
        self.watch(watcher.clone(), events);
        let result = block_until(deadline, restart, ready);
        self.unwatch(&watcher);
        result
    }
}

impl Default for Head {
    fn default() -> Self {
        Self::new()
    }
}

impl PollHead for Head {
    fn watch(&self, watcher: Arc<dyn Watcher>, events: PollEvents) {
        let events = events | ALWAYS;
        self.watchers.lock().push(Entry { watcher, events });
    }

    fn unwatch(&self, watcher: &Arc<dyn Watcher>) {
        self.watchers
            .lock()
            .retain(|entry| !same_watcher(&entry.watcher, watcher));
    }
}

impl Watcher for Task {
    fn wake(self: Arc<Self>, _events: PollEvents) {
        self.set_woken();
        sched::wake(&self);
    }
}

/// Blocks the calling task, which already watches every head that can
/// make `ready` change, until `ready` returns a value. `Ok(None)` once
/// `deadline` passes. With `restart`, a signal interrupts the wait with
/// `EINTR`; without, only for a kernel thread, nothing does.
pub fn block<T>(
    deadline: Option<Instant>,
    restart: Option<Restart>,
    ready: impl FnMut() -> Option<T>,
) -> Result<Option<T>, Errno> {
    block_until(deadline.into(), restart, ready)
}

/// [`block`] for any deadline.
pub fn block_until<T>(
    deadline: Deadline,
    restart: Option<Restart>,
    mut ready: impl FnMut() -> Option<T>,
) -> Result<Option<T>, Errno> {
    let task = sched::current();
    let interrupted = || restart.is_some() && signal::pending();
    loop {
        // Cleared before the check, so a wake during the check is kept.
        task.take_woken();
        if let Some(value) = ready() {
            return Ok(Some(value));
        }
        if deadline.instant().is_some_and(|at| time::now() >= at) {
            return Ok(None);
        }
        if let Some(restart) = restart.filter(|_| interrupted()) {
            return Err(signal::interrupted(restart));
        }
        wall::sleep_until_woken(deadline, || task.is_woken() || interrupted());
    }
}
