//! Writeback for want of memory: a thread that brings dirty pages to the disk
//! while the flusher commits.
//!
//! A flush covers all that the disk has taken, so a commit beside a writer of
//! much data takes long. The flusher cannot write data back meanwhile, and
//! writers would have to do that themselves. The thread waits for no flush
//! and for no commit, unless the journal has no room for what it changes. It
//! is there only while dirty pages press, so a filesystem where little is
//! written has none.
//!
//! Nobody depends on it for memory: reclaim takes clean pages and never waits
//! for it, and where it cannot start, writers write back themselves.

use alloc::{sync::Arc, vec::Vec};
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use core::time::Duration;

use super::{is_killed, Flushes, Node, Shared, What};
use crate::{
    sched::{self, WaitQueue},
    time,
};

/// How long the thread stays without work: longer than a steady writer takes
/// to make new dirty pages.
const IDLE: Duration = Duration::from_secs(5);

pub(super) struct Pressure {
    /// Somebody found too many dirty pages since the thread last looked.
    wanted: AtomicBool,
    /// The thread is there, and looks at `wanted` before it goes.
    runs: AtomicBool,
    /// How often the thread has gone over the dirty files.
    rounds: AtomicU64,
    /// The thread, while it has nothing to do.
    idle: WaitQueue,
    /// Writers that are held back, and an unmount that waits for the end of
    /// the thread.
    waiting: WaitQueue,
}

impl Pressure {
    pub(super) fn new() -> Self {
        Self {
            wanted: AtomicBool::new(false),
            runs: AtomicBool::new(false),
            rounds: AtomicU64::new(0),
            idle: WaitQueue::new(),
            waiting: WaitQueue::new(),
        }
    }

    /// Has the writers that are held back look again, after a piece of
    /// writeback.
    pub(super) fn eased(&self) {
        self.waiting.wake_all();
    }

    /// Says that the thread ends, and returns whether it does: not if somebody
    /// wants it since who saw it still there, unless a new one has begun.
    fn leaves(&self) -> bool {
        self.runs.store(false, Ordering::SeqCst);
        !self.wanted.load(Ordering::SeqCst) || self.runs.swap(true, Ordering::SeqCst)
    }

    /// Has the thread end, and waits for that.
    pub(super) fn stop(&self) {
        self.idle.wake_all();
        self.waiting
            .wait_until(|| (!self.runs.load(Ordering::SeqCst)).then_some(()));
    }
}

impl Shared {
    /// Has the thread write dirty pages back, and starts it if it is not
    /// there. Returns whether it is.
    pub(super) fn press(self: &Arc<Self>) -> bool {
        let pressure = &self.pressure;
        pressure.wanted.store(true, Ordering::SeqCst);
        if pressure.runs.swap(true, Ordering::SeqCst) {
            pressure.idle.wake_all();
            return true;
        }
        let shared = self.clone();
        let started = sched::spawn("ext4-write", move || shared.write_under_pressure());
        if started.is_err() {
            pressure.runs.store(false, Ordering::SeqCst);
            pressure.waiting.wake_all();
        }
        started.is_ok()
    }

    /// Holds a writer of `node` back until there are fewer dirty pages, or
    /// none in the file, as others made them then. A round of the thread ends
    /// the wait too: what is dirty after it may be so for want of room on the
    /// disk. That round may have begun before the writer came, as the next
    /// write is held back again if there are still too many. Where there is no
    /// thread, the writer writes its file back.
    pub(super) fn hold_back(self: &Arc<Self>, node: &Node) {
        let rounds = self.pressure.rounds.load(Ordering::Acquire);
        if !self.press() || !sched::may_wait() {
            // An error is the file's next `fsync`'s to tell.
            let _ = node.write_back_what(What::Data);
            return;
        }
        let pressure = &self.pressure;
        sched::io_wait(|| {
            pressure.waiting.wait_until(|| {
                let is_over = !self.throttles()
                    || node.unsaved.lock().dirty.is_empty()
                    || pressure.rounds.load(Ordering::Acquire) != rounds
                    || !pressure.runs.load(Ordering::SeqCst)
                    || is_killed();
                is_over.then_some(())
            })
        });
    }

    /// The thread: a round over the dirty files each time it is wanted.
    fn write_under_pressure(&self) {
        let pressure = &self.pressure;
        loop {
            let wanted = pressure
                .idle
                .wait_until_deadline(Some(time::now() + IDLE), || {
                    if self.stop.load(Ordering::Acquire) {
                        // Or it would stay for the round that it does not make.
                        pressure.wanted.store(false, Ordering::SeqCst);
                        return Some(false);
                    }
                    pressure
                        .wanted
                        .swap(false, Ordering::SeqCst)
                        .then_some(true)
                });
            if wanted == Some(true) && !self.read_only.load(Ordering::Relaxed) {
                let files: Vec<u32> = self.dirty.lock().keys().copied().collect();
                // An error is the file's next `fsync`'s to tell.
                let _ = self.write_back_files(&files, Flushes::Never);
                pressure.rounds.fetch_add(1, Ordering::Release);
                pressure.waiting.wake_all();
            } else if pressure.leaves() {
                pressure.waiting.wake_all();
                return;
            }
        }
    }
}
