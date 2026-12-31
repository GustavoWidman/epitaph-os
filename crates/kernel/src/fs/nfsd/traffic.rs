//! How many bytes are on their way between the server and its clients:
//! requests of which only a part has arrived, those that are carried out, and
//! answers that a client has yet to take. And how many more they may be, for a
//! client that has to wait for the server after each piece of a request is slow.

use alloc::sync::Arc;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use nfsd::limits::Limits;
use vfs::{PollEvents, Watcher};

use crate::{sched::WaitQueue, time::Instant};

/// Wakes the thread that looks after all connections.
#[derive(Default)]
pub struct Bell {
    waits: WaitQueue,
    has_rung: AtomicBool,
}

impl Bell {
    pub fn ring(&self) {
        self.has_rung.store(true, Ordering::Release);
        self.waits.wake_all();
    }

    /// Waits until it rings, or up to `end`.
    pub fn wait(&self, end: Instant) {
        let has_rung = || self.has_rung.swap(false, Ordering::AcqRel).then_some(());
        self.waits.wait_until_deadline(Some(end), has_rung);
    }
}

impl Watcher for Bell {
    fn wake(self: Arc<Self>, _events: PollEvents) {
        self.ring();
    }
}

pub struct Traffic {
    bytes: AtomicUsize,
    most: usize,
    /// Some connections wait for it to be less.
    is_awaited: AtomicBool,
    bell: Arc<Bell>,
    /// What is left of [`Limits::windows`].
    windows: AtomicUsize,
    /// The longest request.
    request: usize,
}

impl Traffic {
    pub fn new(limits: &Limits, bell: Arc<Bell>) -> Traffic {
        Traffic {
            bytes: AtomicUsize::new(0),
            most: limits.traffic,
            is_awaited: AtomicBool::new(false),
            bell,
            windows: AtomicUsize::new(limits.windows),
            request: limits.message(),
        }
    }

    /// Room for a whole request in the window of one more connection, but never
    /// more than a quarter of what is left, so that later ones get some too.
    pub fn widen(self: &Arc<Self>) -> Wide {
        let share = |left: usize| self.request.min(left / 4);
        let take = |left| Some(left - share(left));
        let (set, fetch) = (Ordering::Relaxed, Ordering::Relaxed);
        let (Ok(left) | Err(left)) = self.windows.try_update(set, fetch, take);
        Wide {
            traffic: self.clone(),
            bytes: share(left),
        }
    }

    /// Some connection waits from here on. The bell rings once until somebody
    /// asks whether any [was waiting](Self::was_awaited).
    pub fn wait(&self) {
        if !self.is_awaited.swap(true, Ordering::AcqRel) {
            self.bell.ring();
        }
    }

    /// Whether any connection has begun to wait since the last call of
    /// [`Self::was_awaited`].
    pub fn is_awaited(&self) -> bool {
        self.is_awaited.load(Ordering::Acquire)
    }

    /// [`Self::is_awaited`], from here on for those that wait anew.
    pub fn was_awaited(&self) -> bool {
        self.is_awaited.swap(false, Ordering::AcqRel)
    }

    fn bytes(&self) -> usize {
        self.bytes.load(Ordering::Relaxed)
    }

    /// Whether who has something under way should wait with more.
    pub fn is_heavy(&self) -> bool {
        self.bytes() >= self.most / 2
    }

    /// Whether nothing large may come in addition.
    pub fn is_full(&self) -> bool {
        self.bytes() >= self.most
    }
}

/// What a connection's window has more than others, up to its end.
pub struct Wide {
    traffic: Arc<Traffic>,
    bytes: usize,
}

impl Wide {
    pub fn bytes(&self) -> usize {
        self.bytes
    }
}

impl Drop for Wide {
    fn drop(&mut self) {
        let windows = &self.traffic.windows;
        windows.fetch_add(self.bytes, Ordering::Relaxed);
    }
}

/// A part of the traffic, up to its end.
pub struct Load {
    traffic: Arc<Traffic>,
    bytes: usize,
}

impl Load {
    pub fn new(traffic: &Arc<Traffic>) -> Load {
        Load {
            traffic: traffic.clone(),
            bytes: 0,
        }
    }

    pub fn bytes(&self) -> usize {
        self.bytes
    }

    pub fn set(&mut self, bytes: usize) {
        let all = &self.traffic.bytes;
        match bytes >= self.bytes {
            true => all.fetch_add(bytes - self.bytes, Ordering::Relaxed),
            false => all.fetch_sub(self.bytes - bytes, Ordering::Relaxed),
        };
        self.bytes = bytes;
    }

    /// Takes `bytes` of it out, for a part of their own.
    pub fn split(&mut self, bytes: usize) -> Load {
        let bytes = bytes.min(self.bytes);
        self.bytes -= bytes;
        Load {
            traffic: self.traffic.clone(),
            bytes,
        }
    }
}

impl Drop for Load {
    fn drop(&mut self) {
        self.set(0);
    }
}
