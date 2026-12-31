//! How long a request waits for what a program is to say. That may take long,
//! or for ever, and a worker that waits does nothing for others. So only some of
//! them may.

use alloc::sync::Arc;
use core::sync::atomic::{AtomicUsize, Ordering};

use nfsd::{Outcome, Status};

use crate::time::Instant;

/// Places for those who wait.
#[derive(Default)]
pub struct Seats {
    taken: AtomicUsize,
    all: AtomicUsize,
}

/// One of them, until this is dropped.
pub struct Seat(Arc<Seats>);

impl Seats {
    /// Half of the workers may wait. A single one may not.
    pub fn resize(&self, workers: usize) {
        self.all.store(workers / 2, Ordering::Relaxed);
    }

    fn take(self: &Arc<Self>) -> Option<Seat> {
        let all = self.all.load(Ordering::Relaxed);
        let more = |taken: usize| (taken < all).then_some(taken + 1);
        let taken = &self.taken;
        let had = taken.try_update(Ordering::Relaxed, Ordering::Relaxed, more);
        had.is_ok().then(|| Seat(self.clone()))
    }
}

impl Drop for Seat {
    fn drop(&mut self) {
        self.0.taken.fetch_sub(1, Ordering::Relaxed);
    }
}

/// That of one request.
#[derive(Clone)]
pub struct Patience {
    /// When it has to go on.
    pub until: Instant,
    seats: Arc<Seats>,
}

impl Patience {
    pub fn new(until: Instant, seats: &Arc<Seats>) -> Patience {
        Patience {
            until,
            seats: seats.clone(),
        }
    }

    /// A place to wait at. Without one the client has to ask again.
    pub fn sit(&self) -> Outcome<Seat> {
        self.seats.take().ok_or(Status::DELAY)
    }
}
