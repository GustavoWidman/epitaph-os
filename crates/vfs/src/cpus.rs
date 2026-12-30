//! What is kept once for each CPU.
//!
//! Every open file holds the mount it is on and every walk starts at a
//! directory that the threads of a process share. If all CPUs counted that
//! in one place, each would have to get it from the one that did so last.
//! What turns out to be used that much has a place for each CPU instead.

use core::ops::Deref;
use core::sync::atomic::{AtomicI64, AtomicU32, Ordering};

use spin::Once;

struct Cpus {
    count: fn() -> usize,
    here: fn() -> usize,
}

static CPUS: Once<Cpus> = Once::new();

/// Says how to learn how many CPUs there are, which may become more, and the
/// number of the one the caller is on. The caller may be on another one by
/// the time it looks at the answer. Without this there is one CPU.
pub fn init_cpus(count: fn() -> usize, here: fn() -> usize) {
    CPUS.call_once(|| Cpus { count, here });
}

pub(crate) fn count() -> usize {
    CPUS.get().map_or(1, |cpus| (cpus.count)())
}

/// The number of the CPU the caller is on.
#[inline]
pub(crate) fn here() -> Option<usize> {
    CPUS.get().map(|cpus| (cpus.here)())
}

/// Something in a cache line that nothing else is in.
#[repr(align(128))]
pub(crate) struct Apart<T>(pub T);

impl<T> Deref for Apart<T> {
    type Target = T;

    fn deref(&self) -> &T {
        &self.0
    }
}

/// How many there are of something that comes and goes on any CPU. Each
/// counts in its own place, so only the sum says anything.
pub(crate) struct Count([Apart<AtomicI64>; Count::PLACES]);

impl Count {
    const PLACES: usize = 64;

    pub const fn new() -> Count {
        Count([const { Apart(AtomicI64::new(0)) }; Count::PLACES])
    }

    /// Counts `more`, or fewer if negative.
    #[inline]
    pub fn add(&self, more: i64) {
        let place = &self.0[here().unwrap_or(0) % Count::PLACES];
        place.fetch_add(more, Ordering::Relaxed);
    }

    /// About how many there are, as others go on counting.
    pub fn get(&self) -> usize {
        let places = self.0.iter().map(|place| place.load(Ordering::Relaxed));
        places.sum::<i64>().max(0) as usize
    }
}

/// About how often something was used, until that is a lot.
#[derive(Default)]
pub(crate) struct Heat(AtomicU32);

impl Heat {
    const HOT: u32 = 4096;

    /// Counts a use, and reports whether there were a lot since the last
    /// time it said so. Uses at the same time may count as one.
    #[inline]
    pub fn rises(&self) -> bool {
        let uses = self.0.load(Ordering::Relaxed) + 1;
        self.0.store(uses % Heat::HOT, Ordering::Relaxed);
        uses == Heat::HOT
    }
}
