//! Connections that no program has any more but that still have data or a FIN
//! for the peer to acknowledge. Each takes memory that no program answers for,
//! so the machine has at most `net.ipv4.tcp_max_orphans` of them, in all
//! network namespaces together. Past that a connection is reset when its
//! program closes it, or when the peer is silent, as on Linux.

use core::sync::atomic::{AtomicI32, AtomicIsize, AtomicU64, AtomicUsize, Ordering::Relaxed};

use net::time::Instant;
use spin::Once;

use super::table::half_the_places;
use crate::{
    percpu::{self, MAX_CPUS},
    sync::get_or_make,
};

/// How old the sum may be that the limit goes by, in milliseconds.
const SPACING: u64 = 100;

/// Those that came to be on a CPU, less those that ended there.
#[repr(align(64))]
struct Tally(AtomicIsize);

static TALLIES: [Tally; MAX_CPUS] = [const { Tally(AtomicIsize::new(0)) }; MAX_CPUS];

/// What every close looks at, away from what is written more often.
#[repr(align(64))]
struct Bounds {
    /// The last sum, and when it takes a new one.
    sum: AtomicUsize,
    stale_at: AtomicU64,
    most: Once<AtomicI32>,
}

static BOUNDS: Bounds = Bounds {
    sum: AtomicUsize::new(0),
    stale_at: AtomicU64::new(0),
    most: Once::new(),
};

/// `net.ipv4.tcp_max_orphans`
pub fn limit() -> &'static AtomicI32 {
    get_or_make(&BOUNDS.most, || AtomicI32::new(half_the_places()))
}

/// Counts one connection for as long as it is there.
pub struct Orphan(());

impl Orphan {
    pub fn begin() -> Orphan {
        TALLIES[percpu::this().id].0.fetch_add(1, Relaxed);
        Orphan(())
    }
}

impl Drop for Orphan {
    fn drop(&mut self) {
        TALLIES[percpu::this().id].0.fetch_sub(1, Relaxed);
    }
}

pub fn count() -> usize {
    let sum: isize = TALLIES.iter().map(|tally| tally.0.load(Relaxed)).sum();
    // One can end on a CPU whose tally was read before it began on another.
    sum.max(0) as usize
}

/// Whether there are too many at `now` for one more that counts `weight`
/// times.
pub fn are_too_many(weight: usize, now: Instant) -> bool {
    let (now, stale_at) = (now.millis(), BOUNDS.stale_at.load(Relaxed));
    if now >= stale_at {
        let next = now + SPACING;
        let is_first = BOUNDS
            .stale_at
            .compare_exchange(stale_at, next, Relaxed, Relaxed)
            .is_ok();
        if is_first {
            BOUNDS.sum.store(count(), Relaxed);
        }
    }
    (BOUNDS.sum.load(Relaxed) * weight) as i64 > limit().load(Relaxed).into()
}
