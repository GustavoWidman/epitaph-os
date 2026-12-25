//! When the pool is asked for a new key.

use alloc::sync::Arc;
use core::time::Duration;

use super::{jitter, reseed, seeded, virtio_rng};
use crate::{
    log, sched,
    sched::timer::{self, Expiry, Slot, TimerKey},
    time::{self, Instant},
};

/// How long a key serves.
const INTERVAL: Duration = Duration::from_secs(60);
/// The same at boot, when the pool still learns much at a time.
const FIRST_INTERVAL: Duration = Duration::from_secs(1);

#[derive(Default)]
struct Reseed(Slot);

impl Expiry for Reseed {
    fn expire(self: Arc<Self>, _key: TimerKey) {
        if seeded() {
            reseed();
            // For the next key.
            virtio_rng::refresh();
        }
        timer::arm_in(next(), &self, |reseed| &reseed.0);
    }
}

/// Half as long after the last key as the machine has been up, between the
/// two intervals.
fn next() -> Instant {
    let now = time::now();
    let up = Duration::from_nanos(now.as_nanos());
    now + (up / 2).clamp(FIRST_INTERVAL, INTERVAL)
}

/// Starts the timer for new keys, and looks for a seed if there is none.
/// Runs on a CPU that takes tasks.
pub fn start() {
    timer::arm_in(next(), &Arc::new(Reseed::default()), |reseed| &reseed.0);
    if !seeded() {
        if let Err(err) = sched::spawn("random", jitter::gather) {
            log!(
                Warning,
                "Epitaph random: cannot start the thread that gathers a seed: {err:?}"
            );
        }
    }
}
