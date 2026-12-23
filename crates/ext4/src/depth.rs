//! How much file data to have on its way to the disk at once: enough to keep
//! a fast disk busy, and little enough that whoever asks a slow one for
//! something else does not wait long.

use core::sync::atomic::{AtomicU64, Ordering};

const MIB: u64 = 1 << 20;
/// The least on the way at once. On a disk of less than 200 MiB/s this
/// decides, not [`SPAN`]: one of 100 MiB/s takes 10 ms for it.
const LEAST: u64 = MIB;
/// The most on the way at once. More is little faster on any disk.
const MOST: u64 = 16 * MIB;
/// What every depth is a multiple of, so that it is whole pages.
const STEP: u64 = 64 << 10;
/// For how long what is on the way keeps the disk busy, in nanoseconds, while
/// that is between [`LEAST`] and [`MOST`]. Whoever asks the disk for something
/// beside a writer waits for about as long. More makes a stream no faster.
const SPAN: u64 = 5_000_000;

/// How many bytes to have on their way at once, by how long the disk took for
/// the last of them.
pub struct Depth(AtomicU64);

impl Depth {
    /// For a disk that nothing is known of.
    pub const fn new() -> Depth {
        Depth(AtomicU64::new(LEAST))
    }

    pub fn bytes(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }

    /// Learns that the disk took `nanos` for `bytes`. The depth grows to twice
    /// as much at most, as many disks are fast for a moment and then slow, and
    /// only when all of it was on the way. It shrinks at once. Less than
    /// [`LEAST`] says nothing: a disk takes some time for any request.
    pub fn learn(&self, bytes: u64, nanos: u64) {
        let depth = self.bytes();
        if bytes < LEAST {
            return;
        }
        let in_span = u128::from(bytes) * u128::from(SPAN) / u128::from(nanos.max(1));
        let most = match bytes < depth {
            true => depth,
            false => (2 * depth).min(MOST),
        };
        let next = in_span.clamp(LEAST.into(), most.into()) as u64;
        self.0.store(next - next % STEP, Ordering::Relaxed);
    }
}

impl Default for Depth {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The depth from `depth` on after `pieces` pieces on a disk of `rate`
    /// MiB/s.
    fn on(rate: u64, depth: u64, pieces: usize) -> u64 {
        let depth = Depth(depth.into());
        for _ in 0..pieces {
            let bytes = depth.bytes();
            depth.learn(bytes, bytes * 1_000_000_000 / (rate * MIB));
        }
        depth.bytes()
    }

    #[test]
    fn a_fast_disk_gets_the_most_within_a_few_pieces() {
        assert_eq!(on(3200, LEAST, 4), MOST);
        assert_eq!(on(7000, LEAST, 4), MOST);
        assert_eq!(on(7000, MOST, 1), MOST);
    }

    #[test]
    fn a_slower_disk_is_busy_for_the_span() {
        assert_eq!(on(1000, LEAST, 4), 5 * MIB);
        assert_eq!(on(1000, MOST, 1), 5 * MIB);
        assert_eq!(on(200, MOST, 1), LEAST);
    }

    #[test]
    fn a_slow_disk_gets_the_least() {
        assert_eq!(on(100, MOST, 1), LEAST);
        assert_eq!(on(100, LEAST, 4), LEAST);
    }

    #[test]
    fn a_disk_that_is_fast_for_a_moment_gets_twice_as_much() {
        let depth = Depth::new();
        depth.learn(LEAST, 0);
        assert_eq!(depth.bytes(), 2 * LEAST);
    }

    #[test]
    fn a_depth_is_whole_pages() {
        for rate in (100..4000).step_by(3) {
            assert_eq!(on(rate, LEAST, 5) % 4096, 0);
        }
    }

    #[test]
    fn a_part_of_the_depth_can_only_shrink_it() {
        let depth = Depth((8 * MIB).into());
        depth.learn(4 * MIB, 1_000_000);
        assert_eq!(depth.bytes(), 8 * MIB);
        depth.learn(4 * MIB, 10_000_000);
        assert_eq!(depth.bytes(), 2 * MIB);
    }

    #[test]
    fn a_small_piece_says_nothing() {
        let depth = Depth(MOST.into());
        depth.learn(4096, 1_000_000);
        assert_eq!(depth.bytes(), MOST);
    }
}
