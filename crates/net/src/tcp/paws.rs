//! The timestamps of the peer, which tell a segment from an old one with the
//! same sequence numbers: PAWS, RFC 7323 section 5.

use core::time::Duration;

use crate::time::Instant;

/// How many ticks older than the newest timestamp that of a segment may be.
/// Segments that leave in one order and come in another differ by one when
/// the clock went on between them. Linux's `TCP_PAWS_WINDOW`.
const WINDOW: i32 = 1;
/// After so long without a new timestamp the peer's clock may have gone round,
/// and says nothing. Linux's `TCP_PAWS_WRAP`.
const WRAP: Duration = Duration::from_secs(2147);

/// The newest timestamp of the peer, which segments to it repeat.
#[derive(Clone, Copy, Default)]
pub struct PeerClock {
    recent: u32,
    taken_at: Instant,
}

impl PeerClock {
    pub fn recent(&self) -> u32 {
        self.recent
    }

    pub fn set(&mut self, value: u32, now: Instant) {
        self.recent = value;
        self.taken_at = now;
    }

    /// Takes `value` unless it is older than what there is.
    pub fn advance(&mut self, value: u32, now: Instant) {
        if self.age(value, now) <= 0 {
            self.set(value, now);
        }
    }

    /// How many ticks older than the newest timestamp `value` is. It is newer
    /// if that is negative.
    pub fn age(&self, value: u32, now: Instant) -> i32 {
        if now.since(self.taken_at) >= WRAP {
            return 0;
        }
        self.recent.wrapping_sub(value) as i32
    }

    /// Whether a segment with `value` may be from before the sequence numbers
    /// went round.
    pub fn is_replay(&self, value: u32, now: Instant) -> bool {
        self.age(value, now) > WINDOW
    }
}
