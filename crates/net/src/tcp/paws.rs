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
/// How long an old segment can be on its way. A reset with an older timestamp
/// than one from before that is none, as whoever sends it may have lost its
/// clock. Linux's `TCP_PAWS_MSL`.
const LIFETIME: Duration = Duration::from_secs(60);

/// The newest timestamp of the peer, which segments to it repeat.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct PeerClock {
    pub recent: u32,
    pub taken_at: Instant,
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
    /// if that is negative. Some systems have a timestamp of zero in the SYN and
    /// that of their clock from then on, so zero says nothing.
    pub fn age(&self, value: u32, now: Instant) -> i32 {
        if self.recent == 0 || now.since(self.taken_at) >= WRAP {
            return 0;
        }
        self.recent.wrapping_sub(value) as i32
    }

    /// [`Self::age`] of the timestamp of a reset, which counts for less.
    pub fn age_of_reset(&self, value: u32, now: Instant) -> i32 {
        match now.since(self.taken_at) >= LIFETIME {
            true => self.age(value, now).min(0),
            false => self.age(value, now),
        }
    }

    /// Whether a segment with `value` may be from before the sequence numbers
    /// went round.
    pub fn is_replay(&self, value: u32, now: Instant) -> bool {
        self.age(value, now) > WINDOW
    }
}
