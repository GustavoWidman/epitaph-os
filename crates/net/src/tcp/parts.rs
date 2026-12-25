//! What a connection consists of, for a kernel that takes it over from another.
//!
//! [`Connection::parts`] lists all of it, and [`Connection::from_parts`] is the
//! only way back. That refuses what would make a connection panic, hang or send
//! the wrong bytes. It says nothing about parts that are odd but do no harm,
//! as a peer that breaks the rules can bring those about, and must not be able
//! to keep a machine from its next kernel.
//!
//! [`Connection::parts`]: super::Connection::parts
//! [`Connection::from_parts`]: super::Connection::from_parts

use alloc::{collections::TryReserveError, vec::Vec};
use core::{fmt, time::Duration};

use super::Seq;
pub use super::{
    ack::Acks,
    conn::{parts::Parts, Probe, Stats, Undo},
    flight::{FlightParts, Newest, Repeat},
    paws::PeerClock,
    records::Record,
    recv::ReceiveParts,
    waiting::{Waiting, WaitingParts},
};
use crate::time::Instant;

/// How far apart the clocks of two CPUs may be.
const SKEW: Duration = Duration::from_millis(1);

/// The part that cannot be as it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Wrong(pub &'static str);

impl fmt::Display for Wrong {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "a TCP connection with a wrong {}", self.0)
    }
}

/// Fails for the part `name` unless it `is_right`.
pub(super) fn check(is_right: bool, name: &'static str) -> Result<(), Wrong> {
    match is_right {
        true => Ok(()),
        false => Err(Wrong(name)),
    }
}

/// Whether something that happened `then` was not after `now`.
pub(super) fn is_past(then: Instant, now: Instant) -> bool {
    then <= now + SKEW
}

/// Whether a timer that was set for `at` waits for `most` at `now`, or less.
pub(super) fn is_within(at: Instant, now: Instant, most: Duration) -> bool {
    at <= now + most + SKEW
}

/// Whether `stretches` lie between `start` and `end` in their order, each with
/// something in it and at least `apart` from the one before. That holds for
/// distances from `start`, as sequence numbers go round.
pub(super) fn are_in_order(
    stretches: impl Iterator<Item = (Seq, usize)>,
    (start, end): (Seq, Seq),
    apart: usize,
) -> bool {
    let far = |seq: Seq| seq.0.wrapping_sub(start.0) as usize;
    let mut least = 0;
    for (at, length) in stretches {
        if length == 0 || far(at) < least || far(at) + length > far(end) {
            return false;
        }
        least = far(at) + length + apart;
    }
    true
}

/// `items` in a list, if there is memory for it.
pub(super) fn listed<T>(
    items: impl ExactSizeIterator<Item = T>,
) -> Result<Vec<T>, TryReserveError> {
    let mut list = Vec::new();
    list.try_reserve_exact(items.len())?;
    list.extend(items);
    Ok(list)
}
