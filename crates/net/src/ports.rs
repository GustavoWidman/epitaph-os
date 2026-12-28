//! The order in which the ports of a range are tried for a socket that
//! leaves its port to the system.
//!
//! `connect` and `bind` start at opposite parities, as on Linux. Many
//! connections can share a port, but a port that a connection holds is lost
//! to most binds, so as long as half of the range is enough for the
//! connections, the other half is left for the binds.
//!
//! Linux leaves one port out, by chance, of a range with an odd number of
//! them. Here every port is tried.

pub mod held;
pub mod peers;

use core::{
    ops::RangeInclusive,
    sync::atomic::{AtomicU64, Ordering},
};

use crate::Instant;

/// Some ports of a range, evenly spaced, each once: from the one at index
/// `at` on, `stride` further each time.
struct Pass {
    first: u32,
    step: u32,
    count: u32,
    at: u32,
    stride: u32,
    left: u32,
}

impl Pass {
    /// Every `step`th of the `count` ports from `first` on.
    fn new(first: u32, count: u32, step: u32, at: u32, stride: impl Fn(u32) -> u32) -> Pass {
        let count = count.div_ceil(step);
        Pass {
            first,
            step,
            count,
            at: at.checked_rem(count).unwrap_or(0),
            stride: stride(count),
            left: count,
        }
    }
}

impl Iterator for Pass {
    type Item = u16;

    fn next(&mut self) -> Option<u16> {
        self.left = self.left.checked_sub(1)?;
        let port = self.first + self.at * self.step;
        self.at += self.stride;
        if self.at >= self.count {
            self.at -= self.count;
        }
        Some(port as u16)
    }
}

/// The first port of a range and how many it has.
fn bounds(range: &RangeInclusive<u16>) -> (u32, u32) {
    let low = u32::from(*range.start());
    (low, (u32::from(*range.end()) + 1).saturating_sub(low))
}

/// A stride of up to `width` that visits each of `count` ports once:
/// `ip_local_port_step_width`, where 0 is the next port each time.
fn stride(count: u32, width: u32, random: u32) -> u32 {
    let limit = count.min(width);
    if limit <= 1 {
        return 1;
    }
    let coprime = |stride: &u32| {
        let (mut a, mut b) = (count, *stride);
        while b != 0 {
            (a, b) = (b, a % b);
        }
        a == 1
    };
    (1 + random % limit..=limit).find(coprime).unwrap_or(1)
}

/// In which order `connect` tries the ports of a range.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Order {
    /// Those with the parity of the lowest first.
    Halves,
    /// Those with the other parity first.
    Swapped,
    /// All in turn, for a range of the socket's own.
    Turn,
}

/// Notes of peers to which no port of the first half was left. Until a note
/// is old, the next connections to its peer start in the other half, as
/// finding none in a half takes a look at each of its ports.
#[derive(Default)]
pub struct UsedUp([AtomicU64; Self::NOTES]);

impl UsedUp {
    const NOTES: usize = 16;
    /// The bits of the time of a note, which counts in steps of 2^20 ns.
    const SHIFT: u32 = 20;
    /// How many steps a note holds, about 10 ms.
    const STEPS: u32 = 10;

    fn time(now: Instant) -> u32 {
        (now.nanos() >> Self::SHIFT) as u32
    }

    /// The place for a peer's note, which others can have too.
    fn place(&self, peer: u32) -> &AtomicU64 {
        &self.0[peer as usize % Self::NOTES]
    }

    /// Notes it for the peer whose hash is `peer`.
    pub fn note(&self, peer: u32, now: Instant) {
        let note = u64::from(peer) << 32 | u64::from(Self::time(now));
        self.place(peer).store(note, Ordering::Relaxed);
    }

    /// Whether the first half is used up for `peer`. The time counts only if
    /// the note is about that peer.
    pub fn holds(&self, peer: u32, now: impl FnOnce() -> Instant) -> bool {
        let note = self.place(peer).load(Ordering::Relaxed);
        note != 0
            && (note >> 32) as u32 == peer
            && Self::time(now()).wrapping_sub(note as u32) < Self::STEPS
    }
}

/// The ports to connect from. `start` says where in the range to begin, and
/// one that is 2 higher begins at the next port of a half.
pub fn connect(
    range: RangeInclusive<u16>,
    order: Order,
    start: u32,
    width: u32,
    random: u32,
) -> impl Iterator<Item = u16> {
    let (low, count) = bounds(&range);
    let (step, first) = match order {
        Order::Halves => (2, 0),
        Order::Swapped => (2, 1),
        Order::Turn => (1, 0),
    };
    let stride = move |count| stride(count, width, random);
    (0..step)
        .map(move |half| half ^ first)
        .filter(move |&skip| skip < count)
        .flat_map(move |skip| Pass::new(low + skip, count - skip, step, start / step, stride))
}

/// The ports to bind a stream socket to: those that `connect` takes last
/// come first. With `halves`, which is for `SO_REUSEADDR`, the upper half of
/// the range is only for when the lower is used up.
pub fn bind(range: RangeInclusive<u16>, halves: bool, random: u64) -> impl Iterator<Item = u16> {
    let (low, count) = bounds(&range);
    let half = if halves && count >= 4 {
        count / 4 * 2
    } else {
        0
    };
    let lower = (low, half, random as u32);
    let upper = (low + half, count - half, (random >> 32) as u32);
    [lower, upper]
        .into_iter()
        .flat_map(|(low, count, random)| [(low, count, random, 1), (low, count, random, 0)])
        .filter(|(_, count, _, skip)| count > skip)
        .flat_map(|(low, count, at, skip)| Pass::new(low + skip, count - skip, 2, at, |_| 1))
}

/// The ports for a datagram socket: all in turn, from any on.
pub fn datagram(range: RangeInclusive<u16>, random: u32) -> impl Iterator<Item = u16> {
    let (low, count) = bounds(&range);
    Pass::new(low, count, 1, random, |_| 1)
}

#[cfg(test)]
mod tests {
    use std::vec::Vec;

    use super::*;

    const NUMBERS: [u32; 5] = [0, 1, 7, 0x9e37_79b9, u32::MAX];

    fn sorted(ports: impl Iterator<Item = u16>) -> Vec<u16> {
        let mut ports: Vec<u16> = ports.collect();
        ports.sort_unstable();
        ports
    }

    #[test]
    fn every_port_comes_once() {
        for range in [
            40000..=40000,
            40000..=40001,
            40000..=40002,
            40001..=40003,
            40000..=40004,
            40001..=40063,
            65530..=65535,
            1..=65535,
        ] {
            let all: Vec<u16> = range.clone().collect();
            for number in NUMBERS {
                assert_eq!(sorted(datagram(range.clone(), number)), all);
                for flag in [false, true] {
                    let random = u64::from(number) << 32 | u64::from(!number);
                    assert_eq!(sorted(bind(range.clone(), flag, random)), all);
                }
                for order in [Order::Halves, Order::Swapped, Order::Turn] {
                    for width in [0, 1, 2, 37, u32::MAX] {
                        let ports = connect(range.clone(), order, number, width, !number);
                        assert_eq!(sorted(ports), all, "{range:?} {order:?} {number} {width}");
                    }
                }
            }
        }
    }

    /// In a range of 64, `connect` and `bind` each take a parity of their
    /// own until its 32 ports are used up.
    #[test]
    fn connect_and_bind_start_at_opposite_parities() {
        for low in [40000, 40001] {
            let range = low..=low + 63;
            let like_low = |port: &u16| port % 2 == low % 2;
            for number in NUMBERS {
                for width in [0, 37] {
                    let ports = |order| -> Vec<u16> {
                        connect(range.clone(), order, number, width, number).collect()
                    };
                    assert!(ports(Order::Halves)[..32].iter().all(like_low));
                    assert!(!ports(Order::Swapped)[..32].iter().any(like_low));
                }
                let ports: Vec<u16> = bind(range.clone(), false, number.into()).collect();
                assert!(!ports[..32].iter().any(like_low));
            }
        }
    }

    #[test]
    fn connections_start_two_ports_further_each_time() {
        let first = |start| connect(40000..=40063, Order::Halves, start, 0, 0).next();
        assert_eq!(
            [0, 2, 4, 62, 64].map(first),
            [40000, 40002, 40004, 40062, 40000].map(Some)
        );
        assert_eq!(first(3), Some(40002));
    }

    #[test]
    fn a_range_of_the_socket_is_tried_in_turn() {
        let ports: Vec<u16> = connect(40000..=40004, Order::Turn, 3, 0, 0).collect();
        assert_eq!(ports, [40003, 40004, 40000, 40001, 40002]);
    }

    #[test]
    fn a_note_is_for_one_peer_and_a_short_time() {
        let at = |millis: u64| move || Instant(millis * 1_000_000);
        let used_up = UsedUp::default();
        assert!(!used_up.holds(0, at(0)));
        used_up.note(7, at(500)());
        assert!(used_up.holds(7, at(500)) && used_up.holds(7, at(509)));
        assert!(!used_up.holds(7, at(512)));
        assert!(!used_up.holds(8, || unreachable!()));
        used_up.note(8, at(505)());
        assert!(used_up.holds(7, at(505)) && used_up.holds(8, at(505)));
        // This one has the same place as 7.
        let other = 7 + UsedUp::NOTES as u32;
        used_up.note(other, at(505)());
        assert!(!used_up.holds(7, at(505)) && used_up.holds(other, at(505)));
    }

    /// As Linux splits it: the lower half has an even number of ports.
    #[test]
    fn a_reusable_address_takes_the_lower_half_first() {
        let half = |range: RangeInclusive<u16>, count| {
            let ports: Vec<u16> = bind(range, true, 0x1234_5678_9abc_def0)
                .take(count)
                .collect();
            sorted(ports.into_iter())
        };
        assert_eq!(half(40000..=40010, 4), [40000, 40001, 40002, 40003]);
        assert_eq!(half(40000..=40063, 32), (40000..=40031).collect::<Vec<_>>());
        assert_eq!(
            half(40000..=40063, 16),
            (40001..=40031).step_by(2).collect::<Vec<_>>()
        );
    }

    #[test]
    fn the_stride_is_random_up_to_the_width() {
        let mut seen: Vec<u32> = (0..100).map(|random| stride(100, 10, random)).collect();
        seen.sort_unstable();
        seen.dedup();
        assert_eq!(seen, [1, 3, 7, 9]);
        // Nothing from 8 to 8 is coprime to 32.
        assert_eq!(stride(32, 8, 7), 1);
        assert_eq!([0, 1].map(|width| stride(100, width, 99)), [1, 1]);
    }
}
