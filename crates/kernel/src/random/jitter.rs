//! A seed for a machine that offers none: how late a sleep ends.

use core::time::Duration;

use super::{credit, mix, seeded, NEEDED};
use crate::{
    arch::{CurrentArch, Platform},
    sched,
};

/// Long enough for its length to vary as much as that of a longer one. Where
/// a clock tick is 42 ns, the commonest difference between one nap and the
/// next comes up once in nine times at 25 µs and at 50 µs, and twice as often
/// at 10 µs.
const NAP: Duration = Duration::from_micros(25);
/// How many naps that differ count for one bit.
const PER_BIT: u32 = 2;

/// Naps until the pool is seeded. When each ends depends on the caches, the
/// other CPUs, and the host of a virtual machine, down to a clock tick. A
/// nap as long as the one before, or as much longer than it as that one was,
/// tells nothing and counts for nothing.
pub(super) fn gather() {
    let mut last = CurrentArch::timing();
    let mut last_length = 0;
    let mut last_change = 0;
    let mut differed = 0;
    // A clock too coarse to show any of it must not keep a thread forever.
    for _ in 0..64 * NEEDED {
        if seeded() {
            return;
        }
        sched::sleep(NAP);
        let now = CurrentArch::timing();
        let length = now.wrapping_sub(last);
        let change = length.wrapping_sub(last_length);
        mix(&now.to_le_bytes());
        if change != 0 && change != last_change {
            differed += 1;
            if differed % PER_BIT == 0 {
                credit(1);
            }
        }
        (last, last_length, last_change) = (now, length, change);
    }
}
