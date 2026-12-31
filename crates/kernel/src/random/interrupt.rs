//! The times of interrupts, which nobody outside the machine knows to the
//! last tick.

use core::cell::Cell;

use super::{credit, mix, seeded};
use crate::arch::{CurrentArch, Platform};

/// How many interrupts count for one bit: far fewer bits than their times
/// hold.
const PER_BIT: u32 = 64;

/// The times of the interrupts a CPU served since it last gave them to the
/// pool. Only that CPU touches it, with interrupts masked.
pub(crate) struct Timing {
    state: Cell<[u64; 2]>,
    count: Cell<u32>,
    /// The clock when the pool last got the state.
    given: Cell<u64>,
}

impl Timing {
    pub(crate) const fn new() -> Timing {
        Timing {
            state: Cell::new([0; 2]),
            count: Cell::new(0),
            given: Cell::new(0),
        }
    }

    /// Stirs in the time `now` of an interrupt. Every step of it can be undone,
    /// so different times leave different states. The state is no hash: it goes
    /// through the pool's before it counts, which takes more of the stack than
    /// an interrupted task may have left.
    #[inline]
    pub(crate) fn stir(&self, now: u64) {
        const ODD: u64 = 0x9e37_79b9_7f4a_7c15;
        let [a, b] = self.state.get();
        let a = (a ^ now).wrapping_mul(ODD);
        let b = b.rotate_left(23).wrapping_add(a);
        self.state.set([a, b]);
        let count = self.count.get() + 1;
        self.count.set(count);
        if count >= PER_BIT {
            self.give(now);
        }
    }

    #[cfg(feature = "ktest")]
    pub(crate) fn state(&self) -> [u64; 2] {
        self.state.get()
    }

    /// Hands the state to the pool, once a second when the pool needs it no
    /// more.
    #[cold]
    fn give(&self, now: u64) {
        let seeded = seeded();
        if seeded && now.wrapping_sub(self.given.get()) < CurrentArch::clock_hz() {
            return;
        }
        self.given.set(now);
        self.count.set(0);
        let [a, b] = self.state.get();
        mix(&a.to_le_bytes());
        mix(&b.to_le_bytes());
        if !seeded {
            credit(1);
        }
    }
}
