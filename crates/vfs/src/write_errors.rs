//! Which failed writes of a file's data have been told, and to whom.
//!
//! Data written to the page cache reaches the disk long after the write
//! returned, so the program hears of a failure from its next `fsync`. As on
//! Linux, everyone who had the file open hears of it, once each, and one
//! who opens the file later only if nobody had heard yet.

use core::sync::atomic::{AtomicU32, Ordering};

/// The failed writes of one file. The low bit says whether anyone was told
/// of the last, the others count: failures nobody was told of are one.
#[derive(Default)]
pub struct WriteErrors(AtomicU32);

/// The last failure that one open file, or another reader of the errors,
/// was told of. The default one was told of none.
#[derive(Default)]
pub struct Told(AtomicU32);

const TOLD: u32 = 1;

impl WriteErrors {
    /// Data of the file was lost.
    pub fn record(&self) {
        let next = |last: u32| match last {
            0 => Some(2),
            last if last & TOLD != 0 => Some(last.wrapping_add(1).max(2)),
            _ => None,
        };
        let _ = self.0.try_update(Ordering::AcqRel, Ordering::Acquire, next);
    }

    /// What someone who opens the file now has no need to hear.
    pub fn told(&self) -> Told {
        let last = self.0.load(Ordering::Acquire);
        Told(AtomicU32::new(match last & TOLD {
            0 => 0,
            _ => last,
        }))
    }

    /// Whether data was lost that `told` has not heard of. Now it has.
    pub fn tell(&self, told: &Told) -> bool {
        loop {
            let heard = told.0.load(Ordering::Acquire);
            let last = self.0.load(Ordering::Acquire);
            if last == 0 || last == heard {
                return false;
            }
            let seen = last | TOLD;
            // Another failure may be there by now, which stays untold.
            let _ = self
                .0
                .compare_exchange(last, seen, Ordering::AcqRel, Ordering::Acquire);
            if heard == seen {
                return false;
            }
            let swapped = told
                .0
                .compare_exchange(heard, seen, Ordering::AcqRel, Ordering::Acquire);
            if swapped.is_ok() {
                return true;
            }
        }
    }
}
