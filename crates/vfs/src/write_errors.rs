//! Which failed writes of a file's data have been told, and to whom.
//!
//! Data written to the page cache reaches the disk long after the write
//! returned, so the program hears of a failure from its next `fsync`. As on
//! Linux, everyone who had the file open hears of it, once each, and one
//! who opens the file later only if nobody had heard yet.

use core::sync::atomic::{AtomicU32, Ordering};

use abi::Errno;

use crate::Result;

/// The failed writes of one file. The low bits are the error of the last, the
/// one above says whether anyone was told of it, and the others count:
/// failures nobody was told of are one.
#[derive(Default)]
pub struct WriteErrors(AtomicU32);

/// The last failure that one open file, or another reader of the errors,
/// was told of. The default one was told of none.
#[derive(Default)]
pub struct Told(AtomicU32);

const ERROR: u32 = TOLD - 1;
const TOLD: u32 = 1 << 12;
const ONE: u32 = TOLD << 1;

impl WriteErrors {
    /// Data of the file was lost, for the reason `err`.
    pub fn record(&self, err: Errno) {
        let next = |last: u32| {
            let count = last & !(ERROR | TOLD);
            let count = match last & TOLD {
                0 => count,
                _ => count.wrapping_add(ONE),
            };
            Some(count | err as u32)
        };
        let _ = self.0.try_update(Ordering::AcqRel, Ordering::Acquire, next);
    }

    /// Whether data was lost and nobody has heard of it.
    pub fn is_untold(&self) -> bool {
        let last = self.0.load(Ordering::Acquire);
        last != 0 && last & TOLD == 0
    }

    /// Data of the file was lost under an earlier kernel, for the reason
    /// `err`, of which somebody has heard.
    pub fn lost_before(&self, err: Errno) {
        let next = |last: u32| (last == 0).then_some(TOLD | err as u32);
        let _ = self.0.try_update(Ordering::AcqRel, Ordering::Acquire, next);
    }

    /// The error of data that was lost and that `told` has not heard of.
    pub fn unheard(&self, told: &Told) -> Option<Errno> {
        let last = self.0.load(Ordering::Acquire);
        if last == 0 || last == told.0.load(Ordering::Acquire) {
            return None;
        }
        Some(error_of(last))
    }

    /// What someone who opens the file now has no need to hear.
    pub fn told(&self) -> Told {
        let last = self.0.load(Ordering::Acquire);
        Told(AtomicU32::new(match last & TOLD {
            0 => 0,
            _ => last,
        }))
    }

    /// The error of data that was lost and that `told` has not heard of. Now
    /// it has.
    pub fn tell(&self, told: &Told) -> Result<()> {
        loop {
            let heard = told.0.load(Ordering::Acquire);
            let last = self.0.load(Ordering::Acquire);
            if last == 0 || last == heard {
                return Ok(());
            }
            let seen = last | TOLD;
            // Another failure may be there by now, which stays untold.
            let _ = self
                .0
                .compare_exchange(last, seen, Ordering::AcqRel, Ordering::Acquire);
            if heard == seen {
                return Ok(());
            }
            let swapped = told
                .0
                .compare_exchange(heard, seen, Ordering::AcqRel, Ordering::Acquire);
            if swapped.is_ok() {
                return Err(error_of(last));
            }
        }
    }
}

impl Told {
    /// It has heard of what anybody has.
    pub fn hear(&self, errors: &WriteErrors) {
        let Told(told) = errors.told();
        self.0.store(told.into_inner(), Ordering::Release);
    }
}

fn error_of(last: u32) -> Errno {
    Errno::from_raw((last & ERROR) as u16).unwrap_or(Errno::EIO)
}
