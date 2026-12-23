//! `vm.overcommit_memory`: how much memory programs may ask for. What they
//! map takes none before its first use, so together they may have more than
//! there is.

use core::sync::atomic::{AtomicBool, AtomicI64, Ordering};

use super::PAGE_SIZE;
use crate::percpu;

/// Whether even what the machine could never give is granted.
pub static ALWAYS: AtomicBool = AtomicBool::new(false);

/// The pages that programs asked for on one CPU, less those they gave up
/// there, so only the sum of all CPUs says anything.
#[derive(Default)]
pub struct Asked(AtomicI64);

impl Asked {
    pub const fn new() -> Asked {
        Asked(AtomicI64::new(0))
    }
}

/// Counts `pages` more that programs asked for, fewer if negative.
#[inline]
pub(super) fn ask(pages: i64) {
    let count = &percpu::this().asked.0;
    // Nothing comes in between: no interrupt handler maps anything, and a
    // thread leaves its CPU only where it waits.
    count.store(count.load(Ordering::Relaxed) + pages, Ordering::Relaxed);
}

/// How many pages programs asked for. While they go on, one that asks on one
/// CPU and gives up on another may count for the second alone, so the sum can
/// be a little off, and below zero.
pub fn asked() -> i64 {
    let counts = percpu::all().map(|cpu| cpu.asked.0.load(Ordering::Relaxed));
    counts.sum()
}

/// What fits in every machine, which is nearly everything that is asked for.
const SMALL: u64 = (16 << 20) / PAGE_SIZE as u64;

/// Whether a program may ask for `pages` pages at once: not for more than the
/// machine has in memory and on swap.
pub fn may_ask_for(pages: u64) -> bool {
    pages <= SMALL
        || ALWAYS.load(Ordering::Relaxed)
        || pages <= super::stats().total_bytes / PAGE_SIZE as u64 + super::swap::stats().total
}
