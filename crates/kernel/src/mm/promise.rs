//! `vm.overcommit_memory`: how much memory programs may ask for. What they
//! map takes none before its first use, so together they may have more than
//! there is.

use core::sync::atomic::{AtomicBool, Ordering};

use super::PAGE_SIZE;

/// Whether even what the machine could never give is granted.
pub static ALWAYS: AtomicBool = AtomicBool::new(false);

/// What fits in every machine, which is nearly everything that is asked for.
const SMALL: u64 = (16 << 20) / PAGE_SIZE as u64;

/// Whether a program may ask for `pages` pages at once: not for more than the
/// machine has in memory and on swap.
pub fn may_ask_for(pages: u64) -> bool {
    pages <= SMALL
        || ALWAYS.load(Ordering::Relaxed)
        || pages <= super::stats().total_bytes / PAGE_SIZE as u64 + super::swap::stats().total
}
