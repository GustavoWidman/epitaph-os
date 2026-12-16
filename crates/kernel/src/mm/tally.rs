//! The pages that hold the kernel's own memory, by what they are for, as
//! `/proc/meminfo` says it. The pages of programs and of files are counted
//! with who pays for them, in [`crate::cgroup::memory`].

use core::sync::atomic::{AtomicI64, Ordering};

use crate::percpu;

#[derive(Clone, Copy)]
pub enum Use {
    /// Page tables, of programs and of the kernel.
    Tables,
    /// Kernel stacks, with those kept for the next task.
    Stacks,
    /// Heap objects of up to 3 KiB, and the room between them.
    Slabs,
    /// Larger buffers.
    Buffers,
}

/// As one CPU counts them: what it took less what it gave back, so only the
/// sum of all CPUs says anything.
#[derive(Default)]
pub struct Tally([AtomicI64; 4]);

/// For the first CPU until it has its block.
static EARLY: Tally = Tally::new();

impl Tally {
    pub const fn new() -> Tally {
        Tally([const { AtomicI64::new(0) }; 4])
    }
}

/// Counts `pages` more for `what`, fewer if negative.
#[inline]
pub(super) fn add(what: Use, pages: i64) {
    let tally = match percpu::ready() {
        true => &percpu::this().tally,
        false => &EARLY,
    };
    tally.0[what as usize].fetch_add(pages, Ordering::Relaxed);
}

/// How many pages there are for `what`.
pub fn pages(what: Use) -> u64 {
    let tallies = percpu::all().map(|cpu| &cpu.tally).chain([&EARLY]);
    let counted = tallies.map(|tally| tally.0[what as usize].load(Ordering::Relaxed));
    u64::try_from(counted.sum::<i64>()).unwrap_or(0)
}
