//! Swap areas as the kernel keeps them, without any I/O: the header that
//! `mkswap` writes at the start of an area, the entries that stand for a
//! page in a page table while it is out, where the slots of a swap file are,
//! what each slot of an area holds, and whether an area in memory is worth it.

#![no_std]

extern crate alloc;

mod balance;
mod entry;
mod header;
mod runs;
mod slots;
#[cfg(test)]
mod tests;
mod worth;

pub use balance::Swappiness;
pub use entry::{Entry, AREAS, SLOTS};
pub use header::{Header, MAX_BAD_PAGES, PAGE};
pub use runs::Runs;
pub use slots::{Slot, Slots, MAX_COUNT};
pub use worth::Worth;

/// The bits of `swapon`'s flags: a priority of its own, and discards.
pub const SWAP_FLAG_PREFER: u32 = 0x8000;
pub const SWAP_FLAG_PRIO_MASK: u32 = 0x7fff;
pub const SWAP_FLAG_DISCARD: u32 = 0x10000;
pub const SWAP_FLAG_DISCARD_ONCE: u32 = 0x20000;
pub const SWAP_FLAG_DISCARD_PAGES: u32 = 0x40000;
/// Every flag `swapon` knows.
pub const SWAP_FLAGS_VALID: u32 = SWAP_FLAG_PRIO_MASK
    | SWAP_FLAG_PREFER
    | SWAP_FLAG_DISCARD
    | SWAP_FLAG_DISCARD_ONCE
    | SWAP_FLAG_DISCARD_PAGES;
