//! The memory of a thread as a debugger reads and writes it. With
//! `check_protection` a mapping forbids the access that it forbids the
//! program. Without, every mapping can be read, and what the program may only
//! read or run is written as a copy of its own, unless others share it.

use crate::{mm::VirtAddr, process::Mm};

/// Reads from `address` of `mm`, and returns how many bytes there were.
pub fn peek(mm: &Mm, address: u64, bytes: &mut [u8], check_protection: bool) -> usize {
    mm.by_page(address, bytes.len(), |space, at, part| {
        space.peek(VirtAddr::new(at), &mut bytes[part], check_protection)
    })
}

/// Writes `bytes` at `address` of `mm`, and returns how many it wrote.
pub fn poke(mm: &Mm, address: u64, bytes: &[u8], check_protection: bool) -> usize {
    mm.by_page(address, bytes.len(), |space, at, part| {
        space.poke(VirtAddr::new(at), &bytes[part], check_protection)
    })
}
