//! The memory of a thread as a debugger reads and writes it.

use crate::{mm::VirtAddr, process::Mm};

/// Reads from `address` of `mm` what its mappings may show, and returns how
/// many bytes that is.
pub fn peek(mm: &Mm, address: u64, bytes: &mut [u8]) -> usize {
    mm.by_page(address, bytes.len(), |space, at, part| {
        space.peek(VirtAddr::new(at), &mut bytes[part])
    })
}

/// Writes `bytes` at `address` of `mm`, also where the program may only read
/// or run its own copy of the memory, and returns how many it wrote.
pub fn poke(mm: &Mm, address: u64, bytes: &[u8]) -> usize {
    mm.by_page(address, bytes.len(), |space, at, part| {
        space.poke(VirtAddr::new(at), &bytes[part])
    })
}
