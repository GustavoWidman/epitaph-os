//! zstd for single pages: what a disk in memory keeps of one.
//!
//! A page becomes one compressed block of [RFC 8878], without the header of a
//! frame around it, as that would be the same for every page. No block refers to
//! what came before it, so there are no dictionaries, and no table is used again.
//! [`Zstd`] makes a page such a block, and reads any that a page can be, whoever
//! made it. It asks for no memory once it is there.
//!
//! [RFC 8878]: https://www.rfc-editor.org/rfc/rfc8878

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

mod bits;
mod codes;
mod fse;
mod huffman;
mod literals;
mod matches;
mod open;
mod pack;
#[cfg(test)]
mod tests;

use alloc::{boxed::Box, vec::Vec};

use literals::Room;
use open::Opener;
use pack::Packer;

/// The bytes of a page.
pub const PAGE: usize = 4096;

/// What it was to read is not what a page came to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Broken;

/// There is no memory for the tables.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NoMemory;

/// The bytes of room that packing needs behind a block, which it leaves alone or
/// writes anything to.
pub const MARGIN: usize = 8;

/// What it takes to pack a page and to open a block, for one at a time.
pub struct Zstd {
    /// The bytes of a page that no match has.
    literals: Box<Room>,
    packer: Packer,
    opener: Opener,
}

impl Zstd {
    pub fn new() -> Result<Self, NoMemory> {
        Ok(Self {
            literals: boxed(0)?,
            packer: Packer::new()?,
            opener: Opener::new()?,
        })
    }

    /// Makes `page` a block at the start of `out`, and returns how long that is.
    /// There is always room for one that is [`MARGIN`] shorter than `out`. For a
    /// longer one there may be none.
    pub fn pack(&mut self, page: &[u8; PAGE], out: &mut [u8]) -> Option<usize> {
        self.packer.pack(page, &mut self.literals, out).ok()
    }

    /// Has `page` be what `block` is of. It may have any of that if the block is
    /// broken. There is no sum of its bytes, so what is damaged may also be the
    /// block of another page.
    pub fn open(&mut self, block: &[u8], page: &mut [u8; PAGE]) -> Result<(), Broken> {
        self.opener.open(block, &mut self.literals, page)
    }
}

/// `N` times `value`, which are never on the stack.
fn boxed<T: Copy, const N: usize>(value: T) -> Result<Box<[T; N]>, NoMemory> {
    let mut all = Vec::new();
    all.try_reserve_exact(N).map_err(|_| NoMemory)?;
    all.resize(N, value);
    all.into_boxed_slice().try_into().map_err(|_| NoMemory)
}
