//! zstd for single pages: what a disk in memory keeps of one.
//!
//! A page becomes one compressed block of [RFC 8878], without the header of a
//! frame around it, as that would be the same for every page. No block refers to
//! what came before it, so there are no dictionaries, and no table is used again.
//! [`Packer`] makes a page such a block, and [`Opener`] reads any that a page can
//! be, whoever made it.
//!
//! Neither asks for memory once it is there.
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

pub use open::Opener;
pub use pack::Packer;

/// The bytes of a page.
pub const PAGE: usize = 4096;

/// What it was to read is not what a page came to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Broken;

/// There is no memory for the tables.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NoMemory;

/// `N` times `value`, which are never on the stack.
fn boxed<T: Copy, const N: usize>(value: T) -> Result<Box<[T; N]>, NoMemory> {
    let mut all = Vec::new();
    all.try_reserve_exact(N).map_err(|_| NoMemory)?;
    all.resize(N, value);
    all.into_boxed_slice().try_into().map_err(|_| NoMemory)
}
