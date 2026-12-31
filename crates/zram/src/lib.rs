//! Pages in less memory than they have: how a disk in memory keeps what is
//! written to it, without the locks and the memory, which are its caller's.
//!
//! A [`Stream`] makes a page shorter and long again. A [`Shard`] keeps the pages
//! of a part of a disk, each at the length it came to, in frames of a page each.
//!
//! Another kernel may go on with the frames, from the [`List`]s of a shard. **What
//! is in them has the same form for all kernels that do**: a change to that needs
//! a new version of the record's section for such disks.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

mod entry;
mod left;
mod objects;
mod row;
mod shard;
mod stream;
#[cfg(test)]
mod tests;

pub use left::{Left, List, Misplaced, ENTRIES};
pub use objects::{LONGEST, SIZES};
pub use shard::{Got, Shard, Short, Spare, Stored, What};
pub use stream::{Algorithm, Packed, Stream};
pub use zstd::Zstd;

/// The bytes of a page, which is what a disk takes and gives at the least.
pub const PAGE: usize = 4096;

/// A page of memory for a [`Shard`] to keep things in.
pub trait Frame {
    /// Copies what is there from its byte `at` on.
    ///
    /// # Panics
    ///
    /// If that leaves the page, as does [`Frame::write`].
    fn read(&self, at: usize, out: &mut [u8]);

    fn write(&mut self, at: usize, data: &[u8]);
}

/// What the store has for a page is not what was put there.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Broken;

/// There is no memory for a list to become longer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NoMemory;
