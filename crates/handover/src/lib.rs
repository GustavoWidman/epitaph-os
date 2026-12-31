//! What a kernel leaves to the next one, so that a program goes on under it:
//! a record of the program, and the pages that are still in use.
//!
//! The two kernels may be built from different sources, so nothing here
//! follows a kernel's own types. The record is a row of [sections](section),
//! one for each object, with a kind, a version and a length. Numbers are
//! little-endian. Objects name each other by number, never by address. What a
//! program can see has the form that Linux gave it.
//!
//! A kernel writes the present version of each section, and reads that and those
//! before it that the section [says](section::Section::OLDEST). The version of a
//! section goes up when its bytes change and at no other time. `tests/records`
//! has an example of every version that is read.
//!
//! The record comes from another kernel, which may be wrong. A number that
//! says how much follows is compared with what is there before any memory is
//! allocated for it, and [`Record::check`] looks at how the objects fit
//! together before a kernel builds anything from them.
#![cfg_attr(not(test), no_std)]

extern crate alloc;

mod batches;
pub mod bitmap;
mod check;
pub mod inodes;
mod need;
pub mod note;
mod order;
pub mod page;
pub mod parts;
mod record;
pub mod section;
pub mod stack;
pub mod steps;
#[cfg(test)]
mod tests;
pub mod waiting;
mod wire;

use core::fmt;

pub use batches::Batches;
pub use check::{copied_frames, Surroundings};
pub use need::Costs;
pub use order::{sort_by_key, ByKey};
pub use record::Record;
pub use wire::Bytes;

/// The size of the pages that the numbers of pages and frames count.
pub const PAGE_SIZE: usize = 4096;

/// Why a record cannot be written or read, and in which part of it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Error {
    /// The name of a section, or of what is around them.
    pub part: &'static str,
    pub why: Why,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Why {
    NoMemory,
    /// It ends before all of it is there.
    CutOff,
    /// There are bytes after its end.
    Rest,
    /// The checksum differs.
    Checksum,
    /// Something that no kernel writes.
    Value(&'static str),
    /// This kernel does not read the version.
    Version(u32),
    /// This kernel does not know the kind of section, which it has to.
    Kind(u32),
}

impl Why {
    pub(crate) const fn of(self, part: &'static str) -> Error {
        Error { part, why: self }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.part, self.why)
    }
}

impl fmt::Display for Why {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Why::NoMemory => f.write_str("no memory"),
            Why::CutOff => f.write_str("cut off"),
            Why::Rest => f.write_str("bytes after the end"),
            Why::Checksum => f.write_str("wrong checksum"),
            Why::Value(what) => f.write_str(what),
            Why::Version(version) => write!(f, "unknown version {version}"),
            Why::Kind(kind) => write!(f, "unknown kind {kind}"),
        }
    }
}
