//! Updates of a CPU's microcode, in the files that AMD and Intel publish.
//!
//! Such a file has updates for many CPUs. [`amd::choose`] and
//! [`intel::choose`] find the one for the CPU that asks. A file that is not
//! what it says to be gives a [`Refusal`], and the CPU stays as it is.

#![no_std]
#![forbid(unsafe_code)]

pub mod amd;
pub mod intel;

use core::fmt;

use cpio::Reader;

/// An update for the CPU that asked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Update<'a> {
    pub bytes: &'a [u8],
    /// Where in `bytes` the CPU begins to read.
    pub start: usize,
    /// What the CPU says to run once it has it.
    pub revision: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// What of the file is not as it should be.
    Damaged(&'static str),
    /// AMD's update with this revision is not one that is known, and the CPU
    /// cannot tell by itself whether AMD made it.
    Unknown(u32),
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Damaged(what) => write!(f, "{what} is damaged"),
            Self::Unknown(revision) => write!(f, "update {revision:#010x} is not a known one"),
        }
    }
}

/// The file `name` of an initramfs, which may be several archives one behind
/// the other. That of the microcode is in the first.
pub fn file<'a>(initramfs: &'a [u8], name: &[u8]) -> Option<&'a [u8]> {
    let mut reader = Reader::new(initramfs);
    loop {
        for entry in &mut reader {
            let entry = entry.ok()?;
            if entry.name == name {
                return Some(entry.data);
            }
        }
        if !reader.go_on() {
            return None;
        }
    }
}

/// The little-endian word at `at`.
fn word(bytes: &[u8], at: usize) -> Option<u32> {
    let bytes = bytes.get(at..)?.first_chunk()?;
    Some(u32::from_le_bytes(*bytes))
}

/// As [`word`], for a length.
fn length(bytes: &[u8], at: usize) -> Option<usize> {
    word(bytes, at)?.try_into().ok()
}
