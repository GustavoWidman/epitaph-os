//! The names of a kernel's functions, packed so that they fit into its image.
//!
//! `cargo xtask` makes a table of them with [`table`] once the kernel is linked,
//! and the kernel looks into it with [`Names`]. Names of functions share most of
//! their parts, so the bytes that no name has stand for the texts that all of
//! them have most often. Any name can be read without the others and without
//! memory, as a kernel that stops has neither time nor memory to unpack them.
//!
//! The table has these parts, each number with its lowest byte first:
//!
//! - how long it is, how many functions it has, how many bytes the names take
//!   and a 0, 4 bytes each, then the address that the others count from;
//! - for each function how far it is from there, 4 bytes;
//! - for each [`STEP`]th function where among the names its own is, 4 bytes;
//! - for each byte where its text ends among the texts, 2 bytes;
//! - the names, each with its length in a byte before it;
//! - the texts.
#![cfg_attr(not(test), no_std)]

extern crate alloc;

mod pack;

use core::fmt;

pub use pack::table;

/// The names that are found by going through those before them, at most.
const STEP: usize = 32;
const HEADER: usize = 24;
/// The bytes that a name is made of.
const BYTES: usize = 256;

/// The table in the kernel's image.
#[derive(Clone, Copy)]
pub struct Names<'a> {
    base: u64,
    places: &'a [[u8; 4]],
    steps: &'a [[u8; 4]],
    ends: &'a [[u8; 2]],
    names: &'a [u8],
    texts: &'a [u8],
}

/// A function: its address and its name.
#[derive(Clone, Copy)]
pub struct Function<'a> {
    pub address: u64,
    pub name: Name<'a>,
}

impl<'a> Names<'a> {
    /// How long the table is that starts with `bytes`. It is 0 where a linker
    /// left room for one and nobody made it.
    pub fn len(bytes: [u8; 4]) -> usize {
        u32::from_le_bytes(bytes) as usize
    }

    /// `None` if `table` is not a whole one.
    pub fn new(table: &'a [u8]) -> Option<Self> {
        let (header, rest) = table.split_at_checked(HEADER)?;
        let word =
            |at: usize| Some(u32::from_le_bytes(header[at..][..4].try_into().ok()?) as usize);
        let (count, names) = (word(4)?, word(8)?);
        if word(0)? != table.len() {
            return None;
        }
        let (places, rest) = rest.split_at_checked(count.checked_mul(4)?)?;
        let (steps, rest) = rest.split_at_checked(count.div_ceil(STEP) * 4)?;
        let (ends, rest) = rest.split_at_checked(BYTES * 2)?;
        let (names, texts) = rest.split_at_checked(names)?;
        Some(Self {
            base: u64::from_le_bytes(header[16..].try_into().ok()?),
            places: places.as_chunks().0,
            steps: steps.as_chunks().0,
            ends: ends.as_chunks().0,
            names,
            texts,
        })
    }

    fn address(&self, index: usize) -> u64 {
        self.base + u64::from(u32::from_le_bytes(self.places[index]))
    }

    /// All functions by their address, from the `first` one on.
    pub fn from(&self, first: usize) -> impl Iterator<Item = Function<'a>> + 'a {
        let names = *self;
        let step = first / STEP;
        let start = names.steps.get(step);
        let mut at = start.map_or(0, |at| u32::from_le_bytes(*at) as usize);
        let functions = (step * STEP..names.places.len()).map_while(move |index| {
            let len = usize::from(*names.names.get(at)?);
            let packed = names.names.get(at + 1..at + 1 + len)?;
            at += 1 + len;
            Some(Function {
                address: names.address(index),
                name: Name { names, packed },
            })
        });
        functions.skip(first % STEP)
    }

    /// The function that has the instruction at `address`. One before all of
    /// them is in none, and one behind the last may not be in that either.
    pub fn at(&self, address: u64) -> Option<Function<'a>> {
        let address = address.checked_sub(self.base)?;
        let is_before = |place: &[u8; 4]| u64::from(u32::from_le_bytes(*place)) <= address;
        let index = self.places.partition_point(is_before).checked_sub(1)?;
        self.from(index).next()
    }

    fn text(&self, byte: u8) -> &'a [u8] {
        let end = |byte: usize| usize::from(u16::from_le_bytes(self.ends[byte]));
        let byte = usize::from(byte);
        let start = byte.checked_sub(1).map_or(0, end);
        self.texts.get(start..end(byte)).unwrap_or_default()
    }
}

/// The name of a function, to be written out.
#[derive(Clone, Copy)]
pub struct Name<'a> {
    names: Names<'a>,
    packed: &'a [u8],
}

impl fmt::Display for Name<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Names are ASCII, so no character is cut in two.
        self.packed
            .iter()
            .filter_map(|&byte| str::from_utf8(self.names.text(byte)).ok())
            .try_for_each(|text| f.write_str(text))
    }
}
