//! The lines that files of `/proc` hold. A name in them is bytes, whatever
//! they mean, except those that would end the field it is in.

use alloc::vec::Vec;
use core::fmt;

use crate::fs::text::Place;

/// What ends a field or a line, or begins an escape.
pub(super) const FIELD: [u8; 4] = *b" \t\n\\";
/// [`FIELD`] and what would begin a comment. The tables of mounts escape it
/// in what is mounted, but not in where.
pub(super) const SOURCE: [u8; 5] = *b" \t\n\\#";
/// What ends a line, for a name that is the last field of its own.
pub(super) const LINE: [u8; 1] = *b"\n";

/// Lines that are being written.
#[derive(Default)]
pub struct Lines(Vec<u8>);

impl Lines {
    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn into_bytes(self) -> Vec<u8> {
        self.0
    }

    pub fn push(&mut self, text: &str) {
        self.0.extend_from_slice(text.as_bytes());
    }

    pub fn push_bytes(&mut self, bytes: &[u8]) {
        self.0.extend_from_slice(bytes);
    }

    /// Adds `name`, with each byte of it that is one of `special` as a
    /// backslash and three octal digits.
    pub(super) fn push_name<const N: usize>(&mut self, name: &[u8], special: [u8; N]) {
        let mut rest = name;
        while let Some(at) = rest.iter().position(|byte| special.contains(byte)) {
            let byte = rest[at];
            self.0.extend_from_slice(&rest[..at]);
            let digits = [byte >> 6, byte >> 3 & 7, byte & 7].map(|digit| b'0' + digit);
            self.0.push(b'\\');
            self.0.extend_from_slice(&digits);
            rest = &rest[at + 1..];
        }
        self.0.extend_from_slice(rest);
    }
}

/// The part of a long table that one step of reading it takes: its entries
/// from a [`Place`] on, until they are enough.
///
/// Entries that a number tells apart, which grows from one to the next, are
/// passed with [`Piece::takes`]. A piece then misses no entry because one
/// before it is gone. Others lie in sections, such as the buckets of a hash
/// table, and are told apart by where they are in those, with
/// [`Piece::takes_at`] or [`Piece::sections`].
pub struct Piece {
    pub lines: Lines,
    from: Place,
    /// Behind the last entry that was passed.
    next: Place,
}

impl Piece {
    /// How long a piece is, but for the end of its last entry.
    const ENOUGH: usize = 32 << 10;
    /// How many entries of a section are looked at in one go.
    pub const MOST: usize = 128;

    /// The piece at `from`, which is the default or what [`Piece::finish`]
    /// gave.
    pub(super) fn new(from: Place) -> Piece {
        Piece {
            lines: Lines::default(),
            from,
            next: Place {
                is_inside: true,
                ..from
            },
        }
    }

    /// Whether it begins the table, with the line above the entries.
    pub fn is_first(&self) -> bool {
        !self.from.is_inside
    }

    /// The number or section that the entries start from.
    pub fn from(&self) -> u64 {
        self.from.at
    }

    /// Whether the entry with `number` is to be written.
    pub fn takes(&mut self, number: u64) -> bool {
        if self.is_over() {
            return false;
        }
        self.next.at = number + 1;
        number >= self.from.at
    }

    /// Whether the entry in place `within` of `section` is to be written.
    pub fn takes_at(&mut self, section: u64, within: u64) -> bool {
        if self.is_over() || section == self.from.at && within < self.from.within {
            return false;
        }
        self.next.at = section;
        self.next.within = within + 1;
        true
    }

    /// Has `show` write the entries of a table in `count` sections. `list`
    /// gives those of a section from a place on, at most [`Piece::MOST`], with
    /// nothing for one that is not to be shown.
    pub fn sections<T>(
        &mut self,
        count: usize,
        list: impl Fn(usize, usize) -> Vec<Option<T>>,
        mut show: impl FnMut(&mut Piece, T),
    ) {
        while !self.is_over() && self.next.at < count as u64 {
            let (section, within) = (self.next.at, self.next.within);
            let entries = list(section as usize, within as usize);
            let is_last = entries.len() < Piece::MOST;
            for (within, entry) in (within..).zip(entries) {
                if !self.takes_at(section, within) {
                    return;
                }
                if let Some(entry) = entry {
                    show(self, entry);
                }
            }
            if is_last {
                self.next.at = section + 1;
                self.next.within = 0;
            }
        }
    }

    /// Whether no other entry is to be written.
    pub fn is_over(&self) -> bool {
        self.lines.len() >= Piece::ENOUGH
    }

    /// The number of the next line in a table that numbers them, from 1 on.
    pub fn count(&mut self) -> u64 {
        self.next.count += 1;
        self.next.count
    }

    /// The text with the place of the next piece, or nothing behind the last
    /// entry.
    pub(super) fn finish(self) -> Option<(Vec<u8>, Place)> {
        let is_empty = self.lines.is_empty();
        (!is_empty).then(|| (self.lines.into_bytes(), self.next))
    }
}

impl fmt::Write for Lines {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        self.push(text);
        Ok(())
    }
}
