//! The lines that files of `/proc` hold. A name in them is bytes, whatever
//! they mean, except those that would end the field it is in.

use alloc::vec::Vec;
use core::fmt;

use abi::Errno;

use crate::{fs::text::Place, mm::asked};

/// What ends a field or a line, or begins an escape.
pub(super) const FIELD: [u8; 4] = *b" \t\n\\";
/// [`FIELD`] and what would begin a comment. The tables of mounts escape it
/// in what is mounted, but not in where.
pub(super) const SOURCE: [u8; 5] = *b" \t\n\\#";
/// What separates the fields of `numa_maps`, and what gives them a value.
pub(super) const USAGE: [u8; 4] = *b" \t\n=";
/// What ends a line, for a name that is the last field of its own.
pub(super) const LINE: [u8; 1] = *b"\n";

/// Lines that are being written. They take their memory as what a program
/// asks for does ([`asked`]). Once there is none they hold nothing and take
/// nothing more, and who reads the file gets `ENOMEM`.
#[derive(Default)]
pub struct Lines {
    text: Vec<u8>,
    is_lost: bool,
}

impl Lines {
    /// How long the text is, without end once there was no memory for it, so
    /// that it never gets shorter.
    pub fn len(&self) -> usize {
        match self.is_lost {
            true => usize::MAX,
            false => self.text.len(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The text, or `ENOMEM` if there was no memory for all of it.
    pub fn into_bytes(self) -> Result<Vec<u8>, Errno> {
        match self.is_lost {
            true => Err(Errno::ENOMEM),
            false => Ok(self.text),
        }
    }

    pub fn push(&mut self, text: &str) {
        self.push_bytes(text.as_bytes());
    }

    pub fn push_bytes(&mut self, bytes: &[u8]) {
        if self.is_lost {
            return;
        }
        match asked::grow(&mut self.text, bytes.len()) {
            Ok(()) => self.text.extend_from_slice(bytes),
            Err(_) => {
                self.text = Vec::new();
                self.is_lost = true;
            }
        }
    }

    /// Adds `name`, with each byte of it that is one of `special` as a
    /// backslash and three octal digits.
    pub(super) fn push_name<const N: usize>(&mut self, name: &[u8], special: [u8; N]) {
        let mut rest = name;
        while let Some(at) = rest.iter().position(|byte| special.contains(byte)) {
            let byte = rest[at];
            self.push_bytes(&rest[..at]);
            let digits = [byte >> 6, byte >> 3 & 7, byte & 7].map(|digit| b'0' + digit);
            self.push("\\");
            self.push_bytes(&digits);
            rest = &rest[at + 1..];
        }
        self.push_bytes(rest);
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
    pub(super) fn finish(self) -> Result<Option<(Vec<u8>, Place)>, Errno> {
        let text = self.lines.into_bytes()?;
        Ok((!text.is_empty()).then_some((text, self.next)))
    }
}

/// Fails once there is no memory, so that a writer may stop early. One that
/// goes on does no harm.
impl fmt::Write for Lines {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        self.push(text);
        match self.is_lost {
            true => Err(fmt::Error),
            false => Ok(()),
        }
    }
}
