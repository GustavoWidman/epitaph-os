//! The lines that files of `/proc` hold. A name in them is bytes, whatever
//! they mean, except those that would end the field it is in.

use alloc::vec::Vec;
use core::{
    fmt,
    net::IpAddr,
    ops::Bound::{self, Excluded, Unbounded},
};

use abi::Errno;
use net::{neighbor, wire::ethernet::Mac};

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
            Err(_) => self.lose(),
        }
    }

    /// Has whoever reads the file get `ENOMEM`: there was no memory for what
    /// the lines tell of.
    fn lose(&mut self) {
        self.text = Vec::new();
        self.is_lost = true;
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

/// What tells the entries of a section of a table apart, in the order that
/// they come in.
pub trait Key: Copy {
    /// The key as a [`Place`] keeps it.
    fn halves(self) -> [u128; 2];
    fn from_halves(halves: [u128; 2]) -> Self;
}

impl Key for [u128; 2] {
    fn halves(self) -> [u128; 2] {
        self
    }

    fn from_halves(halves: [u128; 2]) -> [u128; 2] {
        halves
    }
}

impl Key for u64 {
    fn halves(self) -> [u128; 2] {
        [0, self.into()]
    }

    fn from_halves([_, key]: [u128; 2]) -> u64 {
        key as u64
    }
}

impl Key for IpAddr {
    fn halves(self) -> [u128; 2] {
        match self {
            IpAddr::V4(addr) => [0, addr.to_bits().into()],
            IpAddr::V6(addr) => [1, addr.to_bits()],
        }
    }

    fn from_halves([six, bits]: [u128; 2]) -> IpAddr {
        match six {
            0 => IpAddr::V4((bits as u32).into()),
            _ => IpAddr::V6(bits.into()),
        }
    }
}

/// An address on an interface.
impl Key for neighbor::Key {
    fn halves(self) -> [u128; 2] {
        let [six, bits] = self.addr.halves();
        [u128::from(self.ifindex) << 1 | six, bits]
    }

    fn from_halves([first, bits]: [u128; 2]) -> neighbor::Key {
        neighbor::Key {
            ifindex: (first >> 1) as u32,
            addr: IpAddr::from_halves([first & 1, bits]),
        }
    }
}

impl Key for Mac {
    fn halves(self) -> [u128; 2] {
        let [a, b, c, d, e, f] = self.0;
        [0, u64::from_be_bytes([0, 0, a, b, c, d, e, f]).into()]
    }

    fn from_halves([_, bits]: [u128; 2]) -> Mac {
        let [_, _, address @ ..] = (bits as u64).to_be_bytes();
        Mac(address)
    }
}

/// The part of a long table that one step of reading it takes: its entries
/// from a [`Place`] on, until they are enough.
///
/// Entries that a number tells apart, which grows from one to the next, are
/// passed with [`Piece::takes`], and those that keys tell apart in each of its
/// sections with [`Piece::by_key`]. A piece then misses no entry because one
/// before it is gone. Others are told apart by where they are in a section,
/// such as a bucket of a hash table, with [`Piece::takes_at`] or
/// [`Piece::sections`]. A table that
/// finds the entries behind one by itself says where that was with
/// [`Piece::passes`].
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

    /// The last entry that [`Piece::passes`] was given.
    pub fn last(&self) -> Place {
        self.next
    }

    /// Whether the entry at `place`, which is behind the last one, is to be
    /// written.
    pub fn passes(&mut self, place: Place) -> bool {
        if self.is_over() {
            return false;
        }
        self.next = Place {
            is_inside: true,
            count: self.next.count,
            ..place
        };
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

    /// Has `show` write the entries of a table whose `sections` have numbers,
    /// which grow. `list` gives those of a section from a key on, in order,
    /// and only if they are the last ones fewer than [`Piece::MOST`]. If
    /// several have the same key it gives all of them.
    pub fn by_key<S: Copy, K: Key, T>(
        &mut self,
        sections: impl IntoIterator<Item = (usize, S)>,
        list: impl Fn(S, Bound<K>) -> Result<Vec<(K, T)>, Errno>,
        mut show: impl FnMut(&mut Piece, S, K, T),
    ) {
        // Within a section it is behind the entry with the key.
        let start = |at| Place {
            is_inside: true,
            at,
            ..Place::default()
        };
        let (from, mut next) = (self.next.at, self.next);
        for (number, section) in sections {
            let number = number as u64;
            if number < from {
                continue;
            }
            if number > next.at {
                next = start(number);
            }
            loop {
                let from = match next.within {
                    0 => Unbounded,
                    _ => Excluded(K::from_halves(next.key)),
                };
                let Ok(entries) = list(section, from) else {
                    return self.lines.lose();
                };
                let is_last = entries.len() < Piece::MOST;
                for (key, entry) in entries {
                    let at = (1, key.halves());
                    let is_other = (next.within, next.key) != at;
                    if self.is_over() && is_other {
                        self.next = Place {
                            count: self.next.count,
                            ..next
                        };
                        return;
                    }
                    show(self, section, key, entry);
                    (next.within, next.key) = at;
                }
                if is_last {
                    break;
                }
            }
            next = start(number + 1);
        }
        self.next = Place {
            count: self.next.count,
            ..next
        };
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
