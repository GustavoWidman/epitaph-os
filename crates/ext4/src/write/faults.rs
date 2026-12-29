//! What the superblock says of damage that was found in the filesystem: that
//! there is some, so that the next `e2fsck` looks at all of it, how often it
//! was found, and what the first and the last of it was. The fields are those
//! of Linux, which `dumpe2fs` shows and `e2fsck` empties.

use core::ops::Range;

use super::{ERROR_FS, STATE_AT};
use crate::crc::crc32c;
use crate::superblock;
use crate::{le16, le32, set16, set32, BlockSource, Error, Filesystem, Time};

/// How often damage was found.
const COUNT_AT: usize = 0x194;

/// Where the superblock has the parts of a [`Fault`].
struct Place {
    time: usize,
    /// The bits of the time from the 32nd on, in a byte.
    time_hi: usize,
    ino: usize,
    /// The block that it is about.
    block: usize,
    /// Linux names the function that found it here, and its line in `line`.
    what: usize,
    line: usize,
    code: usize,
}

const FIRST: Place = Place {
    time: 0x198,
    time_hi: 0x278,
    ino: 0x19C,
    block: 0x1A0,
    what: 0x1A8,
    line: 0x1C8,
    code: 0x27A,
};
const LAST: Place = Place {
    time: 0x1CC,
    time_hi: 0x279,
    ino: 0x1D0,
    block: 0x1D8,
    what: 0x1E0,
    line: 0x1D4,
    code: 0x27B,
};
/// All that the superblock tells: the count and most of both faults, and the
/// bytes that came later.
const TOLD: [Range<usize>; 2] = [COUNT_AT..0x200, 0x278..0x27C];
/// The bytes for the name of what is damaged, which ends with them or a zero.
const WHAT_LEN: usize = 32;

/// Damage that was found in the filesystem.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fault {
    pub err: Error,
    /// The inode that it was found with, or 0.
    pub ino: u32,
    pub time: Time,
}

impl Fault {
    fn what(&self) -> &'static str {
        match self.err {
            Error::Corrupt(what) | Error::Checksum(what) => what,
            _ => "read",
        }
    }

    /// The number that Linux and e2fsprogs have for the error.
    fn code(&self) -> u8 {
        match self.err {
            Error::Io => 2,
            Error::Checksum(_) => 4,
            _ => 5,
        }
    }

    fn put(&self, sb: &mut [u8], place: &Place) {
        let seconds = self.time.sec.max(0);
        set32(sb, place.time, seconds as u32);
        sb[place.time_hi] = (seconds >> 32) as u8;
        set32(sb, place.ino, self.ino);
        sb[place.block..place.block + 8].fill(0);
        set32(sb, place.line, 0);
        let what = self.what().as_bytes();
        let what = &what[..what.len().min(WHAT_LEN)];
        let name = &mut sb[place.what..place.what + WHAT_LEN];
        name.fill(0);
        name[..what.len()].copy_from_slice(what);
        sb[place.code] = self.code();
    }
}

/// Damage that the superblock does not tell of yet.
#[derive(Clone, Copy, Debug, Default)]
pub struct Faults {
    /// The first and the last that was found.
    ends: Option<(Fault, Fault)>,
    count: u32,
}

impl Faults {
    pub const fn new() -> Self {
        Self {
            ends: None,
            count: 0,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.ends.is_none()
    }

    pub fn add(&mut self, fault: Fault) {
        self.join(Self {
            ends: Some((fault, fault)),
            count: 1,
        });
    }

    /// Adds `later`, which was found after these.
    pub fn join(&mut self, later: Self) {
        self.ends = match (self.ends, later.ends) {
            (Some((first, _)), Some((_, last))) => Some((first, last)),
            (ends, later) => ends.or(later),
        };
        self.count = self.count.saturating_add(later.count);
    }
}

impl<S: BlockSource> Filesystem<S> {
    /// Has the superblock tell of `faults` with the next commit.
    pub fn tell_faults(&mut self, faults: &Faults) -> Result<(), Error> {
        let Some((first, last)) = &faults.ends else {
            return Ok(());
        };
        self.mark_errors()?;
        let sb = self.sb_mut()?;
        if le32(sb, FIRST.time) == 0 && sb[FIRST.time_hi] == 0 {
            first.put(sb, &FIRST);
        }
        last.put(sb, &LAST);
        let count = le32(sb, COUNT_AT).saturating_add(faults.count);
        set32(sb, COUNT_AT, count);
        Ok(())
    }

    /// [`Filesystem::tell_faults`] of `err`, which a change found with inode
    /// `ino`, or 0.
    pub(super) fn tell_fault(&mut self, err: Error, ino: u32) -> Result<(), Error> {
        let time = self.state()?.now;
        let mut faults = Faults::new();
        faults.add(Fault { err, ino, time });
        self.tell_faults(&faults)
    }

    /// Has `block`, the copy of the superblock's block in the journal, tell of
    /// the damage that the superblock in its place tells of. Linux writes that
    /// there past the journal where damage ends the changes.
    pub(crate) fn keep_told(&self, block: &mut [u8]) -> Result<(), Error> {
        let (number, at) = self.superblock_place();
        let place = self.read_block(number)?;
        let place = &place[at..at + superblock::LEN];
        let sb = &mut block[at..at + superblock::LEN];
        let has_errors = le16(place, STATE_AT) & ERROR_FS;
        let is_behind = le32(sb, COUNT_AT) < le32(place, COUNT_AT);
        if has_errors & !le16(sb, STATE_AT) == 0 && !is_behind {
            return Ok(());
        }
        let state = le16(sb, STATE_AT) | has_errors;
        set16(sb, STATE_AT, state);
        if is_behind {
            for told in TOLD {
                sb[told.clone()].copy_from_slice(&place[told]);
            }
        }
        if self.sb.csum_seed.is_some() {
            let sum = crc32c(!0, &sb[..superblock::CHECKSUM_AT]);
            set32(sb, superblock::CHECKSUM_AT, sum);
        }
        Ok(())
    }

    /// Has the superblock say that the filesystem has errors, so that the next
    /// `e2fsck` looks at all of it.
    pub(super) fn mark_errors(&mut self) -> Result<(), Error> {
        let sb = self.sb_mut()?;
        let state = le16(sb, STATE_AT) | ERROR_FS;
        set16(sb, STATE_AT, state);
        Ok(())
    }
}
