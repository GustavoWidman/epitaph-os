//! What the superblock says of damage that was found in the filesystem: that
//! there is some, so that the next `e2fsck` looks at all of it, how often it
//! was found, and what the first and the last of it was. The fields are those
//! of Linux, which `dumpe2fs` shows and `e2fsck` empties.

use alloc::vec::Vec;
use core::ops::Range;

use super::{ERROR_FS, STATE_AT};
use crate::crc::crc32c;
use crate::journal::copy_of;
use crate::superblock;
use crate::{le16, le32, set16, set32, BlockDevice, BlockSource, Error, Filesystem, Time};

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
    /// The block that it was found in, or 0.
    pub block: u64,
    pub time: Time,
    /// The disk failed the journal.
    pub is_of_journal: bool,
}

impl Fault {
    /// Damage of which neither the inode nor the block is known.
    pub fn new(err: Error, time: Time) -> Self {
        Self {
            err,
            ino: 0,
            block: 0,
            time,
            is_of_journal: false,
        }
    }

    fn what(&self) -> &'static str {
        match self.err {
            _ if self.is_of_journal => "journal",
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
        sb[place.block..place.block + 8].copy_from_slice(&self.block.to_le_bytes());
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

    /// Adds them to what the superblock `sb` tells, whose checksum is the
    /// caller's to bring up to date.
    fn put(&self, sb: &mut [u8]) {
        let Some((first, last)) = &self.ends else {
            return;
        };
        set_errors(sb);
        if le32(sb, FIRST.time) == 0 && sb[FIRST.time_hi] == 0 {
            first.put(sb, &FIRST);
        }
        last.put(sb, &LAST);
        let count = le32(sb, COUNT_AT).saturating_add(self.count);
        set32(sb, COUNT_AT, count);
    }
}

fn set_errors(sb: &mut [u8]) {
    let state = le16(sb, STATE_AT) | ERROR_FS;
    set16(sb, STATE_AT, state);
}

/// A fault as the superblock tells of it, all zeros if there was none.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Told {
    /// In seconds since 1970.
    pub time: u64,
    pub ino: u32,
    pub block: u64,
    /// The name of what is damaged, or of the function of Linux that found it,
    /// up to a zero.
    pub what: [u8; WHAT_LEN],
    /// The line of that function.
    pub line: u32,
    pub code: u8,
}

impl Told {
    fn read(sb: &[u8], place: &Place) -> Self {
        let mut what = [0; WHAT_LEN];
        what.copy_from_slice(&sb[place.what..place.what + WHAT_LEN]);
        Self {
            time: u64::from(sb[place.time_hi]) << 32 | u64::from(le32(sb, place.time)),
            ino: le32(sb, place.ino),
            block: u64::from(le32(sb, place.block + 4)) << 32 | u64::from(le32(sb, place.block)),
            what,
            line: le32(sb, place.line),
            code: sb[place.code],
        }
    }
}

/// All that the superblock tells of damage.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AllTold {
    pub count: u32,
    pub first: Told,
    pub last: Told,
}

/// Has the superblock `to` tell what `from` does if that counts more damage.
fn copy_told(from: &[u8], to: &mut [u8]) {
    if le32(to, COUNT_AT) < le32(from, COUNT_AT) {
        for told in TOLD {
            to[told.clone()].copy_from_slice(&from[told]);
        }
    }
}

impl<S: BlockSource> Filesystem<S> {
    /// Has the superblock tell of `faults` with the next commit.
    pub fn tell_faults(&mut self, faults: &Faults) -> Result<(), Error> {
        if !faults.is_empty() {
            faults.put(self.sb_mut()?);
        }
        Ok(())
    }

    /// [`Filesystem::tell_faults`] of `err`, which a change found with inode
    /// `ino`, or 0.
    pub(super) fn tell_fault(&mut self, err: Error, ino: u32) -> Result<(), Error> {
        let time = self.state()?.now;
        let mut faults = Faults::new();
        faults.add(Fault {
            ino,
            ..Fault::new(err, time)
        });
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
        copy_told(place, sb);
        self.sum_superblock(sb);
        Ok(())
    }

    /// What the superblock tells of damage, and is yet to tell of `faults`.
    pub fn told(&self, faults: &Faults) -> Result<AllTold, Error> {
        let (_, mut bytes, at) = self.superblock_with_told()?;
        let sb = &mut bytes[at..at + superblock::LEN];
        faults.put(sb);
        Ok(AllTold {
            count: le32(sb, COUNT_AT),
            first: Told::read(sb, &FIRST),
            last: Told::read(sb, &LAST),
        })
    }

    /// The offset of the superblock's block on the disk, what that has there,
    /// and where the superblock is in it, which tells, too, what a commit
    /// told, or would have.
    fn superblock_with_told(&self) -> Result<(u64, Vec<u8>, usize), Error> {
        let (number, at) = self.superblock_place();
        let (offset, len) = (number << self.sb.block_shift, self.sb.block_size as usize);
        let mut bytes = copy_of(&crate::read_exact(&self.source, offset, len)?)?;
        let latest = self.state.as_ref().and_then(|state| state.latest(number));
        if let Some(latest) = latest {
            let range = at..at + superblock::LEN;
            copy_told(&latest[range.clone()], &mut bytes[range]);
        }
        Ok((offset, bytes, at))
    }

    fn sum_superblock(&self, sb: &mut [u8]) {
        if self.sb.csum_seed.is_some() {
            let sum = crc32c(!0, &sb[..superblock::CHECKSUM_AT]);
            set32(sb, superblock::CHECKSUM_AT, sum);
        }
    }

    /// Has the superblock say that the filesystem has errors, so that the next
    /// `e2fsck` looks at all of it.
    pub(super) fn mark_errors(&mut self) -> Result<(), Error> {
        set_errors(self.sb_mut()?);
        Ok(())
    }
}

impl<S: BlockDevice> Filesystem<S> {
    /// Has the superblock in its place tell of `faults`, past the journal, and
    /// changes nothing else there: for a filesystem that ended its changes,
    /// whose next mount replays what the journal has. It then tells, too, what
    /// a commit told, or would have. No commit or checkpoint is on its way.
    pub fn tell_faults_in_place(&self, faults: &Faults) -> Result<(), Error> {
        let (offset, mut bytes, at) = self.superblock_with_told()?;
        let sb = &mut bytes[at..at + superblock::LEN];
        set_errors(sb);
        faults.put(sb);
        self.sum_superblock(sb);
        self.source.write_durable(&[(offset, &bytes)])
    }
}
