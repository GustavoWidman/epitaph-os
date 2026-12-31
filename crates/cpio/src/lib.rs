//! Reader for `newc` cpio archives, the initramfs format, and a writer behind
//! the `std` feature.
//!
//! An archive is a sequence of entries, each a 110-byte ASCII header, a
//! NUL-terminated name and the file data, with the name and the data each
//! padded to a 4-byte boundary from the start of the archive. The entry named
//! `TRAILER!!!` ends it.

#![cfg_attr(not(feature = "std"), no_std)]

#[cfg(feature = "std")]
mod writer;

#[cfg(feature = "std")]
pub use writer::Writer;

use core::fmt;

const HEADER_LEN: usize = 110;
const MAGIC_NEWC: &[u8; 6] = b"070701";
const MAGIC_NEWC_CRC: &[u8; 6] = b"070702";
const TRAILER: &[u8] = b"TRAILER!!!";
const PERMISSION_BITS: u32 = 0o7777;
const FILE_TYPE_BITS: u32 = 0o170000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FileType {
    Fifo,
    CharDevice,
    Directory,
    BlockDevice,
    Regular,
    Symlink,
    Socket,
}

impl FileType {
    /// The `S_IFMT` bits of this type in a mode.
    pub const fn mode_bits(self) -> u32 {
        match self {
            Self::Fifo => 0o010000,
            Self::CharDevice => 0o020000,
            Self::Directory => 0o040000,
            Self::BlockDevice => 0o060000,
            Self::Regular => 0o100000,
            Self::Symlink => 0o120000,
            Self::Socket => 0o140000,
        }
    }

    fn from_mode(mode: u32) -> Option<Self> {
        Some(match mode & FILE_TYPE_BITS {
            0o010000 => Self::Fifo,
            0o020000 => Self::CharDevice,
            0o040000 => Self::Directory,
            0o060000 => Self::BlockDevice,
            0o100000 => Self::Regular,
            0o120000 => Self::Symlink,
            0o140000 => Self::Socket,
            _ => return None,
        })
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Device {
    pub major: u32,
    pub minor: u32,
}

/// One archive member. Every field borrows from the archive bytes.
///
/// `name` is the path as stored, without the terminating NUL; initramfs
/// archives usually store it relative to the root, as in `bin/busybox`.
/// Hardlinks share `ino`, and only the last of them carries the data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Entry<'a> {
    pub name: &'a [u8],
    pub file_type: FileType,
    /// Permission bits, setuid, setgid and sticky included: `mode & 0o7777`.
    pub permissions: u32,
    pub ino: u32,
    pub uid: u32,
    pub gid: u32,
    pub nlink: u32,
    pub mtime: u32,
    pub dev: Device,
    pub rdev: Device,
    /// The file contents, or the link target for a symlink.
    pub data: &'a [u8],
}

impl<'a> Entry<'a> {
    pub fn mode(&self) -> u32 {
        self.file_type.mode_bits() | self.permissions
    }

    pub fn symlink_target(&self) -> Option<&'a [u8]> {
        (self.file_type == FileType::Symlink).then_some(self.data)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ErrorKind {
    /// The archive ends inside an entry or before the trailer.
    Truncated,
    /// A header does not start with `070701` or `070702`, which is also what
    /// a misaligned entry looks like.
    BadMagic,
    /// A header field is not eight hexadecimal digits.
    BadNumber,
    /// A name is empty, lacks its terminating NUL or holds another NUL.
    BadName,
    /// The mode holds no known file type.
    BadFileType,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Error {
    /// Byte offset in the archive of the header of the entry that failed.
    pub offset: usize,
    pub kind: ErrorKind,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let what = match self.kind {
            ErrorKind::Truncated => "archive is truncated",
            ErrorKind::BadMagic => "bad header magic",
            ErrorKind::BadNumber => "bad header number",
            ErrorKind::BadName => "bad entry name",
            ErrorKind::BadFileType => "unknown file type",
        };
        write!(f, "cpio: {what} at offset {}", self.offset)
    }
}

/// Iterates over the entries of an archive that starts at `data[0]`.
///
/// Yields each entry until the trailer, then `None`. After the first error it
/// yields that error once and then `None`. What comes after the trailer is for
/// [`Reader::go_on`].
pub struct Reader<'a> {
    data: &'a [u8],
    offset: usize,
    done: bool,
}

impl<'a> Reader<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            offset: 0,
            done: false,
        }
    }

    /// Goes on with what comes after the trailer and the zeros behind that,
    /// where an initramfs may have another archive. Returns whether there is
    /// anything. After an error there is not.
    pub fn go_on(&mut self) -> bool {
        let rest = self.data.get(self.offset..).unwrap_or(&[]);
        let zeros = rest.iter().take_while(|&&byte| byte == 0).count();
        self.offset += zeros;
        self.done &= zeros == rest.len();
        !self.done
    }

    fn parse_next(&mut self) -> Result<Option<Entry<'a>>, ErrorKind> {
        let start = self.offset;
        let header = self
            .data
            .get(start..start + HEADER_LEN)
            .ok_or(ErrorKind::Truncated)?;
        if &header[..6] != MAGIC_NEWC && &header[..6] != MAGIC_NEWC_CRC {
            return Err(ErrorKind::BadMagic);
        }
        let field = |index: usize| parse_hex(&header[6 + index * 8..14 + index * 8]);

        let ino = field(0)?;
        let mode = field(1)?;
        let uid = field(2)?;
        let gid = field(3)?;
        let nlink = field(4)?;
        let mtime = field(5)?;
        let file_size = field(6)? as usize;
        let dev = Device {
            major: field(7)?,
            minor: field(8)?,
        };
        let rdev = Device {
            major: field(9)?,
            minor: field(10)?,
        };
        let name_size = field(11)? as usize;
        field(12)?;

        let name_start = start + HEADER_LEN;
        let name_end = name_start
            .checked_add(name_size)
            .ok_or(ErrorKind::Truncated)?;
        let name_with_nul = self
            .data
            .get(name_start..name_end)
            .ok_or(ErrorKind::Truncated)?;
        let name = match name_with_nul.split_last() {
            Some((0, name)) if !name.is_empty() && !name.contains(&0) => name,
            _ => return Err(ErrorKind::BadName),
        };
        if name == TRAILER {
            self.offset = name_end;
            return Ok(None);
        }

        let data_start = align4(name_end).ok_or(ErrorKind::Truncated)?;
        let data_end = data_start
            .checked_add(file_size)
            .ok_or(ErrorKind::Truncated)?;
        let data = self
            .data
            .get(data_start..data_end)
            .ok_or(ErrorKind::Truncated)?;
        let file_type = FileType::from_mode(mode).ok_or(ErrorKind::BadFileType)?;

        self.offset = align4(data_end).ok_or(ErrorKind::Truncated)?;
        Ok(Some(Entry {
            name,
            file_type,
            permissions: mode & PERMISSION_BITS,
            ino,
            uid,
            gid,
            nlink,
            mtime,
            dev,
            rdev,
            data,
        }))
    }
}

impl<'a> Iterator for Reader<'a> {
    type Item = Result<Entry<'a>, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        let offset = self.offset;
        match self.parse_next() {
            Ok(Some(entry)) => Some(Ok(entry)),
            Ok(None) => {
                self.done = true;
                None
            }
            Err(kind) => {
                self.done = true;
                self.offset = self.data.len();
                Some(Err(Error { offset, kind }))
            }
        }
    }
}

impl core::iter::FusedIterator for Reader<'_> {}

fn parse_hex(digits: &[u8]) -> Result<u32, ErrorKind> {
    digits.iter().try_fold(0u32, |value, &digit| {
        let nibble = (digit as char).to_digit(16).ok_or(ErrorKind::BadNumber)?;
        Ok((value << 4) | nibble)
    })
}

fn align4(offset: usize) -> Option<usize> {
    Some(offset.checked_add(3)? & !3)
}
