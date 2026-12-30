//! What `mkfs.cairn` and `fsck.cairn` share: a volume in a file or on a
//! block device, and files to put on a new one.
#![forbid(unsafe_code)]

mod archive;

pub use archive::fill;

use cairn_device::{Device, Error, Result};
use std::{
    fs::{File, OpenOptions},
    io::{self, Seek, SeekFrom},
    os::unix::fs::{FileExt, FileTypeExt, OpenOptionsExt},
    path::Path,
};

const BLOCK: u64 = 4096;
const SECTOR: u64 = 512;
/// Of a block device: `EBUSY` while it is mounted. It is the same number on
/// every machine that Linux runs on but two that Epitaph does not.
const O_EXCL: i32 = 0o200;

/// Part of a file or a block device, from `start` on.
pub struct Image {
    file: File,
    start: u64,
    blocks: u32,
    /// Whether what a flush covers has to outlast a loss of power.
    syncs: bool,
    /// What the file or device last failed with. [`Error::Io`] does not say.
    failure: Option<io::Error>,
}

impl Image {
    /// The `bytes` bytes from `start` on, or all that follow. Only whole
    /// blocks count, and no more of them than a volume can have.
    pub fn open(path: &Path, start: u64, bytes: Option<u64>, writes: bool) -> io::Result<Self> {
        let mut options = OpenOptions::new();
        options.read(true).write(writes);
        if writes && path.metadata()?.file_type().is_block_device() {
            options.custom_flags(O_EXCL);
        }
        let mut file = options.open(path)?;
        let end = file.seek(SeekFrom::End(0))?;
        let there = end.saturating_sub(start);
        let bytes = bytes.unwrap_or(there);
        if bytes > there {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("there are only {there} bytes"),
            ));
        }
        Ok(Self {
            file,
            start,
            blocks: u32::try_from(bytes / BLOCK).unwrap_or(u32::MAX),
            syncs: true,
            failure: None,
        })
    }

    /// The same for a volume that nobody needs once the machine has lost its
    /// power: no flush waits for the disk.
    pub fn unsynced(self) -> Self {
        Self {
            syncs: false,
            ..self
        }
    }

    pub fn bytes(&self) -> u64 {
        u64::from(self.blocks) * BLOCK
    }

    /// Whether anything is where filesystems, tables of partitions and
    /// swap areas say what they are.
    pub fn is_in_use(&self) -> io::Result<bool> {
        let mut start = vec![0; self.bytes().min(128 << 10) as usize];
        self.file.read_exact_at(&mut start, self.start)?;
        Ok(start.iter().any(|&byte| byte != 0))
    }

    /// Clears those places.
    pub fn clear(&self) -> io::Result<()> {
        let zeros = vec![0; self.bytes().min(128 << 10) as usize];
        self.file.write_all_at(&zeros, self.start)
    }

    fn done(&mut self, result: io::Result<()>) -> Result<()> {
        result.map_err(|err| {
            self.failure = Some(err);
            Error::Io
        })
    }

    /// `error` for people, with what the system said about it.
    pub fn explain(&mut self, error: Error) -> String {
        match (error, self.failure.take()) {
            (Error::Io, Some(failure)) => failure.to_string(),
            (error, _) => explain(error),
        }
    }
}

/// `error` for people.
pub fn explain(error: Error) -> String {
    match error {
        Error::Io => "input/output error",
        Error::Full => "no room is left",
        Error::Corrupt => "there is no good Cairn volume",
        Error::Version => {
            "the volume has another version of the format than CAIRN006, so make it again"
        }
        Error::Features(bits) => {
            return format!("the volume uses features that are not known: {bits:#x}");
        }
        Error::Short(blocks) => {
            return format!("the volume has {blocks} blocks, and the device fewer");
        }
        Error::Missing => "no such file",
        Error::Exists => "the file is there already",
        Error::Invalid => "invalid argument",
        Error::TooLarge => "file too large",
        Error::Memory => "not enough memory",
        Error::NotEmpty => "the directory is not empty",
        // Only who asks a volume without `look` sees this.
        Error::Absent(_) => "a part of the volume was not read",
    }
    .into()
}

impl Device for Image {
    type Block = cairn::HeapBlock;

    fn blocks(&self) -> u32 {
        self.blocks
    }

    fn read_sectors(&mut self, sector: u64, data: &mut [u8]) -> Result<()> {
        let read = self.file.read_exact_at(data, self.start + sector * SECTOR);
        self.done(read)
    }

    fn write_sectors(&mut self, sector: u64, data: &[u8]) -> Result<()> {
        let written = self.file.write_all_at(data, self.start + sector * SECTOR);
        self.done(written)
    }

    fn flush(&mut self) -> Result<()> {
        let synced = match self.syncs {
            true => self.file.sync_data(),
            false => Ok(()),
        };
        self.done(synced)
    }
}
