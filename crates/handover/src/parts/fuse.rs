//! Filesystems that programs serve through `/dev/fuse`: what each server and
//! the kernel know of the other, the files that the server counts as known
//! here, and what is open there. No server has a request to answer, nor one to
//! read.

use alloc::vec::Vec;

use super::FileTime;
use crate::{
    section,
    wire::{choices, fields, Bytes, Field},
};

/// The type of the [`super::KernelFilesystem`] that each is. Its files are
/// found by the numbers that they have in the record.
pub const FUSE: &[u8] = b"fuse";
/// The same of one on a disk, whose device number it has. Nobody else opens
/// that disk with `O_EXCL`.
pub const FUSE_ON_DISK: &[u8] = b"fuseblk";

fields! {
    /// The connection of the kernel to one server.
    pub struct FuseConnection {
        /// Its place among all, in the order in which they began.
        pub number: u64,
        /// Its filesystem, or 0 if that has no mount any more, which ends the
        /// connection.
        pub filesystem: u32,
        pub life: FuseLife,
        /// What was agreed on with the server, if it said anything of use.
        pub session: Option<FuseSession>,
        /// The user namespace that it was mounted in and the PID namespace,
        /// whose numbers the server hears.
        pub users: u32,
        pub pids: u32,
        /// What the type of the filesystem has after a dot.
        pub subtype: Option<Bytes>,
        /// The requests that the server does not know, a bit for each opcode.
        pub lacks: u64,
        /// The server may be asked to give a request up.
        pub is_interruptible: bool,
        /// The numbers of the last request and of the last open file whose
        /// events the server was asked for, and that of the next device. None
        /// is used twice.
        pub last_request: u64,
        pub last_watch: u64,
        pub next_device: u32,
        /// Makes the names under which the server knows owners of locks that are
        /// not among the [`FuseLockOwners`].
        pub key: [u32; 4],
    }

    /// What the answer to `INIT` came to, as `struct fuse_init_out` has it.
    pub struct FuseSession {
        pub minor: u32,
        pub flags: u64,
        /// In bytes.
        pub readahead: u32,
        pub max_write: u32,
        pub max_pages: u32,
        pub max_background: u32,
        pub congestion_threshold: u32,
        /// In nanoseconds.
        pub time_step: u32,
        /// The seconds that the server has for a request, or 0 for any number.
        pub timeout: u32,
    }

    /// Files of one server that the kernel knows, in the order of their numbers.
    /// There may be several sections for one, one after the other.
    pub struct FuseFiles {
        /// The number of the connection.
        pub connection: u64,
        pub files: Vec<FuseFile>,
    }

    pub struct FuseFile {
        pub number: u64,
        /// What the server calls it, and which one of those with that name.
        pub id: u64,
        pub generation: u64,
        /// How many times the server counts that it was looked up.
        pub lookups: u64,
        pub attributes: FuseAttributes,
        /// The server does not know the times of the last changes yet.
        pub owes_times: bool,
        /// The server has another file under that name, and this one is of no
        /// use any more.
        pub is_stale: bool,
        /// It is a directory without a name.
        pub is_removed: bool,
        /// The error that whoever closes it next hears of, or 0.
        pub lost: u32,
    }

    /// What the server said of a file last, as `struct fuse_attr` has it.
    pub struct FuseAttributes {
        pub number: u64,
        pub mode: u32,
        pub links: u32,
        pub user: u32,
        pub group: u32,
        pub size: u64,
        pub blocks: u64,
        pub accessed: FileTime,
        pub modified: FileTime,
        pub changed: FileTime,
        /// The major and the minor number of a device.
        pub node: [u32; 2],
        pub block_size: u32,
    }

    /// What is open of one server, and the devices that it reads and writes.
    /// There may be several sections for one, one after the other.
    pub struct FuseOpens {
        /// The number of the connection, or 0 for devices that have none yet.
        pub connection: u64,
        /// Both are in the order of their open files.
        pub opens: Vec<FuseOpen>,
        pub devices: Vec<FuseDevice>,
    }

    pub struct FuseOpen {
        /// The number of the open file.
        pub file: u32,
        /// That of the [`FuseFile`].
        pub of: u64,
        /// What the server calls it, unless it does not want to hear of it.
        pub handle: Option<u64>,
        /// The flags that the server was told, and those that it said.
        pub flags: u32,
        pub said: u32,
        /// The server emptied the file as it opened it.
        pub is_emptied: bool,
        /// What the server knows it by that tells of its events.
        pub watch: Option<u64>,
    }

    /// An opened `/dev/fuse`.
    pub struct FuseDevice {
        /// The number of the open file.
        pub file: u32,
        /// What the connection knows it by.
        pub number: u32,
        /// The user namespace that it was opened in.
        pub opener: u32,
        /// Whoever mounts waits until the server has started.
        pub starts_first: bool,
    }

    /// Who may have locks that a server keeps itself, with the names that it
    /// knows them by. There may be several sections for one server, one after
    /// the other.
    pub struct FuseLockOwners {
        /// The number of the connection.
        pub connection: u64,
        /// Both are in the order of their numbers.
        pub tables: Vec<FuseLockTable>,
        pub files: Vec<FuseLockFile>,
    }

    /// Processes with one table of descriptors.
    pub struct FuseLockTable {
        /// The number of the [`super::Descriptors`].
        pub descriptors: u32,
        pub name: u64,
    }

    /// An open file.
    pub struct FuseLockFile {
        /// That of the [`FuseOpen`].
        pub file: u32,
        pub name: u64,
        /// The server is to let go of the lock on the whole file once it closes.
        pub is_whole: bool,
    }
}

choices! {
    pub enum FuseLife {
        1 => Serves,
        /// The server's first answer was of no use, and it gets no request.
        2 => Refused,
        /// Whether readers hear that somebody ended it.
        3 => Over(bool),
    }
}

impl FuseFile {
    /// The number of the file that a filesystem shows at its top, and what
    /// every server calls that.
    pub const ROOT: u64 = 1;
}

impl FuseFiles {
    /// How many fit into one section.
    pub const MOST: usize = (section::MOST_BYTES - Self::LEAST) / FuseFile::LEAST;
}

impl FuseOpens {
    /// How many opens and devices together fit into one section.
    pub const MOST: usize = {
        let largest = FuseOpen::LEAST + 2 * u64::LEAST;
        (section::MOST_BYTES - Self::LEAST) / largest
    };
}

impl FuseLockOwners {
    /// How many tables and files together fit into one section.
    pub const MOST: usize = (section::MOST_BYTES - Self::LEAST) / FuseLockFile::LEAST;
}
