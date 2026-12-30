//! The structures and numbers of the protocol, as `linux/fuse.h` has them.
//!
//! Every structure is a row of numbers with its padding spelled out, so it
//! is read and written field by field.

use alloc::{string::String, vec::Vec};

pub const MAJOR: u32 = 7;
pub const MINOR: u32 = 45;
/// The number of the root, which no lookup may give.
pub const ROOT: u64 = 1;
/// The least a server must offer to read a request into.
pub const MIN_READ: usize = 8192;

/// The bit of a request's number that marks an interrupt of it.
pub const INTERRUPT_BIT: u64 = 1;
/// The bit that marks a request a server is sent once more.
pub const RESEND_BIT: u64 = 1 << 63;

/// What has a fixed form on the wire.
pub trait Wire: Sized {
    const SIZE: usize;

    fn put(&self, out: &mut Vec<u8>);

    /// Takes the value off the front of `from`. `None` if that is too short.
    fn take(from: &mut &[u8]) -> Option<Self>;

    /// The value that `bytes` starts with.
    fn read(mut bytes: &[u8]) -> Option<Self> {
        Self::take(&mut bytes)
    }

    fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::SIZE);
        self.put(&mut out);
        out
    }
}

macro_rules! numbers {
    ($($ty:ty)*) => {$(
        impl Wire for $ty {
            const SIZE: usize = size_of::<$ty>();

            fn put(&self, out: &mut Vec<u8>) {
                out.extend_from_slice(&self.to_ne_bytes());
            }

            fn take(from: &mut &[u8]) -> Option<Self> {
                let (value, rest) = from.split_first_chunk()?;
                *from = rest;
                Some(<$ty>::from_ne_bytes(*value))
            }
        }
    )*};
}

numbers!(u16 u32 i32 u64 i64);

impl<T: Wire + Copy + Default, const N: usize> Wire for [T; N] {
    const SIZE: usize = T::SIZE * N;

    fn put(&self, out: &mut Vec<u8>) {
        for value in self {
            value.put(out);
        }
    }

    fn take(from: &mut &[u8]) -> Option<Self> {
        let mut values = [T::default(); N];
        for value in &mut values {
            *value = T::take(from)?;
        }
        Some(values)
    }
}

macro_rules! structures {
    ($($(#[$meta:meta])* $name:ident { $($field:ident: $ty:ty,)* })*) => {$(
        $(#[$meta])*
        #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
        pub struct $name {
            $(pub $field: $ty,)*
        }

        impl Wire for $name {
            const SIZE: usize = 0 $(+ <$ty as Wire>::SIZE)*;

            fn put(&self, out: &mut Vec<u8>) {
                $(self.$field.put(out);)*
            }

            fn take(from: &mut &[u8]) -> Option<Self> {
                Some($name { $($field: Wire::take(from)?,)* })
            }
        }
    )*};
}

structures! {
    /// What every request starts with.
    InHeader {
        len: u32, opcode: u32, unique: u64, nodeid: u64, uid: u32, gid: u32,
        pid: u32, extensions: u16, padding: u16,
    }
    /// What every answer and notification starts with.
    OutHeader { len: u32, error: i32, unique: u64, }

    Attr {
        ino: u64, size: u64, blocks: u64, atime: u64, mtime: u64, ctime: u64,
        atime_nsec: u32, mtime_nsec: u32, ctime_nsec: u32, mode: u32,
        nlink: u32, uid: u32, gid: u32, rdev: u32, blksize: u32, flags: u32,
    }
    SxTime { sec: i64, nsec: u32, reserved: i32, }
    Statx {
        mask: u32, blksize: u32, attributes: u64, nlink: u32, uid: u32,
        gid: u32, mode: u16, spare: u16, ino: u64, size: u64, blocks: u64,
        attributes_mask: u64, atime: SxTime, btime: SxTime, ctime: SxTime,
        mtime: SxTime, rdev_major: u32, rdev_minor: u32, dev_major: u32,
        dev_minor: u32, spare2: [u64; 14],
    }

    InitIn {
        major: u32, minor: u32, max_readahead: u32, flags: u32, flags2: u32,
        unused: [u32; 11],
    }
    InitOut {
        major: u32, minor: u32, max_readahead: u32, flags: u32,
        max_background: u16, congestion_threshold: u16, max_write: u32,
        time_gran: u32, max_pages: u16, map_alignment: u16, flags2: u32,
        max_stack_depth: u32, request_timeout: u16, unused: [u16; 11],
    }

    EntryOut {
        nodeid: u64, generation: u64, entry_valid: u64, attr_valid: u64,
        entry_valid_nsec: u32, attr_valid_nsec: u32, attr: Attr,
    }
    AttrOut { valid: u64, valid_nsec: u32, padding: u32, attr: Attr, }
    StatxOut {
        valid: u64, valid_nsec: u32, flags: u32, spare: [u64; 2], stat: Statx,
    }
    ForgetIn { nlookup: u64, }
    BatchForgetIn { count: u32, padding: u32, }
    /// One node of a batch: `nlookup` of its lookups are over.
    Forget { nodeid: u64, nlookup: u64, }

    GetattrIn { flags: u32, padding: u32, fh: u64, }
    StatxIn {
        getattr_flags: u32, reserved: u32, fh: u64, sx_flags: u32,
        sx_mask: u32,
    }
    SetattrIn {
        valid: u32, padding: u32, fh: u64, size: u64, lock_owner: u64,
        atime: u64, mtime: u64, ctime: u64, atime_nsec: u32, mtime_nsec: u32,
        ctime_nsec: u32, mode: u32, unused4: u32, uid: u32, gid: u32,
        unused5: u32,
    }
    MknodIn { mode: u32, rdev: u32, umask: u32, padding: u32, }
    MkdirIn { mode: u32, umask: u32, }
    RenameIn { newdir: u64, }
    Rename2In { newdir: u64, flags: u32, padding: u32, }
    LinkIn { oldnodeid: u64, }

    OpenIn { flags: u32, open_flags: u32, }
    CreateIn { flags: u32, mode: u32, umask: u32, open_flags: u32, }
    OpenOut { fh: u64, open_flags: u32, backing_id: i32, }
    ReleaseIn { fh: u64, flags: u32, release_flags: u32, lock_owner: u64, }
    FlushIn { fh: u64, unused: u32, padding: u32, lock_owner: u64, }
    ReadIn {
        fh: u64, offset: u64, size: u32, read_flags: u32, lock_owner: u64,
        flags: u32, padding: u32,
    }
    WriteIn {
        fh: u64, offset: u64, size: u32, write_flags: u32, lock_owner: u64,
        flags: u32, padding: u32,
    }
    WriteOut { size: u32, padding: u32, }
    FsyncIn { fh: u64, flags: u32, padding: u32, }
    FallocateIn { fh: u64, offset: u64, length: u64, mode: u32, padding: u32, }
    LseekIn { fh: u64, offset: u64, whence: u32, padding: u32, }
    LseekOut { offset: u64, }
    CopyIn {
        fh_in: u64, off_in: u64, nodeid_out: u64, fh_out: u64, off_out: u64,
        len: u64, flags: u64,
    }
    CopyOut { copied: u64, }
    SyncfsIn { padding: u64, }

    StatfsOut {
        blocks: u64, bfree: u64, bavail: u64, files: u64, ffree: u64,
        bsize: u32, namelen: u32, frsize: u32, padding: u32, spare: [u32; 6],
    }
    SetxattrIn { size: u32, flags: u32, setxattr_flags: u32, padding: u32, }
    GetxattrIn { size: u32, padding: u32, }
    GetxattrOut { size: u32, padding: u32, }
    AccessIn { mask: u32, padding: u32, }
    FileLock { start: u64, end: u64, kind: u32, pid: u32, }
    LkIn { fh: u64, owner: u64, lock: FileLock, flags: u32, padding: u32, }
    LkOut { lock: FileLock, }
    InterruptIn { unique: u64, }
    IoctlIn {
        fh: u64, flags: u32, cmd: u32, arg: u64, in_size: u32, out_size: u32,
    }
    IoctlOut { result: i32, flags: u32, in_iovs: u32, out_iovs: u32, }
    PollIn { fh: u64, kh: u64, flags: u32, events: u32, }
    PollOut { revents: u32, padding: u32, }

    /// What a record of a directory starts with; its name follows.
    Dirent { ino: u64, off: u64, namelen: u32, kind: u32, }

    ExtHeader { size: u32, kind: u32, }

    PollWakeup { kh: u64, }
    InvalInode { ino: u64, off: i64, len: i64, }
    InvalEntry { parent: u64, namelen: u32, flags: u32, }
    Delete { parent: u64, child: u64, namelen: u32, padding: u32, }
    Store { nodeid: u64, offset: u64, size: u32, padding: u32, }
    Retrieve { unique: u64, nodeid: u64, offset: u64, size: u32, padding: u32, }
    /// What the answer to [`Retrieve`] starts with, as large as [`WriteIn`].
    RetrieveIn {
        dummy1: u64, offset: u64, size: u32, dummy2: u32, dummy3: u64,
        dummy4: u64,
    }
    Prune { count: u32, padding: u32, spare: u64, }
}

/// The part of [`EntryOut`] and [`AttrOut`] that servers before 7.9 send.
pub const OLD_ENTRY: usize = 120;
pub const OLD_ATTR: usize = 96;
/// The part of [`StatfsOut`] that servers before 7.4 send.
pub const OLD_STATFS: usize = 48;
/// The part of [`WriteIn`] that servers before 7.9 take.
pub const OLD_WRITE: usize = 24;
/// The part of [`MknodIn`] and [`CreateIn`] that servers before 7.12 take.
pub const OLD_MAKE: usize = 8;
/// The part of [`SetxattrIn`] for servers without [`flags::SETXATTR_EXT`].
pub const OLD_SETXATTR: usize = 8;

macro_rules! opcodes {
    ($($name:ident = $number:literal,)*) => {
        /// What a request asks for.
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
        #[repr(u32)]
        pub enum Opcode {
            $($name = $number,)*
        }

        impl Opcode {
            /// The bit that stands for the request in a set of them.
            pub const fn bit(self) -> u64 {
                1 << self as u32
            }

            /// The name as the protocol writes it, such as `COPY_FILE_RANGE`.
            pub fn name(self) -> String {
                let own = match self {
                    $(Self::$name => stringify!($name),)*
                };
                let mut name = String::new();
                for (at, letter) in own.char_indices() {
                    if at > 0 && letter.is_ascii_uppercase() {
                        name.push('_');
                    }
                    name.push(letter.to_ascii_uppercase());
                }
                name
            }
        }

        // `CUSE_INIT`, which is 4096, is not among them.
        $(const _: () = assert!($number < u64::BITS);)*
    };
}

opcodes! {
    Lookup = 1,
    Forget = 2,
    Getattr = 3,
    Setattr = 4,
    Readlink = 5,
    Symlink = 6,
    Mknod = 8,
    Mkdir = 9,
    Unlink = 10,
    Rmdir = 11,
    Rename = 12,
    Link = 13,
    Open = 14,
    Read = 15,
    Write = 16,
    Statfs = 17,
    Release = 18,
    Fsync = 20,
    Setxattr = 21,
    Getxattr = 22,
    Listxattr = 23,
    Removexattr = 24,
    Flush = 25,
    Init = 26,
    Opendir = 27,
    Readdir = 28,
    Releasedir = 29,
    Fsyncdir = 30,
    Getlk = 31,
    Setlk = 32,
    Setlkw = 33,
    Access = 34,
    Create = 35,
    Interrupt = 36,
    Destroy = 38,
    Ioctl = 39,
    Poll = 40,
    NotifyReply = 41,
    BatchForget = 42,
    Fallocate = 43,
    Readdirplus = 44,
    Rename2 = 45,
    Lseek = 46,
    CopyFileRange = 47,
    Syncfs = 50,
    Tmpfile = 51,
    Statx = 52,
    CopyFileRange64 = 53,
}

/// What the two sides tell each other in `INIT` that they can do.
pub mod flags {
    pub const ASYNC_READ: u64 = 1 << 0;
    pub const POSIX_LOCKS: u64 = 1 << 1;
    pub const ATOMIC_O_TRUNC: u64 = 1 << 3;
    pub const EXPORT_SUPPORT: u64 = 1 << 4;
    pub const BIG_WRITES: u64 = 1 << 5;
    pub const DONT_MASK: u64 = 1 << 6;
    pub const SPLICE_WRITE: u64 = 1 << 7;
    pub const SPLICE_MOVE: u64 = 1 << 8;
    pub const SPLICE_READ: u64 = 1 << 9;
    pub const FLOCK_LOCKS: u64 = 1 << 10;
    pub const HAS_IOCTL_DIR: u64 = 1 << 11;
    pub const AUTO_INVAL_DATA: u64 = 1 << 12;
    pub const DO_READDIRPLUS: u64 = 1 << 13;
    pub const READDIRPLUS_AUTO: u64 = 1 << 14;
    pub const ASYNC_DIO: u64 = 1 << 15;
    pub const WRITEBACK_CACHE: u64 = 1 << 16;
    pub const NO_OPEN_SUPPORT: u64 = 1 << 17;
    pub const PARALLEL_DIROPS: u64 = 1 << 18;
    pub const HANDLE_KILLPRIV: u64 = 1 << 19;
    pub const POSIX_ACL: u64 = 1 << 20;
    pub const ABORT_ERROR: u64 = 1 << 21;
    pub const MAX_PAGES: u64 = 1 << 22;
    pub const CACHE_SYMLINKS: u64 = 1 << 23;
    pub const NO_OPENDIR_SUPPORT: u64 = 1 << 24;
    pub const EXPLICIT_INVAL_DATA: u64 = 1 << 25;
    pub const HANDLE_KILLPRIV_V2: u64 = 1 << 28;
    pub const SETXATTR_EXT: u64 = 1 << 29;
    pub const INIT_EXT: u64 = 1 << 30;
    pub const CREATE_SUPP_GROUP: u64 = 1 << 34;
    pub const HAS_EXPIRE_ONLY: u64 = 1 << 35;
    pub const DIRECT_IO_ALLOW_MMAP: u64 = 1 << 36;
    pub const NO_EXPORT_SUPPORT: u64 = 1 << 38;
    pub const HAS_RESEND: u64 = 1 << 39;
    pub const ALLOW_IDMAP: u64 = 1 << 40;
    pub const REQUEST_TIMEOUT: u64 = 1 << 42;
}

/// What a server says about a file as it opens it.
pub mod fopen {
    pub const DIRECT_IO: u32 = 1 << 0;
    pub const KEEP_CACHE: u32 = 1 << 1;
    pub const NONSEEKABLE: u32 = 1 << 2;
    pub const CACHE_DIR: u32 = 1 << 3;
    pub const STREAM: u32 = 1 << 4;
    pub const NOFLUSH: u32 = 1 << 5;
    pub const PARALLEL_DIRECT_WRITES: u32 = 1 << 6;
}

/// Which fields of [`SetattrIn`] count.
pub mod fattr {
    pub const MODE: u32 = 1 << 0;
    pub const UID: u32 = 1 << 1;
    pub const GID: u32 = 1 << 2;
    pub const SIZE: u32 = 1 << 3;
    pub const ATIME: u32 = 1 << 4;
    pub const MTIME: u32 = 1 << 5;
    pub const FH: u32 = 1 << 6;
    pub const ATIME_NOW: u32 = 1 << 7;
    pub const MTIME_NOW: u32 = 1 << 8;
    pub const LOCKOWNER: u32 = 1 << 9;
    pub const CTIME: u32 = 1 << 10;
    pub const KILL_SUIDGID: u32 = 1 << 11;
}

pub const GETATTR_FH: u32 = 1 << 0;
pub const OPEN_KILL_SUIDGID: u32 = 1 << 0;
pub const RELEASE_FLOCK_UNLOCK: u32 = 1 << 1;
pub const LK_FLOCK: u32 = 1 << 0;
pub const SETXATTR_ACL_KILL_SGID: u32 = 1 << 0;
/// The write comes out of the page cache, and its handle is a guess.
pub const WRITE_CACHE: u32 = 1 << 0;
pub const WRITE_LOCKOWNER: u32 = 1 << 1;
pub const WRITE_KILL_SUIDGID: u32 = 1 << 2;
pub const READ_LOCKOWNER: u32 = 1 << 1;
pub const FSYNC_FDATASYNC: u32 = 1 << 0;
pub const POLL_SCHEDULE_NOTIFY: u32 = 1 << 0;
pub const IOCTL_COMPAT: u32 = 1 << 0;
pub const IOCTL_RETRY: u32 = 1 << 2;
pub const IOCTL_32BIT: u32 = 1 << 3;
pub const IOCTL_DIR: u32 = 1 << 4;
pub const EXPIRE_ONLY: u32 = 1 << 0;
pub const EXT_GROUPS: u32 = 32;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes_are_those_of_linux() {
        assert_eq!(InHeader::SIZE, 40);
        assert_eq!(OutHeader::SIZE, 16);
        assert_eq!(Attr::SIZE, 88);
        assert_eq!(Statx::SIZE, 256);
        assert_eq!((InitIn::SIZE, InitOut::SIZE), (64, 64));
        assert_eq!(EntryOut::SIZE, 128);
        assert_eq!(AttrOut::SIZE, 104);
        assert_eq!(StatxOut::SIZE, 288);
        assert_eq!(SetattrIn::SIZE, 88);
        assert_eq!((ReadIn::SIZE, WriteIn::SIZE), (40, 40));
        assert_eq!(RetrieveIn::SIZE, WriteIn::SIZE);
        assert_eq!(StatfsOut::SIZE, 80);
        assert_eq!(LkIn::SIZE, 48);
        assert_eq!(IoctlIn::SIZE, 32);
        assert_eq!(Dirent::SIZE, 24);
        assert_eq!(CopyIn::SIZE, 56);
        assert_eq!(Store::SIZE, 24);
        assert_eq!(Retrieve::SIZE, 32);
        assert_eq!(Prune::SIZE, 16);
    }

    #[test]
    fn values_survive_the_wire() {
        let lock = LkIn {
            fh: 1,
            owner: u64::MAX,
            lock: FileLock {
                start: 2,
                end: 3,
                kind: 4,
                pid: 5,
            },
            flags: 6,
            padding: 0,
        };
        let bytes = lock.to_bytes();
        assert_eq!(bytes.len(), LkIn::SIZE);
        assert_eq!(LkIn::read(&bytes), Some(lock));
        assert_eq!(LkIn::read(&bytes[1..]), None);
        assert_eq!(bytes[8..16], [0xff; 8]);
    }
}
