//! Filesystems that are in memory only. All of one is in the record but the
//! bytes of its files, which stay in their pages.
//!
//! Inodes, names and attributes of all these filesystems are in several
//! sections each, in one order that goes on from section to section.

use alloc::vec::Vec;

use crate::wire::{choices, fields, Bytes};

fields! {
    pub struct MemoryFilesystem {
        pub number: u32,
        /// Its type as `/proc/mounts` has it, such as `tmpfs`.
        pub kind: Bytes,
        /// The device number, as `stat` shows it.
        pub device: u64,
        pub uuid: [u8; 16],
        /// The inode of its root.
        pub root: u64,
        /// The number that the next inode gets. None is used twice.
        pub next_inode: u64,
        /// The most pages and inodes.
        pub pages: Limit,
        pub inodes: Limit,
        /// What the root was made with, as the mount options say.
        pub mode: u32,
        pub user: u32,
        pub group: u32,
        /// `noswap`.
        pub is_never_swapped: bool,
        /// Which of the inode flags `SYNC` and `DIRSYNC` every file has.
        pub synchrony: u32,
        /// Of a hugetlbfs alone, whose files never have a page.
        pub huge: Option<HugePages>,
    }

    /// What a hugetlbfs was mounted with, in huge pages.
    pub struct HugePages {
        pub most: Option<u64>,
        pub least: Option<u64>,
    }

    pub struct Limit {
        /// 0 for none.
        pub most: u64,
        /// Nobody asked for it, so the mount options do not name it.
        pub is_usual: bool,
    }

    /// Inodes of one filesystem, in the order of their numbers.
    pub struct MemoryInodes {
        pub filesystem: u32,
        pub inodes: Vec<MemoryInode>,
    }

    pub struct MemoryInode {
        pub inode: u64,
        pub node: MemoryNode,
        /// The permissions, without the type.
        pub mode: u32,
        pub user: u32,
        pub group: u32,
        /// As `stat` shows them.
        pub links: u32,
        /// It has no name, and `linkat` may give it one.
        pub is_linkable: bool,
        /// The directory with the name that it got last, or 0 if that is gone.
        /// The root is in itself.
        pub above: u64,
        pub born: FileTime,
        pub accessed: FileTime,
        pub modified: FileTime,
        pub changed: FileTime,
        /// As `FS_IOC_GETFLAGS` has them.
        pub flags: u32,
        /// `name_to_handle_at` told of it, so a handle has to find it.
        pub is_handed_out: bool,
        /// The access list and the one that new files in a directory get, as
        /// the values of their extended attributes, or nothing.
        pub access: Bytes,
        pub default_access: Bytes,
    }

    /// By the wall clock.
    pub struct FileTime {
        pub seconds: i64,
        pub nanos: u32,
    }

    /// What `chmod`, `chown` and `utimensat` change of a file that the kernel
    /// makes itself.
    pub struct Owned {
        /// The permissions, without the type.
        pub mode: u32,
        pub user: u32,
        pub group: u32,
        pub accessed: FileTime,
        pub modified: FileTime,
        pub changed: FileTime,
    }

    pub struct MemoryFile {
        pub len: u64,
        /// `F_SEAL_*`.
        pub seals: u32,
        /// The object that has its pages, or 0 for a file without any. A page
        /// that is not there is one of zeroes.
        pub object: u32,
    }

    /// Names in directories of one filesystem, by directory and then by
    /// cookie.
    pub struct MemoryNames {
        pub filesystem: u32,
        pub names: Vec<MemoryName>,
    }

    pub struct MemoryName {
        pub directory: u64,
        /// Its place in the directory, as `getdents64` counts them.
        pub cookie: u64,
        pub name: Bytes,
        pub inode: u64,
    }

    /// Extended attributes of inodes of one filesystem, by inode and then by
    /// name.
    pub struct MemoryAttributes {
        pub filesystem: u32,
        pub attributes: Vec<MemoryAttribute>,
    }

    pub struct MemoryAttribute {
        pub inode: u64,
        /// With its namespace, such as `user.`.
        pub name: Bytes,
        pub value: Bytes,
    }
}

choices! {
    pub enum MemoryNode {
        1 => File(MemoryFile),
        /// The cookie that the next name in it gets.
        2 => Directory(u64),
        /// Where a symbolic link leads.
        3 => Link(Bytes),
        /// With their device numbers, as `stat` shows them.
        4 => CharDevice(u64),
        5 => BlockDevice(u64),
        6 => Fifo,
        7 => Socket,
    }
}
