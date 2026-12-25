//! What an autofs has besides its options: the daemon that mounts something in
//! it, what that has yet to answer, and what it has made there.

use alloc::vec::Vec;

use super::FileTime;
use crate::{
    section,
    wire::{choices, fields, Bytes, Field},
};

/// The type of the [`super::KernelFilesystem`] that each is.
pub const AUTOFS: &[u8] = b"autofs";
/// The number of the root of each.
pub const AUTOFS_ROOT: u64 = 1;

fields! {
    pub struct Autofs {
        pub filesystem: u32,
        pub root: AutofsPlace,
        /// The place that the next name in the root gets.
        pub next_place: u64,
        /// The numbers that the next file and the next request get. None is
        /// used twice.
        pub next_inode: u64,
        pub next_token: u32,
        /// After how many seconds without a use a mount is idle. 0 for never.
        pub timeout: u64,
        /// The group of processes that have the directories as they are.
        pub group: i32,
        pub daemon: Option<AutofsDaemon>,
        /// By their tokens.
        pub requests: Vec<AutofsRequest>,
    }

    pub struct AutofsDaemon {
        /// The end of a pipe that the kernel writes requests to.
        pub file: u32,
        /// The descriptor that the daemon had for it, which only tells people.
        pub descriptor: i32,
    }

    /// One that the daemon has read, or that waits in the pipe.
    pub struct AutofsRequest {
        pub token: u32,
        /// What it is for, from the root on.
        pub name: Bytes,
        /// To unmount what is there, and not to mount something.
        pub is_expiry: bool,
        /// Who answers for the one that asked.
        pub user: u32,
        /// Those for whom something is mounted.
        pub owner: [u32; 2],
        /// How many threads wait for the answer. They make their call again.
        pub visitors: u32,
    }

    /// Directories and symbolic links in an autofs, by the directory that each
    /// is in and then by its place there.
    pub struct AutofsFiles {
        pub filesystem: u32,
        pub files: Vec<AutofsFile>,
    }

    pub struct AutofsFile {
        pub inode: u64,
        /// It came before what is in it.
        pub directory: u64,
        pub place: u64,
        pub name: Bytes,
        pub node: AutofsNode,
        pub own: AutofsPlace,
    }

    /// What changes of a file.
    pub struct AutofsPlace {
        /// The permissions, without the type.
        pub mode: u32,
        pub user: u32,
        pub group: u32,
        pub accessed: FileTime,
        pub modified: FileTime,
        pub changed: FileTime,
        /// Those for whom something was mounted here last.
        pub mounted_for: [u32; 2],
        pub used_at: u64,
        /// After how many seconds without a use it is idle, if that is not what
        /// the autofs says.
        pub timeout: Option<u64>,
    }
}

choices! {
    pub enum AutofsNode {
        /// The place that the next name in it gets.
        1 => Directory(u64),
        /// Where a symbolic link leads.
        2 => Link(Bytes),
    }
}

impl AutofsFiles {
    /// The most files that one section has room for, with the longest names and
    /// links.
    pub const MOST: usize = {
        let largest = AutofsFile::LEAST + u64::LEAST + 255 + 4095;
        (section::MOST_BYTES - Self::LEAST) / largest
    };
}
