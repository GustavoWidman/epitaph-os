//! Open files with a place in a filesystem, whom any open file signals, and
//! the locks that programs have on files.

use alloc::vec::Vec;

use super::Place;
use crate::{
    section,
    wire::{choices, fields, Bytes, Field},
};

fields! {
    /// A file, a directory, or a device that a place in a filesystem leads to.
    /// With `O_PATH` it stands for that place alone.
    pub struct Node {
        pub place: Place,
        /// Where the next read or write is. That of a directory says where its
        /// listing goes on.
        pub position: u64,
        /// The last name in the listing, if others may have the same position.
        pub listed: Bytes,
        /// The credentials of the thread that opened it by a name, or 0.
        pub opener: u32,
        /// `LANDLOCK_ACCESS_FS_*` that the opener had.
        pub rights: u64,
        /// It keeps others from running the file as a program.
        pub is_writer: bool,
        /// `inotify` hears of nothing that is done through it.
        pub is_unheard: bool,
        /// The error of data that the file lost and that somebody heard of, but
        /// not this one, which its next `fsync` returns; or 0. Then the same
        /// for the whole filesystem and `syncfs`.
        pub errors: [u32; 2],
    }

    /// Whom an open file signals, and with what.
    pub struct Notice {
        /// That of `F_SETSIG`, or 0.
        pub signal: u32,
        /// The descriptor that the signal names, or -1.
        pub descriptor: i32,
        pub to: Hearer,
        /// Who chose that. Only whom they may signal hears of the file.
        pub chooser: Option<Chooser>,
    }

    pub struct Chooser {
        pub credentials: u32,
        /// 0 for one that ended.
        pub process: i32,
    }

    /// Locks of one owner on a file. There may be several for both, one after
    /// the other, as each has [so many](Locks::MOST) at the most.
    pub struct Locks {
        /// An open file of it, whose own the locks are if `descriptors` is 0.
        pub file: u32,
        /// The table through which `F_SETLK` took them, or 0.
        pub descriptors: u32,
        /// They are of `flock`, which those of `fcntl` do not see.
        pub is_whole: bool,
        /// In the order of their bytes, of which each is in one.
        pub locks: Vec<Lock>,
    }

    pub struct Lock {
        pub first: u64,
        pub last: u64,
        pub is_exclusive: bool,
        /// The process that took it, which may have ended, or -1 for one of the
        /// file's own.
        pub process: i32,
    }

    pub struct Lease {
        pub file: u32,
        /// The process that took it.
        pub process: i32,
        pub is_exclusive: bool,
        /// When it has to let others read, and when it is over, if somebody waits
        /// for that. The largest number is never.
        pub shared_at: Option<u64>,
        pub over_at: Option<u64>,
    }
}

choices! {
    pub enum Hearer {
        0 => Nobody,
        1 => Thread(i32),
        2 => Process(i32),
        3 => Group(i32),
    }
}

impl Locks {
    /// How many fit into one section.
    pub const MOST: usize = (section::MOST_BYTES - Self::LEAST) / Lock::LEAST;
}
