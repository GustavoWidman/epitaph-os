//! Open files with a place in a filesystem, whom any open file signals, the
//! locks that programs have on files, what `inotify` watches, and the open files
//! that mappings keep.

use alloc::vec::Vec;

use super::{End, Place};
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
        /// The open that it comes from created the file, which
        /// `F_CREATED_QUERY` tells.
        pub created: bool,
        /// `inotify` hears of nothing that is done through it.
        pub is_unheard: bool,
        /// It was opened while an overlay had its data in a layer below. They
        /// were copied since, and what is mapped through it stays the old file.
        pub is_from_below: bool,
        /// The error of data that the file lost and that somebody heard of, but
        /// not this one, which its next `fsync` returns; or 0. Then the same
        /// for the whole filesystem and `syncfs`.
        pub errors: [u32; 2],
    }

    /// An end of a pipe that has a name in a filesystem.
    pub struct Fifo {
        pub node: Node,
        pub end: End,
    }

    /// A file that the kernel writes as somebody reads it, such as those in
    /// `/proc`.
    pub struct Written {
        pub node: Node,
        /// The network namespace whose setting it holds. [`INITIAL`] also if it
        /// holds none of a network.
        ///
        /// [`INITIAL`]: super::INITIAL
        pub net: u32,
        /// Where the last read ended. One that goes on there gets the rest of
        /// the same text, which is in [`Unread`].
        pub end: u64,
        /// That was the end of the text.
        pub is_over: bool,
        /// It says something else than it did, and `poll` has not told yet.
        pub has_news: bool,
        /// Of one that is about the memory of a process.
        pub memory: Option<OfMemory>,
    }

    pub struct OfMemory {
        /// The process still has the memory that it had when somebody opened
        /// the file. If not, there is nothing more to read of it.
        pub is_there: bool,
        /// Who opened it may know where in the machine the pages are.
        pub shows_frames: bool,
        /// What `/proc/<pid>/auxv` says, whether or not the memory is there.
        pub auxv: Bytes,
    }

    /// Text that somebody is about to read. There may be several for one file,
    /// one after the other, as a section has [so much](Unread::MOST) at the
    /// most.
    pub struct Unread {
        pub file: u32,
        pub text: Bytes,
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
        /// The process that took it, which may have ended. It is -1 for one that
        /// `fcntl` took for the open file, and for one of `flock` in version 1,
        /// which did not say.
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

    /// An instance of `inotify`.
    pub struct Watcher {
        /// The user whose limits count it.
        pub user: u32,
        /// How many events it holds for its reader before it drops more.
        pub limit: u32,
        /// The last descriptor that a watch got. None is given out twice.
        pub last: i32,
    }

    /// What an instance watches. There may be several for one, one after the
    /// other, as each has [so many](Watches::MOST) at the most.
    pub struct Watches {
        pub file: u32,
        /// In the order of their descriptors.
        pub watches: Vec<Watch>,
    }

    pub struct Watch {
        pub descriptor: i32,
        /// `IN_*`: the events, and `IN_EXCL_UNLINK` and `IN_ONESHOT`.
        pub mask: u32,
        /// One on a disk or in memory.
        pub filesystem: u32,
        pub inode: u64,
    }

    /// What an instance heard and nobody read, the oldest first. There may be
    /// several for one, one after the other, as each has
    /// [so many](Heard::MOST) at the most.
    pub struct Heard {
        pub file: u32,
        pub events: Vec<Event>,
    }

    pub struct Event {
        /// The descriptor of the watch, which may be over, or -1 for the event
        /// that says that others were dropped.
        pub watch: i32,
        /// `IN_*`.
        pub mask: u32,
        /// What the two halves of a rename have in common, or 0.
        pub cookie: u32,
        /// The entry of the directory that it happened to, or nothing.
        pub name: Bytes,
    }

    /// An object that shows a file through one that is open, which stays so for
    /// as long as anybody maps the object, with its locks. An object of a file
    /// without this is private to those that map it, and nobody has the file open
    /// for it.
    pub struct MappedFile {
        pub object: u32,
        /// The open file, which has the place of the object.
        pub file: u32,
        /// Programs share the object and may store to the file. As long as they
        /// do, nobody can seal it against that.
        pub takes_stores: bool,
    }
}

choices! {
    /// 0 stands for a thread, a process or a group that is gone.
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

impl Unread {
    /// How many bytes fit into one section.
    pub const MOST: usize = section::MOST_BYTES - Self::LEAST;
}

impl Watches {
    /// How many fit into one section.
    pub const MOST: usize = (section::MOST_BYTES - Self::LEAST) / Watch::LEAST;
}

impl Event {
    /// The longest name.
    pub const NAME: usize = 255;
}

impl Heard {
    /// How many fit into one section, whatever their names.
    pub const MOST: usize = (section::MOST_BYTES - Self::LEAST) / (Event::LEAST + Event::NAME);
}
