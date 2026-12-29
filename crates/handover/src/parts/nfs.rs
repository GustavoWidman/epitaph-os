//! Mounts of NFS: what the server knows the kernel by, the files that somebody
//! has with their handles, and what is open and locked at the server. All of
//! it goes on there, and no program opens or locks anything anew.

use alloc::vec::Vec;

use super::FileTime;
use crate::{
    section,
    wire::{fields, Bytes, Field},
};

/// The types of the [`super::KernelFilesystem`] that each is. Its files are
/// found by the numbers that they have in the record.
pub const NFS: [&[u8]; 2] = [b"nfs", b"nfs4"];

fields! {
    /// What a mount of NFS has besides its options, which say where the server
    /// is. Each has a client of its own.
    pub struct NfsMount {
        pub filesystem: u32,
        /// The credentials of who mounted it.
        pub mounter: u32,
        /// The network namespace that leads to the server.
        pub net: u32,
        /// The longest name that the server takes.
        pub most_name: u32,
        /// The attributes that it has, and those that may be set while a file
        /// is made for its maker alone, a bit for each.
        pub supported: [u32; 3],
        pub exclusive: [u32; 3],
        /// The filesystems of the server that files were found in.
        pub devices: Vec<NfsDevice>,
        /// The number of the next file. None is used twice.
        pub next_file: u64,
        /// The numbers in the name of the next client, and in that which the
        /// next file gets that is removed while it is open. All mounts take
        /// them from one row.
        pub next_client: u64,
        pub next_hidden: u64,
        pub client: NfsClient,
    }

    pub struct NfsDevice {
        /// What the server tells it by (`fsid4`).
        pub id: [u64; 2],
        /// The device number that `stat` shows for its files.
        pub device: u64,
    }

    /// What the server knows the kernel by (RFC 8881, section 2.4).
    pub struct NfsClient {
        pub name: Bytes,
        /// It is the same as long as nothing is lost that the server has for
        /// the client.
        pub verifier: [u8; 8],
        /// The number that the server gave it, and that of its next
        /// CREATE_SESSION.
        pub number: u64,
        pub sequence: u32,
        /// Stands for the names within which state means something.
        pub scope: u64,
        /// The number of the next owner of locks. None is used twice.
        pub next_owner: u64,
        /// How long the server keeps what a silent client has, and when it
        /// heard of this one, in nanoseconds of the monotonic clock.
        pub lease: u64,
        pub renewed: u64,
        /// The one that goes on. Without it the next kernel makes another, and
        /// has all that is open and locked in there.
        pub session: Option<NfsSession>,
        /// One that is not in use any more, of which the server has to hear.
        pub old_session: Option<[u8; 16]>,
    }

    pub struct NfsSession {
        pub id: [u8; 16],
        /// How many calls there were, from which the number of the next
        /// follows.
        pub calls: u32,
        /// The number of the next request in each slot, and how many of them
        /// the server wants to see used.
        pub slots: Vec<u32>,
        pub limit: u32,
        /// Those in which the server calls.
        pub back: Vec<NfsBackSlot>,
    }

    pub struct NfsBackSlot {
        /// The number of the last call.
        pub sequence: u32,
        /// What became of its operations, which the server may ask for again.
        pub statuses: Vec<u32>,
    }

    /// Files of one mount that somebody has, and the directories above them, in
    /// the order of their numbers. There may be several sections for one, one
    /// after the other.
    pub struct NfsFiles {
        pub filesystem: u32,
        pub files: Vec<NfsFile>,
    }

    pub struct NfsFile {
        pub number: u64,
        /// What the server calls it.
        pub handle: Bytes,
        /// The device number that `stat` shows.
        pub device: u64,
        pub attributes: NfsAttributes,
        /// What the server wants back with a place in the listing of a
        /// directory.
        pub listing: [u8; 8],
        /// The name that it has at the server while it is only open.
        pub hidden: Option<NfsHidden>,
    }

    /// What the server said of a file. Only what `has` says that it said means
    /// something.
    pub struct NfsAttributes {
        /// A bit for each.
        pub has: [u32; 3],
        /// `nfs_ftype4`.
        pub kind: u32,
        pub change: u64,
        pub size: u64,
        pub space_used: u64,
        /// Its filesystem and its number there.
        pub filesystem: [u64; 2],
        pub number: u64,
        /// The number of the directory that its filesystem is mounted on.
        pub mounted_on: u64,
        pub mode: u32,
        pub links: u32,
        /// Nothing for a name that is no number.
        pub user: Option<u32>,
        pub group: Option<u32>,
        /// The major and the minor number of a device.
        pub node: [u32; 2],
        pub born: FileTime,
        pub accessed: FileTime,
        pub modified: FileTime,
        pub changed: FileTime,
    }

    pub struct NfsHidden {
        /// The number of the directory.
        pub directory: u64,
        pub name: Bytes,
    }

    /// What one mount has open at its server, and who has it open here. There
    /// may be several sections for one, one after the other.
    pub struct NfsOpens {
        pub filesystem: u32,
        /// In the order of their numbers.
        pub opens: Vec<NfsOpen>,
        /// In the order of their open files.
        pub openings: Vec<NfsOpening>,
    }

    /// All that one user has open of a file.
    pub struct NfsOpen {
        pub number: u32,
        /// The user, as `fsuid` has it.
        pub owner: u64,
        /// The number of the [`NfsFile`].
        pub file: u64,
        pub state: NfsState,
        /// What the server has it open for: 1 to read, 2 to write, 3 for both.
        pub held: u32,
    }

    /// What the server calls an open or the locks of one owner.
    pub struct NfsState {
        /// Goes up with each change.
        pub sequence: u32,
        pub other: [u8; 12],
    }

    pub struct NfsOpening {
        /// The number of the open file.
        pub file: u32,
        /// That of the [`NfsOpen`].
        pub open: u32,
        /// What it has it open for.
        pub access: u32,
        /// The credentials of who opened it, in whose name the server is asked.
        /// A program that runs is opened by nobody else.
        pub user: u32,
        /// The next write through it fails, as changes of the file were lost.
        pub is_unheard: bool,
    }

    /// Who has locks at the server of one mount. Which bytes those are is with
    /// the other locks. There may be several sections for one, one after the
    /// other.
    pub struct NfsLocks {
        pub filesystem: u32,
        /// In the order of their names.
        pub owners: Vec<NfsLockOwner>,
        /// In the order of the names, and of the open files of each.
        pub through: Vec<NfsLockedThrough>,
    }

    /// The locks of one owner on a file.
    pub struct NfsLockOwner {
        /// What the server knows it by.
        pub name: u64,
        /// The number of the [`NfsOpen`].
        pub open: u32,
        /// Nothing if the server never gave it a lock.
        pub state: Option<NfsState>,
        /// As in [`super::Locks`].
        pub file: u32,
        pub descriptors: u32,
        pub is_whole: bool,
    }

    /// An open file that a lock was taken through, which fails if the server
    /// loses that.
    pub struct NfsLockedThrough {
        pub name: u64,
        pub file: u32,
    }
}

impl NfsMount {
    /// The number of the file that it shows at its top.
    pub const ROOT: u64 = 1;
}

impl NfsSession {
    /// The most slots that a client and a server may use, and the most in which
    /// the server calls.
    pub const SLOTS: usize = 64;
    pub const BACK_SLOTS: usize = 4;
}

impl NfsBackSlot {
    /// The most operations of a call whose results are kept.
    pub const STATUSES: usize = 3;
}

impl NfsFile {
    /// The longest handle.
    pub const HANDLE: usize = 128;
}

impl NfsHidden {
    /// The longest name.
    pub const NAME: usize = 255;
}

impl NfsFiles {
    /// How many fit into one section, whatever their handles and names.
    pub const MOST: usize = {
        let hidden = NfsHidden::LEAST + NfsHidden::NAME;
        let largest = NfsFile::LEAST + NfsFile::HANDLE + 2 * u32::LEAST + hidden;
        (section::MOST_BYTES - Self::LEAST) / largest
    };
}

impl NfsOpens {
    /// How many opens and openings together fit into one section.
    pub const MOST: usize = (section::MOST_BYTES - Self::LEAST) / NfsOpen::LEAST;
}

impl NfsLocks {
    /// How many owners and open files together fit into one section.
    pub const MOST: usize = {
        let largest = NfsLockOwner::LEAST + NfsState::LEAST;
        (section::MOST_BYTES - Self::LEAST) / largest
    };
}
