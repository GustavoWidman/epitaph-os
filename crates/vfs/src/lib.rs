//! The virtual filesystem: inodes, dentries, mounts, path resolution, open
//! file descriptions, descriptor tables, tmpfs, and initramfs unpacking.
//!
//! The kernel owns one [`Vfs`], shares an [`FsContext`] and an [`FdTable`]
//! between the tasks that `clone` says share them, and implements
//! [`Host`], [`SpecialFiles`], and [`FileOps`] for what only it can provide:
//! time, device drivers, and pipes.
//!
//! The crate keeps two things for the whole system: the dentries looked up
//! last and the [`notify`] watches.
//!
//! A system call handler resolves names through [`Vfs`] with a [`Caller`],
//! which bundles the calling task's filesystem context, descriptor table, and
//! credentials.

#![no_std]

extern crate alloc;

mod access;
mod acl;
pub mod ahead;
mod confine;
mod cpus;
mod dentry;
pub mod directories;
pub mod dirty;
mod fdtable;
mod file;
pub mod flags;
pub mod gate;
mod hold;
mod hooks;
mod idmap;
mod initramfs;
mod inode;
mod lock;
mod mount;
mod mount_ns;
mod name_map;
mod names;
pub mod notify;
mod page;
mod page_index;
mod path;
pub mod places;
mod position;
mod propagation;
mod shared_dirs;
mod sleepy;
pub mod spans;
mod synchrony;
mod tag;
mod times;
pub mod tmpfs;
mod vfs;
mod walk;
mod watchers;
mod write_errors;
mod xattr;

pub use abi::Errno;
pub use cred::Cred;

pub use self::access::Access;
pub use self::acl::{Acl, AclEntries, AclKind, Acls};
pub use self::cpus::init_cpus;
pub use self::dentry::{dentries, dentries_in_use};
pub use self::fdtable::{CloseHook, FdTable, Reserved, DEFAULT_NOFILE, NR_OPEN};
pub use self::file::{
    gathered, read_buffered, same_watcher, AccessMode, AnonymousInode, DeviceUse, FileOps, Gather,
    OpenFile, OwnedInode, PollEvents, PollHead, SpecialFiles, Watcher, Whence,
};
pub use self::initramfs::{unpack_initramfs, UnpackError};
pub use self::inode::{
    copy_pieces, holder_of, same_object, AccessTimes, Arrival, Automount, By, Cached, Change,
    Created, Dev, DirEntry, DirectIo, FileSystem, FileType, FileUsage, Flow, FsStats, Handle, Host,
    InNameOf, Inode, LastWrites, Listing, Metadata, NameLock, NewNode, NodeKind, Refresh,
    RenameMode, RunSink, SetAttr, Shown, TimeSet, TrimRange, Way, WriteAt, LISTING_END, S_ISGID,
    S_ISUID, S_ISVTX, WHITEOUT_DEV, XATTR_CREATE, XATTR_REPLACE,
};
pub use self::lock::{
    Held as HeldLocks, KnownLocks, Lock, LockKind, LockRequest, LockWaiters, Locks, Span, LAST_BYTE,
};
pub use self::mount::MountFlags;
pub use self::mount_ns::{nothing, MountNs, NewMount, NOTHING};
pub use self::name_map::NameMap;
pub use self::names::{
    bucket_count as name_buckets, forget_idle as forget_idle_names, init as init_names, Known,
};
pub use self::page::{Page, PAGE_SIZE};
pub use self::page_index::{PageMap, PageSet, CHUNK as PAGES_PER_NODE};
pub use self::path::{Changing, FsContext, Path, PeerGroups, Running, Swapping};
pub use self::position::ForCall;
pub use self::propagation::Propagation;
pub use self::shared_dirs::{
    PROTECTED_FIFOS, PROTECTED_HARDLINKS, PROTECTED_REGULAR, PROTECTED_SYMLINKS,
};
pub use self::sleepy::{set_sleep, Sleep, SleepyGuard, SleepyMutex};
pub use self::synchrony::Synchrony;
pub use self::tag::{Serial, Tag};
pub use self::times::Times;
pub use self::vfs::{
    past_stale, Caller, OpenChecks, Vfs, RENAME_EXCHANGE, RENAME_NOREPLACE, RENAME_WHITEOUT,
};
pub use self::watchers::{WatchPlace, Watchers, Watching};
pub use self::write_errors::{Told, WriteErrors};
pub use self::xattr::{SocketXattrs, Xattrs};
pub use asked::room;

pub type Result<T> = core::result::Result<T, Errno>;

/// What a task calls in the midst of a long way, once the kernel set it.
static PAUSE: spin::Once<fn()> = spin::Once::new();
static ENDING: spin::Once<fn()> = spin::Once::new();
static ROOM: spin::Once<fn(usize) -> bool> = spin::Once::new();

/// Sets what a task calls after every few steps of a long way, with no lock
/// held, to let others run whose turn it is.
pub fn set_pause(pause: fn()) {
    PAUSE.call_once(|| pause);
}

/// Sets what is called as something goes whose end may wait, such as an open
/// file, to check that no lock is held that the wait would keep.
pub fn set_ending(ending: fn()) {
    ENDING.call_once(|| ending);
}

/// Sets what tells whether there is memory for as many bytes that a program
/// has the kernel take and that leaves enough for others. Up to 128 KiB in
/// small pieces the caller can count on, for as long as it does not wait.
pub fn set_room(room: fn(usize) -> bool) {
    ROOM.call_once(|| room);
}

/// `ENOMEM` if there is no room for `bytes` more in small pieces. A list in one
/// piece is one of [`room`].
pub fn room_for(bytes: usize) -> Result<()> {
    match ROOM.get() {
        Some(room) if !room(bytes) => Err(Errno::ENOMEM),
        _ => Ok(()),
    }
}

/// Something goes whose end may wait.
fn ending() {
    if cfg!(debug_assertions) {
        if let Some(ending) = ENDING.get() {
            ending();
        }
    }
}

/// Lets others run whose turn it is, between two steps of a long way. The
/// caller holds no spin lock.
pub fn pause() {
    if let Some(pause) = PAUSE.get() {
        pause();
    }
}

/// The longest path a caller may pass, counting the terminating NUL.
pub const PATH_MAX: usize = 4096;
/// The most bytes a `read_to` that reads through a buffer of its own moves
/// in one call, so a caller asking for a large count does not size the
/// buffer.
pub const BOUNCE_MAX: usize = 64 * 1024;
/// The longest name of one directory entry.
pub const NAME_MAX: usize = 255;
/// How many symbolic links one resolution follows before it fails with `ELOOP`.
pub const MAX_SYMLINKS: u32 = 40;

// The kernel shares all of these between CPUs.
const _: () = {
    const fn shareable<T: Send + Sync + ?Sized>() {}
    shareable::<Vfs>();
    shareable::<MountNs>();
    shareable::<FsContext>();
    shareable::<FdTable>();
    shareable::<OpenFile>();
    shareable::<Path>();
    shareable::<Cred>();
    shareable::<tmpfs::Tmpfs>();
    shareable::<dyn Inode>();
};
