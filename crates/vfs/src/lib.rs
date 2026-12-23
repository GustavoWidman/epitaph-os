//! The virtual filesystem: inodes, dentries, mounts, path resolution, open
//! file descriptions, descriptor tables, tmpfs, and initramfs unpacking.
//!
//! The kernel owns one [`Vfs`], shares an [`FsContext`] and an [`FdTable`]
//! between the tasks that `clone` says share them, and implements
//! [`Host`], [`SpecialFiles`], and [`FileOps`] for what only it can provide:
//! time, device drivers, and pipes.
//!
//! The crate keeps two things for the whole system: the dentries looked up
//! last and the [`inotify`] watches.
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
mod fdtable;
mod file;
pub mod flags;
mod hold;
mod idmap;
mod initramfs;
mod inode;
pub mod inotify;
mod line;
mod lock;
mod mount;
mod mount_ns;
mod names;
mod page;
mod page_index;
mod path;
mod propagation;
mod shared_dirs;
mod tag;
pub mod tmpfs;
mod vfs;
mod walk;
mod write_errors;
mod xattr;

pub use abi::Errno;
pub use cred::Cred;

pub use self::access::Access;
pub use self::acl::{Acl, AclEntries, AclKind, Acls};
pub use self::cpus::init_cpus;
pub use self::fdtable::{CloseHook, FdTable, Reserved, DEFAULT_NOFILE, NR_OPEN};
pub use self::file::{
    gathered, same_watcher, AccessMode, AnonymousInode, DeviceUse, FileOps, Gather, OpenFile,
    OwnedInode, PollEvents, PollHead, SpecialFiles, Watcher, Whence,
};
pub use self::initramfs::{unpack_initramfs, UnpackError};
pub use self::inode::{
    holder_of, Arrival, Cached, Change, Dev, DirEntry, DirectIo, FileSystem, FileType, FileUsage,
    FsStats, Handle, Host, Inode, LastWrites, Metadata, NewNode, NodeKind, RenameMode, SetAttr,
    TimeSet, TrimRange, WriteAt, S_ISGID, S_ISUID, S_ISVTX, WHITEOUT_DEV, XATTR_CREATE,
    XATTR_REPLACE,
};
pub use self::line::{Line, Watchers};
pub use self::lock::{Lock, LockKind, LockWaiters, Locks, Span, LAST_BYTE};
pub use self::mount::MountFlags;
pub use self::mount_ns::{MountNs, NewMount};
pub use self::names::{init as init_names, Known};
pub use self::page::{Page, PAGE_SIZE};
pub use self::page_index::{PageMap, PageSet};
pub use self::path::{Changing, FsContext, Path, PeerGroups, Running, Swapping};
pub use self::propagation::Propagation;
pub use self::shared_dirs::{
    PROTECTED_FIFOS, PROTECTED_HARDLINKS, PROTECTED_REGULAR, PROTECTED_SYMLINKS,
};
pub use self::tag::{Serial, Tag};
pub use self::vfs::{Caller, OpenChecks, Vfs, RENAME_EXCHANGE, RENAME_NOREPLACE, RENAME_WHITEOUT};
pub use self::write_errors::{Told, WriteErrors};
pub use self::xattr::Xattrs;

pub type Result<T> = core::result::Result<T, Errno>;

/// What a task waiting for a lock held across disk I/O does meanwhile:
/// the kernel sets it to give the CPU to another task, so the holder can
/// run and finish. Until it is set, a waiter spins.
static RELAX: spin::Once<fn()> = spin::Once::new();
static PAUSE: spin::Once<fn()> = spin::Once::new();
static ENDING: spin::Once<fn()> = spin::Once::new();

/// Sets what a task waiting for a VFS lock held across I/O does between
/// tries.
pub fn set_relax(relax: fn()) {
    RELAX.call_once(|| relax);
}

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

/// Something goes whose end may wait.
fn ending() {
    if cfg!(debug_assertions) {
        if let Some(ending) = ENDING.get() {
            ending();
        }
    }
}

fn pause() {
    if let Some(pause) = PAUSE.get() {
        pause();
    }
}

/// The relax strategy of the locks a filesystem call may hold while it
/// sleeps on a disk.
pub struct Yield;

impl spin::RelaxStrategy for Yield {
    fn relax() {
        match RELAX.get() {
            Some(relax) => relax(),
            None => core::hint::spin_loop(),
        }
    }
}

/// A lock held across calls into a filesystem that may sleep.
pub type SleepyMutex<T> = spin::mutex::Mutex<T, Yield>;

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
