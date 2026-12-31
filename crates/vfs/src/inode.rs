use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::any::Any;
use core::ops::Range;
use core::sync::atomic::{AtomicBool, AtomicI32, AtomicUsize, Ordering};
use core::time::Duration;

use abi::{FallocFlags, OpenFlags, Seals, Timespec};
use lock::Mutex;

use crate::ahead::Nearby;
use crate::names::Known;
use crate::notify::Identity;
use crate::tag::Tag;
use crate::{
    Access, Acl, AclKind, Acls, Cred, Errno, FileOps, KnownLocks, Lock, LockRequest, MountNs, Page,
    Path, PollEvents, PollHead, Result, SleepyMutex, Synchrony, Told, Watcher, WriteErrors,
};

pub const S_ISUID: u32 = 0o4000;
pub const S_ISGID: u32 = 0o2000;
pub const S_ISVTX: u32 = 0o1000;
const S_IFMT: u32 = 0o170000;

/// What a filesystem that lives in memory needs of the system around it.
pub trait Host: Send + Sync {
    /// The current wall-clock time, which inodes are stamped with. It may
    /// go in steps.
    fn now(&self) -> Timespec;

    /// A time after every one that this and [`Host::now`] gave.
    fn later(&self) -> Timespec {
        self.now()
    }

    /// Whole seconds of the wall clock, for what need not know more.
    fn seconds(&self) -> i64 {
        self.now().tv_sec
    }

    /// A page for a write to fill, whose bytes are whatever its memory last
    /// held.
    fn page(&self) -> Result<Page> {
        Page::uninit()
    }

    /// Tells of `page`, which a file is about to keep contents in.
    fn page_added(&self, _page: &Page) {}

    /// Tells that the bytes of `range` in `page`, which a file has had for a
    /// while, have changed.
    fn page_written(&self, _page: &Page, _range: Range<usize>) {}

    /// Whether a program has `page` mapped, which a file has. While the caller
    /// holds the lock of that file, nobody maps it anew.
    fn is_mapped(&self, _page: &Page) -> bool {
        false
    }

    /// How many more pages the files may take before memory runs out.
    fn free_pages(&self) -> u64 {
        u64::MAX
    }

    /// Sixteen bytes that nothing else has, for the number of a filesystem.
    fn uuid(&self) -> [u8; 16] {
        [0; 16]
    }

    /// How many pages of memory the machine has.
    fn total_pages(&self) -> u64 {
        u64::MAX
    }

    /// Makes up for the memory that the caller took past its limits, between
    /// two steps of a long change. It may hold what others wait for, but
    /// nothing that keeps them from a CPU. `ENOMEM` if it may not have more,
    /// and `EINTR` once it was told to end.
    fn settle(&self) -> Result<()> {
        Ok(())
    }

    /// Whether the caller was told to end, so that work it has yet to do for
    /// long is in vain.
    fn is_killed(&self) -> bool {
        false
    }
}

/// A device number, as `stat` reports in `st_dev` and `st_rdev`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Dev {
    pub major: u32,
    pub minor: u32,
}

impl Dev {
    pub const fn new(major: u32, minor: u32) -> Dev {
        Dev { major, minor }
    }

    /// The `dev_t` encoding of `stat`, `statx`, and `mknod`.
    pub const fn encode(self) -> u64 {
        let (major, minor) = (self.major as u64, self.minor as u64);
        ((major & 0xfff) << 8)
            | ((major & 0xffff_f000) << 32)
            | (minor & 0xff)
            | ((minor & 0xffff_ff00) << 12)
    }

    pub const fn decode(dev: u64) -> Dev {
        Dev {
            major: (((dev >> 8) & 0xfff) | ((dev >> 32) & 0xffff_f000)) as u32,
            minor: ((dev & 0xff) | ((dev >> 12) & 0xffff_ff00)) as u32,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FileType {
    Fifo,
    CharDevice,
    Directory,
    BlockDevice,
    Regular,
    Symlink,
    Socket,
}

impl FileType {
    /// The `S_IFMT` bits of this type in a mode.
    pub const fn mode_bits(self) -> u32 {
        match self {
            FileType::Fifo => 0o010000,
            FileType::CharDevice => 0o020000,
            FileType::Directory => 0o040000,
            FileType::BlockDevice => 0o060000,
            FileType::Regular => 0o100000,
            FileType::Symlink => 0o120000,
            FileType::Socket => 0o140000,
        }
    }

    pub const fn from_mode(mode: u32) -> Option<FileType> {
        Some(match mode & S_IFMT {
            0o010000 => FileType::Fifo,
            0o020000 => FileType::CharDevice,
            0o040000 => FileType::Directory,
            0o060000 => FileType::BlockDevice,
            0o100000 => FileType::Regular,
            0o120000 => FileType::Symlink,
            0o140000 => FileType::Socket,
            _ => return None,
        })
    }

    /// The `d_type` of a `linux_dirent64` record.
    pub const fn dirent_type(self) -> u8 {
        (self.mode_bits() >> 12) as u8
    }
}

/// What `stat` reports about an inode, less the device of its filesystem.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Metadata {
    pub ino: u64,
    pub file_type: FileType,
    /// Permission bits with setuid, setgid, and sticky: `mode & 0o7777`.
    pub perm: u32,
    pub nlink: u32,
    pub uid: u32,
    pub gid: u32,
    /// Whether [`Inode::acl`] may have a list of who may use the file. If
    /// not, `perm` says it all.
    pub may_have_acl: bool,
    /// Whether [`Inode::decides`] has to be asked first who may use the file.
    pub is_decided_elsewhere: bool,
    /// The device a character or block device node stands for.
    pub rdev: Dev,
    pub size: u64,
    /// Allocated storage in 512-byte units.
    pub blocks: u64,
    pub atime: Timespec,
    pub mtime: Timespec,
    pub ctime: Timespec,
}

impl Metadata {
    /// Of an empty file that is the kernel's own, with no times.
    pub fn kept_by_kernel(ino: u64, file_type: FileType, perm: u32) -> Metadata {
        Metadata {
            ino,
            file_type,
            perm,
            nlink: 1,
            uid: 0,
            gid: 0,
            may_have_acl: false,
            is_decided_elsewhere: false,
            rdev: Dev::default(),
            size: 0,
            blocks: 0,
            atime: Timespec::default(),
            mtime: Timespec::default(),
            ctime: Timespec::default(),
        }
    }

    pub const fn mode(&self) -> u32 {
        self.file_type.mode_bits() | self.perm
    }

    pub fn is_dir(&self) -> bool {
        self.file_type == FileType::Directory
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TimeSet {
    Now,
    At(Timespec),
}

/// A metadata change. Every change also sets `ctime` to now, and a size
/// change sets `mtime` to now unless `mtime` is given. New permission bits
/// go into the access control list of a file that has one, as
/// [`Acl::with_perm`] says.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SetAttr {
    pub perm: Option<u32>,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    pub size: Option<u64>,
    pub atime: Option<TimeSet>,
    pub mtime: Option<TimeSet>,
}

impl SetAttr {
    /// Whether it changes who may use the file.
    pub fn changes_rights(&self) -> bool {
        self.perm.is_some() || self.uid.is_some() || self.gid.is_some()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NodeKind<'a> {
    Regular,
    Directory,
    Symlink { target: &'a [u8] },
    CharDevice(Dev),
    BlockDevice(Dev),
    Fifo,
    Socket,
}

impl NodeKind<'_> {
    pub fn file_type(&self) -> FileType {
        match self {
            NodeKind::Regular => FileType::Regular,
            NodeKind::Directory => FileType::Directory,
            NodeKind::Symlink { .. } => FileType::Symlink,
            NodeKind::CharDevice(_) => FileType::CharDevice,
            NodeKind::BlockDevice(_) => FileType::BlockDevice,
            NodeKind::Fifo => FileType::Fifo,
            NodeKind::Socket => FileType::Socket,
        }
    }
}

/// A node to create in a directory, with its final permissions, owner and
/// access control lists. The caller has applied the umask and what comes from
/// the directory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewNode<'a> {
    pub kind: NodeKind<'a>,
    pub perm: u32,
    pub uid: u32,
    pub gid: u32,
    /// None on a filesystem that does not keep them.
    pub acls: Acls,
}

/// One directory entry. `next` is the cookie that resumes a listing after it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DirEntry<'a> {
    pub ino: u64,
    /// `None` if only a lookup tells.
    pub file_type: Option<FileType>,
    pub name: &'a [u8],
    pub next: u64,
}

/// What [`Inode::create_open`] and [`Inode::unnamed_open`] made.
pub struct Created {
    /// As from [`Inode::create`].
    pub inode: Arc<dyn Inode>,
    /// As from [`Inode::open_view`]; `None` if the file is not open yet.
    pub view: Option<Arc<dyn Inode>>,
}

/// What an open directory keeps of its listing beside the cookie. With a new
/// one a listing goes on from any cookie, too.
#[derive(Debug, Default)]
pub struct Listing {
    /// The last name that the caller took: where several have the same cookie,
    /// the listing goes on behind it.
    pub after: Vec<u8>,
    /// The offset of the open directory behind that name, the only one from
    /// which the name counts.
    pub(crate) offset: u64,
    /// Whether the cookies are those of the layers of an overlay, merged, and
    /// not of one of them. `None` before the listing began.
    pub merged: Option<bool>,
    /// That of the directory in a layer.
    pub below: Option<Box<Listing>>,
}

/// The end of a listing whose cookies are hashes: larger than each of them,
/// and with the offsets of `.` and `..` before it the largest file offset.
pub const LISTING_END: u64 = i64::MAX as u64 - 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WriteAt {
    Offset(u64),
    /// At the end of the file, as one step with finding the end.
    End,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RenameMode {
    /// Replace the target if it exists.
    Replace,
    /// Fail with `EEXIST` if the target exists.
    NoReplace,
    /// Swap source and target; both must exist.
    Exchange,
    /// Leave a whiteout of this owner where the source was: a character
    /// device with number 0, 0, which an overlay takes for the absence of
    /// the name. An existing target is replaced only with `replace`.
    Whiteout { replace: bool, uid: u32, gid: u32 },
}

/// A transfer between a file's disk and memory of the kernel's, for
/// `O_DIRECT`. Dropping it waits for the disk to let go of the memory.
pub trait DirectIo: Send {
    /// Wakes `watcher` once the disk is done, maybe from an interrupt
    /// handler; `false`, and it is not woken, if it is.
    fn watch(&self, watcher: Arc<dyn Watcher>) -> bool;

    /// Waits until the disk is done, and returns how many bytes it moved.
    /// `sink` takes those of a read; a write has none to give it.
    fn finish(self: Box<Self>, sink: &mut dyn FnMut(&[u8]) -> Result<usize>) -> Result<usize>;
}

/// How an open file is read and written: see [`Inode::flow`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Flow {
    /// At any offset.
    #[default]
    Anywhere,
    /// From its start on, in order.
    InOrder,
    /// As a stream, which has no offset at all.
    Stream,
}

/// What a filesystem calls one of its files for as long as the file is there,
/// whatever names it has, and no file after it: `struct file_handle`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Handle {
    /// `FILEID_*`, which says what the bytes are.
    pub kind: i32,
    pub bytes: Vec<u8>,
}

impl Handle {
    /// `FILEID_INO64_GEN`: an inode number and a generation, which a file gets
    /// whose filesystem finds none by its handle.
    const INO64_GENERATION: i32 = 0x81;

    /// A handle that tells `inode` from other files, whether or not its
    /// filesystem finds files by theirs.
    pub fn of(inode: &dyn Inode) -> Handle {
        let handle = inode.handle();
        handle.unwrap_or_else(|| Handle::numbered(inode.metadata().ino))
    }

    /// The handle of a file that has nothing but a number.
    pub fn numbered(inode: u64) -> Handle {
        let mut bytes = inode.to_ne_bytes().to_vec();
        bytes.extend_from_slice(&[0; 4]);
        Handle {
            kind: Handle::INO64_GENERATION,
            bytes,
        }
    }
}

/// How much of a range of a file is in memory, in pages.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Cached {
    pub pages: u64,
    /// Changed since they were written back last.
    pub dirty: u64,
    /// On their way to the disk.
    pub writing: u64,
}

/// When a page that a read found missing will be in memory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Arrival {
    Here,
    /// Once the watcher is woken.
    Coming,
    /// Nobody reads it, or it cannot be told: a read that waits finds out.
    Unknown,
}

/// Writers exclude running programs. Leases also need to know about
/// readers, and about opens (such as memfds) that allow execution.
#[derive(Debug, Default)]
pub struct FileUsage {
    /// Positive for writers, negative for running programs.
    write_count: AtomicI32,
    /// Whether it is a swap file, whose blocks only swap writes.
    swap: AtomicBool,
    opens: Mutex<Opens>,
}

/// Called after counting an open, without any count lock held.
type BreakLeases = fn(&Arc<dyn Inode>, bool, bool) -> Result<()>;

/// Leases and their waiters stay on the inode where they were taken.
/// Every layer holding the data also checks that inode on open.
#[derive(Clone)]
struct Hook {
    view: Weak<dyn Inode>,
    check: BreakLeases,
}

#[derive(Default)]
struct Opens {
    total: usize,
    writers: usize,
    hooks: Vec<Hook>,
    /// During copy-up the upper inode needs the counts and hooks before
    /// it gets a name. Keep them on the lower until the switch finishes.
    lower: Option<Arc<dyn Inode>>,
    upper: Option<Arc<dyn Inode>>,
}

impl core::fmt::Debug for Opens {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Opens")
            .field("total", &self.total)
            .field("writers", &self.writers)
            .finish_non_exhaustive()
    }
}

impl Opens {
    fn layers(&self) -> impl Iterator<Item = (&FileUsage, bool)> {
        self.lower
            .iter()
            .map(|i| (i, true))
            .chain(self.upper.iter().map(|i| (i, false)))
            .filter_map(|(inode, lower)| Some((inode.usage()?, lower)))
    }

    fn register(&mut self, hook: &Hook) {
        self.hooks.retain(|old| old.view.strong_count() != 0);
        if !self.hooks.iter().any(|old| old.view.ptr_eq(&hook.view)) {
            self.hooks.push(hook.clone());
        }
    }

    fn count(&mut self, total: usize, writers: usize, hooks: &[Hook]) {
        self.total += total;
        self.writers += writers;
        for hook in hooks {
            self.register(hook);
        }
        for (layer, lower) in self.layers() {
            layer
                .opens
                .lock()
                .count(total, if lower { 0 } else { writers }, hooks);
        }
    }

    fn uncount(&mut self, total: usize, writers: usize, hooks: &[Hook]) {
        self.total -= total;
        self.writers -= writers;
        // Once the last description closes no lease can remain. Remove
        // its forwarded checks even if the backing has other open views.
        let removed = if self.total == 0 {
            core::mem::take(&mut self.hooks)
        } else {
            if !hooks.is_empty() {
                self.hooks
                    .retain(|old| !hooks.iter().any(|hook| old.view.ptr_eq(&hook.view)));
            }
            Vec::new()
        };
        let hooks = if removed.is_empty() { hooks } else { &removed };
        for (layer, lower) in self.layers() {
            layer
                .opens
                .lock()
                .uncount(total, if lower { 0 } else { writers }, hooks);
        }
    }

    /// A write or O_TRUNC will use the upper even if it does not exist
    /// yet. Copying from the lower must not break a lease on that file.
    fn checks(&self, changing: bool, out: &mut Vec<Hook>) {
        for hook in &self.hooks {
            if !out.iter().any(|seen| seen.view.ptr_eq(&hook.view)) {
                out.push(hook.clone());
            }
        }
        for (layer, lower) in self.layers() {
            if !lower || !changing {
                layer.opens.lock().checks(changing, out);
            }
        }
    }

    fn set_layer(&mut self, next: Option<&Arc<dyn Inode>>, lower: bool) {
        let slot = if lower {
            &mut self.lower
        } else {
            &mut self.upper
        };
        match (slot.as_ref(), next) {
            (Some(old), Some(new)) if same_inode(old, new) => return,
            (None, None) => return,
            _ => {}
        }
        let writers = if lower { 0 } else { self.writers };
        if let Some(usage) = next.and_then(|inode| inode.usage()) {
            usage.opens.lock().count(self.total, writers, &self.hooks);
        }
        if let Some(usage) = slot.as_ref().and_then(|inode| inode.usage()) {
            usage.opens.lock().uncount(self.total, writers, &self.hooks);
        }
        *slot = next.cloned();
    }
}

impl FileUsage {
    /// Lock from the overlay towards its layers. No lease callback runs
    /// here. A layer without open counts leaves the overlay in charge.
    pub fn set_backing(&self, lower: Option<&Arc<dyn Inode>>, upper: Option<&Arc<dyn Inode>>) {
        let mut opens = self.opens.lock();
        opens.set_layer(upper, false);
        opens.set_layer(lower, true);
    }

    /// Under the kernel's lock for the leases of this inode, check for
    /// conflicting opens and make subsequent opens consult those leases.
    /// Either the grant sees the open, or the open sees the breaker and
    /// must take the same kernel lock before proceeding.
    pub fn check_lease(inode: &Arc<dyn Inode>, exclusive: bool, check: BreakLeases) -> Result<()> {
        let hook = Hook {
            view: Arc::downgrade(inode),
            check,
        };
        inode.usage().ok_or(Errno::EINVAL)?.check(exclusive, &hook)
    }

    /// Has opens of `inode` go through `check` for a lease that another kernel
    /// gave. `EINVAL` if nobody counts them.
    pub fn keep_lease(inode: &Arc<dyn Inode>, check: BreakLeases) -> Result<()> {
        let hook = Hook {
            view: Arc::downgrade(inode),
            check,
        };
        let usage = inode.usage().ok_or(Errno::EINVAL)?;
        usage.opens.lock().register(&hook);
        Ok(())
    }

    fn check(&self, exclusive: bool, hook: &Hook) -> Result<()> {
        let mut opens = self.opens.lock();
        let conflict = if exclusive {
            opens.total != 1 || self.write_count.load(Ordering::Acquire) < 0
        } else {
            opens.writers != 0
        };
        if conflict {
            return Err(Errno::EAGAIN);
        }
        opens.register(hook);
        for (layer, _) in opens.layers() {
            layer.check(exclusive, hook)?;
        }
        Ok(())
    }

    pub(crate) fn open(&self, write: bool, flags: OpenFlags) -> Result<()> {
        let hooks = {
            let mut opens = self.opens.lock();
            opens.count(1, usize::from(write), &[]);
            let mut hooks = Vec::new();
            opens.checks(write || flags.contains(OpenFlags::O_TRUNC), &mut hooks);
            hooks
        };
        let nonblocking = flags.contains(OpenFlags::O_NONBLOCK);
        let check = |hook: &Hook, nowait| match hook.view.upgrade() {
            Some(view) => (hook.check)(&view, write, nowait),
            None => Ok(()),
        };
        // Notify holders on every view before sleeping on any one of them.
        let result = if hooks.len() > 1 {
            let mut result = Ok(());
            for hook in &hooks {
                result = result.and(check(hook, true));
            }
            if !nonblocking && result == Err(Errno::EAGAIN) {
                hooks.iter().try_for_each(|hook| check(hook, false))
            } else {
                result
            }
        } else {
            hooks.iter().try_for_each(|hook| check(hook, nonblocking))
        };
        result.inspect_err(|_| self.close(write))
    }

    pub(crate) fn close(&self, write: bool) {
        self.opens.lock().uncount(1, usize::from(write), &[]);
    }

    /// Makes the file a swap file, until its [`Swapping`](crate::Swapping) is
    /// dropped. The filesystem does so while nobody changes the file.
    pub fn start_swap(&self) {
        self.swap.store(true, Ordering::Release);
    }

    pub(crate) fn stop_swap(&self) {
        self.swap.store(false, Ordering::Release);
    }

    /// `ETXTBSY` for a swap file. A change to a file's data asks once it
    /// holds off the others.
    pub fn check_swap(&self) -> Result<()> {
        match self.swap.load(Ordering::Acquire) {
            true => Err(Errno::ETXTBSY),
            false => Ok(()),
        }
    }

    /// `ETXTBSY` while the file runs.
    pub(crate) fn write(&self) -> Result<()> {
        self.add(1)
    }

    /// Whether somebody has the file open for writing.
    pub(crate) fn is_written(&self) -> bool {
        self.write_count.load(Ordering::Acquire) > 0
    }

    pub(crate) fn stop_writing(&self) {
        self.write_count.fetch_sub(1, Ordering::Release);
    }

    /// `ETXTBSY` while somebody writes the file.
    pub(crate) fn run(&self) -> Result<()> {
        self.add(-1)
    }

    /// For one more that runs it already.
    pub(crate) fn run_again(&self) {
        self.write_count.fetch_sub(1, Ordering::Relaxed);
    }

    pub(crate) fn stop_running(&self) {
        self.write_count.fetch_add(1, Ordering::Release);
    }

    fn add(&self, one: i32) -> Result<()> {
        let add = |count: i32| (count * one >= 0).then_some(count + one);
        let added = self
            .write_count
            .try_update(Ordering::Acquire, Ordering::Relaxed, add);
        added.map(drop).map_err(|_| Errno::ETXTBSY)
    }
}
impl RenameMode {
    /// Whether the target must not exist.
    pub fn spares_target(self) -> bool {
        matches!(
            self,
            RenameMode::NoReplace | RenameMode::Whiteout { replace: false, .. }
        )
    }
}

/// What is about to change of a file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Change {
    /// Its names.
    Names,
    /// What is in it, if it is a regular file.
    Data,
    /// The same, after all that is in it goes away.
    Emptied,
}

/// The device number of a whiteout.
pub const WHITEOUT_DEV: Dev = Dev::new(0, 0);

/// When a read moves the access time of a file, as its mount says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AccessTimes {
    /// The first time after a change, and once a day: `relatime`.
    Relative,
    /// Every time: `strictatime`.
    Strict,
}

/// What takes several pieces of a file at a time, one after another in the
/// file, and returns how many of their bytes it took.
pub type RunSink<'a> = dyn FnMut(&[&[u8]]) -> Result<usize> + 'a;

/// Fills `to` with the bytes of `pieces`, taken as one after another, from
/// `skip` on, and returns how many it filled: fewer where the pieces end. It is
/// what [`Inode::write_from`] asks of its `fill`, in any order and as often as
/// it likes.
pub fn copy_pieces(pieces: &[&[u8]], mut skip: usize, to: &mut [u8]) -> usize {
    let mut filled = 0;
    for piece in pieces {
        let from = skip.min(piece.len());
        skip -= from;
        let count = (piece.len() - from).min(to.len() - filled);
        to[filled..filled + count].copy_from_slice(&piece[from..from + count]);
        filled += count;
    }
    filled
}

/// Tells which entry of which directory a file was found by.
pub type By<'a> = &'a dyn Fn() -> Option<(Arc<dyn Inode>, Vec<u8>)>;

/// A filesystem object. The VFS checks permissions, resolves names, and
/// handles `.` and `..`; an inode sees only plain names of its own entries.
///
/// A filesystem must hand out the same `Arc` for the same object while it
/// lives: the VFS compares inodes by address.
///
/// Every method has a default that fails the way Linux does for an object
/// that does not support it, so an inode implements only what it is.
pub trait Inode: Any + Send + Sync {
    fn metadata(&self) -> Metadata;

    /// [`Inode::metadata`] for a program to see: whatever changes the inode
    /// after this gives it a later `ctime`.
    fn metadata_to_show(&self) -> Metadata {
        self.metadata()
    }

    /// Has [`Inode::metadata`] say what holds for a caller of `stat`, which
    /// wants the `STATX_*` fields of `mask`. A filesystem that has to ask
    /// somebody else does so here, as `how` says, and may turn the caller
    /// away.
    fn refresh(&self, _mask: u32, _how: Refresh) -> Result<Shown> {
        Ok(Shown::All)
    }

    /// Preferred I/O size for stat and statx.
    fn block_size(&self) -> u32 {
        crate::PAGE_SIZE as u32
    }

    /// The flags visible to FS_IOC_GETFLAGS, if the inode supports them.
    fn file_flags(&self) -> Option<u32> {
        None
    }

    fn set_file_flags(&self, _flags: u32) -> Result<()> {
        Err(Errno::EOPNOTSUPP)
    }

    /// Whether [`Inode::accessed`] may have something to do. Every read of a
    /// file and every walk that follows a symlink asks once it is done, so
    /// the answer has to be cheap.
    fn awaits_access(&self, _times: AccessTimes) -> bool {
        false
    }

    /// Records a read, or that a walk followed the symlink, through a mount
    /// that keeps access times.
    fn accessed(&self, _times: AccessTimes) {}

    /// Adds to a `statx` result what only the filesystem knows, with the
    /// fields of `mask` that cost something.
    fn statx_fields(&self, _mask: u32, _stat: &mut abi::Statx) {}

    /// The `st_dev` of the object, if it is not that of its filesystem.
    fn dev(&self) -> Option<Dev> {
        None
    }

    /// The number of the filesystem the object is in, for a mark on the whole
    /// of it to hear of what happens where nobody says how the object was
    /// reached. Every filesystem that finds files by their handles tells.
    fn filesystem(&self) -> Option<Dev> {
        None
    }

    /// The inode of another filesystem that holds the data of this regular
    /// file, whose pages a mapping maps; `None` for a file that holds its
    /// own.
    fn backing(&self) -> Option<Arc<dyn Inode>> {
        None
    }

    /// What [`Inode::backing`] was before the data were copied. A file that was
    /// open by then goes on to map that one.
    fn backing_before(&self) -> Option<Arc<dyn Inode>> {
        None
    }

    /// What the table of names knows the directory by, if walks may go by
    /// what they found in it before: every change to its entries, owner,
    /// mode and access list is told there. Nothing else decides who may
    /// search it but [`Inode::lends`], which may be asked once for all.
    fn known(&self) -> Option<&Known> {
        None
    }

    /// How many references to the inode belong to callers that are removing a
    /// name of it, for a filesystem that frees a file at once if nobody else
    /// has it. Each looks at no more than what the inode keeps in memory once
    /// the name is gone.
    fn leaving(&self) -> Option<&AtomicUsize> {
        None
    }

    /// What is kept with the object, which every one with pages to map has.
    /// `None` in a filesystem that makes an inode anew at each lookup.
    fn tag(&self) -> Option<&Tag> {
        None
    }

    /// What tells the object from every other, for the watches on it. A
    /// filesystem that makes an inode anew at each lookup names the object
    /// itself here.
    fn identity(&self) -> Identity {
        Identity::of_address(self)
    }

    fn setattr(&self, attr: &SetAttr) -> Result<()>;

    /// A mount may grant a non-owner permission to set explicit timestamps.
    fn allows_utime(&self, _cred: &Cred) -> bool {
        false
    }

    /// Whether the file may be used in the ways `access` says though its
    /// permission bits say no, because of what it is to the calling thread,
    /// as a process's own entries in `/proc` are.
    fn grants(&self, _access: Access) -> bool {
        false
    }

    /// Whether the calling thread may not use the file in the ways `access`
    /// says, which is not only to read or search it, though a capability
    /// would let it: the bits of a setting in `/proc/sys` hold for root.
    fn withholds(&self, _access: Access) -> bool {
        false
    }

    /// Whether `cred` may use the file in the ways `access` says, for a
    /// filesystem that does not leave that to permission bits and access
    /// control lists as [`Inode::metadata`] has them. Asked only if that says
    /// [`Metadata::is_decided_elsewhere`], which costs a walk nothing.
    fn decides(&self, _cred: &Cred, _access: Access) -> Option<Result<()>> {
        None
    }

    /// Whether the sticky bit of the directory keeps others from taking the
    /// names of files away. Not where somebody else decides over that, who
    /// only shows the bit.
    fn heeds_sticky(&self) -> bool {
        true
    }

    /// Whether only its owner, and who has the rights of one, changes the
    /// mode, the owner and the times of the file. Not where somebody else
    /// decides over that.
    fn heeds_owner(&self) -> bool {
        true
    }

    /// The number by which the next kernel finds the file, if it goes on with
    /// the filesystem.
    fn kept_number(&self) -> u64 {
        self.metadata().ino
    }

    /// Whether the next kernel has the opening again that this is the
    /// [view](Inode::open_view) of.
    fn goes_on(&self) -> bool {
        false
    }

    /// Whether the directory was removed, so that it takes no names any more,
    /// or the last name of the file. A filesystem whose count of links means
    /// something else knows better.
    fn is_removed(&self) -> bool {
        self.metadata().nlink == 0
    }

    /// Whether it says something of a process and is there as long as that is.
    fn is_of_process(&self) -> bool {
        false
    }

    /// Whether the umask is taken from the permissions of what is made in
    /// the directory. Not where who makes it does so.
    fn heeds_umask(&self) -> bool {
        true
    }

    /// Whether the filesystem itself may use the file in the ways `access`
    /// says, which the permission bits let the calling thread do: one made
    /// of files of others has the rights over them of who mounted it.
    fn lends(&self, _access: Access) -> Result<()> {
        Ok(())
    }

    /// Readies the object for a change that may take long to ready, before
    /// the caller takes any lock for the change.
    fn ready_change(&self, _change: Change) -> Result<()> {
        Ok(())
    }

    /// Asked of the calling thread when it opens the file to use it in the
    /// ways `access` says, after the permission checks, for a file that
    /// keeps more to itself than its permission bits say.
    fn check_open(&self, _access: Access) -> Result<()> {
        Ok(())
    }

    /// Whether something is mounted here once somebody comes, by the
    /// [`Automount`] of the filesystem. This never changes.
    fn awaits_visitors(&self) -> bool {
        false
    }

    /// Whether a filesystem or a part of one may be mounted on it.
    fn mountable(&self) -> bool {
        true
    }

    /// For a symbolic link that stands for a file itself rather than for a
    /// name, as those of `/proc/<pid>/fd` do: the file. A walk goes there
    /// whatever `readlink` says. `None` for a link that is a name.
    fn target(&self) -> Result<Option<Path>> {
        Ok(None)
    }

    /// What reads and writes a regular file that `cred` opens, for one that
    /// keeps something for each opening, such as who may do what through
    /// it; `None` for one that keeps its data in the inode.
    fn open(&self, _cred: &Cred) -> Result<Option<Arc<dyn FileOps>>> {
        Ok(None)
    }

    /// For a file that stands for a mount namespace, so that a mount of it
    /// keeps that one and the mounts in it: the namespace.
    fn pins_mounts(&self) -> Option<&Arc<MountNs>> {
        None
    }

    /// Whether running the file may give privileges: it is set-user-ID or
    /// set-group-ID, or has file capabilities. Asked at every write.
    fn privileged(&self) -> bool {
        self.metadata().perm & (S_ISUID | S_ISGID) != 0
    }

    /// Whether the filesystem itself takes the privileges away from a file
    /// that changes.
    fn sheds_itself(&self) -> bool {
        false
    }

    /// Whether what is made in the directory gets the lists that the default
    /// access control list of it says. A filesystem that is told only of the
    /// permissions, and sees to the lists itself, says no.
    fn hands_down_acls(&self) -> bool {
        true
    }

    /// `ioctl` with a number that is only the filesystem's to know, on the
    /// open file.
    fn ioctl(&self, _cmd: u32, _arg: u64) -> Result<u64> {
        Err(Errno::ENOTTY)
    }

    /// The events that the open file is ready for: any, for one that never
    /// waits.
    fn poll(&self) -> PollEvents {
        PollEvents::IN | PollEvents::OUT | PollEvents::RDNORM | PollEvents::WRNORM
    }

    /// Where the open file announces changes to what [`Inode::poll`] returns;
    /// `None` for one that is always ready.
    fn poll_head(&self) -> Option<Arc<dyn PollHead>> {
        None
    }

    /// Whether the filesystem keeps the locks on the open file itself, those
    /// of `flock` if they are of the `whole` file and else those of `fcntl`.
    fn keeps_locks(&self, _whole: bool) -> bool {
        false
    }

    /// Whether a server has the locks on the open file as well as the kernel, for
    /// those who use the file elsewhere. The kernel asks for them there once
    /// nobody here has one in the way.
    fn shares_locks(&self, _whole: bool) -> bool {
        false
    }

    /// Takes a lock at the server that [shares](Inode::shares_locks) them, or lets
    /// go of one, and has `known` note that at the right moment. While another is
    /// in the way it fails with `EAGAIN`. Who `waits` comes again then, after a
    /// pause here that follows the last one, which a signal ends.
    fn share_lock(
        &self,
        _lock: &LockRequest,
        _waits: Option<&mut Duration>,
        _known: &dyn KnownLocks,
    ) -> Result<()> {
        Err(Errno::EOPNOTSUPP)
    }

    /// The owner that `all` names is gone with all its locks, which `known` notes.
    /// Without that he is gone only if he has nothing locked. Waits for nothing.
    fn leave_locks(&self, _all: &LockRequest, known: Option<&dyn KnownLocks>) {
        if let Some(known) = known {
            known.change();
        }
    }

    /// The lock that is in the way of `wanted`, for a filesystem that
    /// [keeps](Inode::keeps_locks) or [shares](Inode::shares_locks) them, with the
    /// process that has it: 0 for one that cannot be told.
    fn lock_conflict(&self, _wanted: &LockRequest) -> Result<Option<Lock<i32>>> {
        Err(Errno::EOPNOTSUPP)
    }

    /// Takes a lock or lets go of one, for a filesystem that
    /// [keeps](Inode::keeps_locks) them. While another is in the way it fails
    /// with `EAGAIN`, or `waits` until a signal comes.
    fn set_lock(&self, _lock: &LockRequest, _waits: bool) -> Result<()> {
        Err(Errno::EOPNOTSUPP)
    }

    /// Reads a regular file. Holes and the range past the end read as
    /// zeros and nothing, respectively.
    fn read_at(&self, _offset: u64, _buf: &mut [u8]) -> Result<usize> {
        Err(Errno::EINVAL)
    }

    /// Reads a regular file like [`Inode::read_at`], up to `len` bytes, and
    /// hands them to `sink` a piece at a time, in order. A file that keeps
    /// its bytes in pages it can hand out without a lock hands them
    /// straight from there, so `sink` may copy them to user memory and
    /// fault. `sink` returns how many of a piece's bytes it took, and
    /// taking fewer than all ends the read. Returns the bytes `sink` took;
    /// when `sink` fails after some, those, and its error when it took
    /// none.
    fn read_to(
        &self,
        offset: u64,
        len: usize,
        sink: &mut dyn FnMut(&[u8]) -> Result<usize>,
    ) -> Result<usize> {
        let mut buf = alloc::vec![0u8; len.min(crate::BOUNCE_MAX)];
        let read = self.read_at(offset, &mut buf)?;
        if read == 0 {
            return Ok(0);
        }
        sink(&buf[..read])
    }

    /// How the opening that this is the [`Inode::open_view`] of is read and
    /// written.
    fn flow(&self) -> Flow {
        Flow::Anywhere
    }

    /// Where the first data from `offset` on is, or the first `hole`, for the
    /// [`Inode::open_view`] of a filesystem that asks somebody else. `None`
    /// has [`Inode::next_data`] asked.
    fn seek_data(&self, _offset: u64, _hole: bool) -> Option<Result<u64>> {
        None
    }

    /// Copies up to `len` bytes from `offset` on to `at` in `to`, a file that
    /// is not open for appending, without the caller seeing them, and returns
    /// how many. `EOPNOTSUPP` or `EXDEV` if they have to be read and written.
    fn copy_range(&self, _offset: u64, _to: &dyn Inode, _at: u64, _len: usize) -> Result<usize> {
        Err(Errno::EOPNOTSUPP)
    }

    /// Reads like [`Inode::read_to`], but hands `sink` several pieces at a
    /// time, one after another in the file, for a sink that takes many as
    /// cheaply as one. A file that keeps its bytes in pages holds the pages
    /// of those pieces, and no lock. `sink` returns how many bytes it took
    /// of all the pieces.
    fn read_runs(&self, offset: u64, len: usize, sink: &mut RunSink<'_>) -> Result<usize> {
        self.read_to(offset, len, &mut |piece| sink(&[piece]))
    }

    /// The first bytes of a regular file from `from` on that no hole holds,
    /// before the end of the file: `None` when only a hole is left. More
    /// may follow without a hole in between.
    fn next_data(&self, from: u64) -> Result<Option<Range<u64>>> {
        let size = self.metadata().size;
        Ok((from < size).then_some(from..size))
    }

    /// Writes a regular file and returns the bytes written and the offset
    /// just past them.
    fn write_at(&self, _at: WriteAt, _buf: &[u8]) -> Result<(usize, u64)> {
        Err(Errno::EINVAL)
    }

    /// Whether a read or write of this regular file can be told to fail
    /// rather than wait, as `RWF_NOWAIT` does.
    fn may_not_wait(&self) -> bool {
        false
    }

    /// The alignment `O_DIRECT` I/O on this file needs of its offsets,
    /// lengths and user buffers, when the file reads and writes its disk
    /// directly; `None` when `O_DIRECT` goes through the page cache.
    fn direct_alignment(&self) -> Option<u64> {
        None
    }

    /// Reads up to `len` bytes at `offset` from the disk, past the page
    /// cache, for `O_DIRECT`, and hands them to `sink` as
    /// [`Inode::read_to`] does: what the cache holds changed reaches the
    /// disk first. Both are aligned as [`Inode::direct_alignment`] says.
    fn read_direct(
        &self,
        offset: u64,
        len: usize,
        sink: &mut dyn FnMut(&[u8]) -> Result<usize>,
    ) -> Result<usize> {
        self.start_direct_read(offset, len)?.finish(sink)
    }

    /// Starts the read that [`Inode::read_direct`] makes, without waiting
    /// for the disk to finish it.
    fn start_direct_read(&self, _offset: u64, _len: usize) -> Result<Box<dyn DirectIo>> {
        Err(Errno::EINVAL)
    }

    /// Starts a write of `len` bytes at `offset` that [`Inode::write_direct`]
    /// makes, without waiting for the disk to finish it, with the bytes that
    /// `fill` puts in the whole buffer it is given. `None`, with nothing
    /// written, for one that does more than replace bytes the disk holds,
    /// such as one that makes the file longer.
    fn start_direct_write(
        &self,
        _offset: u64,
        _len: usize,
        _fill: &mut dyn FnMut(&mut [u8]) -> Result<()>,
    ) -> Result<Option<Box<dyn DirectIo>>> {
        Ok(None)
    }

    /// Writes `buf` to the disk past the page cache, for `O_DIRECT`, and
    /// returns what [`Inode::write_at`] does. The data is on the disk when
    /// it returns; the metadata that finds it, as after any write.
    fn write_direct(&self, _at: WriteAt, _buf: &[u8]) -> Result<(usize, u64)> {
        Err(Errno::EINVAL)
    }

    /// Whether [`Inode::write_direct_from`] is there, for a file that keeps
    /// the bytes of a direct write in memory of its own.
    fn copies_direct(&self) -> bool {
        false
    }

    /// [`Inode::write_direct`] of `len` bytes that `fill` copies in as
    /// [`Inode::write_from`] has it do, with no buffer in between.
    fn write_direct_from(
        &self,
        _at: WriteAt,
        _len: usize,
        _fill: &mut dyn FnMut(usize, &mut [u8]) -> Result<usize>,
    ) -> Result<(usize, u64)> {
        Err(Errno::EINVAL)
    }

    /// Writes `len` bytes like [`Inode::write_at`], which `fill` copies in
    /// a piece at a time: `fill(done, dst)` fills `dst` with the bytes from
    /// `done` on and returns how many it filled, fewer when it reached
    /// bytes it cannot read, which ends the write. A file that keeps its
    /// data in pages has `fill` copy into them, with no buffer in between.
    /// Returns what [`Inode::write_at`] does; `EFAULT` when `fill` filled
    /// nothing.
    fn write_from(
        &self,
        at: WriteAt,
        len: usize,
        fill: &mut dyn FnMut(usize, &mut [u8]) -> Result<usize>,
    ) -> Result<(usize, u64)> {
        let mut buf = alloc::vec::Vec::new();
        buf.try_reserve_exact(len).map_err(|_| Errno::ENOMEM)?;
        buf.resize(len, 0);
        let filled = fill(0, &mut buf)?;
        if filled == 0 && len > 0 {
            return Err(Errno::EFAULT);
        }
        self.write_at(at, &buf[..filled])
    }

    /// When the bytes at `offset`, which a read that must not wait found
    /// missing, will be in memory: `watcher` is woken then, if they are on
    /// their way.
    fn arrival(&self, _offset: u64, _watcher: &Arc<dyn Watcher>) -> Arrival {
        Arrival::Unknown
    }

    /// Hands `visit` the page that holds file bytes `index * PAGE_SIZE ..`,
    /// or `None` for a hole, under the file's lock, so that no truncate
    /// drops the page while `visit` holds it. `create` fills a hole with a
    /// zeroed page first. Fails with `ENXIO` for a page wholly past the end
    /// of the file, and with `ENODEV` for a file whose data does not live in
    /// pages.
    fn with_page(
        &self,
        _index: u64,
        _create: bool,
        _visit: &mut dyn FnMut(Option<&Page>),
    ) -> Result<()> {
        Err(Errno::ENODEV)
    }

    /// Brings the page at `index` into the file's cache, sleeping on the
    /// disk if it must, so that a later [`Inode::with_page`] finds it.
    /// [`Inode::with_page`] fails with `EAGAIN` for a page it must not
    /// sleep to read; a file whose pages are all in memory never does.
    /// `nearby` says what is known of the use of the pages around it.
    fn load_page(&self, _index: u64, _nearby: Nearby) -> Result<()> {
        Ok(())
    }

    /// Whether [`Inode::read_on`] has something to read once a mapping has
    /// the pages of `mapped`. Never sleeps.
    fn reads_on(&self, _mapped: &Range<u64>) -> bool {
        false
    }

    /// Starts to read what follows the pages of `mapped`, without waiting for
    /// it: a program seems to go through a mapping of the file in order.
    fn read_on(&self, _mapped: &Range<u64>) {}

    /// Somebody is about to map the file, so that stores go to it if the
    /// mapping is `shared`. `ENODEV` for one that cannot be mapped that way.
    fn will_map(&self, _shared: bool) -> Result<()> {
        Ok(())
    }

    /// The same for one that programs had mapped under the last kernel. Nobody
    /// else can be asked for anything yet.
    fn will_map_again(&self, shared: bool) -> Result<()> {
        self.will_map(shared)
    }

    /// Somebody maps the file to run code in it. Never sleeps.
    fn will_run(&self) {}

    /// Hands `visit` every page the file holds in `range` of page indexes,
    /// in order, under the file's lock. Holes and the range past the end of
    /// the file yield nothing.
    fn with_pages(&self, _range: Range<u64>, _visit: &mut dyn FnMut(u64, &Page)) -> Result<()> {
        Err(Errno::ENODEV)
    }

    /// The seals `F_GET_SEALS` reports, for a file that can carry them.
    fn seals(&self) -> Result<Seals> {
        Err(Errno::EINVAL)
    }

    /// Adds seals: `EPERM` once `F_SEAL_SEAL` is on, and `EBUSY` for
    /// `F_SEAL_WRITE` while a shared mapping may write the file.
    fn add_seals(&self, _seals: Seals) -> Result<()> {
        Err(Errno::EINVAL)
    }

    /// Counts a new shared mapping that may write the file, or fails with
    /// `EPERM` if writes are sealed. Each success is paired with one
    /// [`Inode::unmap_writable`] when the mapping goes away.
    fn map_writable(&self) -> Result<()> {
        Ok(())
    }

    /// The same for one that was there under the last kernel, which a seal that
    /// came after it does not keep from being there.
    fn map_writable_again(&self) -> Result<()> {
        self.map_writable()
    }

    fn unmap_writable(&self) {}

    /// An open file description that could write the file went away.
    fn writer_closed(&self) {}

    /// Whether a shared mapping must call [`Inode::page_mkwrite`] before
    /// its first store to a page, because the file writes its pages back
    /// to a disk and must learn which ones changed. A file whose pages
    /// are its only copy never needs to.
    fn tracks_writes(&self) -> bool {
        false
    }

    /// Whether page `index` could take stores through a shared mapping as it
    /// is: it is in memory and the file counts it as changed. Never
    /// sleeps.
    fn page_writable(&self, _index: u64) -> bool {
        true
    }

    /// A store through a shared mapping faulted on page `index`. If the page
    /// is [writable](Inode::page_writable) and the file may change, the
    /// file's times do, and the mapping lets stores through. It calls
    /// [`Inode::page_mkwrite`] with no lock held if this is `false`, then
    /// asks again. Never sleeps.
    fn page_stored(&self, index: u64) -> bool {
        self.page_writable(index)
    }

    /// Readies page `index` for stores through a shared mapping: gives it
    /// room on the disk and counts it as changed, so that writeback writes
    /// it. May sleep. Fails with `ENOSPC` when the disk is full and with
    /// `ENXIO` past the end of the file.
    fn page_mkwrite(&self, _index: u64) -> Result<()> {
        Ok(())
    }

    /// A program stores to the pages of a shared mapping in order and is
    /// about to get to `pages`. Readies them as [`Inode::page_mkwrite`] does,
    /// from the first on for as long as they need nothing for it: they are in
    /// memory, their data has its place on the disk, and neither a writeback
    /// nor the limit of changed pages is in the way. The others wait for
    /// their own store, and so does any error. The times of the file stay.
    /// May sleep.
    fn ready_ahead(&self, _pages: Range<u64>) {}

    /// Whether the file is synchronous, by itself or with its whole
    /// filesystem: those of [`flags::SYNCHRONOUS`](crate::flags::SYNCHRONOUS)
    /// that hold. Every write asks.
    fn synchrony(&self) -> u32 {
        0
    }

    /// Makes the file's data and metadata durable. With `datasync`, only
    /// the metadata needed to read the data back, as `fdatasync` asks.
    /// Fails if data was lost that `told` has not heard of, whoever wrote
    /// it.
    fn fsync_told(&self, _datasync: bool, _told: &Told) -> Result<()> {
        Ok(())
    }

    /// [`Inode::fsync_told`] for one who made the file: any data lost
    /// since is news.
    fn fsync(&self, datasync: bool) -> Result<()> {
        self.fsync_told(datasync, &Told::default())
    }

    /// Has what is dirty of `pages` written to the disk soon, as
    /// `sync_file_range` asks, and waits for nothing.
    fn start_writing(&self, _pages: Range<u64>) {}

    /// Waits until those of `pages` are written that are on their way to the
    /// disk or that [`Inode::start_writing`] was asked for. They are not
    /// durable for that. Fails like [`Inode::fsync_told`].
    fn finish_writing(&self, _pages: Range<u64>, _told: &Told) -> Result<()> {
        Ok(())
    }

    /// The writes of the file's data that failed, if it counts them.
    fn lost(&self) -> Option<&WriteErrors> {
        None
    }

    /// Of the data lost so far, what someone who opens the file now has no
    /// need to hear from an `fsync`.
    fn told(&self) -> Told {
        self.lost().map(WriteErrors::told).unwrap_or_default()
    }

    /// `fallocate`: gives the range room, or takes or zeroes what is there,
    /// as `mode` says.
    fn fallocate(&self, _mode: FallocFlags, _offset: u64, _len: u64) -> Result<()> {
        Err(Errno::EOPNOTSUPP)
    }

    /// Starts to read the pages of `range` that are not in memory, without
    /// waiting for them.
    fn will_need(&self, _range: Range<u64>) {}

    /// Drops the pages of `range` that nobody uses and the disk has.
    fn wont_need(&self, _range: Range<u64>) {}

    /// How much of `range` is in memory.
    fn cached(&self, range: Range<u64>) -> Result<Cached> {
        let mut cached = Cached::default();
        match self.with_pages(range, &mut |_, _| cached.pages += 1) {
            Ok(()) | Err(Errno::ENODEV) => Ok(cached),
            Err(error) => Err(error),
        }
    }

    /// Counts opens and running programs. Files without counts allow
    /// execution alongside writes and cannot grant leases.
    fn usage(&self) -> Option<&FileUsage> {
        None
    }

    /// What the filesystem, which has a [`FileSystem::uuid`], calls the
    /// object, and what [`FileSystem::by_handle`] finds it by.
    fn handle(&self) -> Option<Handle> {
        None
    }

    /// The directory that this one is in, which is this one for a root. A
    /// filesystem that knows may name one that any other object is in.
    fn above(&self) -> Result<Arc<dyn Inode>> {
        Err(Errno::ESTALE)
    }

    /// The inode that one description of the file, opened with `flags`, reads,
    /// writes, lists and syncs, for a filesystem that is told of each opening
    /// and closing. It goes with the description, and [`Inode::identity`] and
    /// [`Inode::tag`] say that it is this file: all who map it go by the
    /// latter. `None` has the description use this one.
    fn open_view(&self, _flags: OpenFlags) -> Result<Option<Arc<dyn Inode>>> {
        Ok(None)
    }

    /// [`Inode::open_view`] of a file that was found by a name, for a filesystem
    /// whose names others change. `by` tells which one, unless it is gone. If
    /// that leads to another file by now the filesystem may say `ESTALE`, and
    /// has the next lookup find the other one.
    fn open_view_by(&self, flags: OpenFlags, _by: By<'_>) -> Result<Option<Arc<dyn Inode>>> {
        self.open_view(flags)
    }

    /// Whether the opening that this is the [`Inode::open_view`] of, with
    /// `O_TRUNC`, emptied the file.
    fn opened_empty(&self) -> bool {
        false
    }

    /// A descriptor in the table of files with the number `table`, of a
    /// description that this is the [`Inode::open_view`] of, is closed.
    /// Others may stay. The error is what `close` returns.
    fn descriptor_closed(&self, _table: u64) -> Result<()> {
        Ok(())
    }

    /// Somebody hears the error of [`Inode::descriptor_closed`]. Nobody does
    /// where a process ends, or puts another file in the descriptor's place.
    fn close_failed(&self) {}

    fn lookup(&self, _name: &[u8]) -> Result<Arc<dyn Inode>> {
        Err(Errno::ENOTDIR)
    }

    /// Reads what a [lookup](Inode::lookup) of `name` needs, so that the next
    /// one waits for no disk if somebody uses the file by then. A filesystem
    /// that can does so without a reference to the file: who removes and closes
    /// it meanwhile has its blocks free at once.
    fn read_name(&self, name: &[u8]) -> Result<()> {
        self.lookup(name).map(drop)
    }

    /// Somebody is about to make the entry `name` or to replace it, so the
    /// next [`Inode::lookup`] of it must not go by what is remembered of an
    /// entry that somebody else may have taken away.
    fn will_name(&self, _name: &[u8]) {}

    /// Creates the regular file `name` and opens it with `flags`, which a
    /// filesystem may do in one step.
    fn create_open(&self, name: &[u8], node: NewNode<'_>, _flags: OpenFlags) -> Result<Created> {
        let inode = self.create(name, node)?;
        Ok(Created { inode, view: None })
    }

    fn create(&self, _name: &[u8], _node: NewNode<'_>) -> Result<Arc<dyn Inode>> {
        Err(Errno::ENOTDIR)
    }

    /// The lock of the names in the directory, for a filesystem whose
    /// directories change side by side. The VFS holds it around
    /// [`Inode::create`], [`Inode::link`], [`Inode::unlink`],
    /// [`Inode::rmdir`] and [`Inode::rename`], of each directory whose names
    /// change, of one that goes, and of one that gets another parent. With
    /// `None` it holds the [`NameLock`] of the filesystem around each of them
    /// but `create`. A filesystem that has these has that too. See
    /// [`directories`](crate::directories).
    fn entries(&self) -> Option<&SleepyMutex<()>> {
        None
    }

    /// Makes a regular file in the filesystem of this directory that no
    /// directory names, for `O_TMPFILE`. It goes away with its last user
    /// unless [`Inode::link`] gives it a name, which only a `linkable` one
    /// takes.
    fn unnamed(&self, _node: NewNode<'_>, _linkable: bool) -> Result<Arc<dyn Inode>> {
        Err(Errno::EOPNOTSUPP)
    }

    /// [`Inode::unnamed`] for a file that is opened with `flags`, which a
    /// filesystem may do in one step.
    fn unnamed_open(
        &self,
        node: NewNode<'_>,
        linkable: bool,
        _flags: OpenFlags,
    ) -> Result<Created> {
        let inode = self.unnamed(node, linkable)?;
        Ok(Created { inode, view: None })
    }

    /// Adds `name` as another link to `inode`, which is not a directory.
    /// `ENOENT` for one that has no name any more, or may not have one.
    fn link(&self, _name: &[u8], _inode: &Arc<dyn Inode>) -> Result<()> {
        Err(Errno::ENOTDIR)
    }

    /// Removes the non-directory entry `name`.
    fn unlink(&self, _name: &[u8]) -> Result<()> {
        Err(Errno::ENOTDIR)
    }

    /// [`unlink`](Self::unlink) for who tells of it: whether the file has a
    /// name less. It has as many as before where a server would take it away
    /// with its last one, so that the filesystem gives it another name for as
    /// long as somebody has it open.
    fn take_name(&self, name: &[u8]) -> Result<bool> {
        self.unlink(name).map(|()| true)
    }

    /// Removes the empty directory entry `name`.
    fn rmdir(&self, _name: &[u8]) -> Result<()> {
        Err(Errno::ENOTDIR)
    }

    /// Moves entry `old_name` of this directory to `new_name` in `new_dir`.
    /// `EINVAL` for a directory that would come to lie below itself. The VFS
    /// rules that out by the names it knows, which are not all if the
    /// filesystem is mounted twice, or is a layer of an overlay too: the
    /// filesystem looks at what it has itself.
    fn rename(
        &self,
        _old_name: &[u8],
        _new_dir: &Arc<dyn Inode>,
        _new_name: &[u8],
        _mode: RenameMode,
    ) -> Result<()> {
        Err(Errno::ENOTDIR)
    }

    /// Lists entries from `cookie` on, without `.` and `..`, until `emit`
    /// returns `false`. Cookie 0 starts the listing. A listing resumed from a
    /// cookie yields every entry that existed for the whole listing exactly
    /// once, whatever was added or removed in between.
    fn readdir(&self, _cookie: u64, _emit: &mut dyn FnMut(DirEntry<'_>) -> bool) -> Result<()> {
        Err(Errno::ENOTDIR)
    }

    /// [`Inode::readdir`] for `getdents64` with `room` bytes, by a directory
    /// that chooses the offsets which that shows, and lists `.` and `..` if it
    /// has them. It may end before the last entry once it listed one.
    fn list_itself(
        &self,
        _offset: u64,
        _room: usize,
        _emit: &mut dyn FnMut(DirEntry<'_>) -> bool,
    ) -> Option<Result<()>> {
        None
    }

    /// [`Inode::readdir`] for a caller that lists the directory in pieces and
    /// keeps `listing` from one to the next. A caller that stops, or takes
    /// less than it got, sets [`Listing::after`] to its last name. An inode
    /// that has this has `readdir` as well.
    fn readdir_from(
        &self,
        _listing: &mut Listing,
        cookie: u64,
        emit: &mut dyn FnMut(DirEntry<'_>) -> bool,
    ) -> Result<()> {
        self.readdir(cookie, emit)
    }

    /// The cookie at the end of a listing, where it does not go on when names
    /// are added. `None` where it does, behind the last entry. Only a directory
    /// is asked.
    fn listing_end(&self) -> Option<u64> {
        None
    }

    fn readlink(&self) -> Result<Vec<u8>> {
        Err(Errno::EINVAL)
    }

    /// The access control list of `kind` that the object has, with the ids
    /// the filesystem stores.
    fn acl(&self, _kind: AclKind) -> Result<Option<Arc<Acl>>> {
        Ok(None)
    }

    /// Gives the object `acl` as its list of `kind`, or takes the one it has.
    /// An access list also sets the permission bits, as [`Acl::perm`] says,
    /// and is kept only if they do not say it all. Without `keeps_group_id`
    /// such a change takes the set-group-ID bit away.
    fn set_acl(&self, _kind: AclKind, _acl: Option<Arc<Acl>>, _keeps_group_id: bool) -> Result<()> {
        Err(Errno::EOPNOTSUPP)
    }

    /// The value of the extended attribute `name`, such as `user.note`.
    /// Access control lists are not among them, only their names are in
    /// [`Inode::listxattr`].
    fn getxattr(&self, _name: &[u8]) -> Result<Vec<u8>> {
        Err(Errno::ENODATA)
    }

    /// The names of the inode's extended attributes, each followed by a
    /// NUL, as `listxattr` returns them.
    fn listxattr(&self) -> Result<Vec<u8>> {
        Ok(Vec::new())
    }

    /// Whether an extended attribute may have a name outside the namespaces
    /// that the kernel knows.
    fn takes_any_xattr(&self) -> bool {
        false
    }

    /// Sets attribute `name` to `value`. `flags` is `XATTR_CREATE` (fail
    /// with `EEXIST` if it exists), `XATTR_REPLACE` (fail with `ENODATA`
    /// unless it exists), or 0.
    fn setxattr(&self, _name: &[u8], _value: &[u8], _flags: u32) -> Result<()> {
        Err(Errno::EOPNOTSUPP)
    }

    /// Removes attribute `name`; `ENODATA` if the inode has none.
    fn removexattr(&self, _name: &[u8]) -> Result<()> {
        Err(Errno::EOPNOTSUPP)
    }
}

pub const XATTR_CREATE: u32 = 1;
pub const XATTR_REPLACE: u32 = 2;

/// How far [`Inode::refresh`] goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refresh {
    /// As the filesystem sees fit, for `stat`.
    AsNeeded,
    /// What is known will do: `AT_STATX_DONT_SYNC`.
    Never,
    /// It has to ask: `AT_STATX_FORCE_SYNC`.
    Always,
}

/// What a caller of `stat` gets to see of a file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Shown {
    All,
    /// Only what the mount says, as the file is none of the caller's business.
    Device,
}

/// Calls something with other credentials in place of the calling thread's.
pub type InNameOf = fn(&Arc<Cred>, &mut dyn FnMut());

/// What `statfs` reports about a filesystem that keeps its own counts.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FsStats {
    pub magic: i64,
    /// The unit of the counts of blocks.
    pub block_size: u64,
    /// The size of a transfer, if it is another than that of a block.
    pub transfer_size: Option<u64>,
    pub blocks: u64,
    pub free_blocks: u64,
    /// Free blocks an unprivileged user may take.
    pub available_blocks: u64,
    pub files: u64,
    pub free_files: u64,
    pub name_max: u64,
    pub fsid: [i32; 2],
}

/// What `FITRIM` takes, in bytes: a range, and the shortest run of free
/// blocks worth a discard.
#[derive(Clone, Copy, Debug)]
pub struct TrimRange {
    pub start: u64,
    pub len: u64,
    pub shortest: u64,
}

/// Held while a name of a filesystem moves to another directory, from the last
/// look at it until the dentries follow: the directories of the filesystem
/// stay below each other as they are. Where directories have no lock of their
/// own, [`Inode::entries`], also while one goes or is added to a file. One
/// filesystem has one, however many times it is mounted. A holder takes no
/// other, but for an overlay, which then takes that of the layer it changes.
#[derive(Default)]
pub struct NameLock(pub(crate) SleepyMutex<()>);

impl NameLock {
    pub const fn new() -> NameLock {
        NameLock(SleepyMutex::new(()))
    }
}

/// What a filesystem writes before [`FileSystem::shut_down`] ends its use.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LastWrites {
    /// All that it has in memory.
    Everything,
    /// The changes made so far, without the data of files that waits to be
    /// written back.
    Changes,
    Nothing,
}

/// What a walk does at a place where something is mounted once somebody
/// comes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Way {
    /// Goes into what is mounted, or stays there if nothing is.
    On,
    /// Goes into what is mounted, or comes again if nothing is.
    In,
    /// Looks the name up again, which is another file's by now or nobody's.
    Back,
}

/// A filesystem with places that somebody mounts something on when a walk
/// comes there. Whoever walks holds no lock.
pub trait Automount {
    /// A walk came to `place`, whose inode [awaits
    /// visitors](Inode::awaits_visitors). Waits while a mount there comes or
    /// goes, and has something mounted if nothing is and the walk `wants` it.
    fn arrive(&self, place: &Path, wants: bool) -> Result<Way>;

    /// Whether `place` is only on the way to others: a walk that has to stay
    /// on its mount goes on there, while it ends at any other place.
    fn is_on_the_way(&self, _place: &Path) -> bool {
        false
    }

    /// Whether a name that is missing in the directory `dir` is made for who
    /// looks for it. This never changes.
    fn makes_names(&self, _dir: &Path) -> bool {
        false
    }

    /// A walk found no `name` in a directory where they are made. Has it
    /// made, after which the walk looks again, or fails.
    fn miss(&self, _dir: &Path, _name: &[u8]) -> Result<()> {
        Err(Errno::ENOENT)
    }
}

/// A mounted or mountable filesystem.
pub trait FileSystem: Any + Send + Sync {
    fn root(&self) -> Arc<dyn Inode>;

    /// The lock of its names. `None` for a filesystem that refuses every
    /// [`Inode::link`], [`Inode::unlink`], [`Inode::rmdir`] and
    /// [`Inode::rename`].
    fn name_lock(&self) -> Option<&NameLock>;

    /// For a filesystem that is there to have something mounted in it once
    /// somebody goes there. Whether there is one never changes.
    fn automount(&self) -> Option<&dyn Automount> {
        None
    }

    /// Whether a program on this machine serves it, or part of it: see
    /// [`gate`](crate::gate).
    fn is_served_here(&self) -> bool {
        false
    }

    /// The `st_dev` of every inode in this filesystem.
    fn dev(&self) -> Dev;

    /// Of a filesystem that is made of directories in others: the one with this
    /// place, counted from 0, in a mount that only the filesystem has.
    fn layer(&self, _at: usize) -> Option<&Path> {
        None
    }

    /// The type name `/proc/mounts` and `/proc/filesystems` show, such as
    /// `tmpfs`.
    fn name(&self) -> &'static str;

    /// Whether the filesystem takes no changes: opening a file to write it
    /// and removing or renaming names fail with `EROFS`.
    fn read_only(&self) -> bool {
        false
    }

    /// Where the filesystem has the options `sync` and `dirsync`, which its
    /// files follow. `None` for one that takes them without effect.
    fn synchrony(&self) -> Option<&Synchrony> {
        None
    }

    /// Whether the filesystem is of a type that keeps quotas, on or off.
    fn may_have_quotas(&self) -> bool {
        false
    }

    /// Puts everything on the disk and holds changes off until
    /// [`FileSystem::thaw`]. `EBUSY` if it is frozen, `EOPNOTSUPP` for a
    /// filesystem that has no use for it.
    fn freeze(&self) -> Result<()> {
        Err(Errno::EOPNOTSUPP)
    }

    /// Lets changes go on; `EINVAL` if the filesystem is not frozen.
    fn thaw(&self) -> Result<()> {
        Err(Errno::EINVAL)
    }

    /// Whether [`FileSystem::resize`] does anything.
    fn can_resize(&self) -> bool {
        false
    }

    /// Makes the mounted filesystem `blocks` of its blocks long. `EINVAL` for
    /// one that is longer already, `ENOSPC` if the disk is not as long, and
    /// `EBUSY` while another call does the same.
    fn resize(&self, _blocks: u64) -> Result<()> {
        Err(Errno::ENOTTY)
    }

    /// Whether [`FileSystem::shut_down`] does anything.
    fn can_shut_down(&self) -> bool {
        false
    }

    /// Ends the use of the filesystem while it is mounted: from here on it
    /// writes nothing to its disk, and the next mount finds what `last` left
    /// there. Does nothing the second time.
    fn shut_down(&self, _last: LastWrites) -> Result<()> {
        Err(Errno::ENOTTY)
    }

    /// Lets the caller make a change under locks that others may want
    /// meanwhile, for which it must not wait for a thaw: it waits here, and
    /// no freeze begins until [`FileSystem::end_change`] gets what this
    /// returns. Taken before those locks, and once, since a freeze on its
    /// way holds off the second and waits for the first.
    fn start_change(&self) -> Result<usize> {
        Ok(0)
    }

    fn end_change(&self, _started: usize) {}

    /// Whether [`FileSystem::by_handle`] finds files, and the directories
    /// that have them if handles are to be `connectable`.
    fn finds_by_handle(&self, _connectable: bool) -> bool {
        false
    }

    /// The file that gave `handle`; `ESTALE` if it is gone.
    fn by_handle(&self, _handle: &Handle) -> Result<Arc<dyn Inode>> {
        Err(Errno::EOPNOTSUPP)
    }

    /// The counts `statfs` reports, for a filesystem that keeps its own;
    /// `None` lets the kernel describe it.
    fn stats(&self) -> Option<FsStats> {
        None
    }

    /// [`FileSystem::stats`] as `statfs` on `file` asks for them, for a
    /// filesystem that has to ask somebody else.
    fn stats_at(&self, _file: &dyn Inode) -> Result<Option<FsStats>> {
        Ok(self.stats())
    }

    /// What `/proc/mounts` shows after the name and a dot: whose files these
    /// are, for a filesystem that shows those of others.
    fn subtype(&self) -> Option<&str> {
        None
    }

    /// `MNT_FORCE`: gives up what the filesystem waits for, so that nobody
    /// is stuck in it. What is open may fail from here on.
    fn give_up(&self) {}

    /// How many filesystems made of the files of others this one is on top
    /// of, with itself.
    fn depth(&self) -> u32 {
        0
    }

    /// What tells the filesystem from every other, also after it was mounted
    /// anew, if its files have handles.
    fn uuid(&self) -> Option<[u8; 16]> {
        None
    }

    /// Whether [`FileSystem::set_uuid`] can go well: `ENOTTY` for a filesystem
    /// without it, `EOPNOTSUPP` where something depends on the UUID there is.
    fn may_set_uuid(&self) -> Result<()> {
        Err(Errno::ENOTTY)
    }

    /// Gives the filesystem another UUID, on its disk too.
    fn set_uuid(&self, _uuid: [u8; 16]) -> Result<()> {
        self.may_set_uuid().and(Err(Errno::ENOTTY))
    }

    /// The name that people gave the filesystem, with zeros after its end, if
    /// it has room for one.
    fn label(&self) -> Option<[u8; 16]> {
        None
    }

    /// Gives the filesystem another label, on its disk too.
    fn set_label(&self, _label: [u8; 16]) -> Result<()> {
        Err(Errno::ENOTTY)
    }

    /// The number of the inode that `handle` names, if it is still there.
    fn inode_of(&self, handle: &Handle) -> Option<u64> {
        let inode = self.by_handle(handle).ok()?;
        Some(inode.metadata().ino)
    }

    /// The source `/proc/mounts` shows if who mounted it gave none, such as
    /// the device it is on; `None` shows the type name.
    fn source(&self) -> Option<Vec<u8>> {
        None
    }

    /// Whether a mount may give the files other owners: whether the
    /// filesystem leaves every look at an owner to who calls it.
    fn takes_owners(&self) -> bool {
        false
    }

    /// Whether files may have access control lists.
    fn keeps_acls(&self) -> bool {
        false
    }

    /// Drops the cached file pages no one maps or reads, as
    /// `/proc/sys/vm/drop_caches` asks; returns how many. A filesystem
    /// whose pages are its only copy of the data keeps them.
    fn drop_caches(&self) -> usize {
        0
    }

    /// Writes everything the filesystem holds in memory for its disk out
    /// and makes it durable, as `sync` and `syncfs` ask.
    fn sync(&self) -> Result<()> {
        Ok(())
    }

    /// The writes of the data of any of its files that failed, if it counts
    /// them, for `syncfs` to tell.
    fn lost(&self) -> Option<&WriteErrors> {
        None
    }

    /// Whether [`FileSystem::trim`] can do anything: `ENOTTY` for a
    /// filesystem without it, another error for a disk that discards
    /// nothing or a state that forbids it.
    fn may_trim(&self) -> Result<()> {
        Err(Errno::ENOTTY)
    }

    /// `FITRIM`: tells the disk which blocks are free, in a range of bytes
    /// of the filesystem, where a run of them is long enough. Returns how
    /// many bytes that was.
    fn trim(&self, _range: TrimRange) -> Result<u64> {
        self.may_trim().and(Err(Errno::ENOTTY))
    }

    /// `MS_REMOUNT`: takes changes again, or stops taking them after
    /// writing everything out.
    fn remount(&self, _read_only: bool) -> Result<()> {
        Ok(())
    }

    /// The options `/proc/mounts` shows after those every mount has, each
    /// after a comma.
    fn options(&self) -> String {
        String::new()
    }

    /// `MS_REMOUNT`: takes the options of the filesystem's own from the
    /// text that `cred` passes to `mount`. `EINVAL` for one it does not
    /// have.
    fn reconfigure(&self, _options: &[u8], _cred: &Cred) -> Result<()> {
        Ok(())
    }

    /// How to call into the filesystem for somebody else than the calling
    /// thread, if it tells anybody who that is. `None` for one that goes by
    /// what it is passed, as most do.
    fn in_name_of(&self) -> Option<InNameOf> {
        None
    }

    /// Makes `call`, which goes to where the contents of a file are, as the
    /// filesystem itself would: one that is above others uses those in the
    /// name of who mounted it.
    fn as_itself(&self, call: &mut dyn FnMut()) {
        call();
    }

    /// The last mount of the filesystem went away: nothing reaches it
    /// through the tree any more. A disk filesystem writes everything out
    /// and leaves its disk clean.
    fn unmounted(&self) {}
}

/// Whether both are the same object of one filesystem: a filesystem may
/// hand out another inode for it at each lookup.
pub fn same_object(a: &Arc<dyn Inode>, b: &Arc<dyn Inode>) -> bool {
    same_inode(a, b) || a.identity() == b.identity()
}

/// The inode whose pages hold the data of the regular file `inode`.
pub fn holder_of(inode: &Arc<dyn Inode>) -> Arc<dyn Inode> {
    let mut holder = inode.clone();
    while let Some(backing) = holder.backing() {
        holder = backing;
    }
    holder
}

pub(crate) fn same_inode(a: &Arc<dyn Inode>, b: &Arc<dyn Inode>) -> bool {
    core::ptr::addr_eq(Arc::as_ptr(a), Arc::as_ptr(b))
}
