//! Open file descriptions.

mod record;

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::any::Any;
use core::fmt;
use core::mem;
use core::ops::{BitAnd, BitOr, Bound, Range};
use core::pin::Pin;
use core::sync::atomic::{AtomicI64, AtomicU32, Ordering};

use abi::{Dirent64, OpenFlags, Pod, Stat, Statx, WatchMask};
use buffer::{Buffer, Bytes};
use landlock::Fs;
use lock::Mutex;
use spin::Once;

use crate::cpus::{self, Apart};
use crate::hooks::Hooks;
use crate::inode::{holder_of, same_object};
use crate::notify::{self, Happened};
use crate::path::{Path, STATX_ATTRS_KNOWN, STATX_BASIC_STATS, STATX_SIZE};
use crate::position::Position;
use crate::xattr::SocketXattrs;
use crate::{
    Access, Cred, Dev, DirectIo, Errno, FileType, Flow, Inode, Listing, Metadata, MountNs, Refresh,
    Result, RunSink, SetAttr, SleepyMutex, TimeSet, Told, WatchPlace, WriteAt, WriteErrors,
    PAGE_SIZE,
};

/// Appends the next bytes that a program writes to a buffer, which has room
/// for as many as it says, and returns how many it could.
pub type Gather<'a> = &'a mut dyn FnMut(&mut Buffer, usize) -> usize;

/// How many bytes a buffer on the stack takes. The count of an eventfd, and
/// what programs send over a pipe to wake each other, are less.
const FEW: usize = 64;

/// What the kernel implements for a file whose data does not live in an
/// inode: character devices, FIFOs, pipes, sockets, and ttys.
///
/// Blocking and wakeups are the implementation's business; `file` carries
/// the status flags, `O_NONBLOCK` among them.
pub trait FileOps: Send + Sync + Any {
    fn read(&self, file: &OpenFile, buf: &mut [u8]) -> Result<usize>;

    fn write(&self, file: &OpenFile, buf: &[u8]) -> Result<usize>;

    /// Writes like [`FileOps::write`] from a buffer the caller has no more
    /// use for, so a file that keeps what it is given, such as a TUN
    /// device, does so without a copy.
    fn write_owned(&self, file: &OpenFile, buf: Bytes) -> Result<usize> {
        self.write(file, &buf)
    }

    /// Whether the file only ever copies from the buffer it is to write, and
    /// into the one it is to read to. It then gets one on the stack for a few
    /// bytes, for which an allocation would take longer than the copy.
    fn copies(&self) -> bool {
        false
    }

    /// Writes `len` bytes like [`FileOps::write`], which `gather` copies to
    /// where the file wants them.
    fn write_with(&self, file: &OpenFile, len: usize, gather: Gather) -> Result<usize> {
        self.write_owned(file, gathered(len, gather)?)
    }

    /// Writes like [`FileOps::write_with`] for a call that has written something
    /// before, which is what it says. A file that keeps an error for the next
    /// call does so, and raises no signal.
    fn write_more(&self, file: &OpenFile, len: usize, gather: Gather) -> Result<usize> {
        self.write_with(file, len, gather)
    }

    /// Reads like [`FileOps::read`], up to `len` bytes, handing them to
    /// `sink` in pieces, so a file that holds its data in buffers of its
    /// own, such as a socket, hands them without a copy in between.
    fn read_to(
        &self,
        file: &OpenFile,
        len: usize,
        sink: &mut dyn FnMut(&[u8]) -> Result<usize>,
    ) -> Result<usize> {
        if len <= FEW && self.copies() {
            return read_few(self, file, len, sink);
        }
        let mut buf = alloc::vec![0u8; len.min(crate::BOUNCE_MAX)];
        let read = self.read(file, &mut buf)?;
        if read == 0 {
            return Ok(0);
        }
        sink(&buf[..read])
    }

    /// The size of the longest message, for a file that passes messages of
    /// more than a MiB, each in one read or write.
    fn longest_message(&self) -> usize {
        0
    }

    /// The size of a file read and written by position, such as a block
    /// device, through [`FileOps::read_at`] and [`FileOps::write_at`] at
    /// the description's offset; `None` for a stream, which `read` and
    /// `write` serve and `lseek` refuses.
    fn size(&self) -> Option<u64> {
        None
    }

    /// Whether `ftruncate` may set the size through the inode even though
    /// the file supplies its own reads and writes.
    fn allows_truncate(&self) -> bool {
        false
    }

    /// Whether `lseek` moves the position of a file with a size.
    fn is_seekable(&self) -> bool {
        true
    }

    /// `lseek` on a file without a size, which a stream refuses.
    fn seek(&self, _offset: i64, _whence: Whence) -> Result<u64> {
        Err(Errno::ESPIPE)
    }

    /// Whether a read of a file without a size comes up short only when it is
    /// interrupted, as of `/dev/zero`.
    fn is_endless(&self) -> bool {
        false
    }

    /// Whether `pread` and `pwrite` work on a file without a size, wherever
    /// they are to go, as on `/dev/null`.
    fn ignores_offsets(&self) -> bool {
        false
    }

    /// Whether the offsets of a file with a size are addresses: `lseek` goes
    /// to any of 64 bits, and knows no end to go from.
    fn seeks_addresses(&self) -> bool {
        false
    }

    /// Reads at `offset` of a file that has a [`FileOps::size`].
    fn read_at(&self, _offset: u64, _buf: &mut [u8]) -> Result<usize> {
        Err(Errno::ESPIPE)
    }

    /// Writes at `offset` of a file that has a [`FileOps::size`].
    fn write_at(&self, _offset: u64, _buf: &[u8]) -> Result<usize> {
        Err(Errno::ESPIPE)
    }

    /// Makes what `write_at` wrote durable, for a write that asks for it with
    /// `O_DSYNC`. A file that no disk keeps has nothing to do.
    fn sync(&self) -> Result<()> {
        Ok(())
    }

    /// Whether a successful `write_at` advances the position for `write`.
    /// Some control files take a whole value at offset zero every time.
    fn advances_on_write(&self) -> bool {
        true
    }

    /// The logical block size for direct transfers, if this device takes them.
    fn direct_alignment(&self) -> Option<u64> {
        None
    }

    /// Starts a direct read of whole blocks, as for a regular file.
    fn start_direct_read(&self, _offset: u64, _len: usize) -> Result<Box<dyn DirectIo>> {
        Err(Errno::EINVAL)
    }

    /// Starts a direct write of the bytes supplied by `fill`.
    fn start_direct_write(
        &self,
        _offset: u64,
        _len: usize,
        _fill: &mut dyn FnMut(&mut [u8]) -> Result<()>,
    ) -> Result<Box<dyn DirectIo>> {
        Err(Errno::EINVAL)
    }

    /// `arg` is the raw argument, often a user pointer.
    fn ioctl(&self, _file: &OpenFile, _cmd: u32, _arg: u64) -> Result<u64> {
        Err(Errno::ENOTTY)
    }

    /// The events the file is ready for now.
    fn poll(&self, file: &OpenFile) -> PollEvents;

    /// Where the file announces changes to what `poll` returns. `None` for
    /// a file that is always ready, which `epoll` refuses with `EPERM`.
    fn poll_head(&self) -> Option<Arc<dyn PollHead>> {
        None
    }

    /// Whether the [`notify`](crate::notify) watches on the file hear of
    /// its opening, use and closing. Not for a file that stands for a new
    /// one at each opening, where they would tell one program of another.
    fn watched(&self) -> bool {
        true
    }

    /// Runs once, when the last descriptor and reference to `file` goes.
    fn release(&self, _file: &OpenFile) {}

    /// What `/proc/<pid>/fd` shows for a file without a path, such as
    /// `pipe:[1234]`.
    fn name(&self) -> Vec<u8> {
        b"anon_inode:[unknown]".to_vec()
    }

    /// Writes what `/proc/<pid>/fdinfo` shows of the file after what it shows
    /// of every file, in whole lines. No more is to be written once `out`
    /// fails.
    fn fdinfo(&self, _out: &mut dyn fmt::Write) -> fmt::Result {
        Ok(())
    }

    /// The inode `fstat` shows for a file without a path.
    fn inode(&self) -> AnonymousInode {
        self.owned().map_or(AnonymousInode::ANON, OwnedInode::shown)
    }

    /// The inode of a file without a path whose owner and permissions can
    /// be changed, as those of a pipe and of a socket.
    fn owned(&self) -> Option<&OwnedInode> {
        None
    }
}

/// The inode of a file without a path, which `fstat` shows: with one link,
/// no size, and no times.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AnonymousInode {
    /// The file type and permission bits.
    pub mode: u32,
    pub dev: Dev,
    pub ino: u64,
    pub uid: u32,
    pub gid: u32,
}

impl AnonymousInode {
    /// What Linux shows for an anonymous inode: mode 0600 without a type.
    pub const ANON: AnonymousInode = AnonymousInode {
        mode: 0o600,
        dev: Dev::new(0, 15),
        ino: 1,
        uid: 0,
        gid: 0,
    };

    fn stat(self) -> Stat {
        Stat {
            dev: self.dev.encode(),
            ino: self.ino,
            nlink: 1,
            mode: self.mode,
            uid: self.uid,
            gid: self.gid,
            blksize: PAGE_SIZE as u32,
            ..Stat::default()
        }
    }

    fn statx(self) -> Statx {
        let mut statx = <Statx as Pod>::zeroed();
        statx.stx_mask = STATX_BASIC_STATS;
        statx.stx_blksize = PAGE_SIZE as u32;
        statx.stx_nlink = 1;
        statx.stx_mode = self.mode as u16;
        statx.stx_uid = self.uid;
        statx.stx_gid = self.gid;
        statx.stx_ino = self.ino;
        statx.stx_dev_major = self.dev.major;
        statx.stx_dev_minor = self.dev.minor;
        statx.stx_attributes_mask = STATX_ATTRS_KNOWN;
        statx
    }
}

/// The inode of a file without a path that belongs to someone, with no size
/// and no times.
pub struct OwnedInode {
    pub file_type: FileType,
    pub dev: Dev,
    pub ino: u64,
    uid: AtomicU32,
    gid: AtomicU32,
    perm: AtomicU32,
    socket_xattrs: Option<SocketXattrs>,
}

impl OwnedInode {
    /// One of root's, for a kernel that sets the owner later.
    pub const fn new(file_type: FileType, dev: Dev, ino: u64, perm: u32) -> OwnedInode {
        OwnedInode {
            file_type,
            dev,
            ino,
            uid: AtomicU32::new(0),
            gid: AtomicU32::new(0),
            perm: AtomicU32::new(perm),
            socket_xattrs: None,
        }
    }

    /// A sockfs inode starts with only the name of its protocol.
    pub fn socket(dev: Dev, ino: u64, protocol: &'static core::ffi::CStr) -> OwnedInode {
        let mut inode = Self::new(FileType::Socket, dev, ino, 0o777);
        inode.socket_xattrs = Some(SocketXattrs::new(protocol));
        inode
    }

    pub fn socket_xattrs(&self) -> Option<&SocketXattrs> {
        self.socket_xattrs.as_ref()
    }

    pub fn set_owner(&self, uid: u32, gid: u32) {
        self.uid.store(uid, Ordering::Relaxed);
        self.gid.store(gid, Ordering::Relaxed);
    }

    pub fn perm(&self) -> u32 {
        self.perm.load(Ordering::Relaxed)
    }

    pub fn metadata(&self) -> Metadata {
        Metadata {
            uid: self.uid.load(Ordering::Relaxed),
            gid: self.gid.load(Ordering::Relaxed),
            ..Metadata::kept_by_kernel(self.ino, self.file_type, self.perm())
        }
    }

    /// Changes whose it is and its permissions. Times are not kept, and
    /// there is no size to set.
    pub fn setattr(&self, attr: &SetAttr) -> Result<()> {
        if attr.size.is_some() {
            return Err(Errno::EINVAL);
        }
        for (field, value) in [
            (&self.uid, attr.uid),
            (&self.gid, attr.gid),
            (&self.perm, attr.perm),
        ] {
            if let Some(value) = value {
                field.store(value, Ordering::Relaxed);
            }
        }
        Ok(())
    }

    fn shown(&self) -> AnonymousInode {
        let meta = self.metadata();
        AnonymousInode {
            mode: meta.mode(),
            dev: self.dev,
            ino: self.ino,
            uid: meta.uid,
            gid: meta.gid,
        }
    }
}

/// The list of [`Watcher`]s of one file's readiness, which the kernel keeps
/// and the VFS only hands out.
pub trait PollHead: Send + Sync {
    /// Calls `watcher`, which is in `place` until then, whenever one of
    /// `events`, or `ERR` or `HUP`, may have become ready, until `unwatch`.
    /// One that is in it already goes on with these events. It takes no
    /// memory and cannot fail.
    fn watch(&self, place: Pin<&WatchPlace>, watcher: Arc<dyn Watcher>, events: PollEvents);

    /// Stops the calls to the watcher in `place`, unless that is free.
    fn unwatch(&self, place: Pin<&WatchPlace>);
}

/// Something that waits for readiness: a task in `poll` or a blocking
/// call, or an `epoll` interest.
pub trait Watcher: Send + Sync + Any {
    /// Some of `events` may have become ready. It runs under the head's
    /// lock, maybe in an interrupt handler, so it must not block.
    fn wake(self: Arc<Self>, events: PollEvents);

    /// [`Watcher::wake`] for one that shares its work. Returns whether
    /// somebody who waited goes on to see to it, and not only because of
    /// something that came before.
    fn wake_to_share(self: Arc<Self>, events: PollEvents) -> bool {
        self.wake(events);
        true
    }

    /// The open file description it was hooked to with
    /// [`OpenFile::on_release`] is going away.
    fn released(self: Arc<Self>) {}
}

/// Whether `a` and `b` are the same watcher.
pub fn same_watcher(a: &Arc<dyn Watcher>, b: &Arc<dyn Watcher>) -> bool {
    core::ptr::addr_eq(Arc::as_ptr(a), Arc::as_ptr(b))
}

/// What is done with the node of a device.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeviceUse {
    Make,
    Open(Access),
}

/// How the VFS reaches the kernel's [`FileOps`] when a path opens a special
/// file.
pub trait SpecialFiles: Send + Sync {
    /// The location of a pipe or socket for reopening by descriptor.
    fn nameless(&self, _file: &OpenFile) -> Option<Path> {
        None
    }

    /// Opens the character device `rdev` that the node at `node` stands
    /// for; `ENXIO` if no driver has it.
    fn open_char_device(
        &self,
        node: &Path,
        rdev: Dev,
        flags: OpenFlags,
    ) -> Result<Arc<dyn FileOps>>;

    /// Opens the block device `rdev`; `ENXIO` if no disk has it.
    fn open_block_device(&self, _rdev: Dev, _flags: OpenFlags) -> Result<Arc<dyn FileOps>> {
        Err(Errno::ENXIO)
    }

    /// Fails with `EPERM` if the caller may not do `what` with a device,
    /// whatever the mode of its node says.
    fn permit_device(&self, _kind: FileType, _rdev: Dev, _what: DeviceUse) -> Result<()> {
        Ok(())
    }

    /// Opens the FIFO at `fifo`: one end of the pipe object the kernel keeps
    /// for that inode.
    fn open_fifo(&self, fifo: &Path, flags: OpenFlags) -> Result<Arc<dyn FileOps>>;
}

/// `poll` and `epoll` event bits.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PollEvents(pub u32);

impl PollEvents {
    pub const IN: PollEvents = PollEvents(0x1);
    pub const PRI: PollEvents = PollEvents(0x2);
    pub const OUT: PollEvents = PollEvents(0x4);
    pub const ERR: PollEvents = PollEvents(0x8);
    pub const HUP: PollEvents = PollEvents(0x10);
    pub const NVAL: PollEvents = PollEvents(0x20);
    pub const RDNORM: PollEvents = PollEvents(0x40);
    pub const RDBAND: PollEvents = PollEvents(0x80);
    pub const WRNORM: PollEvents = PollEvents(0x100);
    pub const WRBAND: PollEvents = PollEvents(0x200);
    pub const RDHUP: PollEvents = PollEvents(0x2000);
    /// Not an event: a watcher that asks with it shares its work with the
    /// others that do, and one of them is enough.
    pub const SHARED: PollEvents = PollEvents(1 << 28);

    pub const fn contains(self, other: PollEvents) -> bool {
        self.0 & other.0 == other.0
    }

    pub const fn intersects(self, other: PollEvents) -> bool {
        self.0 & other.0 != 0
    }
}

impl BitAnd for PollEvents {
    type Output = PollEvents;
    fn bitand(self, other: PollEvents) -> PollEvents {
        PollEvents(self.0 & other.0)
    }
}

impl BitOr for PollEvents {
    type Output = PollEvents;
    fn bitor(self, other: PollEvents) -> PollEvents {
        PollEvents(self.0 | other.0)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AccessMode {
    Read,
    Write,
    ReadWrite,
}

impl AccessMode {
    /// The access mode of `open` flags; `EINVAL` for the unused value 3.
    pub fn from_flags(flags: OpenFlags) -> Result<AccessMode> {
        match (flags & OpenFlags::O_ACCMODE).0 {
            0 => Ok(AccessMode::Read),
            1 => Ok(AccessMode::Write),
            2 => Ok(AccessMode::ReadWrite),
            _ => Err(Errno::EINVAL),
        }
    }

    pub fn readable(self) -> bool {
        self != AccessMode::Write
    }

    pub fn writable(self) -> bool {
        self != AccessMode::Read
    }
}

/// `lseek` origins.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Whence {
    Set,
    Cur,
    End,
    Data,
    Hole,
}

impl Whence {
    pub fn from_raw(whence: u32) -> Result<Whence> {
        Ok(match whence {
            0 => Whence::Set,
            1 => Whence::Cur,
            2 => Whence::End,
            3 => Whence::Data,
            4 => Whence::Hole,
            _ => return Err(Errno::EINVAL),
        })
    }
}

enum Io {
    /// `O_PATH`: the description only names a location, and may keep the tree
    /// of mounts that is in no namespace and has that.
    Path {
        tree: Option<Arc<MountNs>>,
    },
    /// Data and directory entries come from the inode of the path.
    Inode(AccessMode),
    Ops(AccessMode, Arc<dyn FileOps>),
}

impl Io {
    fn access(&self) -> Option<AccessMode> {
        match *self {
            Io::Path { .. } => None,
            Io::Inode(access) | Io::Ops(access, _) => Some(access),
        }
    }
}

/// The status flags `F_SETFL` may change.
const SETFL_MASK: u32 = OpenFlags::O_APPEND.0
    | OpenFlags::O_NONBLOCK.0
    | OpenFlags::FASYNC.0
    | OpenFlags::O_DIRECT.0
    | OpenFlags::O_NOATIME.0;

/// Flags that only matter while opening.
const OPEN_ONLY: u32 = OpenFlags::O_CREAT.0
    | OpenFlags::O_EXCL.0
    | OpenFlags::O_NOCTTY.0
    | OpenFlags::O_TRUNC.0
    | OpenFlags::O_CLOEXEC.0;

/// An open file description: what `open` creates and `dup` and `fork`
/// share. It holds the offset, the status flags, and the path it was opened
/// by.
pub struct OpenFile {
    path: Option<Path>,
    io: Io,
    flags: AtomicU32,
    pub(crate) offset: Position,
    /// Used by who holds the offset.
    listing: SleepyMutex<Option<Box<Listing>>>,
    /// What the kernel keeps with the description, once it needs to.
    attachment: Mutex<Option<Arc<dyn Any + Send + Sync>>>,
    /// What hears of the description going away: `epoll` interests in it.
    release_hooks: Mutex<Hooks>,
    /// What gives up the locks it holds when it goes away.
    unlock: Once<fn(&OpenFile)>,
    /// What the Landlock domain of the thread that opened the file left it,
    /// of what is asked at each use.
    rights: Fs,
    /// Whether it counts as one that writes the file.
    writes: bool,
    /// Whether this open created the file.
    pub(crate) created: bool,
    /// Who opened it, when it was opened by a name.
    pub(crate) opener: Option<Arc<Cred>>,
    /// What held the data of a regular file when it was opened, if another
    /// filesystem does.
    backing: Option<Arc<dyn Inode>>,
    /// What [`Inode::open_view`] gave for the description.
    view: Option<Arc<dyn Inode>>,
    /// What it was told of data the file lost.
    told: Told,
    /// What it was told of data that any file of the filesystem lost.
    filesystem_told: Told,
    /// Whether no watch hears of its use: a group that opened it to tell its
    /// reader of an event would hear of that again.
    is_unheard: bool,
}

/// Whether a write as `flags` say is durable before it returns.
fn is_durable(flags: OpenFlags) -> bool {
    flags.intersects(OpenFlags::O_DSYNC | OpenFlags::O_SYNC)
}

/// What a write as `flags` say makes durable before it returns: with
/// `O_SYNC` the metadata too (`false`), with `O_DSYNC` or to a synchronous file
/// the data (`true`). On a file with no direct path to its disk, `O_DIRECT` is
/// taken as `O_DSYNC`: the data goes through the page cache, but is on the disk
/// when the write returns.
fn wanted_sync(flags: OpenFlags, inode: &Arc<dyn Inode>) -> Option<bool> {
    if flags.contains(OpenFlags::O_SYNC) {
        return Some(false);
    }
    let direct = || flags.contains(OpenFlags::O_DIRECT) && inode.direct_alignment().is_none();
    let synchronous = || inode.synchrony() & crate::flags::SYNC != 0;
    (flags.contains(OpenFlags::O_DSYNC) || synchronous() || direct()).then_some(true)
}

/// Where a write with `flags` goes: to the end with `O_APPEND`, otherwise to
/// `offset`.
fn write_at(flags: OpenFlags, offset: u64) -> WriteAt {
    match flags.contains(OpenFlags::O_APPEND) {
        true => WriteAt::End,
        false => WriteAt::Offset(offset),
    }
}

/// Reads up to `len` bytes at `offset` of a file with a size, through a
/// buffer, and hands them to `sink` until either comes up short.
fn read_bounced(
    file: &OpenFile,
    ops: &dyn FileOps,
    offset: u64,
    len: usize,
    sink: &mut dyn FnMut(&[u8]) -> Result<usize>,
) -> Result<usize> {
    if file.direct_alignment().is_some() {
        return ops.start_direct_read(offset, len)?.finish(sink);
    }
    let mut buf = alloc::vec![0u8; len.min(crate::BOUNCE_MAX)];
    let mut done = 0;
    while done < len {
        let piece = (len - done).min(buf.len());
        let took = ops
            .read_at(offset + done as u64, &mut buf[..piece])
            .and_then(|read| match read {
                0 => Ok(0),
                read => sink(&buf[..read]),
            });
        match took {
            Ok(took) => done += took,
            Err(err) if done == 0 => return Err(err),
            Err(_) => break,
        }
        if took != Ok(piece) {
            break;
        }
    }
    Ok(done)
}

/// Puts the pieces that `read` hands over into `buf`, one behind the other.
fn read_pieces(
    buf: &mut [u8],
    read: impl FnOnce(&mut dyn FnMut(&[u8]) -> Result<usize>) -> Result<usize>,
) -> Result<usize> {
    let mut done = 0;
    read(&mut |piece| {
        buf[done..done + piece.len()].copy_from_slice(piece);
        done += piece.len();
        Ok(piece.len())
    })
}

// Opening and closing a file can happen on different CPUs. Only the sum
// of the counters is a count of open descriptions.
const SHARDS: usize = 64;
static OPEN: [Apart<AtomicI64>; SHARDS] = [const { Apart(AtomicI64::new(0)) }; SHARDS];

fn local_count() -> &'static AtomicI64 {
    &OPEN[cpus::here().unwrap_or(0) % OPEN.len()]
}

impl OpenFile {
    /// The number of live descriptions, sampled across CPUs for file-nr.
    pub fn allocated() -> u64 {
        let total: i64 = OPEN.iter().map(|count| count.load(Ordering::Relaxed)).sum();
        total.max(0) as u64
    }

    fn read_device(&self, ops: &dyn FileOps, offset: u64, buf: &mut [u8]) -> Result<usize> {
        if self.direct_alignment().is_none() {
            return ops.read_at(offset, buf);
        }
        let started = ops.start_direct_read(offset, buf.len())?;
        read_pieces(buf, |sink| started.finish(sink))
    }

    fn write_device(
        &self,
        flags: OpenFlags,
        ops: &dyn FileOps,
        offset: u64,
        buf: &[u8],
    ) -> Result<usize> {
        let is_direct = flags.contains(OpenFlags::O_DIRECT) && ops.direct_alignment().is_some();
        let written = match is_direct {
            false => ops.write_at(offset, buf)?,
            true => ops
                .start_direct_write(offset, buf.len(), &mut |dst| {
                    dst.copy_from_slice(&buf[..dst.len()]);
                    Ok(())
                })?
                .finish(&mut |_| Ok(0))?,
        };
        if written > 0 && is_durable(flags) {
            ops.sync()?;
        }
        Ok(written)
    }

    pub(crate) fn open_path(path: Path, flags: OpenFlags) -> OpenFile {
        OpenFile::new(Some(path), Io::Path { tree: None }, flags)
    }

    pub(crate) fn open_inode(path: Path, access: AccessMode, flags: OpenFlags) -> Result<OpenFile> {
        // Counted first: with `O_TRUNC` the view may empty the file, which must
        // not happen to a program that runs. There is no description before
        // the view, as watches would hear one that nobody got close.
        let writes = OpenFile::count(&path, access.writable(), flags)?;
        let by = || {
            let (dir, name) = path.dentry.place()?;
            Some((dir.inode().clone(), name))
        };
        let view = path.inode().open_view_by(flags, &by).inspect_err(|_| {
            OpenFile::uncount(&path, access.writable(), writes);
        })?;
        let backing = view.as_ref().unwrap_or(path.inode()).backing();
        let mut file = OpenFile::new(Some(path), Io::Inode(access), flags);
        file.writes = writes;
        file.backing = backing;
        file.view = view;
        Ok(file)
    }

    /// A description of `path`, for which the filesystem gave `view` if it
    /// has the file open for it already.
    pub(crate) fn seen_through(
        path: Path,
        access: AccessMode,
        flags: OpenFlags,
        view: Option<Arc<dyn Inode>>,
    ) -> Result<OpenFile> {
        let backing = view.as_ref().unwrap_or(path.inode()).backing();
        let mut file = OpenFile::counted(Some(path), Io::Inode(access), flags)?;
        file.backing = backing;
        file.view = view;
        Ok(file)
    }

    pub(crate) fn open_ops(
        path: Option<Path>,
        access: AccessMode,
        ops: Arc<dyn FileOps>,
        flags: OpenFlags,
    ) -> Result<OpenFile> {
        OpenFile::counted(path, Io::Ops(access, ops), flags)
    }

    /// A description of the regular file at `path`, which the kernel made
    /// itself rather than through a name, such as a `memfd`. It does not
    /// count as one that writes the file, which may run meanwhile.
    pub fn regular(path: Path, flags: OpenFlags) -> Result<Arc<OpenFile>> {
        if path.file_type() != FileType::Regular {
            return Err(Errno::EINVAL);
        }
        let access = AccessMode::from_flags(flags)?;
        if let Some(usage) = path.regular_usage() {
            usage.open(access.writable(), flags)?;
        }
        Ok(Arc::new(OpenFile::new(
            Some(path),
            Io::Inode(access),
            flags,
        )))
    }

    /// A description of a file the kernel found or made itself, which reads
    /// and writes through operations of its own. `EACCES` if the Landlock
    /// domain of `cred` keeps it from the file.
    pub fn of_kernel(path: Path, cred: &Cred, flags: OpenFlags) -> Result<Arc<OpenFile>> {
        let access = AccessMode::from_flags(flags)?;
        let rights = path.confine_opening(cred, access, false)?;
        let ops = path.inode().open(cred)?.ok_or(Errno::EINVAL)?;
        let file = OpenFile::open_ops(Some(path), access, ops, flags)?;
        Ok(Arc::new(file.with_rights(rights)))
    }

    /// A description of `path` that only names it, and that keeps the `tree` of
    /// mounts, if it is in one that is in no namespace, for as long as it is
    /// there.
    pub fn naming(path: Path, tree: Option<Arc<MountNs>>) -> Arc<OpenFile> {
        let io = Io::Path { tree };
        Arc::new(OpenFile::new(Some(path), io, OpenFlags::O_PATH))
    }

    /// A description that `opener` opened under another kernel, of what is at
    /// `path` and goes through `ops`. Nobody asks whether it may be opened, and
    /// no watch hears of it.
    pub fn arrived(
        path: Path,
        ops: Arc<dyn FileOps>,
        opener: Option<Arc<Cred>>,
        flags: OpenFlags,
    ) -> Result<Arc<OpenFile>> {
        let access = AccessMode::from_flags(flags)?;
        let mut file = OpenFile::open_ops(Some(path), access, ops, flags)?;
        file.opener = opener;
        Ok(Arc::new(file))
    }

    /// A description with no name, such as either end of a `pipe`.
    pub fn anonymous(ops: Arc<dyn FileOps>, flags: OpenFlags) -> Result<Arc<OpenFile>> {
        let access = AccessMode::from_flags(flags)?;
        let file = OpenFile::open_ops(None, access, ops, flags)?;
        // Flags that only matter to the opening of a path may mean
        // something else here, as `O_EXCL` does to a pidfd.
        file.flags
            .store(flags.0 & !OpenFlags::O_CLOEXEC.0, Ordering::Relaxed);
        Ok(Arc::new(file))
    }

    /// The description, which counts as one that writes the file if it may.
    /// What is written to a device or a pipe does not go to the file.
    fn counted(path: Option<Path>, io: Io, flags: OpenFlags) -> Result<OpenFile> {
        let writable = io.access().is_some_and(AccessMode::writable);
        let count = |path| OpenFile::count(path, writable, flags);
        let writes = path.as_ref().map_or(Ok(false), count)?;
        let mut file = OpenFile::new(path, io, flags);
        file.writes = writes;
        Ok(file)
    }

    /// Counts an opening of the file at `path`, until [`OpenFile::uncount`].
    /// Returns whether it counts as one that writes the file.
    fn count(path: &Path, writable: bool, flags: OpenFlags) -> Result<bool> {
        let writes = writable && path.file_type() == FileType::Regular;
        if writes {
            path.start_writing()?;
        }
        if let Some(usage) = path.regular_usage() {
            usage.open(writable, flags).inspect_err(|_| {
                if writes {
                    path.stop_writing();
                }
            })?;
        }
        Ok(writes)
    }

    fn uncount(path: &Path, writable: bool, writes: bool) {
        if writes {
            path.stop_writing();
        }
        if let Some(usage) = path.regular_usage() {
            usage.close(writable);
        }
    }

    fn new(path: Option<Path>, io: Io, flags: OpenFlags) -> OpenFile {
        local_count().fetch_add(1, Ordering::Relaxed);
        OpenFile {
            told: path
                .as_ref()
                .map(|path| path.inode().told())
                .unwrap_or_default(),
            filesystem_told: path
                .as_ref()
                .and_then(|path| path.filesystem().lost())
                .map(WriteErrors::told)
                .unwrap_or_default(),
            path,
            io,
            flags: AtomicU32::new(flags.0 & !OPEN_ONLY),
            offset: Position::default(),
            listing: SleepyMutex::new(None),
            attachment: Mutex::new(None),
            release_hooks: Mutex::default(),
            unlock: Once::new(),
            rights: !Fs(0),
            writes: false,
            created: false,
            opener: None,
            backing: None,
            view: None,
            is_unheard: false,
        }
    }

    /// Whether this description came from creating the file with `O_CREAT`.
    pub fn created(&self) -> bool {
        self.created
    }

    /// The description with no more than `rights`.
    pub(crate) fn with_rights(mut self, rights: Fs) -> OpenFile {
        self.rights = rights;
        self
    }

    /// Whether the thread that opened the file had `rights` on it by its
    /// Landlock domain.
    pub fn has_rights(&self, rights: Fs) -> bool {
        self.rights.contains(rights)
    }

    /// The kernel object behind a file without inode data, such as a pipe
    /// end or a socket.
    pub fn ops(&self) -> Option<&Arc<dyn FileOps>> {
        match &self.io {
            Io::Ops(_, ops) => Some(ops),
            _ => None,
        }
    }

    /// Whether the kernel object behind the file is a `T`.
    pub fn is_ops<T: FileOps>(&self) -> bool {
        self.ops().is_some_and(|ops| {
            let ops: &dyn Any = &**ops;
            ops.is::<T>()
        })
    }

    /// The kernel object behind the file if it is a `T`.
    pub fn ops_as<T: FileOps>(&self) -> Option<Arc<T>> {
        let ops: Arc<dyn Any + Send + Sync> = self.ops()?.clone();
        ops.downcast::<T>().ok()
    }

    /// Where the file announces readiness changes; `None` for a file that
    /// is always ready.
    pub fn poll_head(&self) -> Option<Arc<dyn PollHead>> {
        match (&self.io, &self.view) {
            (Io::Ops(_, ops), _) => ops.poll_head(),
            (Io::Inode(_), Some(view)) => view.poll_head(),
            _ => None,
        }
    }

    /// What the kernel keeps with the description: what `make` returned the
    /// first time.
    pub fn attachment<T: Any + Send + Sync>(
        &self,
        make: impl FnOnce() -> Arc<T>,
    ) -> Arc<dyn Any + Send + Sync> {
        self.attachment.lock().get_or_insert_with(|| make()).clone()
    }

    /// The same if there is something.
    pub fn attached(&self) -> Option<Arc<dyn Any + Send + Sync>> {
        self.attachment.lock().clone()
    }

    /// Calls `hook.released()` when the description goes away, unless
    /// `forget_release` takes the hook back first.
    pub fn on_release(&self, hook: Arc<dyn Watcher>) {
        self.release_hooks.lock().add(hook);
    }

    /// Whether the kernel keeps something with the description: a lock, or
    /// whom to signal.
    pub fn has_attachments(&self) -> bool {
        self.attachment.lock().is_some() || self.unlock.is_completed()
    }

    /// Calls `unlock` when the description goes away. The first call sets
    /// it, for good.
    pub fn unlock_on_release(&self, unlock: fn(&OpenFile)) {
        self.unlock.call_once(|| unlock);
    }

    pub fn forget_release(&self, hook: &Arc<dyn Watcher>) {
        let hook = self.release_hooks.lock().remove(hook);
        drop(hook);
    }

    /// Up to `most` of the hooks after `last`, which goes on to the last of
    /// them; `None` at the end.
    pub fn next_release_hooks(
        &self,
        last: &mut Bound<usize>,
        most: usize,
    ) -> Option<Vec<Arc<dyn Watcher>>> {
        self.release_hooks.lock().next(last, most)
    }

    /// The location it was opened by; `None` for an anonymous description.
    pub fn path(&self) -> Option<&Path> {
        self.path.as_ref()
    }

    /// The file's metadata, as `fstat` shows it.
    pub fn stat(&self) -> Stat {
        match (&self.path, &self.io) {
            (Some(path), _) => path.stat(),
            (None, Io::Ops(_, ops)) => ops.inode().stat(),
            (None, _) => AnonymousInode::ANON.stat(),
        }
    }

    /// The file's metadata, as `statx` on the descriptor shows it.
    pub fn statx(&self, mask: u32) -> Statx {
        match (&self.path, &self.io) {
            (Some(path), _) => path.statx(mask),
            (None, Io::Ops(_, ops)) => ops.inode().statx(),
            (None, _) => AnonymousInode::ANON.statx(),
        }
    }

    /// What a file without a path calls itself, as `/proc/<pid>/fd` shows.
    pub fn anonymous_name(&self) -> Vec<u8> {
        match &self.io {
            Io::Ops(_, ops) => ops.name(),
            _ => b"anon_inode:[unknown]".to_vec(),
        }
    }

    /// The inode that held the data of the regular file when it was opened,
    /// whose pages a mapping of the description maps. `None` for what has
    /// no path.
    pub fn holder(&self) -> Option<Arc<dyn Inode>> {
        self.backing.as_ref().or(self.inode()).map(holder_of)
    }

    /// The inode that the description reads, writes, lists and syncs. `None`
    /// for what has no path.
    pub fn inode(&self) -> Option<&Arc<dyn Inode>> {
        self.view.as_ref().or(self.path.as_ref().map(Path::inode))
    }

    /// The inode that this opening alone has, where the filesystem has one for
    /// each.
    pub fn view(&self) -> Option<&Arc<dyn Inode>> {
        self.view.as_ref()
    }

    /// A descriptor of it in the table of files with the number `table` is
    /// closed: see [`Inode::descriptor_closed`].
    pub fn descriptor_closed(&self, table: u64) -> Result<()> {
        match &self.view {
            Some(view) => view.descriptor_closed(table),
            None => Ok(()),
        }
    }

    /// Who closed a descriptor of it hears the error of that: see
    /// [`Inode::close_failed`].
    pub fn close_failed(&self) {
        if let Some(view) = &self.view {
            view.close_failed();
        }
    }

    /// Whether the data of both is that of one file: they are open files of
    /// the same one, or of an overlay's and the one that holds its data.
    pub fn shares_data_with(&self, other: &OpenFile) -> bool {
        let holders = self.holder().zip(other.holder());
        holders.is_some_and(|(mine, theirs)| same_object(&mine, &theirs))
    }

    /// Writes what `/proc/<pid>/fdinfo/<fd>` shows, with the status flags in
    /// the user's encoding.
    pub fn fdinfo(&self, flags: u32, out: &mut dyn fmt::Write) -> fmt::Result {
        let mount = self.path.as_ref().map_or(0, Path::mount_id);
        let (pos, ino) = (self.offset.get(), self.stat().ino);
        write!(
            out,
            "pos:\t{pos}\nflags:\t0{flags:o}\nmnt_id:\t{mount}\nino:\t{ino}\n"
        )?;
        match &self.io {
            Io::Ops(_, ops) => ops.fdinfo(out),
            _ => Ok(()),
        }
    }

    /// Whether the description writes a file that would run with
    /// privileges, which a writer must take away first: see
    /// [`Path::shed_privileges`].
    pub fn writes_privileged(&self) -> bool {
        match (&self.io, &self.path) {
            (Io::Inode(access), Some(path)) => access.writable() && path.inode().privileged(),
            _ => false,
        }
    }

    /// `None` for `O_PATH`.
    pub fn access(&self) -> Option<AccessMode> {
        self.io.access()
    }

    pub fn is_path_only(&self) -> bool {
        matches!(self.io, Io::Path { .. })
    }

    /// The `F_GETFL` flags: the access mode and the status flags.
    pub fn flags(&self) -> OpenFlags {
        OpenFlags(self.flags.load(Ordering::Relaxed))
    }

    /// `F_SETFL`: changes only the status flags Linux lets it change.
    pub fn set_status_flags(&self, flags: OpenFlags) {
        let _ = self
            .flags
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |old| {
                Some(old & !SETFL_MASK | flags.0 & SETFL_MASK)
            });
    }

    /// The offset the next `read` or `write` starts at.
    pub fn position(&self) -> u64 {
        self.offset.get()
    }

    /// Moves the offset of a file that has one.
    pub fn set_position(&self, offset: u64) -> Result<()> {
        self.offset.hold()?.set(offset);
        Ok(())
    }

    /// Tells the [`notify`](crate::notify) watches that the file was
    /// opened.
    pub(crate) fn opened(&self) {
        self.tell(WatchMask::IN_OPEN);
    }

    /// [`OpenFile::opened`] for a program that is to run.
    pub(crate) fn opened_to_run(&self) {
        self.tell(WatchMask::IN_OPEN | notify::OPEN_EXEC);
    }

    /// Has no watch hear of what is done with the description.
    pub(crate) fn unheard(mut self) -> OpenFile {
        self.is_unheard = true;
        self
    }

    /// `O_TRUNC`: empties the regular file, just opened for `cred`.
    pub(crate) fn empty(&self, cred: &Cred) -> Result<()> {
        let path = self.path.as_ref().ok_or(Errno::EBADF)?;
        if self.view.as_ref().is_some_and(|view| view.opened_empty()) {
            path.tell(WatchMask::IN_MODIFY);
            return Ok(());
        }
        // Linux checks leases once, by open mode. Even O_RDONLY|O_TRUNC
        // may empty the file while another reader holds a read lease.
        path.with_write_access(|| {
            path.shed_privileges(cred)?;
            path.change(&SetAttr {
                size: Some(0),
                mtime: Some(TimeSet::Now),
                ..SetAttr::default()
            })
        })
    }

    /// Records that a system call read `bytes` bytes through the description:
    /// in the file's access time, if its mount keeps them, and with the
    /// [`notify`](crate::notify) watches, if it read any.
    #[inline]
    pub fn accessed(&self, bytes: usize) {
        self.move_access_time();
        if bytes > 0 {
            self.tell_use(WatchMask::IN_ACCESS);
        }
    }

    /// Records that a system call listed the directory, if only to find
    /// nothing more in it.
    #[inline]
    pub fn listed(&self) {
        self.move_access_time();
        self.tell(WatchMask::IN_ACCESS);
    }

    #[inline]
    fn move_access_time(&self) {
        if let Some(path) = &self.path {
            if !self.flags().contains(OpenFlags::O_NOATIME) {
                path.accessed();
            }
        }
    }

    /// Tells the watches that a system call wrote `bytes` bytes, if it wrote any.
    #[inline]
    pub fn modified(&self, bytes: usize) {
        if bytes > 0 {
            self.tell_use(WatchMask::IN_MODIFY);
        }
    }

    /// Tells the watches on the file and on its directory of `event`.
    #[inline]
    fn tell(&self, event: WatchMask) {
        if notify::wanted(event) {
            if let Some(path) = self.watched_path(event) {
                notify::tell(event, || Happened::through(&path.dentry).by_use_of(path));
            }
        }
    }

    /// [`OpenFile::tell`] of a read or a write, which the watches on the
    /// directory do not hear of if the file is special: whoever may list a
    /// directory may not know when somebody uses a device in it.
    #[inline]
    fn tell_use(&self, event: WatchMask) {
        if !notify::wanted(event) {
            return;
        }
        if let Some(path) = self.watched_path(event) {
            notify::tell(event, || {
                let happened = match path.file_type() {
                    FileType::Regular => Happened::through(&path.dentry),
                    _ => path.dentry.happened_itself(),
                };
                happened.by_use_of(path)
            });
        }
    }

    /// Where the file was opened, if somebody may hear of `event` there.
    #[inline]
    fn watched_path(&self, event: WatchMask) -> Option<&Path> {
        let path = self.path.as_ref()?;
        match &self.io {
            _ if !notify::reaches(event, path) || self.is_unheard => None,
            Io::Ops(_, ops) if !ops.watched() => None,
            _ => Some(path),
        }
    }

    pub fn nonblocking(&self) -> bool {
        self.flags().contains(OpenFlags::O_NONBLOCK)
    }

    /// Runs `transfer` at the description's offset, which it returns the new
    /// one of. The offset is held meanwhile, so that no two reads that share
    /// a description get the same bytes. A stream has none, and a read of it
    /// that waits holds up no write.
    fn at_offset<T>(&self, transfer: impl FnOnce(u64) -> Result<(T, u64)>) -> Result<T> {
        if self.flow() == Flow::Stream {
            return transfer(0).map(|(moved, _)| moved);
        }
        let offset = self.offset.hold()?;
        let (moved, end) = transfer(offset.get())?;
        offset.set(end);
        Ok(moved)
    }

    /// [`OpenFile::at_offset`] for a write as `flags` say, which is durable
    /// before this returns if they ask for that. A write that cannot be made
    /// durable fails, and the next one starts where it did, unless somebody
    /// else has moved the offset since.
    #[inline(always)] // As `write_from`.
    fn write_at_offset(
        &self,
        flags: OpenFlags,
        inode: &Arc<dyn Inode>,
        transfer: impl FnOnce(u64) -> Result<(usize, u64)>,
    ) -> Result<usize> {
        let mut over = 0..0;
        let written = self.at_offset(|offset| {
            let (written, end) = transfer(offset)?;
            over = offset..end;
            Ok((written, end))
        })?;
        self.sync_written(flags, inode)
            .inspect_err(|_| self.go_back(over))?;
        Ok(written)
    }

    /// Takes back that a write went over the bytes `over`.
    #[cold]
    fn go_back(&self, over: Range<u64>) {
        // Whoever is killed writes no more.
        if let Ok(offset) = self.offset.hold() {
            if offset.get() == over.end {
                offset.set(over.start);
            }
        }
    }

    /// See [`Inode::flow`].
    fn flow(&self) -> Flow {
        self.view
            .as_ref()
            .map_or(Flow::Anywhere, |view| view.flow())
    }

    pub fn read(&self, buf: &mut [u8]) -> Result<usize> {
        match &self.io {
            Io::Path { .. } => Err(Errno::EBADF),
            Io::Inode(access) | Io::Ops(access, _) if !access.readable() => Err(Errno::EBADF),
            Io::Inode(_) => {
                let inode = self.data_inode()?;
                self.at_offset(|offset| {
                    let len = buf.len();
                    let read = match self.direct(inode, offset, len)? {
                        true => read_pieces(buf, |sink| inode.read_direct(offset, len, sink))?,
                        false => inode.read_at(offset, buf)?,
                    };
                    Ok((read, offset + read as u64))
                })
            }
            Io::Ops(_, ops) if ops.size().is_some() => {
                let offset = self.offset.hold()?;
                let read = self.read_device(&**ops, offset.get(), buf)?;
                offset.advance(read);
                Ok(read)
            }
            Io::Ops(_, ops) => ops.read(self, buf),
        }
    }

    /// Reads like [`OpenFile::read`], up to `len` bytes, handing them to
    /// `sink` as [`Inode::read_to`] does: a regular file hands them from
    /// its pages, with nothing held but the offset.
    pub fn read_to(
        &self,
        len: usize,
        sink: &mut dyn FnMut(&[u8]) -> Result<usize>,
    ) -> Result<usize> {
        match &self.io {
            Io::Inode(access) if access.readable() => {
                let inode = self.data_inode()?;
                self.at_offset(|offset| {
                    let read = match self.direct(inode, offset, len)? {
                        true => inode.read_direct(offset, len, sink)?,
                        false => inode.read_to(offset, len, sink)?,
                    };
                    Ok((read, offset + read as u64))
                })
            }
            Io::Ops(access, ops) if access.readable() && ops.size().is_none() => {
                ops.read_to(self, len, sink)
            }
            Io::Ops(access, ops) if access.readable() => {
                let offset = self.offset.hold()?;
                let read = read_bounced(self, &**ops, offset.get(), len, sink)?;
                offset.advance(read);
                Ok(read)
            }
            _ => Err(Errno::EBADF),
        }
    }

    /// `pread64` as [`OpenFile::read_to`] reads.
    pub fn pread_to(
        &self,
        len: usize,
        offset: i64,
        sink: &mut dyn FnMut(&[u8]) -> Result<usize>,
    ) -> Result<usize> {
        if let Some(ops) = self.positional_ops(offset, |access| access.readable())? {
            return read_bounced(self, &**ops, offset as u64, len, sink);
        }
        let inode = self.positional(offset, |access| access.readable())?;
        match self.direct(inode, offset as u64, len)? {
            true => inode.read_direct(offset as u64, len, sink),
            false => inode.read_to(offset as u64, len, sink),
        }
    }

    /// Reads like [`OpenFile::pread_to`], handing `sink` several pieces at a
    /// time as [`Inode::read_runs`] does.
    pub fn pread_runs(&self, len: usize, offset: i64, sink: &mut RunSink<'_>) -> Result<usize> {
        if matches!(self.io, Io::Inode(_)) {
            let inode = self.positional(offset, |access| access.readable())?;
            if !self.direct(inode, offset as u64, len)? {
                return inode.read_runs(offset as u64, len, sink);
            }
        }
        self.pread_to(len, offset, &mut |piece| sink(&[piece]))
    }

    /// Whether the file is read and written at offsets, not as a stream.
    pub fn has_offsets(&self) -> bool {
        match &self.io {
            Io::Path { .. } => false,
            Io::Inode(_) => self.flow() == Flow::Anywhere,
            Io::Ops(_, ops) => ops.size().is_some(),
        }
    }

    /// Whether the file is a stream that takes any offset and goes on where
    /// it is.
    pub fn ignores_offsets(&self) -> bool {
        matches!(&self.io, Io::Ops(_, ops) if ops.ignores_offsets())
    }

    /// Starts to read `len` bytes at `offset` past the page cache, without
    /// waiting for the disk to finish. `None` for a description that is not
    /// read that way.
    pub fn start_direct_read(&self, offset: i64, len: usize) -> Result<Option<Box<dyn DirectIo>>> {
        if self.direct_alignment().is_none() {
            return Ok(None);
        }
        if let Some(ops) = self.positional_ops(offset, |access| access.readable())? {
            return ops.start_direct_read(offset as u64, len).map(Some);
        }
        let inode = self.positional(offset, |access| access.readable())?;
        self.direct(inode, offset as u64, len)?;
        inode.start_direct_read(offset as u64, len).map(Some)
    }

    /// [`OpenFile::start_direct_read`] for a write, as `flags` say and with
    /// the bytes that `fill` puts in the buffer it is given. `None` too for
    /// a write that the disk alone cannot finish.
    pub fn start_direct_write(
        &self,
        flags: OpenFlags,
        offset: i64,
        len: usize,
        fill: &mut dyn FnMut(&mut [u8]) -> Result<()>,
    ) -> Result<Option<Box<dyn DirectIo>>> {
        if self.direct_alignment().is_none() {
            return Ok(None);
        }
        if let Some(ops) = self.positional_ops(offset, |access| access.writable())? {
            return match is_durable(flags) {
                true => Ok(None),
                false => ops.start_direct_write(offset as u64, len, fill).map(Some),
            };
        }
        let inode = self.positional(offset, |access| access.writable())?;
        self.direct(inode, offset as u64, len)?;
        let does_more = flags.contains(OpenFlags::O_APPEND) || wanted_sync(flags, inode).is_some();
        match does_more {
            true => Ok(None),
            false => inode.start_direct_write(offset as u64, len, fill),
        }
    }

    /// Whether a read or write can be told to fail rather than wait, as
    /// `RWF_NOWAIT` does.
    pub fn may_not_wait(&self) -> bool {
        match (&self.io, &self.path) {
            (Io::Inode(_), Some(path)) => path.inode().may_not_wait(),
            (Io::Ops(_, ops), _) => ops.poll_head().is_some() || ops.is_endless(),
            _ => false,
        }
    }

    /// See [`FileOps::longest_message`].
    pub fn longest_message(&self) -> usize {
        match &self.io {
            Io::Ops(_, ops) => ops.longest_message(),
            _ => 0,
        }
    }

    /// Whether a read of the file comes up short only at its end, and never
    /// waits for somebody to write more.
    pub fn reads_whole(&self) -> bool {
        match &self.io {
            Io::Path { .. } => false,
            Io::Inode(_) => self.flow() == Flow::Anywhere,
            Io::Ops(_, ops) => ops.size().is_some() || ops.is_endless(),
        }
    }

    pub fn write(&self, buf: &[u8]) -> Result<usize> {
        self.write_as(self.flags(), buf)
    }

    /// Writes like [`OpenFile::write`], but as `flags` say rather than the
    /// description's own: whether it appends, and how durable it is.
    pub fn write_as(&self, flags: OpenFlags, buf: &[u8]) -> Result<usize> {
        match &self.io {
            Io::Path { .. } => Err(Errno::EBADF),
            Io::Inode(access) | Io::Ops(access, _) if !access.writable() => Err(Errno::EBADF),
            Io::Inode(_) => {
                let inode = self.data_inode()?;
                self.write_at_offset(flags, inode, |offset| {
                    let at = write_at(flags, offset);
                    match self.direct_at(inode, at, buf.len())? {
                        true => inode.write_direct(at, buf),
                        false => inode.write_at(at, buf),
                    }
                })
            }
            Io::Ops(_, ops) if ops.size().is_some() => {
                let offset = self.offset.hold()?.get();
                let written = self.write_device(flags, &**ops, offset, buf)?;
                if ops.advances_on_write() {
                    self.offset.hold()?.set(offset + written as u64);
                }
                Ok(written)
            }
            Io::Ops(_, ops) => ops.write(self, buf),
        }
    }

    /// Writes `len` bytes like [`OpenFile::write_as`], which `gather` copies to
    /// where the file wants them.
    pub fn write_with(&self, flags: OpenFlags, len: usize, gather: Gather) -> Result<usize> {
        match &self.io {
            Io::Ops(access, ops) if access.writable() && ops.size().is_none() => {
                ops.write_with(self, len, gather)
            }
            _ => self.write_as(flags, &gathered(len, gather)?),
        }
    }

    /// [`OpenFile::write_with`] for a call that has written something before.
    pub fn write_more(&self, flags: OpenFlags, len: usize, gather: Gather) -> Result<usize> {
        match &self.io {
            Io::Ops(access, ops) if access.writable() && ops.size().is_none() => {
                ops.write_more(self, len, gather)
            }
            _ => self.write_with(flags, len, gather),
        }
    }

    /// Writes the `len` bytes that `fill` copies in, of which there are few, by
    /// way of the stack.
    #[inline(never)]
    fn write_few(
        &self,
        flags: OpenFlags,
        len: usize,
        fill: &mut dyn FnMut(usize, &mut [u8]) -> Result<usize>,
    ) -> Result<usize> {
        let mut buf = [0; FEW];
        match fill(0, &mut buf[..len])? == len {
            true => self.write_as(flags, &buf[..len]),
            false => Err(Errno::EFAULT),
        }
    }

    /// `pread64`: reads at `offset` without moving the file offset.
    pub fn pread(&self, buf: &mut [u8], offset: i64) -> Result<usize> {
        if let Some(ops) = self.positional_ops(offset, |access| access.readable())? {
            return self.read_device(&**ops, offset as u64, buf);
        }
        let inode = self.positional(offset, |access| access.readable())?;
        inode.read_at(offset as u64, buf)
    }

    /// Writes `len` bytes like [`OpenFile::write_as`], which `fill` copies in
    /// as [`Inode::write_from`] has it do: straight into a regular file's
    /// pages, or a few bytes to the stack for one that [copies](FileOps::copies)
    /// them. `None` for any other file, which takes a buffer.
    // Out of line it costs a cached write of 4 KiB up to 2 %.
    #[inline(always)]
    pub fn write_from(
        &self,
        flags: OpenFlags,
        len: usize,
        fill: &mut dyn FnMut(usize, &mut [u8]) -> Result<usize>,
    ) -> Option<Result<usize>> {
        let access = match &self.io {
            Io::Inode(access) => access,
            Io::Ops(_, ops) if len <= FEW && ops.copies() => {
                return Some(self.write_few(flags, len, fill));
            }
            _ => return None,
        };
        let is_direct = self.flags().contains(OpenFlags::O_DIRECT);
        if is_direct && self.wants_buffer() {
            return None;
        }
        if !access.writable() {
            return Some(Err(Errno::EBADF));
        }
        Some((|| {
            let inode = self.data_inode()?;
            self.write_at_offset(flags, inode, |offset| {
                self.fill(inode, write_at(flags, offset), len, is_direct, fill)
            })
        })())
    }

    /// `pwrite64` as [`OpenFile::write_from`] writes; `None` for a file
    /// that takes a buffer.
    #[inline(always)] // As above.
    pub fn pwrite_from(
        &self,
        flags: OpenFlags,
        len: usize,
        offset: i64,
        fill: &mut dyn FnMut(usize, &mut [u8]) -> Result<usize>,
    ) -> Option<Result<usize>> {
        let is_direct = self.flags().contains(OpenFlags::O_DIRECT);
        if !matches!(self.io, Io::Inode(_)) || is_direct && self.wants_buffer() {
            return None;
        }
        Some((|| {
            let inode = self.positional(offset, |access| access.writable())?;
            let at = write_at(flags, offset as u64);
            let written = self.fill(inode, at, len, is_direct, fill)?.0;
            self.sync_written(flags, inode)?;
            Ok(written)
        })())
    }

    /// `pwrite64`: writes at `offset`, or at the end with `O_APPEND` as
    /// Linux does, without moving the file offset.
    pub fn pwrite(&self, buf: &[u8], offset: i64) -> Result<usize> {
        self.pwrite_as(self.flags(), buf, offset)
    }

    /// Writes like [`OpenFile::pwrite`], but as `flags` say, as
    /// [`OpenFile::write_as`] does.
    pub fn pwrite_as(&self, flags: OpenFlags, buf: &[u8], offset: i64) -> Result<usize> {
        if let Some(ops) = self.positional_ops(offset, |access| access.writable())? {
            return self.write_device(flags, &**ops, offset as u64, buf);
        }
        let inode = self.positional(offset, |access| access.writable())?;
        let at = write_at(flags, offset as u64);
        let written = match self.direct_at(inode, at, buf.len())? {
            true => inode.write_direct(at, buf)?.0,
            false => inode.write_at(at, buf)?.0,
        };
        self.sync_written(flags, inode)?;
        Ok(written)
    }

    /// Makes the file durable, as [`Inode::fsync_told`] says. Data that was
    /// lost fails this once for each description that was open.
    pub fn fsync(&self, datasync: bool) -> Result<()> {
        let inode = self.inode().ok_or(Errno::EINVAL)?;
        inode.fsync_told(datasync, &self.told)
    }

    /// [`Inode::finish_writing`], which fails once for each description that
    /// was open when data was lost.
    pub fn finish_writing(&self, pages: Range<u64>) -> Result<()> {
        let inode = self.inode().ok_or(Errno::EINVAL)?;
        inode.finish_writing(pages, &self.told)
    }

    /// Makes the filesystem that the file is in durable. Data that any of its
    /// files lost fails this once for each description that was open. A file
    /// of no filesystem has nothing to do.
    pub fn sync_filesystem(&self) -> Result<()> {
        let Some(path) = &self.path else {
            return Ok(());
        };
        let filesystem = path.filesystem();
        let synced = filesystem.sync();
        let lost = filesystem.lost();
        synced.and(lost.map_or(Ok(()), |lost| lost.tell(&self.filesystem_told)))
    }

    /// Makes a write durable before it returns when its flags ask.
    fn sync_written(&self, flags: OpenFlags, inode: &Arc<dyn Inode>) -> Result<()> {
        match wanted_sync(flags, inode) {
            None => Ok(()),
            Some(datasync) => inode.fsync_told(datasync, &self.told),
        }
    }

    /// Makes a `fallocate` of the file durable as a write to it would be.
    pub fn sync_allocated(&self) -> Result<()> {
        match &self.path {
            Some(path) => self.sync_written(self.flags(), path.inode()),
            None => Ok(()),
        }
    }

    /// Whether a write as `flags` say waits for the disk before it returns,
    /// even for a caller that must not wait.
    pub fn syncs_writes(&self, flags: OpenFlags) -> bool {
        match (&self.io, self.inode()) {
            (Io::Inode(_), Some(inode)) => wanted_sync(flags, inode).is_some(),
            (Io::Ops(_, ops), _) => is_durable(flags) && ops.size().is_some(),
            _ => false,
        }
    }

    /// The alignment `O_DIRECT` needs of this description's offsets,
    /// lengths and user buffers, when it is open `O_DIRECT` on a file that
    /// reads and writes its disk directly.
    pub fn direct_alignment(&self) -> Option<u64> {
        if !self.flags().contains(OpenFlags::O_DIRECT) {
            return None;
        }
        match (&self.io, self.inode()) {
            (Io::Inode(_), Some(inode)) => inode.direct_alignment(),
            (Io::Ops(_, ops), _) => ops.direct_alignment(),
            _ => None,
        }
    }

    /// Whether a write with `O_DIRECT` takes its bytes from a buffer, as one
    /// that a disk reads from memory does.
    fn wants_buffer(&self) -> bool {
        self.inode()
            .is_some_and(|inode| inode.direct_alignment().is_some() && !inode.copies_direct())
    }

    /// Has `fill` copy what is written into the memory of `inode`.
    /// `is_direct` is whether the file had `O_DIRECT` when the caller looked
    /// if the write [wants a buffer](Self::wants_buffer): a file that gets the
    /// flag after that is still written through its pages.
    fn fill(
        &self,
        inode: &Arc<dyn Inode>,
        at: WriteAt,
        len: usize,
        is_direct: bool,
        fill: &mut dyn FnMut(usize, &mut [u8]) -> Result<usize>,
    ) -> Result<(usize, u64)> {
        match is_direct && self.direct_at(inode, at, len)? {
            true => inode.write_direct_from(at, len, fill),
            false => inode.write_from(at, len, fill),
        }
    }

    /// [`OpenFile::direct`] for a write of `len` bytes at `at`.
    fn direct_at(&self, inode: &Arc<dyn Inode>, at: WriteAt, len: usize) -> Result<bool> {
        if !self.flags().contains(OpenFlags::O_DIRECT) {
            return Ok(false);
        }
        let offset = match at {
            WriteAt::Offset(offset) => offset,
            WriteAt::End => inode.metadata().size,
        };
        self.direct(inode, offset, len)
    }

    /// Whether I/O of `len` bytes at `offset` goes past the page cache:
    /// `EINVAL` when the description is open `O_DIRECT` on a file that
    /// reads and writes its disk directly and they are not aligned.
    fn direct(&self, inode: &Arc<dyn Inode>, offset: u64, len: usize) -> Result<bool> {
        if !self.flags().contains(OpenFlags::O_DIRECT) {
            return Ok(false);
        }
        match inode.direct_alignment() {
            Some(align) if !offset.is_multiple_of(align) || !(len as u64).is_multiple_of(align) => {
                Err(Errno::EINVAL)
            }
            Some(_) => Ok(true),
            None => Ok(false),
        }
    }

    /// The ops of a description read by position, checked for `offset` and
    /// access; `None` for any other description.
    fn positional_ops(
        &self,
        offset: i64,
        allowed: fn(AccessMode) -> bool,
    ) -> Result<Option<&Arc<dyn FileOps>>> {
        match &self.io {
            Io::Ops(access, ops) if ops.size().is_some() => {
                if !allowed(*access) {
                    return Err(Errno::EBADF);
                }
                if offset < 0 {
                    return Err(Errno::EINVAL);
                }
                Ok(Some(ops))
            }
            _ => Ok(None),
        }
    }

    fn positional(&self, offset: i64, allowed: fn(AccessMode) -> bool) -> Result<&Arc<dyn Inode>> {
        match &self.io {
            Io::Path { .. } => Err(Errno::EBADF),
            Io::Inode(access) | Io::Ops(access, _) if !allowed(*access) => Err(Errno::EBADF),
            Io::Ops(..) => Err(Errno::ESPIPE),
            Io::Inode(_) if offset < 0 => Err(Errno::EINVAL),
            Io::Inode(_) if self.flow() != Flow::Anywhere => Err(Errno::ESPIPE),
            Io::Inode(_) => self.data_inode(),
        }
    }

    /// The inode of a regular file opened for data.
    fn data_inode(&self) -> Result<&Arc<dyn Inode>> {
        match &self.path {
            Some(path) if path.is_dir() => Err(Errno::EISDIR),
            _ => self.inode_of_path(),
        }
    }

    fn inode_of_path(&self) -> Result<&Arc<dyn Inode>> {
        self.inode().ok_or(Errno::EBADF)
    }

    /// Where a filesystem that answers that itself has the first data or the
    /// first hole from `offset` on, if `whence` asks for that.
    fn sought(&self, offset: i64, whence: Whence) -> Option<Result<u64>> {
        let offset = u64::try_from(offset).ok()?;
        let hole = match whence {
            Whence::Data => false,
            Whence::Hole => true,
            _ => return None,
        };
        self.view.as_ref()?.seek_data(offset, hole)
    }

    /// [`Inode::next_data`]; what is no regular file has no holes.
    fn next_data(&self, from: u64) -> Result<Option<Range<u64>>> {
        match (&self.io, &self.path) {
            (Io::Inode(_), Some(path)) if path.file_type() == FileType::Regular => {
                self.inode_of_path()?.next_data(from)
            }
            _ => {
                let end = match &self.io {
                    Io::Ops(_, ops) => ops.size().unwrap_or(0),
                    _ => self.inode_of_path()?.metadata().size,
                };
                Ok((from < end).then_some(from..end))
            }
        }
    }

    /// [`Inode::listing_end`] of an open directory.
    fn listing_end(&self) -> Option<u64> {
        let path = self.path.as_ref()?;
        let inode = self.inode()?;
        (path.file_type() == FileType::Directory).then(|| inode.listing_end())?
    }

    /// `lseek`. Directories accept the offsets `getdents64` reported.
    pub fn seek(&self, offset: i64, whence: Whence) -> Result<u64> {
        let size = match &self.io {
            Io::Path { .. } => return Err(Errno::EBADF),
            Io::Ops(_, ops) if !ops.is_seekable() => return Err(Errno::ESPIPE),
            Io::Ops(_, ops) if ops.seeks_addresses() => return self.seek_address(offset, whence),
            Io::Ops(_, ops) => match ops.size() {
                Some(size) => size as i64,
                None => return ops.seek(offset, whence),
            },
            Io::Inode(_) => {
                if self.flow() != Flow::Anywhere {
                    return Err(Errno::ESPIPE);
                }
                if let Some(found) = self.sought(offset, whence) {
                    let at = found?;
                    self.offset.hold()?.set(at);
                    return Ok(at);
                }
                let inode = self.inode_of_path()?;
                let is_from_end = whence != Whence::Set && whence != Whence::Cur;
                if is_from_end {
                    inode.refresh(STATX_SIZE, Refresh::AsNeeded)?;
                }
                match is_from_end.then(|| self.listing_end()).flatten() {
                    Some(end) => offset_of(end) as i64,
                    None => inode.metadata().size as i64,
                }
            }
        };
        let position = self.offset.hold()?;
        let new = match whence {
            Whence::Set => Some(offset),
            Whence::Cur => (position.get() as i64).checked_add(offset),
            Whence::End => size.checked_add(offset),
            Whence::Data | Whence::Hole if !(0..size).contains(&offset) => {
                return Err(Errno::ENXIO)
            }
            Whence::Data => {
                let data = self.next_data(offset as u64)?.ok_or(Errno::ENXIO)?;
                Some(data.start as i64)
            }
            Whence::Hole => {
                let mut at = offset as u64;
                while let Some(data) = self.next_data(at)?.filter(|data| data.start == at) {
                    at = data.end;
                    crate::pause();
                }
                Some(at as i64)
            }
        };
        let new = new
            .and_then(|new| u64::try_from(new).ok())
            .ok_or(Errno::EINVAL)?;
        position.set(new);
        Ok(new)
    }

    fn seek_address(&self, offset: i64, whence: Whence) -> Result<u64> {
        let position = self.offset.hold()?;
        let new = match whence {
            Whence::Set => offset as u64,
            Whence::Cur => position.get().wrapping_add_signed(offset),
            _ => return Err(Errno::EINVAL),
        };
        position.set(new);
        Ok(new)
    }

    /// `getdents64`: fills `buf` with `linux_dirent64` records, `.` and `..`
    /// first, and returns the bytes written, 0 at the end.
    pub fn getdents64(&self, buf: &mut [u8]) -> Result<usize> {
        if let Io::Path { .. } = self.io {
            return Err(Errno::EBADF);
        }
        let path = self.path.as_ref().ok_or(Errno::ENOTDIR)?;
        let meta = path.metadata();
        if !meta.is_dir() {
            return Err(Errno::ENOTDIR);
        }
        let inode = self.inode_of_path()?;
        if path.is_unlinked() || inode.is_removed() {
            return Err(Errno::ENOENT);
        }
        // Held across the listing, so that no two calls get the same entries.
        let offset = self.offset.hold()?;
        let mut listing = self.listing.lock();
        let listing = listing.get_or_insert_default();
        let position = offset.get();
        if position != listing.offset {
            listing.after.clear();
        }
        let room = buf.len();
        let mut out = DirentWriter {
            buf,
            written: 0,
            position,
            last: None,
            full: false,
        };
        let listed = inode.list_itself(position, room, &mut |entry| {
            out.push(entry.ino, entry.file_type, entry.name, entry.next)
        });
        let own = listed.is_some();
        listed.unwrap_or(Ok(()))?;
        // Offsets 0 and 1 are `.` and `..`; offset `n + 2` is cookie `n`.
        if out.position == 0 && !own {
            out.push(meta.ino, Some(FileType::Directory), b".", 1);
        }
        if out.position == 1 && !out.full && !own {
            let parent = path
                .dentry
                .parent()
                .map_or(meta.ino, |parent| parent.inode().metadata().ino);
            out.push(parent, Some(FileType::Directory), b"..", 2);
        }
        if !out.full && !own {
            let dots = out.last.take();
            inode.readdir_from(listing, out.position - 2, &mut |entry| {
                out.push(
                    entry.ino,
                    entry.file_type,
                    entry.name,
                    offset_of(entry.next),
                )
            })?;
            if let Some(name) = out.last_name() {
                listing.after.clear();
                listing.after.extend_from_slice(name);
            }
            out.last = out.last.or(dots);
            if let Some(end) = inode.listing_end().filter(|_| !out.full) {
                out.go_on_at(offset_of(end));
            }
        }
        if out.written == 0 && out.full {
            return Err(Errno::EINVAL);
        }
        listing.offset = out.position;
        offset.set(out.position);
        Ok(out.written)
    }

    /// Runs `transfer` with the position of the file and moves it by as many
    /// bytes as that says. Nobody else moves it meanwhile.
    pub fn at_position(&self, transfer: impl FnOnce(u64) -> Result<u64>) -> Result<u64> {
        let position = self.offset.hold()?;
        let moved = transfer(position.get())?;
        position.advance(moved as usize);
        Ok(moved)
    }

    /// Where the next write of a file read and written by position goes.
    pub fn write_offset(&self) -> u64 {
        match self.path() {
            Some(path) if self.flags().contains(OpenFlags::O_APPEND) => path.metadata().size,
            _ => self.offset.get(),
        }
    }

    /// `ftruncate`: only for a regular file open for writing.
    pub fn truncate(&self, size: i64) -> Result<()> {
        match &self.io {
            Io::Path { .. } => Err(Errno::EBADF),
            Io::Ops(_, ops) if !ops.allows_truncate() => Err(Errno::EINVAL),
            Io::Inode(access) | Io::Ops(access, _) if access.writable() => {
                let path = self.path.as_ref().ok_or(Errno::EBADF)?;
                if path.metadata().file_type != FileType::Regular {
                    return Err(Errno::EINVAL);
                }
                if !self.has_rights(Fs::LANDLOCK_ACCESS_FS_TRUNCATE) {
                    return Err(Errno::EACCES);
                }
                path.resize_through(&**self.inode_of_path()?, size)
            }
            _ => Err(Errno::EINVAL),
        }
    }

    pub fn ioctl(&self, cmd: u32, arg: u64) -> Result<u64> {
        match &self.io {
            Io::Path { .. } => Err(Errno::EBADF),
            Io::Inode(_) => match &self.view {
                Some(view) => view.ioctl(cmd, arg),
                None => Err(Errno::ENOTTY),
            },
            Io::Ops(_, ops) => ops.ioctl(self, cmd, arg),
        }
    }

    pub fn poll(&self) -> PollEvents {
        match &self.io {
            Io::Path { .. } => PollEvents::NVAL,
            Io::Inode(_) => match &self.view {
                Some(view) => view.poll(),
                None => PollEvents::IN | PollEvents::OUT | PollEvents::RDNORM | PollEvents::WRNORM,
            },
            Io::Ops(_, ops) => ops.poll(self),
        }
    }
}

impl Drop for OpenFile {
    fn drop(&mut self) {
        crate::ending();
        local_count().fetch_sub(1, Ordering::Relaxed);
        let hooks = core::mem::take(&mut *self.release_hooks.lock());
        hooks.release();
        if let Some(unlock) = self.unlock.get() {
            unlock(self);
        }
        if let Some(access) = self.access() {
            self.tell(match access.writable() {
                true => WatchMask::IN_CLOSE_WRITE,
                false => WatchMask::IN_CLOSE_NOWRITE,
            });
        }
        match (&self.io, &self.path) {
            (Io::Ops(_, ops), _) => ops.release(self),
            (Io::Inode(access), Some(path)) if access.writable() => path.inode().writer_closed(),
            _ => {}
        }
        if let (Some(path), Some(access)) = (&self.path, self.access()) {
            OpenFile::uncount(path, access.writable(), self.writes);
        }
    }
}

/// Reads up to `len` bytes, of which there are few, by way of the stack. Not
/// part of what calls it, which would have the buffer on the stack for any
/// length.
#[inline(never)]
fn read_few<T: FileOps + ?Sized>(
    ops: &T,
    file: &OpenFile,
    len: usize,
    sink: &mut dyn FnMut(&[u8]) -> Result<usize>,
) -> Result<usize> {
    let mut buf = [0; FEW];
    match ops.read(file, &mut buf[..len])? {
        0 => Ok(0),
        read => sink(&buf[..read]),
    }
}

/// The `len` bytes that `gather` copies, in a buffer of their own.
pub fn gathered(len: usize, gather: Gather) -> Result<Bytes> {
    let mut buf = Buffer::try_new(len).ok_or(Errno::ENOMEM)?;
    match gather(&mut buf, len) == len {
        true => Ok(buf.freeze()),
        false => Err(Errno::EFAULT),
    }
}

/// The `d_type` of an entry whose type the filesystem does not tell.
const DT_UNKNOWN: u8 = 0;

/// The file offset of a directory where a listing goes on from `cookie`: 0 and
/// 1 are those of `.` and `..`.
fn offset_of(cookie: u64) -> u64 {
    cookie + 2
}

struct DirentWriter<'a> {
    buf: &'a mut [u8],
    written: usize,
    /// The offset that resumes after the last record written.
    position: u64,
    /// Where the last record is, and how long its name is.
    last: Option<(usize, usize)>,
    full: bool,
}

impl DirentWriter<'_> {
    fn push(&mut self, ino: u64, file_type: Option<FileType>, name: &[u8], next: u64) -> bool {
        let len = Dirent64::record_len(name.len());
        let Some(record) = self.buf.get_mut(self.written..self.written + len) else {
            self.full = true;
            return false;
        };
        let head = Dirent64 {
            d_ino: ino,
            d_off: next as i64,
            d_reclen: len as u16,
            d_type: file_type.map_or(DT_UNKNOWN, FileType::dirent_type),
        };
        record.fill(0);
        record[..Dirent64::NAME_OFFSET].copy_from_slice(head.as_bytes());
        record[Dirent64::NAME_OFFSET..][..name.len()].copy_from_slice(name);
        self.last = Some((self.written, name.len()));
        self.written += len;
        self.position = next;
        true
    }

    fn last_name(&self) -> Option<&[u8]> {
        let (at, len) = self.last?;
        Some(&self.buf[at + Dirent64::NAME_OFFSET..][..len])
    }

    /// Has the offset after the last record be `next`.
    fn go_on_at(&mut self, next: u64) {
        if let Some((at, _)) = self.last {
            let offset = at + mem::offset_of!(Dirent64, d_off);
            self.buf[offset..offset + 8].copy_from_slice(&next.to_ne_bytes());
        }
        self.position = next;
    }
}
