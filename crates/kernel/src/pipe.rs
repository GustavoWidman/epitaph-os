//! Pipes: a ring buffer between the read ends and the write ends of one
//! pipe. A write of up to `PIPE_BUF` bytes goes in whole or waits; a
//! longer one goes in pieces as room frees up. Writing with no reader left
//! raises `SIGPIPE` and fails with `EPIPE`.
//!
//! A FIFO in a filesystem has a pipe while anyone has it open. Opening one
//! end waits for the other, unless the caller does not wait.

use alloc::{
    collections::BTreeMap,
    sync::{Arc, Weak},
    vec,
    vec::Vec,
};
use core::any::Any;

use abi::{Errno, Ioctl, OpenFlags, Signal, Timespec};
use vfs::{
    AccessMode, AnonymousInode, Dev, FileOps, FileSystem, FileType, Inode, Metadata, OpenFile,
    Path, PollEvents, PollHead, SetAttr,
};

use crate::{
    fs,
    poll::{self, Head},
    process::{
        self, current,
        signal::{self, Restart, SI_USER},
    },
    sync::IrqSpinLock,
    uaccess,
};

/// 16 pages, Linux's default pipe size.
pub const CAPACITY: usize = 16 * 4096;
/// The most `F_SETPIPE_SZ` gives a process without privilege, Linux's
/// default `/proc/sys/fs/pipe-max-size`.
pub const MAX_SIZE: usize = 1 << 20;
/// The most it gives root, which bounds the kernel memory one pipe holds.
const LARGEST_SIZE: usize = 1 << 26;
/// The longest write that never interleaves with another.
pub const PIPE_BUF: usize = 4096;

struct Ring {
    buf: alloc::boxed::Box<[u8]>,
    /// Where the oldest byte is.
    head: usize,
    len: usize,
    readers: usize,
    writers: usize,
    /// How often an end to write to was opened. A reader that did not wait
    /// for the first writer does not take its absence for the end.
    writers_ever: u64,
    /// How often an end to read from was.
    readers_ever: u64,
}

impl Ring {
    fn free(&self) -> usize {
        self.buf.len() - self.len
    }

    fn pop(&mut self, out: &mut [u8]) -> usize {
        let count = self.peek(out);
        self.discard(count);
        count
    }

    /// Moves the contents into a buffer of `size` bytes, which holds them.
    fn resize(&mut self, size: usize) -> Result<(), Errno> {
        let mut buf = Vec::new();
        buf.try_reserve_exact(size).map_err(|_| Errno::ENOMEM)?;
        buf.resize(size, 0);
        let len = self.peek(&mut buf);
        self.buf = buf.into_boxed_slice();
        self.head = 0;
        self.len = len;
        Ok(())
    }

    /// Copies up to `out.len()` of the oldest bytes without taking them.
    fn peek(&self, out: &mut [u8]) -> usize {
        let count = out.len().min(self.len);
        let first = count.min(self.buf.len() - self.head);
        out[..first].copy_from_slice(&self.buf[self.head..self.head + first]);
        out[first..count].copy_from_slice(&self.buf[..count - first]);
        count
    }

    /// Drops the `count` oldest bytes.
    fn discard(&mut self, count: usize) {
        let count = count.min(self.len);
        self.head = (self.head + count) % self.buf.len();
        self.len -= count;
    }

    fn push(&mut self, data: &[u8]) -> usize {
        let count = data.len().min(self.free());
        let tail = (self.head + self.len) % self.buf.len();
        let first = count.min(self.buf.len() - tail);
        self.buf[tail..tail + first].copy_from_slice(&data[..first]);
        self.buf[..count - first].copy_from_slice(&data[first..count]);
        self.len += count;
        count
    }
}

/// Who a pipe without a name belongs to, and what others may do with it.
#[derive(Clone, Copy)]
struct Owner {
    uid: u32,
    gid: u32,
    perm: u32,
}

impl Owner {
    /// What a FIFO's inode says counts, and not this.
    const NONE: Owner = Owner {
        uid: 0,
        gid: 0,
        perm: 0,
    };
}

struct Pipe {
    ring: IrqSpinLock<Ring>,
    owner: IrqSpinLock<Owner>,
    /// Readers watch for `IN`, writers for `OUT`.
    head: Arc<Head>,
}

impl Pipe {
    /// One with no end open.
    fn new(owner: Owner) -> Arc<Pipe> {
        Arc::new(Pipe {
            owner: IrqSpinLock::new(owner),
            ring: IrqSpinLock::new(Ring {
                buf: vec![0u8; CAPACITY].into_boxed_slice(),
                head: 0,
                len: 0,
                readers: 0,
                writers: 0,
                writers_ever: 0,
                readers_ever: 0,
            }),
            head: Arc::new(Head::new()),
        })
    }

    /// Another end of it.
    fn end(self: &Arc<Pipe>, access: AccessMode) -> End {
        let mut ring = self.ring.lock();
        let alone_since = (ring.writers == 0).then_some(ring.writers_ever);
        if access.readable() {
            ring.readers += 1;
            ring.readers_ever += 1;
        }
        if access.writable() {
            ring.writers += 1;
            ring.writers_ever += 1;
        }
        drop(ring);
        // Who waits to open the other end looks again.
        self.head.notify(FILLED | DRAINED);
        End {
            pipe: self.clone(),
            access,
            alone_since,
        }
    }
}

/// Bytes arrived.
const FILLED: PollEvents = PollEvents(PollEvents::IN.0 | PollEvents::RDNORM.0);
/// Room freed up.
const DRAINED: PollEvents = PollEvents(PollEvents::OUT.0 | PollEvents::WRNORM.0);

/// One end of a pipe, as the `FileOps` of its open file.
struct End {
    pipe: Arc<Pipe>,
    /// Both, for a FIFO opened so.
    access: AccessMode,
    /// How many writers the pipe had had when this end was opened, if none
    /// was left.
    alone_since: Option<u64>,
}

/// A new pipe, the caller's: its read end and its write end.
pub fn new() -> (Arc<dyn FileOps>, Arc<dyn FileOps>) {
    let cred = process::cred();
    let pipe = Pipe::new(Owner {
        uid: cred.fsuid,
        gid: cred.fsgid,
        perm: 0o600,
    });
    let reader = pipe.end(AccessMode::Read);
    let writer = pipe.end(AccessMode::Write);
    (Arc::new(reader), Arc::new(writer))
}

/// The pipe of each FIFO that is open, by the address of its inode, which
/// the open files hold.
static FIFOS: IrqSpinLock<BTreeMap<usize, Weak<Pipe>>> = IrqSpinLock::new(BTreeMap::new());

/// Opens an end of the pipe that the FIFO at `fifo` names. A reader waits
/// for a writer and a writer for a reader, but for one that opens both
/// ends. With `O_NONBLOCK` neither waits, and a writer without a reader
/// fails with `ENXIO`.
pub fn open_fifo(fifo: &Path, flags: OpenFlags) -> Result<Arc<dyn FileOps>, Errno> {
    let access = AccessMode::from_flags(flags)?;
    let inode: &dyn Any = &**fifo.inode();
    if let Some(Nameless(pipe)) = inode.downcast_ref() {
        return Ok(Arc::new(pipe.end(access)));
    }
    let pipe = {
        let mut fifos = FIFOS.lock();
        fifos.retain(|_, pipe| pipe.strong_count() > 0);
        let address = Arc::as_ptr(fifo.inode()).cast::<u8>() as usize;
        let open = fifos.get(&address).and_then(Weak::upgrade);
        open.unwrap_or_else(|| {
            let pipe = Pipe::new(Owner::NONE);
            fifos.insert(address, Arc::downgrade(&pipe));
            pipe
        })
    };
    let nonblocking = flags.contains(OpenFlags::O_NONBLOCK);
    if access == AccessMode::Write && nonblocking && pipe.ring.lock().readers == 0 {
        return Err(Errno::ENXIO);
    }
    let (readers, writers) = {
        let ring = pipe.ring.lock();
        (ring.readers_ever, ring.writers_ever)
    };
    let end = pipe.end(access);
    // An end that came and went while this one waited did come.
    let came = || {
        let ring = pipe.ring.lock();
        let other = match access {
            AccessMode::Read => ring.writers > 0 || ring.writers_ever != writers,
            AccessMode::Write => ring.readers > 0 || ring.readers_ever != readers,
            AccessMode::ReadWrite => true,
        };
        other.then_some(())
    };
    if !nonblocking {
        let waited = pipe.head.wait(FILLED | DRAINED, None, Restart::Sys, came);
        if let Err(err) = waited {
            end.close();
            return Err(err);
        }
    }
    Ok(Arc::new(end))
}

/// A location for the pipe behind `file`, which has no name, through which
/// [`open_fifo`] opens it again. `None` if `file` is no pipe.
pub fn nameless(file: &OpenFile) -> Option<Path> {
    let end = end(file)?;
    Some(fs::vfs().detached(Arc::new(PipeFs(end.pipe.clone()))))
}

/// A filesystem of one pipe without a name.
struct PipeFs(Arc<Pipe>);

impl FileSystem for PipeFs {
    fn root(&self) -> Arc<dyn Inode> {
        Arc::new(Nameless(self.0.clone()))
    }

    fn dev(&self) -> Dev {
        PIPE_DEV
    }

    fn name(&self) -> &'static str {
        "pipefs"
    }
}

/// The inode of a pipe without a name.
struct Nameless(Arc<Pipe>);

impl Inode for Nameless {
    fn metadata(&self) -> Metadata {
        let owner = *self.0.owner.lock();
        Metadata {
            ino: self.0.ino(),
            file_type: FileType::Fifo,
            perm: owner.perm,
            nlink: 1,
            uid: owner.uid,
            gid: owner.gid,
            rdev: Dev::default(),
            size: 0,
            blocks: 0,
            atime: Timespec::default(),
            mtime: Timespec::default(),
            ctime: Timespec::default(),
        }
    }

    /// Its times are not kept, and it has no size to set.
    fn setattr(&self, attr: &SetAttr) -> vfs::Result<()> {
        if attr.size.is_some() {
            return Err(Errno::EINVAL);
        }
        let mut owner = self.0.owner.lock();
        owner.uid = attr.uid.unwrap_or(owner.uid);
        owner.gid = attr.gid.unwrap_or(owner.gid);
        owner.perm = attr.perm.unwrap_or(owner.perm);
        Ok(())
    }
}

/// The device of every pipe's inode, an anonymous one as on Linux.
const PIPE_DEV: Dev = Dev::new(0, 14);
const S_IFIFO: u32 = 0o010000;

impl Pipe {
    /// The pipe's inode number. Its address is as unique while it lives.
    fn ino(self: &Arc<Pipe>) -> u64 {
        Arc::as_ptr(self) as u64 / 64
    }
}

impl End {
    fn close(&self) {
        {
            let mut ring = self.pipe.ring.lock();
            if self.access.readable() {
                ring.readers -= 1;
            }
            if self.access.writable() {
                ring.writers -= 1;
            }
        }
        // The other ends see `HUP` or `ERR`, which every watcher hears.
        self.pipe.head.notify(poll::ALWAYS);
    }
}

impl FileOps for End {
    fn name(&self) -> Vec<u8> {
        alloc::format!("pipe:[{}]", self.pipe.ino()).into_bytes()
    }

    fn inode(&self) -> AnonymousInode {
        let owner = *self.pipe.owner.lock();
        AnonymousInode {
            mode: S_IFIFO | owner.perm,
            dev: PIPE_DEV,
            ino: self.pipe.ino(),
            uid: owner.uid,
            gid: owner.gid,
        }
    }

    fn read(&self, file: &OpenFile, buf: &mut [u8]) -> vfs::Result<usize> {
        loop {
            {
                let mut ring = self.pipe.ring.lock();
                if ring.len > 0 {
                    let count = ring.pop(buf);
                    drop(ring);
                    self.pipe.head.notify(DRAINED);
                    return Ok(count);
                }
                if ring.writers == 0 || buf.is_empty() {
                    return Ok(0);
                }
            }
            if file.nonblocking() {
                return Err(Errno::EAGAIN);
            }
            self.pipe.head.wait(FILLED, None, Restart::Sys, || {
                let ring = self.pipe.ring.lock();
                (ring.len > 0 || ring.writers == 0).then_some(())
            })?;
        }
    }

    fn write(&self, file: &OpenFile, buf: &[u8]) -> vfs::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        // A short write goes in whole, so it waits for room for all of it.
        let room_needed = if buf.len() <= PIPE_BUF { buf.len() } else { 1 };
        let mut written = 0;
        loop {
            {
                let mut ring = self.pipe.ring.lock();
                if ring.readers == 0 {
                    drop(ring);
                    raise_sigpipe();
                    return if written > 0 {
                        Ok(written)
                    } else {
                        Err(Errno::EPIPE)
                    };
                }
                if ring.free() >= room_needed {
                    written += ring.push(&buf[written..]);
                    drop(ring);
                    self.pipe.head.notify(FILLED);
                    if written == buf.len() {
                        return Ok(written);
                    }
                    continue;
                }
            }
            if file.nonblocking() {
                return if written > 0 {
                    Ok(written)
                } else {
                    Err(Errno::EAGAIN)
                };
            }
            let waited = self.pipe.head.wait(DRAINED, None, Restart::Sys, || {
                let ring = self.pipe.ring.lock();
                (ring.readers == 0 || ring.free() >= room_needed).then_some(())
            });
            if let Err(err) = waited {
                return if written > 0 { Ok(written) } else { Err(err) };
            }
        }
    }

    fn poll_head(&self) -> Option<Arc<dyn PollHead>> {
        Some(self.pipe.head.clone())
    }

    fn poll(&self, _file: &OpenFile) -> PollEvents {
        let ring = self.pipe.ring.lock();
        let mut events = PollEvents(0);
        if self.access.readable() {
            if ring.len > 0 {
                events = events | PollEvents::IN | PollEvents::RDNORM;
            }
            if ring.writers == 0 && self.alone_since != Some(ring.writers_ever) {
                events = events | PollEvents::HUP;
            }
        }
        if self.access.writable() {
            if ring.free() >= PIPE_BUF {
                events = events | PollEvents::OUT | PollEvents::WRNORM;
            }
            if ring.readers == 0 {
                events = events | PollEvents::ERR;
            }
        }
        events
    }

    fn ioctl(&self, _file: &OpenFile, cmd: u32, arg: u64) -> vfs::Result<u64> {
        match Ioctl(cmd) {
            Ioctl::FIONREAD => {
                let waiting = self.pipe.ring.lock().len;
                uaccess::write(arg, &(waiting as u32)).map(|()| 0)
            }
            _ => Err(Errno::ENOTTY),
        }
    }

    fn release(&self, _file: &OpenFile) {
        self.close();
    }
}

/// A write to a pipe with no reader sends the writer `SIGPIPE`.
fn raise_sigpipe() {
    let current = current();
    let process = current.process();
    let info = signal::info_from(Signal::SIGPIPE, SI_USER, process.pid(), process::cred().uid);
    let _ = signal::send_thread(current.task(), info);
}

/// Closes `writer`, the last reference to an end to write to, and waits until
/// nobody can read what it wrote any more.
pub fn finish(writer: Arc<OpenFile>) {
    let Some(end) = end(&writer) else {
        return;
    };
    drop(writer);
    let unread = || (end.pipe.ring.lock().readers == 0).then_some(());
    let _ = (end.pipe.head).wait(poll::ALWAYS, None, Restart::Never, unread);
}

/// The pipe end behind `file`, or `None` for any other file.
fn end(file: &OpenFile) -> Option<Arc<End>> {
    file.ops_as::<End>()
}

/// `F_GETPIPE_SZ`: the capacity of the pipe behind `file`.
pub fn size(file: &OpenFile) -> Result<usize, Errno> {
    let end = end(file).ok_or(Errno::EBADF)?;
    let size = end.pipe.ring.lock().buf.len();
    Ok(size)
}

/// `F_SETPIPE_SZ`: gives the pipe behind `file` room for at least `size`
/// bytes, rounded up to a power-of-two number of pages, and returns the
/// new capacity. `EBUSY` if the pipe holds more than that.
pub fn set_size(file: &OpenFile, size: u64, privileged: bool) -> Result<usize, Errno> {
    let end = end(file).ok_or(Errno::EBADF)?;
    let limit = if privileged { LARGEST_SIZE } else { MAX_SIZE };
    let size = usize::try_from(size).map_err(|_| Errno::EINVAL)?;
    if size > LARGEST_SIZE {
        return Err(if privileged {
            Errno::EINVAL
        } else {
            Errno::EPERM
        });
    }
    let size = size.div_ceil(4096).max(1).next_power_of_two() * 4096;
    if size > limit {
        return Err(Errno::EPERM);
    }
    let mut ring = end.pipe.ring.lock();
    if ring.len > size {
        return Err(Errno::EBUSY);
    }
    if ring.buf.len() != size {
        ring.resize(size)?;
    }
    drop(ring);
    end.pipe.head.notify(DRAINED);
    Ok(size)
}

/// Whether `file` is a pipe end.
pub fn is_pipe(file: &OpenFile) -> bool {
    end(file).is_some()
}

/// Waits until the pipe behind the read end `file` holds bytes, then
/// copies up to `buf.len()` of them without taking them. `Ok(0)` once no
/// writer is left.
pub fn peek(file: &OpenFile, buf: &mut [u8], nonblocking: bool) -> Result<usize, Errno> {
    let end = end(file).ok_or(Errno::EINVAL)?;
    loop {
        {
            let ring = end.pipe.ring.lock();
            if ring.len > 0 || ring.writers == 0 || buf.is_empty() {
                return Ok(ring.peek(buf));
            }
        }
        if nonblocking {
            return Err(Errno::EAGAIN);
        }
        end.pipe.head.wait(FILLED, None, Restart::Sys, || {
            let ring = end.pipe.ring.lock();
            (ring.len > 0 || ring.writers == 0).then_some(())
        })?;
    }
}

/// Takes the `count` oldest bytes that [`peek`] showed.
pub fn consume(file: &OpenFile, count: usize) {
    if let Some(end) = end(file) {
        end.pipe.ring.lock().discard(count);
        end.pipe.head.notify(DRAINED);
    }
}

/// Waits until the pipe behind the write end `file` has room, and returns
/// how much. `EPIPE`, with `SIGPIPE`, once no reader is left.
pub fn room(file: &OpenFile, nonblocking: bool) -> Result<usize, Errno> {
    let end = end(file).ok_or(Errno::EINVAL)?;
    loop {
        {
            let ring = end.pipe.ring.lock();
            if ring.readers == 0 {
                drop(ring);
                raise_sigpipe();
                return Err(Errno::EPIPE);
            }
            if ring.free() > 0 {
                return Ok(ring.free());
            }
        }
        if nonblocking {
            return Err(Errno::EAGAIN);
        }
        end.pipe.head.wait(DRAINED, None, Restart::Sys, || {
            let ring = end.pipe.ring.lock();
            (ring.readers == 0 || ring.free() > 0).then_some(())
        })?;
    }
}
