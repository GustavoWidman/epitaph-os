//! Pipes: a ring buffer between the read ends and the write ends of one
//! pipe. A write of up to `PIPE_BUF` bytes goes in whole or waits; a
//! longer one goes in pieces as room frees up. Writing with no reader left
//! raises `SIGPIPE` and fails with `EPIPE`.
//!
//! What `vmsplice` puts in a pipe is not copied before somebody reads it: the
//! pipe has the program's [pages](Lent), and whoever reads gets what the
//! program has stored there by then. `splice` and `tee` hand such pages on to
//! other pipes. A pipe takes as many pieces of them as its size has pages, and
//! is full with that however short they are, so it keeps no more of a program's
//! memory than its size says.
//!
//! A FIFO in a filesystem has a pipe while anyone has it open. Opening one
//! end waits for the other, unless the caller does not wait.

pub mod record;

use alloc::{
    boxed::Box,
    collections::{BTreeMap, VecDeque},
    sync::{Arc, Weak},
    vec::Vec,
};
use core::{
    any::Any,
    ops::Range,
    sync::atomic::{AtomicU32, Ordering},
};

use abi::{Errno, Ioctl, OpenFlags, Signal};
use cred::Capability;
use vfs::{AccessMode, FileOps, OpenFile, OwnedInode, Path, PollEvents, PollHead, BOUNCE_MAX};

use crate::{
    cgroup::memory,
    fs::nameless::{pipe_inode, Nameless},
    mm::{asked, lent::Lent, VirtAddr, PAGE_SIZE},
    poll::{self, Head},
    process::{
        self, current,
        signal::{self, Restart, SI_USER},
        Counted, Mm, PIPE_PAGES,
    },
    sync::IrqSpinLock,
    uaccess,
};

/// 16 pages, Linux's default pipe size.
pub const CAPACITY: usize = 16 * 4096;
/// The size of a new pipe of a user whose pipes have all the pages they may.
const LEAST_CAPACITY: usize = 2 * 4096;
/// The most `F_SETPIPE_SZ` gives a process without privilege, Linux's
/// default `/proc/sys/fs/pipe-max-size`.
pub static MAX_SIZE: AtomicU32 = AtomicU32::new(1 << 20);
/// How many pages the pipes of a user without privilege may have before new
/// ones are small and none may grow: `/proc/sys/fs/pipe-user-pages-soft`. 0
/// is no limit.
pub static USER_PAGES_SOFT: AtomicU32 = AtomicU32::new(16 << 10);
/// How many they may have at all: `/proc/sys/fs/pipe-user-pages-hard`.
pub static USER_PAGES_HARD: AtomicU32 = AtomicU32::new(0);

/// What [`USER_PAGES_SOFT`] and [`USER_PAGES_HARD`] say for the caller.
fn page_limits() -> (u64, u64) {
    if process::capable(Capability::SysResource) || process::capable(Capability::SysAdmin) {
        return (u64::MAX, u64::MAX);
    }
    let of = |limit: &AtomicU32| match limit.load(Ordering::Relaxed) {
        0 => u64::MAX,
        pages => pages.into(),
    };
    (of(&USER_PAGES_SOFT), of(&USER_PAGES_HARD))
}

pub fn capacity_for(size: u32) -> Result<u32, Errno> {
    size.max(4096)
        .checked_next_power_of_two()
        .ok_or(Errno::EINVAL)
}

/// The most it gives root, which bounds the kernel memory one pipe holds.
const LARGEST_SIZE: usize = 1 << 26;
/// The longest write that never interleaves with another.
pub const PIPE_BUF: usize = 4096;

/// The bytes of a pipe, in pages that come as they are first written to and
/// that the pipe keeps for what comes next. One that runs empty gives those
/// back that its bytes did not get to since it last did, so that a busy pipe
/// allocates nothing and one that had a burst once does not hold on to it.
///
/// Bytes that are in pages of programs have their room here like all others,
/// but what is in that room says nothing: `lent` has where they are.
struct Ring {
    /// The first pages of the ring. All of them are there once the bytes have
    /// wrapped around.
    pages: Vec<Box<[u8; PAGE_SIZE]>>,
    /// How many bytes it has room for, a power of two of whole pages.
    size: usize,
    /// Where the oldest byte is.
    head: usize,
    len: usize,
    /// The number of the oldest byte, by which `lent` counts: it grows with
    /// each that leaves, and becomes less when some come back.
    first: u64,
    /// The parts of the bytes that are in pages of programs, in order.
    lent: VecDeque<Piece>,
    /// How many pieces the [`Claim`]s took that hold some of the room.
    claimed_pieces: usize,
    /// How many bytes before `head` a [`Claim`] took and may put back. Their
    /// room is not free.
    claimed: usize,
    /// How many of the pages have had a byte since the ring last ran empty.
    reached: usize,
    readers: usize,
    writers: usize,
    /// How often an end to write to was opened. A reader that did not wait
    /// for the first writer does not take its absence for the end.
    writers_ever: u64,
    /// How often an end to read from was.
    readers_ever: u64,
}

/// Some bytes of a pipe that are in a page of a program.
struct Piece {
    /// The number of the first of them, as [`Ring::first`] counts, or how many
    /// come before it in what is on its way from or to a pipe.
    at: u64,
    page: Lent,
    /// Where they are in the page, and how many.
    offset: u32,
    len: u32,
}

impl Piece {
    fn end(&self) -> u64 {
        self.at + u64::from(self.len)
    }

    /// The part of it that is in `range`, which it has bytes of, counted from
    /// `range.start`. `ENOMEM` if its page is lent too often.
    fn part(&self, range: &Range<u64>) -> Result<Piece, Errno> {
        let (start, end) = (self.at.max(range.start), self.end().min(range.end));
        Ok(Piece {
            at: start - range.start,
            page: self.page.again().ok_or(Errno::ENOMEM)?,
            offset: self.offset + (start - self.at) as u32,
            len: (end - start) as u32,
        })
    }
}

impl Ring {
    /// How many bytes there is room for: none if it has as many pieces as it
    /// may.
    fn free(&self) -> usize {
        match self.pieces() < self.size / PAGE_SIZE {
            true => self.size - self.len - self.claimed,
            false => 0,
        }
    }

    /// How many pieces it has, with those that may come back.
    fn pieces(&self) -> usize {
        self.lent.len() + self.claimed_pieces
    }

    /// Whether no byte comes any more.
    fn ended(&self) -> bool {
        self.writers == 0 && self.claimed == 0
    }

    fn pop(&mut self, out: &mut [u8]) -> usize {
        let count = self.peek(out);
        self.discard(count);
        count
    }

    /// Moves the contents into a ring of `size` bytes, which holds them and
    /// what is claimed. What is lent stays where it is.
    fn resize(&mut self, size: usize) -> Result<(), Errno> {
        let mut pages = Vec::new();
        let mut left = self.claimed + self.len;
        add_pages(&mut pages, left.div_ceil(PAGE_SIZE))?;
        let mut at = self.before_head(self.claimed);
        for page in &mut pages {
            let count = left.min(PAGE_SIZE);
            self.copy_from(at, &mut page[..count]);
            at = (at + count) % self.size;
            left -= count;
        }
        self.reached = pages.len();
        self.pages = pages;
        self.size = size;
        self.head = self.claimed % size;
        Ok(())
    }

    /// Where the byte is that comes `count` before the oldest.
    fn before_head(&self, count: usize) -> usize {
        (self.head + self.size - count) % self.size
    }

    /// Copies up to `out.len()` of the oldest bytes without taking them.
    fn peek(&self, out: &mut [u8]) -> usize {
        let count = out.len().min(self.len);
        self.peek_after(0, &mut out[..count]);
        count
    }

    /// Fills `out` with the bytes after the `skipped` oldest, which are there.
    fn peek_after(&self, skipped: usize, out: &mut [u8]) {
        let own = |done: usize| (self.head + skipped + done) % self.size;
        let range = self.numbers(skipped, out.len());
        let mut done = 0;
        for piece in self.pieces_in(&range) {
            let start = piece.at.max(range.start);
            let before = (start - range.start) as usize;
            self.copy_from(own(done), &mut out[done..before]);
            done = (piece.end().min(range.end) - range.start) as usize;
            let within = piece.offset as usize + (start - piece.at) as usize;
            piece.page.read(within, &mut out[before..done]);
        }
        self.copy_from(own(done), &mut out[done..]);
    }

    /// The numbers of the `count` bytes after the `skipped` oldest.
    fn numbers(&self, skipped: usize, count: usize) -> Range<u64> {
        let start = self.first + skipped as u64;
        start..start + count as u64
    }

    /// The pieces that have bytes in `range`.
    fn pieces_in<'a>(&'a self, range: &Range<u64>) -> impl Iterator<Item = &'a Piece> {
        let from = self
            .lent
            .partition_point(|piece| piece.end() <= range.start);
        let to = self.lent.partition_point(|piece| piece.at < range.end);
        self.lent.range(from..to.max(from))
    }

    /// The parts of the `count` oldest bytes that are in pages of programs, for
    /// whoever has copied those bytes. The pipe keeps its own.
    fn lent_of(&self, count: usize) -> Result<Vec<Piece>, Errno> {
        let range = self.numbers(0, count);
        let mut parts = Vec::new();
        let wanted = self.pieces_in(&range).count();
        (parts.try_reserve_exact(wanted)).map_err(|_| Errno::ENOMEM)?;
        for piece in self.pieces_in(&range) {
            parts.push(piece.part(&range)?);
        }
        Ok(parts)
    }

    /// Fills `out` with what is in the ring itself from `at` on.
    fn copy_from(&self, mut at: usize, out: &mut [u8]) {
        let mut done = 0;
        while done < out.len() {
            let within = at % PAGE_SIZE;
            let count = (out.len() - done).min(PAGE_SIZE - within);
            let page = &self.pages[at / PAGE_SIZE];
            out[done..done + count].copy_from_slice(&page[within..within + count]);
            done += count;
            at = (at + count) % self.size;
        }
    }

    /// Drops the `count` oldest bytes.
    fn discard(&mut self, count: usize) {
        let count = count.min(self.len);
        self.head = (self.head + count) % self.size;
        self.len -= count;
        self.first += count as u64;
        let first = self.first;
        while self
            .lent
            .pop_front_if(|piece| piece.end() <= first)
            .is_some()
        {}
        self.start_over();
    }

    /// Begins at the first page again, if the ring is empty.
    fn start_over(&mut self) {
        if self.len == 0 && self.claimed == 0 {
            self.pages.truncate(self.reached);
            self.head = 0;
            self.reached = 0;
        }
    }

    /// Takes as many of the oldest bytes as go into `out`, and keeps their
    /// room. Returns how many, and which of them are in pages of programs.
    fn claim(&mut self, out: &mut [u8]) -> Result<(usize, Vec<Piece>), Errno> {
        let count = out.len().min(self.len);
        let pieces = self.lent_of(count)?;
        self.peek(out);
        self.claimed += count;
        self.claimed_pieces += pieces.len();
        self.discard(count);
        Ok((count, pieces))
    }

    /// Ends the claim of `count` bytes with `pieces`, of which `rest` are the
    /// oldest of the pipe again. The ring had its bytes there since it was
    /// last empty, so the pages are there.
    fn settle(&mut self, count: usize, rest: &[u8], pieces: &[Piece]) {
        self.claimed -= count;
        self.claimed_pieces -= pieces.len();
        self.head = self.before_head(rest.len());
        self.len += rest.len();
        self.first -= rest.len() as u64;
        self.copy_to(self.head, rest);
        let back = (count - rest.len()) as u64..count as u64;
        for piece in pieces.iter().rev() {
            // Without memory for it the copy in `rest` has to do.
            if piece.end() <= back.start || self.lent.try_reserve(1).is_err() {
                break;
            }
            let Ok(mut part) = piece.part(&back) else {
                break;
            };
            part.at += self.first;
            self.lent.push_front(part);
        }
        self.start_over();
    }

    /// Adds as much of `data` as there is room for. `ENOMEM`, and nothing
    /// added, if there are no pages for that.
    fn push(&mut self, data: &[u8]) -> Result<usize, Errno> {
        self.push_lent(data.len(), Some(data), Vec::new())
    }

    /// [`Ring::push`] for `len` bytes of which `pieces` are in pages of
    /// programs. `data` has a copy of all of them, unless `pieces` have all.
    /// Ends before the first piece that is one too many.
    fn push_lent(
        &mut self,
        len: usize,
        data: Option<&[u8]>,
        pieces: Vec<Piece>,
    ) -> Result<usize, Errno> {
        let mut count = len.min(self.free());
        let most = (self.size / PAGE_SIZE).saturating_sub(self.pieces());
        if let Some(left_out) = pieces.get(most) {
            count = count.min(left_out.at as usize);
        }
        let end = (self.head + self.len + count).min(self.size);
        let needed = end.div_ceil(PAGE_SIZE);
        if needed > self.pages.len() {
            add_pages(&mut self.pages, needed)?;
        }
        (self.lent.try_reserve(pieces.len())).map_err(|_| Errno::ENOMEM)?;
        self.reached = self.reached.max(needed);
        if let Some(data) = data {
            self.copy_to((self.head + self.len) % self.size, &data[..count]);
        }
        let end = self.first + self.len as u64;
        for mut piece in pieces {
            if piece.at >= count as u64 {
                break;
            }
            piece.len = piece.len.min((count as u64 - piece.at) as u32);
            piece.at += end;
            self.lent.push_back(piece);
        }
        self.len += count;
        Ok(count)
    }

    /// Writes `data` over the bytes from `at` on.
    fn copy_to(&mut self, mut at: usize, data: &[u8]) {
        let mut done = 0;
        while done < data.len() {
            let within = at % PAGE_SIZE;
            let piece = (data.len() - done).min(PAGE_SIZE - within);
            let page = &mut self.pages[at / PAGE_SIZE];
            page[within..within + piece].copy_from_slice(&data[done..done + piece]);
            done += piece;
            at = (at + piece) % self.size;
        }
    }
}

/// Adds zeroed pages to `pages` until there are `count`.
fn add_pages(pages: &mut Vec<Box<[u8; PAGE_SIZE]>>, count: usize) -> Result<(), Errno> {
    while pages.len() < count {
        let mut page = Vec::new();
        (page.try_reserve_exact(PAGE_SIZE)).map_err(|_| Errno::ENOMEM)?;
        page.resize(PAGE_SIZE, 0);
        let page = page.into_boxed_slice().try_into();
        pages.try_reserve(1).map_err(|_| Errno::ENOMEM)?;
        pages.push(page.expect("a page was filled"));
    }
    Ok(())
}

pub struct Pipe {
    ring: IrqSpinLock<Ring>,
    /// Its part of the pages the pipes of its maker have.
    counted: IrqSpinLock<Counted>,
    /// Of a pipe without a name. What a FIFO's own inode says counts.
    inode: OwnedInode,
    /// Readers watch for `IN`, writers for `OUT`.
    head: Arc<Head>,
}

impl Pipe {
    fn initial_capacity() -> usize {
        let maximum = MAX_SIZE.load(Ordering::Relaxed) as usize;
        if maximum < CAPACITY && !process::capable(Capability::SysResource) {
            maximum
        } else {
            CAPACITY
        }
    }

    /// One of the caller, with no end open. `ENFILE` if its user may have no
    /// more pages in pipes.
    fn new() -> Result<Arc<Pipe>, Errno> {
        let uid = process::with_cred(|cred| cred.uid);
        let (soft, hard) = page_limits();
        let pages = |capacity: usize| (capacity / PAGE_SIZE) as u64;
        let mut capacity = Pipe::initial_capacity();
        if soft != u64::MAX && PIPE_PAGES.of(uid) + pages(capacity) > soft {
            capacity = LEAST_CAPACITY;
        }
        let counted = PIPE_PAGES.add(uid, pages(capacity), hard);
        Ok(Arc::new(Pipe {
            counted: IrqSpinLock::new(counted.ok_or(Errno::ENFILE)?),
            inode: pipe_inode(0o600),
            ring: IrqSpinLock::new(Ring {
                pages: Vec::new(),
                size: capacity,
                head: 0,
                len: 0,
                first: 0,
                lent: VecDeque::new(),
                claimed_pieces: 0,
                claimed: 0,
                reached: 0,
                readers: 0,
                writers: 0,
                writers_ever: 0,
                readers_ever: 0,
            }),
            head: Arc::new(Head::new()),
        }))
    }

    /// Another end of it, and how often one that it needs to meet was opened, if
    /// none is open. Who waits at the other side may be gone as soon as the lock
    /// is, so that nobody can tell later.
    fn end(self: &Arc<Pipe>, access: AccessMode) -> (End, Option<u64>) {
        let mut ring = self.ring.lock();
        let alone_since = (ring.writers == 0).then_some(ring.writers_ever);
        let unmet = match access {
            AccessMode::Read => alone_since,
            AccessMode::Write => (ring.readers == 0).then_some(ring.readers_ever),
            AccessMode::ReadWrite => None,
        };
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
        let end = End {
            pipe: self.clone(),
            access,
            alone_since,
        };
        (end, unmet)
    }
}

/// Bytes arrived.
const FILLED: PollEvents = PollEvents(PollEvents::IN.0 | PollEvents::RDNORM.0);
/// Room freed up.
const DRAINED: PollEvents = PollEvents(PollEvents::OUT.0 | PollEvents::WRNORM.0);

/// One end of a pipe, as the `FileOps` of its open file.
pub struct End {
    pipe: Arc<Pipe>,
    /// Both, for a FIFO opened so.
    access: AccessMode,
    /// How many writers the pipe had had when this end was opened, if none
    /// was left.
    alone_since: Option<u64>,
}

/// The read end and the write end of a pipe.
pub type Ends = (Arc<dyn FileOps>, Arc<dyn FileOps>);

/// A new pipe, the caller's. `ENFILE` if the caller's user may have no more.
pub fn new() -> Result<Ends, Errno> {
    let cred = process::cred();
    let pipe = Pipe::new()?;
    pipe.inode.set_owner(cred.fsuid, cred.fsgid);
    let (reader, _) = pipe.end(AccessMode::Read);
    let (writer, _) = pipe.end(AccessMode::Write);
    Ok((Arc::new(reader), Arc::new(writer)))
}

/// The pipe of each FIFO that is open, by the address of its inode, which
/// the open files hold.
static FIFOS: IrqSpinLock<BTreeMap<usize, Weak<Pipe>>> = IrqSpinLock::new(BTreeMap::new());

fn address_of(fifo: &Path) -> usize {
    Arc::as_ptr(fifo.inode()).cast::<u8>() as usize
}

/// Opens an end of the pipe that the FIFO at `fifo` names. A reader waits
/// for a writer and a writer for a reader, but for one that opens both
/// ends. With `O_NONBLOCK` neither waits, and a writer without a reader
/// fails with `ENXIO`.
pub fn open_fifo(fifo: &Path, flags: OpenFlags) -> Result<Arc<dyn FileOps>, Errno> {
    let access = AccessMode::from_flags(flags)?;
    let inode: &dyn Any = &**fifo.inode();
    if let Some(nameless) = inode.downcast_ref::<Nameless>() {
        let ops: Arc<dyn Any + Send + Sync> = nameless.ops().clone();
        let end = ops.downcast::<End>().map_err(|_| Errno::ENXIO)?;
        let (mut reopened, _) = end.pipe.end(access);
        reopened.alone_since = None;
        return Ok(Arc::new(reopened));
    }
    let pipe = {
        let mut fifos = FIFOS.lock();
        fifos.retain(|_, pipe| pipe.strong_count() > 0);
        let address = address_of(fifo);
        match fifos.get(&address).and_then(Weak::upgrade) {
            Some(open) => open,
            None => {
                let pipe = Pipe::new().map_err(|_| Errno::ENOMEM)?;
                fifos.insert(address, Arc::downgrade(&pipe));
                pipe
            }
        }
    };
    let nonblocking = flags.contains(OpenFlags::O_NONBLOCK);
    if access == AccessMode::Write && nonblocking && pipe.ring.lock().readers == 0 {
        return Err(Errno::ENXIO);
    }
    let (end, unmet) = pipe.end(access);
    #[cfg(feature = "ktest")]
    pause::opened();
    if let (Some(before), false) = (unmet, nonblocking) {
        // An end that came and went while this one waited did come.
        let came = || {
            let ring = pipe.ring.lock();
            let opened = match access {
                AccessMode::Write => ring.readers_ever,
                _ => ring.writers_ever,
            };
            (opened != before).then_some(())
        };
        let waited = pipe.head.wait(FILLED | DRAINED, None, Restart::Sys, came);
        if let Err(err) = waited {
            end.close();
            return Err(err);
        }
    }
    Ok(Arc::new(end))
}

/// Holds an open of a FIFO that has added its end and not yet looked for the
/// other side, for a test.
#[cfg(feature = "ktest")]
pub(crate) mod pause {
    use alloc::sync::Arc;
    use core::sync::atomic::{AtomicUsize, Ordering};

    use crate::sched;

    /// The address of the task to hold, or 0.
    pub static TASK: AtomicUsize = AtomicUsize::new(0);

    pub(super) fn opened() {
        while TASK.load(Ordering::SeqCst) == Arc::as_ptr(&sched::current()).addr() {
            sched::yield_now();
        }
    }
}

impl End {
    fn close(&self) {
        let was_last = {
            let mut ring = self.pipe.ring.lock();
            if self.access.readable() {
                ring.readers -= 1;
            }
            if self.access.writable() {
                ring.writers -= 1;
            }
            ring.readers == 0 || ring.writers == 0
        };
        if was_last {
            // The other ends see `HUP` or `ERR`, which every watcher hears.
            self.pipe.head.notify_all(poll::ALWAYS);
        }
    }
}

impl FileOps for End {
    fn copies(&self) -> bool {
        true
    }

    fn name(&self) -> Vec<u8> {
        alloc::format!("pipe:[{}]", self.pipe.inode.ino).into_bytes()
    }

    fn owned(&self) -> Option<&OwnedInode> {
        Some(&self.pipe.inode)
    }

    fn read(&self, file: &OpenFile, buf: &mut [u8]) -> vfs::Result<usize> {
        let wants = buf.len();
        let take = |ring: &mut Ring| Ok(ring.pop(buf));
        let count = when_filled(self, wants, || file.nonblocking(), take)?;
        if count > 0 {
            self.pipe.head.notify(DRAINED);
        }
        Ok(count)
    }

    /// Hands over all that is there up to `len` bytes, as there are programs
    /// that take less for the end or an error. Without memory for that many the
    /// read moves some of them.
    fn read_to(
        &self,
        file: &OpenFile,
        len: usize,
        sink: &mut dyn FnMut(&[u8]) -> vfs::Result<usize>,
    ) -> vfs::Result<usize> {
        if len > BOUNCE_MAX {
            let there = when_filled(self, len, || file.nonblocking(), |ring| Ok(ring.len))?;
            let len = there.min(len);
            // In one piece, so that no other reader gets bytes from between.
            if let (true, Ok(mut buf)) = (len > BOUNCE_MAX, asked::filled(0, len)) {
                return match self.read(file, &mut buf)? {
                    0 => Ok(0),
                    read => sink(&buf[..read]),
                };
            }
        }
        vfs::read_buffered(self, file, len, sink)
    }

    fn write(&self, file: &OpenFile, buf: &[u8]) -> vfs::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        // A short write goes in whole, so it waits for room for all of it.
        let room_needed = if buf.len() <= PIPE_BUF { buf.len() } else { 1 };
        let mut written = 0;
        let mut waited = false;
        let head = &self.pipe.head;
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
                    let pushed = ring.push(&buf[written..]);
                    let leaves_some = ring.free() > 0;
                    drop(ring);
                    if waited && leaves_some {
                        head.pass_on(DRAINED, false);
                    }
                    match pushed {
                        Ok(count) => written += count,
                        Err(_) if written > 0 => return Ok(written),
                        Err(err) => return Err(err),
                    }
                    head.notify(FILLED);
                    if written == buf.len() {
                        return Ok(written);
                    }
                    continue;
                }
                let has_room = ring.free() > 0;
                drop(ring);
                if waited && has_room {
                    // Another took part of the room that this one woke for.
                    // The rest may be enough for one with less to write.
                    head.pass_on(DRAINED, false);
                }
            }
            if file.nonblocking() {
                return if written > 0 {
                    Ok(written)
                } else {
                    Err(Errno::EAGAIN)
                };
            }
            let room = head.wait(DRAINED | PollEvents::SHARED, None, Restart::Sys, || {
                let ring = self.pipe.ring.lock();
                if ring.readers == 0 || ring.free() >= room_needed {
                    return Some(());
                }
                let has_room = ring.free() > 0;
                drop(ring);
                if has_room {
                    // Enough for one with less to write, perhaps.
                    head.pass_on(DRAINED, true);
                }
                None
            });
            if let Err(err) = room {
                return if written > 0 { Ok(written) } else { Err(err) };
            }
            waited = true;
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
            if ring.ended() && self.alone_since != Some(ring.writers_ever) {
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

/// An end to write to that the kernel writes to for itself, and never waits
/// in here.
pub struct Outlet {
    end: Arc<End>,
    /// Closes the end once it is gone.
    file: Arc<OpenFile>,
}

impl Outlet {
    /// `None` if `file` is no end of a pipe to write to.
    pub fn new(file: Arc<OpenFile>) -> Option<Outlet> {
        let end = end(&file).filter(|end| end.access.writable())?;
        Some(Outlet { end, file })
    }

    pub fn file(&self) -> &Arc<OpenFile> {
        &self.file
    }

    /// The inode number of the pipe.
    pub fn ino(&self) -> u64 {
        self.end.pipe.inode.ino
    }

    /// Hears when there is room, and when nobody is left to read.
    pub fn head(&self) -> &Arc<Head> {
        &self.end.pipe.head
    }

    pub fn has_reader(&self) -> bool {
        self.end.pipe.ring.lock().readers > 0
    }

    /// Writes all of `bytes`, no more than [`PIPE_BUF`], or returns `false`
    /// if there is no room for all of them. `EPIPE` without a reader, and
    /// `ENOMEM`.
    pub fn write(&self, bytes: &[u8]) -> Result<bool, Errno> {
        let mut ring = self.end.pipe.ring.lock();
        if ring.readers == 0 {
            return Err(Errno::EPIPE);
        }
        if ring.free() < bytes.len() {
            return Ok(false);
        }
        ring.push(bytes)?;
        drop(ring);
        self.end.pipe.head.notify(FILLED);
        Ok(true)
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
    let size = end.pipe.ring.lock().size;
    Ok(size)
}

/// `F_SETPIPE_SZ`: gives the pipe behind `file` room for at least `size`
/// bytes, rounded up to a power-of-two number of pages, and returns the
/// new capacity. `EBUSY` if the pipe holds more than that, `EINVAL` for a
/// size that 32 bits cannot hold once it is rounded up, and `EPERM` if the
/// pipe or those of its maker together would have more than the caller may
/// give them.
pub fn set_size(file: &OpenFile, size: u32, privileged: bool) -> Result<usize, Errno> {
    let end = end(file).ok_or(Errno::EBADF)?;
    let size = capacity_for(size)? as usize;
    if size > LARGEST_SIZE {
        return Err(if privileged {
            Errno::EINVAL
        } else {
            Errno::EPERM
        });
    }
    let maximum = MAX_SIZE.load(Ordering::Relaxed) as usize;
    let mut ring = end.pipe.ring.lock();
    if !privileged && size > ring.size && size > maximum {
        return Err(Errno::EPERM);
    }
    let limit = match page_limits() {
        (soft, hard) if size > ring.size => soft.min(hard),
        _ => u64::MAX,
    };
    let pages = |size: usize| (size / PAGE_SIZE) as u64;
    let mut counted = end.pipe.counted.lock();
    if !counted.change(pages(size), limit) {
        return Err(Errno::EPERM);
    }
    let resized = match ring.size == size {
        true => Ok(()),
        false if ring.claimed + ring.len > size => Err(Errno::EBUSY),
        false if ring.pieces() > size / PAGE_SIZE => Err(Errno::EBUSY),
        false => ring.resize(size),
    };
    if resized.is_err() {
        counted.change(pages(ring.size), u64::MAX);
    }
    drop(counted);
    drop(ring);
    resized?;
    end.pipe.head.notify(DRAINED);
    Ok(size)
}

/// Whether `file` is a pipe end.
pub fn is_pipe(file: &OpenFile) -> bool {
    end(file).is_some()
}

/// Waits until the pipe of the read end `end` holds bytes, and returns
/// what `take` makes of its ring. It gets one without bytes once no writer is
/// left, or if `wants` nothing. Bytes wake one of those that wait, which wakes
/// the next if it leaves some.
fn when_filled(
    end: &End,
    wants: usize,
    nonblocking: impl Fn() -> bool,
    take: impl FnOnce(&mut Ring) -> Result<usize, Errno>,
) -> Result<usize, Errno> {
    let head = &end.pipe.head;
    let mut waited = false;
    loop {
        {
            let mut ring = end.pipe.ring.lock();
            if ring.len > 0 || ring.ended() || wants == 0 {
                let count = take(&mut ring);
                let leaves_some = ring.len > 0;
                drop(ring);
                if waited && leaves_some {
                    head.pass_on(FILLED, false);
                }
                return count;
            }
        }
        if nonblocking() {
            return Err(Errno::EAGAIN);
        }
        head.wait(FILLED | PollEvents::SHARED, None, Restart::Sys, || {
            let ring = end.pipe.ring.lock();
            (ring.len > 0 || ring.ended()).then_some(())
        })?;
        waited = true;
    }
}

/// Bytes for a pipe, some of which are in pages of programs.
pub struct Parcel<'a> {
    len: usize,
    /// All of them, unless `pieces` have all.
    data: Option<&'a [u8]>,
    pieces: Vec<Piece>,
}

impl<'a> Parcel<'a> {
    /// How many pages of a program one takes.
    const MOST_LENT: usize = 16;

    /// One without bytes, for [`Parcel::lend`].
    pub fn of_lent() -> Parcel<'a> {
        Parcel {
            len: 0,
            data: None,
            pieces: Vec::with_capacity(Self::MOST_LENT),
        }
    }

    /// Adds the `len` bytes at `start` in the memory `mm` of a program, or
    /// those before the first that nobody may read or for which it has too many
    /// pages, and returns how many. `EFAULT` or `ENOMEM` if it got none for
    /// that reason.
    pub fn lend(&mut self, mm: &Mm, start: u64, len: usize) -> Result<usize, Errno> {
        if !uaccess::user_range(start, len) {
            return Err(Errno::EFAULT);
        }
        let pages = Self::MOST_LENT - self.pieces.len();
        let len = len.min((pages * PAGE_SIZE).saturating_sub(start as usize % PAGE_SIZE));
        let before = self.len as u64;
        let mut done = 0;
        let lent = memory::patiently(|| {
            let mut end = Ok(());
            done += mm.by_page(start + done as u64, len - done, |space, at, part| {
                let page = space.lend(VirtAddr::new(at));
                end = page.as_ref().map(|_| ()).map_err(|&err| err);
                self.pieces.push(Piece {
                    at: before + (at - start),
                    page: page?,
                    offset: (at % PAGE_SIZE as u64) as u32,
                    len: part.len() as u32,
                });
                Ok(())
            });
            end
        });
        self.len += done;
        match lent {
            Err(err) if done == 0 => Err(err),
            _ => Ok(done),
        }
    }

    /// Waits until the pipe behind the read end `file` holds bytes, then
    /// copies up to `buf.len()` of them without taking them. None once no
    /// writer is left.
    pub fn peek(
        file: &OpenFile,
        buf: &'a mut [u8],
        nonblocking: bool,
    ) -> Result<Parcel<'a>, Errno> {
        let end = end(file).ok_or(Errno::EINVAL)?;
        let (wants, mut pieces) = (buf.len(), Vec::new());
        let look = |ring: &mut Ring| {
            let count = ring.peek(buf);
            pieces = ring.lent_of(count)?;
            Ok(count)
        };
        let len = when_filled(&end, wants, || nonblocking, look)?;
        Ok(Parcel {
            len,
            data: Some(&buf[..len]),
            pieces,
        })
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Puts it in the pipe behind the write end `file`, or as much as there is
    /// room for, and returns how much that is. Waits for the first room only.
    pub fn send(self, file: &OpenFile, nonblocking: bool) -> Result<usize, Errno> {
        let end = end(file).ok_or(Errno::EINVAL)?;
        if self.is_empty() {
            return Ok(0);
        }
        loop {
            room(file, nonblocking)?;
            let mut ring = end.pipe.ring.lock();
            if ring.readers == 0 || ring.free() == 0 {
                continue;
            }
            let sent = ring.push_lent(self.len, self.data, self.pieces);
            drop(ring);
            if sent.is_ok() {
                end.pipe.head.notify(FILLED);
            }
            return sent;
        }
    }
}

/// Bytes on their way from a pipe to somewhere that may not take them all.
/// Those it does not take go back to the front of the pipe when this is
/// dropped. Other readers go on with the bytes behind them meanwhile, but
/// for the end of the pipe, which comes after these.
pub struct Claim<'a> {
    end: Arc<End>,
    bytes: &'a [u8],
    /// Those of them that are in pages of programs, which had these bytes when
    /// they were taken.
    pieces: Vec<Piece>,
    taken: usize,
}

impl<'a> Claim<'a> {
    /// Waits as [`Parcel::peek`] does, and takes the bytes from the pipe into `buf`.
    pub fn new(file: &OpenFile, buf: &'a mut [u8], nonblocking: bool) -> Result<Claim<'a>, Errno> {
        let end = end(file).ok_or(Errno::EINVAL)?;
        let (len, mut pieces) = (buf.len(), Vec::new());
        let take = |ring: &mut Ring| {
            let (count, lent) = ring.claim(buf)?;
            pieces = lent;
            Ok(count)
        };
        let count = when_filled(&end, len, || nonblocking, take)?;
        Ok(Claim {
            end,
            bytes: &buf[..count],
            pieces,
            taken: 0,
        })
    }

    /// All of it for another pipe.
    pub fn parcel(&self) -> Result<Parcel<'a>, Errno> {
        let whole = 0..self.bytes.len() as u64;
        let pieces = self.pieces.iter().map(|piece| piece.part(&whole));
        Ok(Parcel {
            len: self.bytes.len(),
            data: Some(self.bytes),
            pieces: pieces.collect::<Result<_, _>>()?,
        })
    }

    pub fn bytes(&self) -> &'a [u8] {
        self.bytes
    }

    /// The first `count` bytes arrived, and the others go back.
    pub fn pass(mut self, count: usize) {
        self.taken = count;
    }
}

impl Drop for Claim<'_> {
    fn drop(&mut self) {
        let rest = &self.bytes[self.taken..];
        let mut ring = self.end.pipe.ring.lock();
        ring.settle(self.bytes.len(), rest, &self.pieces);
        let ended = ring.ended();
        drop(ring);
        let head = &self.end.pipe.head;
        if self.taken > 0 {
            head.notify(DRAINED);
        }
        if ended {
            // Readers that waited for these bytes see `HUP`.
            head.notify_all(poll::ALWAYS);
        } else if !rest.is_empty() {
            head.notify(FILLED);
        }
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
