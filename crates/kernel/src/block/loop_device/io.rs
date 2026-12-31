//! One worker per binding. A batch leaves the queue before the worker
//! enters the backing filesystem. A change drains the queue while keeping
//! new submissions out, so no earlier request reaches the new file.

use abi::{loop_device::LO_FLAGS_DIRECT_IO, Errno, FallocFlags};
use alloc::{collections::VecDeque, sync::Arc, vec::Vec};
use core::sync::atomic::Ordering;
use vfs::{Result, WriteAt, PAGE_SIZE};

use super::{Backing, Data, Loop, On, MAX_SECTORS};
use crate::{
    block::{cache, Bounce, Op, Piece, Request, SECTOR_SIZE},
    process,
    sched::{self, WaitQueue},
    sync::{IrqSpinLock, Mutex, MutexGuard},
    time::Instant,
};

/// The most zeroes written to a file at once.
const ZEROES: usize = 64 * 1024;

static ZERO_PAGE: [u8; PAGE_SIZE] = [0; PAGE_SIZE];

/// The file and memory stay alive even for reads that nobody waits for. The
/// memory goes before anybody hears that the disk is done with it, so that a
/// look for pages to take back that comes right after a write finds its own.
struct Work {
    backing: Arc<Backing>,
    requests: Vec<Request>,
    pieces: Vec<Piece>,
    buffer: Option<Arc<Mutex<Bounce>>>,
}

#[derive(Default)]
/// Only the worker takes work. It signals an empty queue after completing
/// the last request, including its callbacks.
struct Pending {
    waiting: VecDeque<Work>,
    active: bool,
    stop: bool,
}

/// The worker owns just the queue, so it never holds the disk open.
pub(super) struct Queue {
    pending: IrqSpinLock<Pending>,
    ready: WaitQueue,
    idle: WaitQueue,
}

impl Queue {
    /// Starts the worker before publishing the binding.
    pub(super) fn start() -> Result<Arc<Self>> {
        let queue = Arc::new(Self {
            pending: IrqSpinLock::new(Pending::default()),
            ready: WaitQueue::new(),
            idle: WaitQueue::new(),
        });
        let worker = queue.clone();
        sched::spawn("loop", move || worker.run()).map_err(|_| Errno::ENOMEM)?;
        Ok(queue)
    }

    fn run(&self) {
        let mut work = VecDeque::new();
        while self.ready.wait_until(|| {
            let mut pending = self.pending.lock();
            if pending.stop {
                return Some(false);
            }
            if pending.waiting.is_empty() {
                return None;
            }
            core::mem::swap(&mut work, &mut pending.waiting);
            Some(true)
        }) {
            Work::perform(work.make_contiguous());
            work.clear();
            let idle = {
                let mut pending = self.pending.lock();
                pending.active = !pending.waiting.is_empty();
                !pending.active
            };
            if idle {
                self.idle.wake_all();
            }
        }
    }

    /// Whether the worker has something to do.
    pub(super) fn is_busy(&self) -> bool {
        self.pending.lock().active
    }

    /// The caller holds the binding lock, or nobody sends requests. The worker
    /// never takes it.
    pub(super) fn drain(&self) {
        self.idle.wait_until(|| (!self.is_busy()).then_some(()));
    }

    /// [`Queue::drain`] for a caller that has no binding lock, until
    /// `deadline`. Returns whether the worker is through.
    pub(super) fn drain_until(&self, deadline: Instant) -> bool {
        let is_idle = || (!self.is_busy()).then_some(());
        self.idle
            .wait_until_deadline(Some(deadline), is_idle)
            .is_some()
    }

    /// Finishes outstanding work and asks the worker to exit.
    pub(super) fn stop(&self) {
        self.drain();
        self.pending.lock().stop = true;
        self.ready.wake_all();
    }
}

impl Loop {
    /// Queues every request of a batch with one wakeup.
    ///
    /// Not inlined into `Batch::send`, which is on the stack once for each
    /// mapped disk that a request goes through and would take the room for
    /// this every time.
    #[inline(never)]
    pub(in crate::block) fn submit(
        &self,
        requests: Vec<Request>,
        pieces: Vec<Piece>,
        buffer: Option<Arc<Mutex<Bounce>>>,
    ) {
        let state = self.state.lock();
        // A batch may have been built before a resize, or through a
        // partition that outlived the old end of the disk.
        let end = self.media.sectors.load(Ordering::Acquire);
        let block = u64::from(self.media.block.load(Ordering::Acquire)) / SECTOR_SIZE;
        let fits = |request: &Request| {
            request.sector + request.sectors <= end
                && (request.sector | request.sectors).is_multiple_of(block)
        };
        let Some(binding) = state.as_ref().filter(|_| requests.iter().all(fits)) else {
            for request in requests {
                request.done.complete(request.op == Op::Flush);
            }
            return;
        };
        let queue = &binding.queue;
        let mut pending = queue.pending.lock();
        let wake = !pending.active;
        pending.active = true;
        pending.waiting.push_back(Work {
            backing: binding.backing.clone(),
            requests,
            pieces,
            buffer,
        });
        drop(pending);
        if wake {
            queue.ready.wake_all();
        }
    }
}

/// Where the next byte lies in the batch. A file page can straddle two
/// disk pages when the offset of the binding is not page aligned.
struct Cursor<'a> {
    pieces: &'a [Piece],
    within: usize,
    buffer: Option<MutexGuard<'a, Bounce>>,
    /// Other batches in the same run of sectors.
    rest: &'a [Work],
    /// All of them, and how many of their bytes are behind the cursor.
    work: &'a [Work],
    passed: usize,
}

impl<'a> Cursor<'a> {
    fn new(work: &'a [Work]) -> Self {
        Self {
            pieces: &[],
            within: 0,
            buffer: None,
            rest: work,
            work,
            passed: 0,
        }
    }

    /// Goes to the byte `at` of the batches, which may be one it passed: a
    /// transfer that failed took bytes that did not get to the file.
    fn go_to(&mut self, at: usize) -> Result<()> {
        if at < self.passed {
            // The lock goes before the first batch is locked again.
            self.buffer = None;
            *self = Self::new(self.work);
        }
        self.copy(at - self.passed, |_, _, _, _, _| {}).map(drop)
    }

    fn copy(
        &mut self,
        len: usize,
        mut transfer: impl FnMut(&Piece, usize, usize, usize, Option<&mut Bounce>),
    ) -> Result<usize> {
        let mut done = 0;
        while done < len {
            if self.pieces.is_empty() {
                let (batch, rest) = self.rest.split_first().ok_or(Errno::EIO)?;
                self.rest = rest;
                self.pieces = &batch.pieces;
                self.buffer = batch.buffer.as_ref().map(|buffer| buffer.lock());
            }
            let piece = self.pieces.first().ok_or(Errno::EIO)?;
            let n = (piece.len() - self.within).min(len - done);
            if matches!(piece, Piece::Buffer { .. }) && self.buffer.is_none() {
                return Err(Errno::EIO);
            }
            transfer(piece, self.within, done, n, self.buffer.as_deref_mut());
            done += n;
            self.within += n;
            self.passed += n;
            if self.within == piece.len() {
                self.within = 0;
                self.pieces = &self.pieces[1..];
            }
        }
        Ok(done)
    }

    fn put(&mut self, data: &[u8]) -> Result<usize> {
        self.copy(data.len(), |piece, at, done, n, buffer| {
            let bytes = &data[done..done + n];
            match piece {
                Piece::Page { page, start, .. } => cache::store(page, start + at, bytes),
                Piece::Raw(segment) => segment.put(at, bytes),
                Piece::Buffer { start, .. } => {
                    if let Some(buffer) = buffer {
                        buffer.put(start + at, bytes);
                    }
                }
            }
        })
    }

    fn take(&mut self, dst: &mut [u8]) -> Result<usize> {
        self.copy(dst.len(), |piece, at, done, n, buffer| {
            let bytes = &mut dst[done..done + n];
            match piece {
                Piece::Page { page, start, .. } => page.read(start + at, bytes),
                Piece::Raw(segment) => segment.take(at, bytes),
                Piece::Buffer { start, .. } => {
                    if let Some(buffer) = buffer {
                        let from = start + at;
                        bytes.copy_from_slice(&buffer.bytes_mut()[from..from + n]);
                    }
                }
            }
        })
    }
}

impl Work {
    /// Consecutive one-request batches can share one call into the file.
    /// A flush, a gap, another group that they count for or a change of
    /// direction always ends a run.
    fn perform(mut waiting: &mut [Self]) {
        while let Some((first, rest)) = waiting.split_first() {
            // A file in memory has nothing to sleep for.
            sched::reschedule_if_needed();
            let requests = &first.requests;
            let start = &requests[0];
            let mut sectors = start.sectors;
            let mut count = 1;
            if requests.len() == 1 && matches!(start.op, Op::Read | Op::Write) {
                for batch in rest {
                    let [next] = batch.requests.as_slice() else {
                        break;
                    };
                    if next.op != start.op
                        || next.done.payer != start.done.payer
                        || next.sector != start.sector + sectors
                        || sectors + next.sectors > MAX_SECTORS
                    {
                        break;
                    }
                    count += 1;
                    sectors += next.sectors;
                }
            }
            // A change drains the worker, so the whole run has one binding.
            let (group, tail) = core::mem::take(&mut waiting).split_at_mut(count);
            let (backing, requests) = (&group[0].backing, &group[0].requests);
            let mut cursor = Cursor::new(group);
            let mut transfer = |request: &Request, sectors| {
                let (op, sector) = (request.op, request.sector);
                let moved = process::count_io_for(request.done.payer, || {
                    backing.transfer(op, sector, sectors, &mut cursor)
                });
                moved.is_ok()
            };
            let mut ok = transfer(&requests[0], sectors);
            for request in &requests[1..] {
                ok = ok && transfer(request, request.sectors);
            }
            drop(cursor);
            for batch in group {
                batch.pieces = Vec::new();
                batch.buffer = None;
                for request in &batch.requests {
                    request.done.complete(ok);
                }
            }
            waiting = tail;
        }
    }
}

fn zeroes(len: usize) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    bytes.try_reserve_exact(len).map_err(|_| Errno::ENOMEM)?;
    bytes.resize(len, 0);
    Ok(bytes)
}

/// Does `op` from `sector` on as the worker of a disk on the file `inode`, with
/// `pages` for its memory.
#[cfg(feature = "ktest")]
pub(crate) fn carry_out(
    inode: Arc<dyn vfs::Inode>,
    op: Op,
    sector: u64,
    pages: &[Arc<vfs::Page>],
) -> Result<()> {
    let pieces = pages.iter().map(|page| Piece::Page {
        page: page.clone(),
        start: 0,
        len: PAGE_SIZE,
    });
    let work = Work {
        backing: Arc::new(Backing {
            file: None,
            on: On::File(Data {
                told: Arc::new(inode.told()),
                inode,
                is_in_memory: false,
                block: PAGE_SIZE as u32,
            }),
            below: None,
            info: <abi::loop_device::LoopInfo64 as abi::Pod>::zeroed(),
        }),
        requests: Vec::new(),
        pieces: pieces.collect(),
        buffer: None,
    };
    let sectors = (pages.len() * PAGE_SIZE) as u64 / SECTOR_SIZE;
    let mut cursor = Cursor::new(core::slice::from_ref(&work));
    work.backing.transfer(op, sector, sectors, &mut cursor)
}

impl Data {
    fn write_zeroes(&self, offset: u64, len: usize) -> Result<()> {
        let zeroes = zeroes(len.min(ZEROES))?;
        let mut done = 0;
        while done < len {
            let at = WriteAt::Offset(offset + done as u64);
            let piece = &zeroes[..zeroes.len().min(len - done)];
            match self.inode.write_at(at, piece)? {
                (0, _) => return Err(Errno::EIO),
                (written, _) => done += written,
            }
        }
        Ok(())
    }

    /// Whether the file can be read and written past its cache at `offset`
    /// for `len` bytes.
    fn takes_direct(&self, offset: u64, len: usize) -> bool {
        self.inode
            .direct_alignment()
            .is_some_and(|align| (offset | len as u64).is_multiple_of(align))
    }
}

impl Backing {
    /// Reads up to `len` bytes of the file at `offset` and returns how many:
    /// 0 only at its end. A read may come back short before that, as when it
    /// met an error after some bytes, which one from there on then returns.
    fn read_some(
        &self,
        direct: bool,
        offset: u64,
        len: usize,
        cursor: &mut Cursor<'_>,
    ) -> Result<usize> {
        let mut sink = |data: &[u8]| cursor.put(data);
        match &self.on {
            On::Device(_) => self.file()?.pread_to(len, offset as i64, &mut sink),
            On::File(data) if direct => data.inode.read_direct(offset, len, &mut sink),
            On::File(data) => data.inode.read_to(offset, len, &mut sink),
        }
    }

    /// Writes up to `len` bytes at `offset` and returns how many. A write may
    /// come back short like a read, and the cursor is past more bytes than
    /// were written then.
    fn write_some(
        &self,
        direct: bool,
        offset: u64,
        len: usize,
        cursor: &mut Cursor<'_>,
    ) -> Result<usize> {
        let taken = |cursor: &mut Cursor<'_>| {
            let mut bytes = zeroes(len)?;
            cursor.take(&mut bytes)?;
            Ok::<_, Errno>(bytes)
        };
        let On::File(Data { inode, .. }) = &self.on else {
            return self.file()?.pwrite(&taken(cursor)?, offset as i64);
        };
        let at = WriteAt::Offset(offset);
        if !direct {
            let written = inode.write_from(at, len, &mut |_, dst| cursor.take(dst))?;
            return Ok(written.0);
        }
        let start = cursor.passed;
        let mut fill = |dst: &mut [u8]| cursor.take(dst).map(drop);
        if let Some(started) = inode.start_direct_write(offset, len, &mut fill)? {
            return started.finish(&mut |_| Ok(0));
        }
        // The file may ask for the bytes before it finds out that a hole or a
        // cached page needs its synchronous path.
        cursor.go_to(start)?;
        Ok(inode.write_direct(at, &taken(cursor)?)?.0)
    }

    /// [`Data::takes_direct`], which nobody asks of a device.
    fn takes_direct(&self, offset: u64, len: usize) -> bool {
        match &self.on {
            On::File(data) => data.takes_direct(offset, len),
            On::Device(_) => false,
        }
    }

    /// Has `step` move the `len` bytes of the file at `offset`, and returns how
    /// many it did until it returned 0. `step` gets whether to go past the
    /// cache of the file, where to start and how many bytes are left, and
    /// returns how many it moved.
    ///
    /// Once there is no memory for the cache, the rest goes past it a page at
    /// a time, through a buffer of the kernel's. What is written to the disk
    /// may be what has to go before there is memory again, so the disk must
    /// not wait for any.
    fn move_all(
        &self,
        offset: u64,
        len: usize,
        cursor: &mut Cursor<'_>,
        step: impl Fn(bool, u64, usize, &mut Cursor<'_>) -> Result<usize>,
    ) -> Result<usize> {
        let asked = self.info.lo_flags & LO_FLAGS_DIRECT_IO != 0;
        let mut direct = asked && self.takes_direct(0, 0);
        let mut by_page = false;
        let start = cursor.passed;
        let mut done = 0;
        while done < len {
            let at = offset + done as u64;
            let in_page = (len - done).min(PAGE_SIZE - at as usize % PAGE_SIZE);
            let now = if by_page { in_page } else { len - done };
            cursor.go_to(start + done)?;
            match step(direct, at, now, cursor) {
                Ok(0) => break,
                Ok(moved) => done += moved,
                Err(Errno::ENOMEM) if !by_page && self.takes_direct(at, in_page) => {
                    (direct, by_page) = (true, true);
                }
                Err(err) => return Err(err),
            }
        }
        Ok(done)
    }

    fn transfer(&self, op: Op, sector: u64, sectors: u64, cursor: &mut Cursor<'_>) -> Result<()> {
        let offset = self.info.lo_offset + sector * SECTOR_SIZE;
        let len = (sectors * SECTOR_SIZE) as usize;
        match op {
            Op::Flush => self.flush(),
            Op::Discard | Op::WriteZeroes => {
                let data = match &self.on {
                    On::File(data) => data,
                    On::Device(block) => {
                        let run = (offset / SECTOR_SIZE, sectors);
                        return block.device.erase(Op::WriteZeroes, [run]);
                    }
                };
                let flags = FallocFlags::FALLOC_FL_KEEP_SIZE | FallocFlags::FALLOC_FL_PUNCH_HOLE;
                match data.inode.fallocate(flags, offset, len as u64) {
                    // A filesystem without holes, such as FAT.
                    Err(Errno::EOPNOTSUPP) if op == Op::WriteZeroes => {
                        data.write_zeroes(offset, len)
                    }
                    // Nobody may count on what a discard leaves.
                    Err(Errno::EOPNOTSUPP) => Ok(()),
                    done => done,
                }
            }
            Op::Read => {
                let mut done = self.move_all(offset, len, cursor, |direct, at, len, cursor| {
                    self.read_some(direct, at, len, cursor)
                })?;
                // The file is shorter than the disk.
                while done < len {
                    done += cursor.put(&ZERO_PAGE[..PAGE_SIZE.min(len - done)])?;
                }
                Ok(())
            }
            Op::Write => {
                let done = self.move_all(offset, len, cursor, |direct, at, len, cursor| {
                    self.write_some(direct, at, len, cursor)
                })?;
                match done == len {
                    true => Ok(()),
                    false => Err(Errno::EIO),
                }
            }
        }
    }
}
