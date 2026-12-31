//! What a disk in memory has.

use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use abi::Errno;
use spin::Once;
use vfs::Page;
use zram::{Broken, Packed, Shard, Short, Spare, Stored, Stream, What};

use super::super::{Op, Request, Segment, PAGE_SECTORS};
use crate::{
    mm::{contents, kept_page, PAGE_SIZE},
    percpu, sched,
    sync::{IrqSpinLock, Mutex, MutexGuard},
};

/// A frame of the store, whose bytes nobody else has.
pub struct Frame(Page);

impl zram::Frame for Frame {
    fn read(&self, at: usize, out: &mut [u8]) {
        self.0.read(at, out);
    }

    fn write(&mut self, at: usize, data: &[u8]) {
        let range = at..at + data.len();
        contents::fill(&self.0, range, |bytes| bytes.copy_from_slice(data));
    }
}

/// Frames for the next page. They are there before anything is locked, as it may
/// take a while to find some.
#[derive(Default)]
pub struct Stock {
    spare: Spare<Frame>,
    /// For a page that does not become smaller.
    whole: Option<Frame>,
    /// Whether they may be the last ones of the machine.
    takes_last: bool,
}

impl Stock {
    /// That of a page that swap writes, which gives a frame for those it takes.
    pub fn for_swap() -> Self {
        Self {
            takes_last: true,
            ..Self::default()
        }
    }

    fn frame(&self) -> Result<Frame, Errno> {
        let page = Page::uninit().or_else(|error| match self.takes_last {
            true => kept_page(),
            false => Err(error),
        });
        page.map(Frame)
    }

    fn fill(&mut self) -> Result<(), Errno> {
        while self.spare.lacks() {
            self.spare.give(self.frame()?);
        }
        if self.whole.is_none() {
            self.whole = Some(self.frame()?);
        }
        Ok(())
    }
}

/// The pages next to each other are in different parts, each of which has a lock
/// for itself. So CPUs seldom wait for each other, and nobody holds a lock for
/// longer than it takes to copy two pages.
pub struct Store {
    parts: Vec<IrqSpinLock<Shard<Frame>>>,
    /// The frames of all parts, but for their tables, and the most there were.
    frames: AtomicU64,
    most: AtomicU64,
    failed_reads: AtomicU64,
    failed_writes: AtomicU64,
    erased: AtomicU64,
}

/// The pages for which a store has one more part, and the most parts. Each has
/// some frames that are not full.
const PER_PART: u64 = 64 << 20 >> 12;
const MOST_PARTS: u64 = 16;

/// What each CPU needs to make a page smaller. It is there once a disk has a
/// size, as whoever writes to one may be out of memory.
static STREAMS: Once<Vec<Mutex<Stream>>> = Once::new();

fn make_streams() -> Result<(), Errno> {
    if STREAMS.get().is_some() {
        return Ok(());
    }
    let stream = |_| Stream::new().map(Mutex::new);
    let streams: Result<Vec<_>, _> = percpu::online().iter().map(stream).collect();
    let streams = streams.map_err(|_| Errno::ENOMEM)?;
    STREAMS.call_once(|| streams);
    Ok(())
}

/// The stream of this CPU. Its last user is done with it, as nobody waits for
/// anything nor asks for memory while they have one, unless the CPU is a new one.
fn stream() -> MutexGuard<'static, Stream> {
    let streams = STREAMS.get().expect("a store has made them");
    let own = percpu::this().id % streams.len();
    let mut free = streams.iter().cycle().skip(own).take(streams.len());
    let free = free.find_map(Mutex::try_lock);
    free.unwrap_or_else(|| streams[own].lock())
}

/// The memory of a request, from one page of the disk to the next.
#[derive(Clone, Copy)]
struct Memory<'a> {
    segments: &'a [Segment],
    /// How much of the first one is done.
    done: usize,
}

impl<'a> Memory<'a> {
    fn new(segments: &'a [Segment]) -> Self {
        Self { segments, done: 0 }
    }

    /// Calls `copy` with each piece of memory for the next page, where it starts
    /// in there and which bytes of the page it has.
    fn next_page(&mut self, mut copy: impl FnMut(&Segment, usize, core::ops::Range<usize>)) {
        let mut at = 0;
        while let (true, Some((segment, rest))) = (at < PAGE_SIZE, self.segments.split_first()) {
            let len = (segment.len as usize - self.done).min(PAGE_SIZE - at);
            copy(segment, self.done, at..at + len);
            at += len;
            self.done += len;
            if self.done == segment.len as usize {
                (self.segments, self.done) = (rest, 0);
            }
        }
    }
}

impl Store {
    /// One for `pages` pages.
    pub fn new(pages: u64) -> Result<Self, Errno> {
        make_streams()?;
        let parts = (pages / PER_PART + 1).min(MOST_PARTS).next_power_of_two();
        let each = pages.div_ceil(parts);
        let each = u32::try_from(each).map_err(|_| Errno::ENOMEM)?;
        let part = |_| Some(IrqSpinLock::new(Shard::new(each).ok()?));
        let parts: Option<Vec<_>> = (0..parts).map(part).collect();
        Ok(Self {
            parts: parts.ok_or(Errno::ENOMEM)?,
            frames: AtomicU64::new(0),
            most: AtomicU64::new(0),
            failed_reads: AtomicU64::new(0),
            failed_writes: AtomicU64::new(0),
            erased: AtomicU64::new(0),
        })
    }

    /// The part that has `page`, and its number there.
    fn part(&self, page: u64) -> (&IrqSpinLock<Shard<Frame>>, u32) {
        let parts = self.parts.len() as u64;
        let part = &self.parts[(page % parts) as usize];
        (part, (page / parts) as u32)
    }

    /// Does what `request` asks for. What is written takes `limit` frames at the
    /// most.
    pub fn serve(&self, request: &Request, limit: u64) -> Result<(), Errno> {
        let first = request.sector / PAGE_SECTORS;
        let mut memory = Memory::new(&request.segments);
        let mut stock = Stock::default();
        for page in first..first + request.sectors / PAGE_SECTORS {
            match request.op {
                Op::Read => self.read(page, &mut memory)?,
                Op::Write => {
                    self.write(page, &mut memory, &mut stock, limit)?;
                }
                Op::Discard | Op::WriteZeroes => self.clear(page, &mut stock.spare),
                Op::Flush => {}
            }
            // One page takes some microseconds, and there may be many.
            sched::reschedule_if_needed();
        }
        Ok(())
    }

    /// Reads `page` to the one at `to`.
    pub fn read_page(&self, page: u64, to: Segment) -> Result<(), Errno> {
        self.read(page, &mut Memory::new(&[to]))
    }

    /// Writes the page at `from` to `page`, and returns how many more frames
    /// the store has for that, which may be fewer than none.
    pub fn write_page(
        &self,
        page: u64,
        from: Segment,
        stock: &mut Stock,
        limit: u64,
    ) -> Result<i64, Errno> {
        self.write(page, &mut Memory::new(&[from]), stock, limit)
    }

    /// Has `page` be empty, and returns the frame that is of no use then, if
    /// there is one.
    pub fn forget(&self, page: u64) -> Option<Frame> {
        let mut spare = Spare::new();
        self.clear(page, &mut spare);
        spare.take()
    }

    fn read(&self, page: u64, memory: &mut Memory<'_>) -> Result<(), Errno> {
        let read = self.read_to(page, memory);
        read.inspect_err(|_| {
            self.failed_reads.fetch_add(1, Ordering::Relaxed);
        })
    }

    fn read_to(&self, page: u64, memory: &mut Memory<'_>) -> Result<(), Errno> {
        let mut stream = stream();
        let (part, page) = self.part(page);
        let got = part.lock().get(page, stream.packed());
        let page = got.and_then(|got| stream.open(got));
        let page = page.map_err(|Broken| Errno::EIO)?;
        memory.next_page(|segment, at, bytes| segment.put(at, &page[bytes]));
        Ok(())
    }

    fn write(
        &self,
        page: u64,
        memory: &mut Memory<'_>,
        stock: &mut Stock,
        limit: u64,
    ) -> Result<i64, Errno> {
        let written = self.write_from(page, memory, stock, limit);
        written.inspect_err(|_| {
            self.failed_writes.fetch_add(1, Ordering::Relaxed);
        })
    }

    fn write_from(
        &self,
        page: u64,
        memory: &mut Memory<'_>,
        stock: &mut Stock,
        limit: u64,
    ) -> Result<i64, Errno> {
        loop {
            stock.fill()?;
            let mut rest = *memory;
            match self.put(page, &mut rest, stock, limit) {
                Ok(more) => {
                    *memory = rest;
                    return Ok(more);
                }
                // It may take a reclaim to find some, which nobody should wait
                // for with a lock. So the page starts again after it.
                Err(Short::List) => stock.spare.lengthen().map_err(|_| Errno::ENOMEM)?,
                Err(Short::Page) => return Err(Errno::EIO),
                Err(Short::Frames | Short::Room) => return Err(Errno::ENOMEM),
            }
        }
    }

    /// Writes `page` with what is there, and never asks for memory.
    fn put(
        &self,
        page: u64,
        memory: &mut Memory<'_>,
        stock: &mut Stock,
        limit: u64,
    ) -> Result<i64, Short> {
        let mut stream = stream();
        let whole = stream.page();
        memory.next_page(|segment, at, bytes| segment.take(at, &mut whole[bytes]));
        let what = match stream.pack() {
            Packed::Filled(value) => What::Filled(value),
            Packed::Short(data) => What::Packed(data),
            Packed::Long(data) => {
                if let Some(frame) = &mut stock.whole {
                    zram::Frame::write(frame, 0, data);
                }
                What::Whole(&mut stock.whole)
            }
        };
        let (part, page) = self.part(page);
        let (put, more) = self.change(part, |shard| {
            let room = limit.saturating_sub(self.frames.load(Ordering::Relaxed));
            shard.put(page, what, room as usize, &mut stock.spare)
        });
        put.map(|()| more)
    }

    fn clear(&self, page: u64, spare: &mut Spare<Frame>) {
        let (part, page) = self.part(page);
        self.change(part, |shard| shard.forget(page, spare));
        self.erased.fetch_add(1, Ordering::Relaxed);
    }

    /// Has `change` change a part, and counts its frames again. Returns also how
    /// many more there are.
    fn change<R>(
        &self,
        part: &IrqSpinLock<Shard<Frame>>,
        change: impl FnOnce(&mut Shard<Frame>) -> R,
    ) -> (R, i64) {
        let mut shard = part.lock();
        let before = shard.stored().frames;
        let result = change(&mut shard);
        let after = shard.stored().frames;
        // It may be less than before.
        let more = after.wrapping_sub(before);
        let frames = self.frames.fetch_add(more, Ordering::Relaxed);
        self.most
            .fetch_max(frames.wrapping_add(more), Ordering::Relaxed);
        (result, more as i64)
    }

    /// What there is, and the most frames there were.
    pub fn stored(&self) -> (Stored, u64) {
        let parts = self.parts.iter().map(|part| part.lock().stored());
        (parts.sum(), self.most.load(Ordering::Relaxed))
    }

    pub fn forget_most(&self) {
        let frames = self.frames.load(Ordering::Relaxed);
        self.most.store(frames, Ordering::Relaxed);
    }

    /// The reads and the writes that failed, and the pages erased.
    pub fn counts(&self) -> [u64; 3] {
        [&self.failed_reads, &self.failed_writes, &self.erased]
            .map(|count| count.load(Ordering::Relaxed))
    }
}

impl Drop for Store {
    /// Gives the frames back one by one, as there may be millions.
    fn drop(&mut self) {
        for part in &self.parts {
            loop {
                let frame = part.lock().take_frame();
                if frame.is_none() {
                    break;
                }
                drop(frame);
                sched::reschedule_if_needed();
            }
        }
    }
}
