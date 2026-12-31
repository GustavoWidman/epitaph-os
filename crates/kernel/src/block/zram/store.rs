//! What a disk in memory has.

use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use abi::Errno;
use handover::parts::{FrameList, MemoryFrames, MemoryStore, StorePart};
use spin::Once;
use vfs::Page;
use zram::{
    Algorithm, Broken, Left, List, Misplaced, Packed, Shard, Short, Spare, Stored, Stream, What,
    Zstd,
};

use super::super::{Op, Request, Segment, PAGE_SECTORS};
use crate::{
    kexec::memory::{bytes_of, list_of, push},
    mm::{contents, kept_page, page_of, PhysAddr, PAGE_SIZE},
    percpu, sched,
    sync::{IrqSpinLock, Mutex, MutexGuard},
};

/// A frame of the store, whose bytes nobody else has.
pub struct Frame(Page);

impl Frame {
    /// As the allocator counts, which has no more than fit.
    fn number(&self) -> u32 {
        PhysAddr::from_direct(self.0.as_ptr() as u64).pfn() as u32
    }
}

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
    /// How it makes pages smaller.
    algorithm: Algorithm,
    parts: Vec<IrqSpinLock<Shard<Frame>>>,
    /// The frames of all parts, but for their tables, and the most there were.
    frames: AtomicU64,
    most: AtomicU64,
    failed_reads: AtomicU64,
    failed_writes: AtomicU64,
    erased: AtomicU64,
    /// The next kernel goes on with what is there, so nothing changes.
    is_held: AtomicBool,
}

/// The pages for which a store has one more part, and the most parts. Each has
/// some frames that are not full.
const PER_PART: u64 = 64 << 20 >> 12;
const MOST_PARTS: u64 = 16;

/// What each CPU needs to make a page smaller. It is there once a disk has a
/// size, as whoever writes to one may be out of memory.
static STREAMS: Once<Vec<Mutex<Stream>>> = Once::new();

/// Has every stream know `algorithm`. They keep the tables for zstd once a disk
/// has asked for it.
pub(super) fn make_ready(algorithm: Algorithm) -> Result<(), Errno> {
    make_streams()?;
    if algorithm == Algorithm::Lz4 {
        return Ok(());
    }
    for stream in STREAMS.get().into_iter().flatten() {
        let is_ready = stream.lock().has_zstd();
        if !is_ready {
            // Nobody asks for memory with a stream locked.
            let zstd = Zstd::new().map_err(|_| Errno::ENOMEM)?;
            let old = stream.lock().add_zstd(zstd);
            drop(old);
        }
    }
    Ok(())
}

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

/// Empty `parts` for `pages` pages, and all that a store with `algorithm` needs
/// besides.
fn shards(pages: u64, parts: u64, algorithm: Algorithm) -> Result<Vec<Shard<Frame>>, Errno> {
    make_ready(algorithm)?;
    let each = u32::try_from(pages.div_ceil(parts)).map_err(|_| Errno::ENOMEM)?;
    let parts: Option<Vec<_>> = (0..parts).map(|_| Shard::new(each).ok()).collect();
    parts.ok_or(Errno::ENOMEM)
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
    /// One for `pages` pages, which it makes smaller with `algorithm`.
    pub fn new(pages: u64, algorithm: Algorithm) -> Result<Self, Errno> {
        let parts = (pages / PER_PART + 1).min(MOST_PARTS).next_power_of_two();
        Ok(Self::with_parts(
            shards(pages, parts, algorithm)?,
            algorithm,
        ))
    }

    fn with_parts(shards: Vec<Shard<Frame>>, algorithm: Algorithm) -> Self {
        Self {
            algorithm,
            parts: shards.into_iter().map(IrqSpinLock::new).collect(),
            frames: AtomicU64::new(0),
            most: AtomicU64::new(0),
            failed_reads: AtomicU64::new(0),
            failed_writes: AtomicU64::new(0),
            erased: AtomicU64::new(0),
            is_held: AtomicBool::new(false),
        }
    }

    /// Has nothing change until this is called again. A change that began is
    /// over then.
    pub(super) fn hold(&self, is_held: bool) {
        self.is_held.store(is_held, Ordering::Release);
        for part in &self.parts {
            drop(part.lock());
        }
    }

    /// What the next kernel reads of the store, which has `pages` pages and is
    /// held. Its frames go to `frames` as those of the disk `device`.
    pub(super) fn leave(
        &self,
        pages: u64,
        device: u64,
        frames: &mut Vec<MemoryFrames>,
    ) -> Result<MemoryStore, Errno> {
        let mut parts = list_of(self.parts.len())?;
        for (part, number) in self.parts.iter().zip(0..) {
            let left = part.lock().leave();
            let mut objects = list_of(left.objects.len())?;
            objects.extend(left.objects);
            // Without `..`, as whoever adds a field has to see to it here.
            let Stored {
                pages,
                filled,
                whole: _,
                whole_ever,
                bytes,
                frames: _,
            } = left.stored;
            parts.push(StorePart {
                pages,
                filled,
                whole_ever,
                bytes,
                objects,
            });
            for list in List::all() {
                let own = |frames, uses| MemoryFrames {
                    disk: device,
                    part: number,
                    list: match list {
                        List::Table => FrameList::Table,
                        List::Objects(size) => FrameList::Objects(size as u32),
                        List::Whole => FrameList::Whole,
                    },
                    frames,
                    uses,
                };
                leave_list(part, list, |numbers, uses| push(frames, own(numbers, uses)))?;
            }
        }
        // Without `..`, as whoever adds a field has to see to it here.
        let Self {
            algorithm,
            parts: _,
            frames: _,
            most,
            failed_reads,
            failed_writes,
            erased,
            is_held: _,
        } = self;
        let of = |count: &AtomicU64| count.load(Ordering::Relaxed);
        Ok(MemoryStore {
            pages,
            algorithm: bytes_of(algorithm.name().as_bytes())?,
            most_frames: of(most),
            failed_reads: of(failed_reads),
            failed_writes: of(failed_writes),
            erased: of(erased),
            parts,
        })
    }

    /// The store that the last kernel `left`, with its `frames`. Fails, with the
    /// reason, if they do not go together.
    ///
    /// # Safety
    ///
    /// Each of the frames is allocated, and the caller gives away the only
    /// reference to it.
    pub(super) unsafe fn again<'a>(
        left: &MemoryStore,
        frames: impl Iterator<Item = &'a MemoryFrames>,
    ) -> Result<Self, &'static str> {
        const NO_MEMORY: &str = "there is no memory for it";
        // Without `..`, as whoever adds a field has to see to it here.
        let MemoryStore {
            pages,
            algorithm,
            most_frames,
            failed_reads,
            failed_writes,
            erased,
            parts,
        } = left;
        let algorithm = Algorithm::from_name(&algorithm.0).ok_or("no such algorithm")?;
        let shards = shards(*pages, parts.len() as u64, algorithm);
        let mut shards = shards.map_err(|_| NO_MEMORY)?;
        for own in frames {
            let list = match own.list {
                FrameList::Table => List::Table,
                FrameList::Objects(size) => List::Objects(size as usize),
                FrameList::Whole => List::Whole,
            };
            let shard = shards.get_mut(own.part as usize).ok_or("no such part")?;
            // There is nothing for objects.
            let uses = own.uses.iter().copied().chain(core::iter::repeat(0));
            for (&frame, what) in own.frames.iter().zip(uses) {
                let frame = PhysAddr::from_pfn(frame as usize);
                // SAFETY: the caller's promise.
                let frame = Frame(unsafe { page_of(frame) });
                let taken = shard.take_again(list, what, frame);
                taken.map_err(|why| match why {
                    Misplaced::NoMemory => NO_MEMORY,
                    Misplaced::Broken => "a frame that has no such place",
                })?;
            }
        }
        for (shard, left) in shards.iter_mut().zip(parts) {
            // Without `..`, as whoever adds a field has to see to it here.
            let StorePart {
                pages,
                filled,
                whole_ever,
                bytes,
                objects,
            } = left;
            let left = Left {
                stored: Stored {
                    pages: *pages,
                    filled: *filled,
                    whole_ever: *whole_ever,
                    bytes: *bytes,
                    ..Stored::default()
                },
                objects: objects[..]
                    .try_into()
                    .map_err(|_| "other sizes of objects")?,
            };
            let gone_on = shard.go_on(&left);
            gone_on.map_err(|Broken| "other frames than its objects take")?;
        }
        let mut store = Self::with_parts(shards, algorithm);
        let (stored, _) = store.stored();
        for (count, is) in [
            (&mut store.frames, stored.frames),
            (&mut store.most, *most_frames),
            (&mut store.failed_reads, *failed_reads),
            (&mut store.failed_writes, *failed_writes),
            (&mut store.erased, *erased),
        ] {
            *count.get_mut() = is;
        }
        Ok(store)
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
    ///
    /// A page that goes while the store is held stays there for nothing until
    /// somebody writes to it or has it be empty again.
    pub fn forget(&self, page: u64) -> Option<Frame> {
        self.erased.fetch_add(1, Ordering::Relaxed);
        self.clean(page)
    }

    /// The same without a count.
    pub fn clean(&self, page: u64) -> Option<Frame> {
        let mut spare = Spare::new();
        let (part, page) = self.part(page);
        self.change(part, |shard| shard.forget(page, &mut spare));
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
        let page = got.and_then(|got| stream.open(got, self.algorithm));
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
        let what = match stream.pack(self.algorithm) {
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
        let changed = self.change(part, |shard| {
            let room = limit.saturating_sub(self.frames.load(Ordering::Relaxed));
            shard.put(page, what, room as usize, &mut stock.spare)
        });
        // One that is held may take nothing more.
        let (put, more) = changed.ok_or(Short::Room)?;
        put.map(|()| more)
    }

    fn clear(&self, page: u64, spare: &mut Spare<Frame>) {
        let (part, page) = self.part(page);
        self.change(part, |shard| shard.forget(page, spare));
        self.erased.fetch_add(1, Ordering::Relaxed);
    }

    /// Has `change` change a part, and counts its frames again. Returns also how
    /// many more there are, and nothing if the store is held.
    fn change<R>(
        &self,
        part: &IrqSpinLock<Shard<Frame>>,
        change: impl FnOnce(&mut Shard<Frame>) -> R,
    ) -> Option<(R, i64)> {
        let mut shard = part.lock();
        if self.is_held.load(Ordering::Acquire) {
            return None;
        }
        let before = shard.stored().frames;
        let result = change(&mut shard);
        let after = shard.stored().frames;
        // It may be less than before.
        let more = after.wrapping_sub(before);
        let frames = self.frames.fetch_add(more, Ordering::Relaxed);
        self.most
            .fetch_max(frames.wrapping_add(more), Ordering::Relaxed);
        Some((result, more as i64))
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

/// Calls `give` with the numbers of the frames in `list` and with what they are
/// for, for some of them at a time.
fn leave_list(
    part: &IrqSpinLock<Shard<Frame>>,
    list: List,
    mut give: impl FnMut(Vec<u32>, Vec<u32>) -> Result<(), Errno>,
) -> Result<(), Errno> {
    let places = part.lock().places(list);
    for from in (0..places).step_by(MemoryFrames::MOST) {
        let until = places.min(from + MemoryFrames::MOST);
        let has_uses = !matches!(list, List::Objects(_));
        let mut frames = list_of(until - from)?;
        let mut uses = list_of(if has_uses { until - from } else { 0 })?;
        part.lock().frames_at(list, from..until, |what, frame| {
            frames.push(frame.number());
            if has_uses {
                uses.push(what);
            }
        });
        // The table may have none there.
        if !frames.is_empty() {
            give(frames, uses)?;
        }
        sched::reschedule_if_needed();
    }
    Ok(())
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
