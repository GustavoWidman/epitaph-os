//! `log-writes`: a device whose writes go to a log on another device as well.
//!
//! What is written is copied into pages of the target's [`Pool`] before the
//! device below gets it, and the target's own thread writes it to the log once
//! a flush made it durable. A program that writes much without a flush fills
//! the pool, and then the oldest writes go to the log without one.

use alloc::{collections::VecDeque, sync::Arc};
use core::fmt::Write;

use ::mapper::{Entry, Flush, Order, Places, Reply, Super, SECTOR};
use abi::Errno;
use vfs::{Page, PAGE_SIZE};

use super::{
    pool::{Pages, Pool},
    table::{Memory, Part},
    Parent,
};
use crate::{
    block::{cache, Batch, BlockDevice, Completion, Op, Segment},
    log, sched,
    sched::WaitQueue,
    sync::IrqSpinLock,
};

/// The most writes to the log that are on their way at once.
const AT_ONCE: usize = 32;
/// What Linux ends a log with.
const END: &[u8] = b"dm-log-writes-end";

pub(super) struct LogWrites {
    pub(super) part: Part,
    pub(super) log: Part,
    shared: Arc<Shared>,
}

/// What the thread and the requests on their way have of the target, none of
/// which keeps its devices open.
struct Shared {
    /// The bytes of a block of the device, which the log counts in.
    block: u32,
    pool: Arc<Pool>,
    state: IrqSpinLock<State>,
    work: WaitQueue,
    ended: WaitQueue,
}

struct State {
    order: Order<Block>,
    /// Durable writes to a device that has to be flushed for them.
    written: VecDeque<Written>,
    places: Places,
    /// Goes off for good when the log is full or fails.
    logs: bool,
    /// The target goes, and so did its thread.
    over: bool,
    ended: bool,
}

/// An entry, with a page for its own block and those of its data.
struct Block {
    entry: Entry,
    pages: Pages,
}

struct Written {
    device: Arc<BlockDevice>,
    block: Option<Block>,
    parent: Arc<Parent>,
}

/// A flush on its way.
pub(super) struct Flushing {
    shared: Arc<Shared>,
    flush: Flush,
    block: Block,
}

enum Work {
    Flush(Written),
    Log(Block, u64),
    /// Not logged any more.
    Forget(Block),
    End,
}

impl State {
    fn next(&mut self) -> Option<Work> {
        if let Some(written) = self.written.pop_front() {
            return Some(Work::Flush(written));
        }
        let Some(block) = self.order.take() else {
            return self.over.then_some(Work::End);
        };
        if !self.logs {
            return Some(Work::Forget(block));
        }
        Some(match self.places.add(&block.entry) {
            Some(at) => Work::Log(block, at),
            None => {
                self.stop();
                log!(Warning, "Epitaph log-writes: the log is full");
                Work::Forget(block)
            }
        })
    }

    /// Stops the log. What it did not get gives its pages back.
    fn stop(&mut self) {
        self.logs = false;
        self.order.release();
    }
}

impl Shared {
    /// Between two pages and as many as `len` bytes and an entry take, or one
    /// for an entry alone. Waits while the target has too much on its way.
    fn pages(&self, len: usize) -> Pages {
        let want = 1 + len.div_ceil(PAGE_SIZE);
        let least = want.min(2);
        if let Some(pages) = self.pool.try_take(least, want) {
            return pages;
        }
        self.state.lock().order.pressed();
        self.work.wake_all();
        let pages = self.pool.take(least, want);
        self.state.lock().order.eased();
        pages
    }

    fn entry(&self, flags: u64, at: u64, sectors: u64) -> Entry {
        let block = u64::from(self.block) / SECTOR;
        Entry {
            block: at / block,
            blocks: sectors / block,
            flags,
            mark: 0,
        }
    }

    fn logs(&self) -> bool {
        self.state.lock().logs
    }

    /// Has the thread log `block`, whose request ended.
    fn completed(&self, block: Block) {
        let mut state = self.state.lock();
        if !state.logs {
            // Its pages go once the lock is free.
            drop(state);
            return;
        }
        match block.entry.flags & Entry::FUA {
            0 => state.order.completed(block),
            _ => state.order.durable(block),
        }
        drop(state);
        self.work.wake_all();
    }

    fn mark(&self, text: &[u8]) {
        let pages = self.pages(0);
        let mut entry = self.entry(Entry::MARK, 0, 0);
        entry.mark = text.len() as u64;
        cache::store(&pages[0], Entry::LEN, text);
        self.state.lock().order.durable(Block { entry, pages });
        self.work.wake_all();
    }

    /// What the thread does until the target goes.
    fn run(&self, log: &BlockDevice) {
        let mut out = Out {
            log,
            block: self.block,
            sent: VecDeque::new(),
            whole: true,
        };
        loop {
            // The lock is not held in the arms.
            let next = self.state.lock().next();
            let work = match next {
                Some(work) => work,
                None => {
                    // The pages go back before the thread sleeps.
                    out.wait(0);
                    self.work.wait_until(|| self.state.lock().next())
                }
            };
            match work {
                Work::Flush(written) => self.make_durable(written),
                Work::Log(block, at) => {
                    let ends = block.entry.flags & (Entry::FUA | Entry::MARK) != 0;
                    out.entry(block, at);
                    if ends {
                        // The lock goes before the wait for the disk.
                        let entries = self.state.lock().places.entries();
                        out.start(entries);
                    }
                }
                Work::Forget(block) => drop(block),
                Work::End => break,
            }
            if !out.whole && self.logs() {
                self.state.lock().stop();
                log!(Warning, "Epitaph log-writes: the log cannot be written");
            }
        }
        out.wait(0);
        self.state.lock().ended = true;
        self.ended.wake_all();
    }

    /// Flushes the device after a write that is to be durable.
    fn make_durable(&self, written: Written) {
        let mut batch = Batch::below(&written.device).paid_by(written.parent.done.payer);
        let pushed = batch.push(Op::Flush, 0, 0, None);
        let done = batch.submit().wait();
        if let Some(block) = written.block {
            self.completed(block);
        }
        written.parent.end(pushed.and(done).is_ok());
    }
}

/// The log as its thread writes it.
struct Out<'a> {
    log: &'a BlockDevice,
    block: u32,
    /// Writes on their way, with their memory.
    sent: VecDeque<(Arc<Completion>, Block)>,
    /// Whether all went well.
    whole: bool,
}

impl Out<'_> {
    /// Waits until no more than `most` writes are on their way.
    fn wait(&mut self, most: usize) {
        while self.sent.len() > most {
            if let Some((done, _block)) = self.sent.pop_front() {
                self.whole &= done.wait().is_ok();
            }
        }
    }

    /// Writes `block` to the sector `at` of the log.
    fn entry(&mut self, block: Block, at: u64) {
        self.wait(AT_ONCE - 1);
        let text = Entry::LEN + block.entry.mark as usize;
        cache::store(&block.pages[0], 0, &block.entry.bytes());
        zero(&block.pages[0], text);
        let data = match block.entry.flags & Entry::DISCARD {
            0 => block.entry.blocks as usize * self.block as usize,
            _ => 0,
        };
        let first = segment(&block.pages[0], self.block as usize);
        let rest = block.pages[1..].iter().enumerate();
        let rest = rest.map(|(index, page)| segment(page, PAGE_SIZE.min(data - index * PAGE_SIZE)));
        match self.write(at, core::iter::once(first).chain(rest)) {
            Ok(done) => self.sent.push_back((done, block)),
            Err(_) => self.whole = false,
        }
    }

    /// Has the start of the log count `entries`, after they are all there.
    fn start(&mut self, entries: u64) {
        self.wait(0);
        let start = Super {
            entries,
            block: self.block,
        };
        let written = Page::new().and_then(|page| {
            cache::store(&page, 0, &start.bytes());
            let first = segment(&page, self.block as usize);
            self.write(0, core::iter::once(first))?.wait()
        });
        self.whole &= written.is_ok();
    }

    /// Writes `segments` to the log's sector `at`. The caller keeps their
    /// memory until that is done.
    fn write(
        &self,
        at: u64,
        segments: impl Iterator<Item = Segment>,
    ) -> Result<Arc<Completion>, Errno> {
        // No program asked for what the log has besides.
        let mut batch = Batch::below(self.log).paid_by(0);
        let mut sector = at;
        for segment in segments {
            batch.raw(Op::Write, sector, segment)?;
            sector += u64::from(segment.len) / SECTOR;
        }
        Ok(batch.submit())
    }
}

fn segment(page: &Page, len: usize) -> Segment {
    Segment {
        phys: cache::page_address(page, 0),
        len: len as u32,
    }
}

/// Zeroes `page` from its byte `from` on.
fn zero(page: &Page, from: usize) {
    static ZEROES: [u8; PAGE_SIZE] = [0; PAGE_SIZE];
    cache::store(page, from, &ZEROES[from..]);
}

/// Copies `memory` into `pages`.
fn copy(memory: Memory<'_>, pages: &[Page]) {
    let mut sector = [0; SECTOR as usize];
    let mut at = 0;
    for segment in memory.pieces() {
        for from in (0..segment.len as usize).step_by(sector.len()) {
            segment.take(from, &mut sector);
            cache::store(&pages[at / PAGE_SIZE], at % PAGE_SIZE, &sector);
            at += sector.len();
        }
    }
}

impl LogWrites {
    pub(super) fn new(line: &str, sectors: u64) -> Result<LogWrites, Errno> {
        let line = ::mapper::LogWrites::parse(line)?;
        let part = Part::open(line.device, 0, sectors)?;
        let log = Part::open(line.log, 0, 0)?;
        let block = part.device().disk.logical();
        if log.device().disk.logical() > block {
            return Err(Errno::EINVAL);
        }
        let shared = Arc::new(Shared {
            block,
            pool: Pool::new()?,
            state: IrqSpinLock::new(State {
                order: Order::default(),
                written: VecDeque::new(),
                places: Places::new(block, log.device().sectors()),
                logs: true,
                over: false,
                ended: false,
            }),
            work: WaitQueue::new(),
            ended: WaitQueue::new(),
        });
        let (own, device) = (shared.clone(), log.device().clone());
        let thread = sched::spawn("log-write", move || own.run(&device));
        thread.map_err(|_| Errno::ENOMEM)?;
        Ok(LogWrites { part, log, shared })
    }

    /// `mark <text>`, at any time.
    pub(super) fn message(&self, words: &str) -> Result<(), Errno> {
        let text = ::mapper::LogWrites::mark(words, self.shared.block as usize)?;
        self.shared.mark(text);
        Ok(())
    }

    /// Writes the line that makes the target.
    pub(super) fn write(&self, out: &mut Reply) {
        let (dev, log) = (self.part.device().dev, self.log.device().dev);
        let _ = write!(
            out,
            "{}:{} {}:{}",
            dev.major, dev.minor, log.major, log.minor
        );
    }

    /// Writes how much is in the log.
    pub(super) fn write_status(&self, out: &mut Reply) {
        let (places, logs) = {
            let state = self.shared.state.lock();
            (state.places, state.logs)
        };
        let _ = write!(out, "{} {}", places.entries(), places.last());
        if !logs {
            let _ = write!(out, " logging_disabled");
        }
    }

    /// Writes `memory` to the target's sector `at` and on, or as much of it as
    /// there are pages for, and returns how many sectors that is.
    pub(super) fn write_to(
        &self,
        at: u64,
        memory: Memory<'_>,
        fua: bool,
        parent: &Arc<Parent>,
    ) -> (u64, Option<Batch<'_>>) {
        let mut memory = memory;
        let block = self.shared.logs().then(|| {
            let pages = self.shared.pages(memory.len);
            memory.len = memory.len.min((pages.len() - 1) * PAGE_SIZE);
            copy(memory, &pages[1..]);
            let flags = if fua { Entry::FUA } else { 0 };
            let entry = self.shared.entry(flags, at, memory.len as u64 / SECTOR);
            Block { entry, pages }
        });
        let device = self.part.device();
        let features = device.disk.features();
        // The disk promises durable writes whatever is below it.
        let flush = (fua && features.flush && !features.fua).then(|| device.clone());
        let (shared, parent) = (self.shared.clone(), parent.clone());
        let then = move |ok| {
            let block = match (flush, ok) {
                (Some(device), true) => {
                    let written = Written {
                        device,
                        block,
                        parent,
                    };
                    shared.state.lock().written.push_back(written);
                    shared.work.wake_all();
                    return;
                }
                _ => block,
            };
            if let Some(block) = block {
                shared.completed(block);
            }
            parent.end(ok);
        };
        let batch = self
            .part
            .transfer(Op::Write, at, memory.pieces(), fua, then);
        (memory.len as u64 / SECTOR, batch)
    }

    /// Discards sectors of the device, if it can.
    pub(super) fn discard(&self, at: u64, sectors: u64, parent: &Arc<Parent>) -> Option<Batch<'_>> {
        let block = self.shared.logs().then(|| Block {
            entry: self.shared.entry(Entry::DISCARD, at, sectors),
            pages: self.shared.pages(0),
        });
        let (shared, parent) = (self.shared.clone(), parent.clone());
        let then = move |ok| {
            if let Some(block) = block {
                shared.completed(block);
            }
            parent.end(ok);
        };
        if !self.part.device().disk.discards() {
            then(true);
            return None;
        }
        self.part.discard(at, sectors, then)
    }

    /// A flush of the device begins.
    pub(super) fn flush(&self) -> Option<Flushing> {
        if !self.shared.logs() {
            return None;
        }
        let block = Block {
            entry: self.shared.entry(Entry::FLUSH, 0, 0),
            // Taken first, as nothing held makes room during a flush.
            pages: self.shared.pages(0),
        };
        Some(Flushing {
            shared: self.shared.clone(),
            flush: self.shared.state.lock().order.flush_begins(),
            block,
        })
    }
}

impl Flushing {
    pub(super) fn end(self) {
        let mut state = self.shared.state.lock();
        state.order.flush_ends(self.flush, self.block);
        drop(state);
        self.shared.work.wake_all();
    }
}

impl Drop for LogWrites {
    /// Has all that is left go to the log.
    fn drop(&mut self) {
        self.shared.state.lock().order.release();
        self.shared.mark(END);
        self.shared.state.lock().over = true;
        self.shared.work.wake_all();
        let ended = || self.shared.state.lock().ended.then_some(());
        self.shared.ended.wait_until(ended);
    }
}
