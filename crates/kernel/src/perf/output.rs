//! The ring that events write records to and a program reads.
//!
//! Its first page says how far the records go and how far the program has read,
//! and all others hold the records. The kernel goes by positions of its own and
//! takes nothing but the second one from that page, as the program may write
//! anything there.

use alloc::{
    sync::{Arc, Weak},
    vec::Vec,
};
use core::sync::atomic::{AtomicBool, Ordering};

use ::perf::{
    record::{self, Origin, Out},
    Ring,
};
use abi::Errno;

use super::Event;
use crate::{
    mm::{
        asked,
        user::{Area, KernelPages},
        PAGE_SIZE,
    },
    process::work::DropInTask,
    sync::IrqSpinLock,
    uaccess,
};

/// Where the first page has what the kernel tells. The two positions are far
/// from all else, so that no page of a program that only counts has them.
mod at {
    pub const SIZE: u64 = 72;
    pub const HEAD: u64 = 1024;
    pub const TAIL: u64 = 1032;
    pub const DATA_OFFSET: u64 = 1040;
    pub const DATA_SIZE: u64 = 1048;
}

pub struct Output {
    /// The event that the ring was made for.
    maker: u64,
    area: DropInTask<Area>,
    ring: IrqSpinLock<Ring>,
    is_paused: AtomicBool,
    /// The events that write here, which are ready to read together.
    events: IrqSpinLock<Arc<Vec<Weak<Event>>>>,
}

impl Output {
    /// One with `pages` pages, a power of two, for the records, or none for a
    /// program that only looks at the first page. `overwrites` and `watermark`
    /// are those of [`Ring::new`].
    pub fn new(
        maker: u64,
        pages: usize,
        overwrites: bool,
        watermark: u64,
    ) -> Result<Output, Errno> {
        let area = Area::asked(1 + pages)?;
        let size = (pages * PAGE_SIZE) as u64;
        area.write(at::SIZE, at::HEAD as u32);
        area.write(at::DATA_OFFSET, PAGE_SIZE as u64);
        area.write(at::DATA_SIZE, size);
        Ok(Output {
            maker,
            area: area.into(),
            // Nothing fits into the smallest one.
            ring: IrqSpinLock::new(Ring::new(size.max(1), overwrites, watermark)),
            is_paused: AtomicBool::new(false),
            events: IrqSpinLock::default(),
        })
    }

    pub fn pages(&self) -> &Arc<KernelPages> {
        self.area.pages()
    }

    /// Whether a program has it mapped, or is about to.
    pub fn is_mapped(&self) -> bool {
        self.area.is_mapped()
    }

    pub(super) fn is_made_for(&self, event: &Event) -> bool {
        self.maker == event.id()
    }

    fn tail(&self) -> u64 {
        // What the program has read it does not look at any more.
        self.area.long(at::TAIL).load(Ordering::Acquire)
    }

    /// Whoever waits is told of all that there is.
    pub(super) fn show_all(&self) {
        self.ring.lock().tell();
    }

    /// A record is lost, whether or not there is room for it.
    pub(super) fn lose(&self) {
        if !self.is_paused.load(Ordering::Relaxed) {
            self.ring.lock().lose();
        }
    }

    /// Whether there are records that somebody was told of and has not read.
    pub fn is_ready(&self) -> bool {
        self.ring.lock().is_ready(self.tail())
    }

    pub fn pause(&self, is_paused: bool) {
        self.is_paused.store(is_paused, Ordering::Relaxed);
    }

    pub(super) fn add(&self, event: &Arc<Event>) -> Result<(), Errno> {
        let own = Arc::downgrade(event);
        let is_other = |other: &&Weak<Event>| other.strong_count() != 0 && !other.ptr_eq(&own);
        self.change(|events| {
            let others = events.iter().filter(is_other).cloned();
            asked::list(events.len() + 1, others.chain([own.clone()]))
        })
    }

    /// `event` stays in the list if there is no memory for another one. It is
    /// told of records that it does not have then, until it is closed.
    pub(super) fn remove(&self, event: &Event) {
        let is_other = |other: &&Weak<Event>| !core::ptr::eq(other.as_ptr(), event);
        let _ = self.change(|events| {
            let others = events.iter().filter(is_other).cloned();
            asked::list(events.len(), others)
        });
    }

    /// Puts what `f` makes of the list in its place. That is made without the
    /// lock, and once more if another list came meanwhile.
    fn change(
        &self,
        f: impl Fn(&[Weak<Event>]) -> Result<Vec<Weak<Event>>, Errno>,
    ) -> Result<(), Errno> {
        loop {
            // It is held to the end, so no other list can be at its place.
            let old = self.events();
            let new = Arc::new(f(&old)?);
            let mut events = self.events.lock();
            if Arc::ptr_eq(&events, &old) {
                *events = new;
                return Ok(());
            }
        }
    }

    pub(super) fn events(&self) -> Arc<Vec<Weak<Event>>> {
        self.events.lock().clone()
    }

    /// Writes a record of `len` bytes with `write`, unless there is no room, and
    /// before it how many had none. `origin` and `fields` are what that one is
    /// to say, with `trailer` whether it has them all. Returns whether enough
    /// came for the program to look, or `None` if the record is lost. A sample
    /// has some of the stack at `stack` in the address space that the CPU has.
    pub(super) fn write(
        &self,
        len: usize,
        (origin, fields, trailer): (&Origin, u64, bool),
        stack: Option<u64>,
        write: impl FnOnce(&mut Writer<'_>),
    ) -> Option<bool> {
        if self.is_paused.load(Ordering::Relaxed) {
            return Some(false);
        }
        let mut ring = self.ring.lock();
        let tail = self.tail();
        let after = if trailer { Origin::len(fields) } else { 0 };
        let room = ring.take(len, tail, after)?;
        let mut out = Writer {
            area: &self.area,
            ring: &ring,
            at: room.at,
            stack,
        };
        if let Some((at, lost)) = room.lost {
            let mut out = Writer { at, ..out };
            record::lost(lost, origin, fields, trailer, &mut out);
        }
        write(&mut out);
        debug_assert_eq!(out.at, ring.head(), "a record of another size");
        // The records are there for whoever sees this.
        let head = self.area.long(at::HEAD);
        head.store(ring.head(), Ordering::Release);
        Some(room.is_due)
    }
}

/// How much of a stack is copied at a time.
const CHUNK: usize = 256;

/// Writes one record.
pub(super) struct Writer<'a> {
    area: &'a Area,
    ring: &'a Ring,
    at: u64,
    /// Where the stack of the program is that a sample has some of.
    stack: Option<u64>,
}

impl Out for Writer<'_> {
    fn put(&mut self, bytes: &[u8]) {
        let [(start, first), _] = self.ring.pieces(self.at, bytes.len());
        let (first, second) = bytes.split_at(first);
        self.area.copy_in((PAGE_SIZE + start) as u64, first);
        self.area.copy_in(PAGE_SIZE as u64, second);
        self.at = self.at.wrapping_add(bytes.len() as u64);
    }

    fn stack(&mut self, len: usize) -> usize {
        let mut read = 0;
        let mut next = self.stack;
        for done in (0..len).step_by(CHUNK) {
            let mut chunk = [0; CHUNK];
            let chunk = &mut chunk[..CHUNK.min(len - done)];
            if let Some(address) = next {
                let there = peek(address, chunk);
                read += there;
                let is_whole = there == chunk.len();
                next = address.checked_add(CHUNK as u64).filter(|_| is_whole);
            }
            self.put(chunk);
        }
        read
    }
}

/// Copies up to `into.len()` bytes of the memory of the program whose address
/// space the CPU has, and stops at the first page that is not there. It never
/// sleeps, so it may be called from an interrupt.
pub(super) fn peek(address: u64, into: &mut [u8]) -> usize {
    uaccess::copy_from_user_with(address, into, &mut |_| false)
}
