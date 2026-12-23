//! `log-writes`: a device whose writes go to a log on another device as well,
//! in the order in which they are safe from a power cut.
//!
//! The log starts with a [`Super`] in a block of its own. Behind it come the
//! entries, each a block with an [`Entry`] and then the data written.

use alloc::collections::VecDeque;

use abi::Errno;

use crate::{Words, SECTOR};

/// `<device> <log device>`. Linux lets more words follow.
#[derive(Debug, PartialEq, Eq)]
pub struct LogWrites<'a> {
    pub device: &'a str,
    pub log: &'a str,
}

impl<'a> LogWrites<'a> {
    pub fn parse(line: &'a str) -> Result<LogWrites<'a>, Errno> {
        let mut words = Words::new(line);
        Ok(LogWrites {
            device: words.word()?,
            log: words.word()?,
        })
    }

    /// What the message `mark <text>` puts into a log of blocks of `block`
    /// bytes: as much of the text as fits.
    pub fn mark(message: &'a str, block: usize) -> Result<&'a [u8], Errno> {
        let mut words = Words::new(message);
        if !words.word()?.eq_ignore_ascii_case("mark") {
            return Err(Errno::EINVAL);
        }
        let text = words.word()?.as_bytes();
        words.end()?;
        // Linux has a zero follow it.
        Ok(&text[..text.len().min(block - Entry::LEN - 1)])
    }
}

/// The start of a log.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Super {
    pub entries: u64,
    /// The bytes of a block, which the log counts in.
    pub block: u32,
}

impl Super {
    pub const LEN: usize = 28;
    const MAGIC: u64 = 0x006a_7366_7773_6872;
    const VERSION: u64 = 1;

    pub fn bytes(&self) -> [u8; Super::LEN] {
        let mut bytes = [0; Super::LEN];
        bytes[..8].copy_from_slice(&Super::MAGIC.to_le_bytes());
        bytes[8..16].copy_from_slice(&Super::VERSION.to_le_bytes());
        bytes[16..24].copy_from_slice(&self.entries.to_le_bytes());
        bytes[24..].copy_from_slice(&self.block.to_le_bytes());
        bytes
    }
}

/// One thing that happened to the device.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Entry {
    /// Where on the device, and how much, in blocks.
    pub block: u64,
    pub blocks: u64,
    pub flags: u64,
    /// The bytes of a mark, which are in the entry's own block.
    pub mark: u64,
}

impl Entry {
    pub const LEN: usize = 32;
    pub const FLUSH: u64 = 1 << 0;
    pub const FUA: u64 = 1 << 1;
    pub const DISCARD: u64 = 1 << 2;
    pub const MARK: u64 = 1 << 3;

    pub fn bytes(&self) -> [u8; Entry::LEN] {
        let mut bytes = [0; Entry::LEN];
        let fields = [self.block, self.blocks, self.flags, self.mark];
        for (bytes, field) in bytes.as_chunks_mut::<8>().0.iter_mut().zip(fields) {
            *bytes = field.to_le_bytes();
        }
        bytes
    }

    /// The blocks of data behind it in the log.
    fn data(&self) -> u64 {
        match self.flags & Entry::DISCARD {
            0 => self.blocks,
            _ => 0,
        }
    }
}

/// Where the entries of a log go.
#[derive(Clone, Copy, Debug)]
pub struct Places {
    /// The sectors of a block.
    block: u64,
    /// The first free sector and the end of the log device.
    next: u64,
    end: u64,
    entries: u64,
}

impl Places {
    /// Those of a log of blocks of `block` bytes on a device of `end` sectors.
    pub fn new(block: u32, end: u64) -> Places {
        let block = u64::from(block) / SECTOR;
        Places {
            block,
            next: block,
            end,
            entries: 0,
        }
    }

    /// The sector that `entry` goes to, or `None` if the log is full.
    pub fn add(&mut self, entry: &Entry) -> Option<u64> {
        let at = self.next;
        let blocks = entry.data().checked_add(1)?;
        self.next = at.checked_add(blocks.checked_mul(self.block)?)?;
        if self.next >= self.end {
            return None;
        }
        self.entries += 1;
        Some(at)
    }

    pub fn entries(&self) -> u64 {
        self.entries
    }

    /// The last sector that an entry was meant for.
    pub fn last(&self) -> u64 {
        self.next - 1
    }
}

/// A flush that began.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Flush(u64);

/// The order in which entries go to the log.
///
/// A write that completed is held until a flush that began after it is over,
/// as it may be lost until then. That may be any such flush: the first to end
/// has all that completed before it began go to the log, also what an earlier
/// one is still on its way for. A write that went past the device's cache is
/// not held, and gets ahead of those that are.
#[derive(Debug)]
pub struct Order<T> {
    held: VecDeque<T>,
    ready: VecDeque<VecDeque<T>>,
    /// The flushes that have yet to end, in the order in which they began,
    /// each with what completed between the one before it and itself.
    flushes: VecDeque<(Flush, VecDeque<T>)>,
    begun: u64,
    /// How many wait for room that held entries take.
    pressed: usize,
}

impl<T> Default for Order<T> {
    fn default() -> Order<T> {
        Order {
            held: VecDeque::new(),
            ready: VecDeque::new(),
            flushes: VecDeque::new(),
            begun: 0,
            pressed: 0,
        }
    }
}

impl<T> Order<T> {
    /// Adds a write or a discard that completed.
    pub fn completed(&mut self, entry: T) {
        self.held.push_back(entry);
        self.settle();
    }

    /// Adds an entry that nothing before it matters to: a durable write that
    /// completed, or a mark.
    pub fn durable(&mut self, entry: T) {
        self.ready.push_back(VecDeque::from([entry]));
    }

    /// A flush begins. It makes durable all that completed so far.
    pub fn flush_begins(&mut self) -> Flush {
        let flush = Flush(self.begun);
        self.begun += 1;
        let before = core::mem::take(&mut self.held);
        self.flushes.push_back((flush, before));
        flush
    }

    /// Adds the flush `entry`, which is over, after what it made durable.
    pub fn flush_ends(&mut self, flush: Flush, entry: T) {
        for (_, before) in self.flushes.iter_mut().take_while(|(one, _)| *one <= flush) {
            if !before.is_empty() {
                self.ready.push_back(core::mem::take(before));
            }
        }
        self.flushes.retain(|(one, _)| *one != flush);
        self.ready.push_back(VecDeque::from([entry]));
        self.settle();
    }

    /// Someone waits for room until [`Order::eased`]. Held entries go to the
    /// log without a flush for as long, as a device may empty its cache
    /// whenever it likes.
    pub fn pressed(&mut self) {
        self.pressed += 1;
        self.settle();
    }

    pub fn eased(&mut self) {
        self.pressed -= 1;
    }

    fn settle(&mut self) {
        // What completes during a flush may not be part of it, so it does not
        // go to the log before it.
        if self.pressed != 0 && self.flushes.is_empty() {
            self.release();
        }
    }

    /// Lets go of what is held.
    pub fn release(&mut self) {
        if !self.held.is_empty() {
            self.ready.push_back(core::mem::take(&mut self.held));
        }
    }

    /// Takes the next entry for the log.
    pub fn take(&mut self) -> Option<T> {
        let entry = self.ready.front_mut()?.pop_front();
        if self.ready.front().is_some_and(VecDeque::is_empty) {
            self.ready.pop_front();
        }
        entry
    }
}
