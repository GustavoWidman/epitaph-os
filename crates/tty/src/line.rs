//! What a serial line has yet to send: the output of its terminal and the
//! messages of the kernel, in the order in which they were written.
//!
//! The two are kept apart, since a terminal can hold its output back or throw
//! it away, which is no business of the kernel's messages. Each message has a
//! mark that says how much of the terminal's output goes before it.
//!
//! One caller at a time may change a [`Queue`], which the kernel sees to with
//! a lock. Every word is atomic nevertheless, so that a kernel which fails
//! while a CPU holds that lock for good can still send what is there.

use core::sync::atomic::{
    AtomicBool, AtomicU16, AtomicU8, AtomicUsize,
    Ordering::{Acquire, Relaxed, Release},
};

use crate::OUTPUT_LIMIT;

/// How much of the kernel's messages waits at most.
const MESSAGES: usize = 16 << 10;
/// How many marks there are. Messages without output between them share one.
const MARKS: usize = 64;

/// Bytes in the order they came, each known by how many came before it.
struct Ring<const N: usize> {
    bytes: [AtomicU8; N],
    sent: AtomicUsize,
    added: AtomicUsize,
}

impl<const N: usize> Ring<N> {
    const fn new() -> Self {
        Self {
            bytes: [const { AtomicU8::new(0) }; N],
            sent: AtomicUsize::new(0),
            added: AtomicUsize::new(0),
        }
    }

    fn len(&self) -> usize {
        let sent = self.sent.load(Acquire);
        self.added.load(Acquire).saturating_sub(sent)
    }

    /// Adds as many of `bytes` as there is room for, and says how many.
    fn push(&self, bytes: &[u8]) -> usize {
        let added = self.added.load(Relaxed);
        let count = bytes.len().min(N.saturating_sub(self.len()));
        for (at, &byte) in (added..).zip(&bytes[..count]) {
            self.bytes[at % N].store(byte, Relaxed);
        }
        self.added.store(added + count, Release);
        count
    }

    fn pop(&self) -> Option<u8> {
        let sent = self.sent.load(Relaxed);
        if sent >= self.added.load(Acquire) {
            return None;
        }
        let byte = self.bytes[sent % N].load(Relaxed);
        self.sent.store(sent + 1, Release);
        Some(byte)
    }

    fn clear(&self) {
        self.sent.store(self.added.load(Relaxed), Release);
    }
}

/// Where among the terminal's output messages of the kernel go. A mark holds
/// until the next one.
struct Mark {
    /// The first of the messages' bytes that it is about.
    start: AtomicUsize,
    /// How many bytes of the terminal's go before it.
    after: AtomicUsize,
}

pub struct Queue {
    output: Ring<OUTPUT_LIMIT>,
    /// The terminal holds its output back.
    held: AtomicBool,
    messages: Ring<MESSAGES>,
    marks: [Mark; MARKS],
    /// The mark of the message to be sent next, and the one to be set next,
    /// each counted from the start.
    first_mark: AtomicUsize,
    next_mark: AtomicUsize,
    /// A byte that goes before all others, above [`URGENT`].
    urgent: AtomicU16,
}

const URGENT: u16 = 1 << 8;

impl Default for Queue {
    fn default() -> Self {
        Self::new()
    }
}

impl Queue {
    pub const fn new() -> Self {
        Self {
            output: Ring::new(),
            held: AtomicBool::new(false),
            messages: Ring::new(),
            marks: [const {
                Mark {
                    start: AtomicUsize::new(0),
                    after: AtomicUsize::new(0),
                }
            }; MARKS],
            first_mark: AtomicUsize::new(0),
            next_mark: AtomicUsize::new(0),
            urgent: AtomicU16::new(0),
        }
    }

    /// Adds output of the terminal. Returns how much of it, which is all as
    /// long as the terminal has no more than [`OUTPUT_LIMIT`] on its way.
    pub fn write(&self, output: &[u8]) -> usize {
        self.output.push(output)
    }

    /// How much of the terminal's output is left to send.
    pub fn unsent(&self) -> usize {
        self.output.len()
    }

    /// Throws the terminal's output away.
    pub fn discard(&self) {
        self.output.clear();
    }

    /// Holds the terminal's output back, or lets it go on.
    pub fn hold(&self, held: bool) {
        self.held.store(held, Relaxed);
    }

    pub fn is_held(&self) -> bool {
        self.held.load(Relaxed)
    }

    /// Sends `byte` before all others, even while the output is held: the
    /// character that stops or starts the other side.
    pub fn put_first(&self, byte: u8) {
        self.urgent.store(URGENT | u16::from(byte), Relaxed);
    }

    /// Starts a message of the kernel's, which goes after all that is there.
    /// `false` if too many wait: some must be sent first.
    #[must_use]
    pub fn begin(&self) -> bool {
        let written = self.output.added.load(Relaxed);
        let next = self.next_mark.load(Relaxed);
        if self.messages.len() == 0 {
            self.first_mark.store(next, Relaxed);
        } else {
            let last = &self.marks[(next - 1) % MARKS];
            if last.after.load(Relaxed) == written || self.output.len() == 0 {
                return true;
            }
            if next - self.first_mark.load(Relaxed) == MARKS {
                return false;
            }
        }
        let mark = &self.marks[next % MARKS];
        mark.start.store(self.messages.added.load(Relaxed), Relaxed);
        mark.after.store(written, Relaxed);
        self.next_mark.store(next + 1, Release);
        true
    }

    /// Adds to the message that [`Queue::begin`] started. Returns how much of
    /// `text` there was room for.
    pub fn say(&self, text: &[u8]) -> usize {
        self.messages.push(text)
    }

    /// Whether there is nothing to send now.
    pub fn is_empty(&self) -> bool {
        self.urgent.load(Relaxed) == 0
            && self.messages.len() == 0
            && (self.is_held() || self.output.len() == 0)
    }

    /// Takes the byte to be sent next.
    pub fn next(&self) -> Option<u8> {
        let urgent = self.urgent.load(Relaxed);
        if urgent != 0 {
            self.urgent.store(0, Relaxed);
            return Some(urgent as u8);
        }
        if self.messages.len() > 0 && self.is_message_next() {
            return self.messages.pop();
        }
        match self.is_held() {
            true => None,
            false => self.output.pop(),
        }
    }

    fn is_message_next(&self) -> bool {
        let sent = self.messages.sent.load(Relaxed);
        let next = self.next_mark.load(Acquire);
        let mut first = self.first_mark.load(Relaxed);
        while first + 1 < next && self.marks[(first + 1) % MARKS].start.load(Relaxed) <= sent {
            first += 1;
        }
        self.first_mark.store(first, Relaxed);
        let after = &self.marks[first % MARKS].after;
        if self.output.sent.load(Relaxed) >= after.load(Relaxed) {
            return true;
        }
        if self.is_held() {
            // It overtakes the output, and stays in one piece if that goes
            // on in the middle of it.
            after.store(0, Relaxed);
            return true;
        }
        false
    }
}
