//! The ring of an event, and the records in it.

use std::sync::atomic::{AtomicU64, Ordering};

use super::fail;
use super::identity::must;
use super::perf::Event;
use super::raw::{call, Sys};

/// The types of records.
pub const LOST: u32 = 2;
pub const COMM: u32 = 3;
pub const EXIT: u32 = 4;
pub const FORK: u32 = 7;
pub const SAMPLE: u32 = 9;
pub const MMAP2: u32 = 10;
pub const SWITCH: u32 = 14;

const PAGE: usize = 4096;
const HEAD: usize = 1024;
const TAIL: usize = 1032;

/// The mapped ring of an event, with 4 KiB pages.
pub struct Ring {
    at: usize,
    pages: usize,
}

/// A record: its type, the bits of its header, and all after that.
#[derive(Clone, Debug)]
pub struct Record {
    pub kind: u32,
    pub misc: u16,
    pub body: Vec<u8>,
}

impl Record {
    pub fn words(&self) -> Vec<u64> {
        let (words, rest) = self.body.as_chunks::<8>();
        assert!(rest.is_empty(), "a record of odd length");
        words.iter().map(|&word| u64::from_ne_bytes(word)).collect()
    }

    /// The text from the byte `at` on.
    pub fn text(&self, at: usize) -> String {
        let text = self.body[at..].split(|&byte| byte == 0).next();
        String::from_utf8_lossy(text.unwrap_or_default()).into_owned()
    }
}

/// Two numbers of 32 bits, as a record has them for a process and a thread.
pub fn halves(word: u64) -> (u32, u32) {
    (word as u32, (word >> 32) as u32)
}

/// What a mapping of `pages` pages of the file of `event` gives.
pub fn try_map(event: &Event, pages: usize, protection: u64, flags: u64) -> Result<u64, i32> {
    let len = (pages * PAGE) as u64;
    call(Sys::mmap, [0, len, protection, flags, event.0 as u64, 0])
}

pub const READ_WRITE: u64 = 3;
pub const SHARED: u64 = 1;

impl Ring {
    /// Maps a ring with `pages` pages for records.
    pub fn new(event: &Event, pages: usize) -> Ring {
        let at = try_map(event, 1 + pages, READ_WRITE, SHARED);
        Ring {
            at: must(at, "a mapping of an event") as usize,
            pages,
        }
    }

    fn position(&self, at: usize) -> &AtomicU64 {
        // SAFETY: the first page is mapped for as long as the ring is there.
        unsafe { &*((self.at + at) as *const AtomicU64) }
    }

    pub fn field(&self, at: usize) -> u64 {
        self.position(at).load(Ordering::Relaxed)
    }

    /// The records since the last time. The kernel may write over them after
    /// that.
    pub fn take(&self) -> Vec<Record> {
        let head = self.position(HEAD).load(Ordering::Acquire);
        let mut tail = self.position(TAIL).load(Ordering::Relaxed);
        let size = self.pages * PAGE;
        let bytes = |from: u64, len: usize| -> Vec<u8> {
            let byte = |at: usize| (self.at + PAGE + (from as usize + at) % size) as *const u8;
            // SAFETY: the kernel wrote up to `head`, and goes no further than
            // the tail lets it.
            (0..len)
                .map(|at| unsafe { byte(at).read_volatile() })
                .collect()
        };
        let mut records = Vec::new();
        while tail != head {
            let header = bytes(tail, 8);
            let half = |at: usize| u16::from_ne_bytes([header[at], header[at + 1]]);
            let len = usize::from(half(6));
            if len < 8 || len as u64 > head - tail {
                fail(format!(
                    "a record of {len} bytes, {} before the end",
                    head - tail
                ));
            }
            records.push(Record {
                kind: u32::from(half(0)) | u32::from(half(2)) << 16,
                misc: half(4),
                body: bytes(tail + 8, len - 8),
            });
            tail += len as u64;
        }
        self.position(TAIL).store(tail, Ordering::Release);
        records
    }

    pub fn take_kind(&self, kind: u32) -> Vec<Record> {
        let mut records = self.take();
        records.retain(|record| record.kind == kind);
        records
    }
}

impl Drop for Ring {
    fn drop(&mut self) {
        let len = ((1 + self.pages) * PAGE) as u64;
        let _ = call(Sys::munmap, [self.at as u64, len]);
    }
}
