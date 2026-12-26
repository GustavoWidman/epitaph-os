//! The log as text, which `syslog(2)` and `/proc/kmsg` give: one reader for
//! the whole system that gets each message once, and whoever wants to see
//! those that are there.

use alloc::{sync::Arc, vec::Vec};
use core::sync::atomic::Ordering;

use cred::Capability;
use klog::{Cursor, Record, TEXT_MAX};
use vfs::{Errno, FileOps, OpenFile, PollEvents, PollHead, Result, Whence};

use super::{readers, LOG, RESTRICTED};
use crate::{
    fs::written::{Left, Written},
    mm::asked,
    process::{self, signal::Restart},
    sync::SpinLock,
};

/// The most that a read waits for at once.
const READ_MAX: usize = 16 << 10;

/// Where the one reader goes on.
struct Place {
    next: Cursor,
    /// How much of the next message it has.
    had: usize,
}

static READER: SpinLock<Place> = SpinLock::new(Place {
    next: Cursor::START,
    had: 0,
});

/// Before this are the messages that `SYSLOG_ACTION_CLEAR` hides.
static CLEARED: SpinLock<Cursor> = SpinLock::new(Cursor::START);

impl Place {
    /// Goes past messages that are gone.
    fn settle(&mut self) {
        let valid = LOG.lock().valid(self.next);
        if valid != self.next {
            *self = Place {
                next: valid,
                had: 0,
            };
        }
    }
}

/// Where what nobody cleared begins.
pub(super) fn cleared() -> Cursor {
    let cleared = *CLEARED.lock();
    LOG.lock().valid(cleared)
}

/// The number of the first message that nobody cleared, and that of the next one
/// for the one reader, with how much of it that has.
pub(super) fn places() -> (u64, u64, usize) {
    let shown = *CLEARED.lock();
    let mut reader = READER.lock();
    reader.settle();
    let log = LOG.lock();
    let shown = log.number(log.valid(shown));
    (shown, log.number(reader.next), reader.had)
}

/// Goes on at places that the last kernel had.
pub(super) fn go_on_at(shown: u64, next: u64, had: usize) {
    let (shown, next, has_part) = {
        let log = LOG.lock();
        let place = |number| log.before(number).unwrap_or(log.end());
        let next = place(next);
        let message = log.read(next, &mut []);
        let has_part = message.is_some_and(|(record, _)| had < record.lines_len());
        (place(shown), next, has_part)
    };
    *CLEARED.lock() = shown;
    let had = if has_part { had } else { 0 };
    *READER.lock() = Place { next, had };
}

/// Whether the caller may look at the log.
pub fn check_reader() -> Result<()> {
    match RESTRICTED.load(Ordering::Relaxed) {
        0 => Ok(()),
        _ => process::require(Capability::Syslog),
    }
}

/// Text of at most so many bytes, whose room is there from the start: what
/// fills it holds a lock.
struct Lines {
    text: Vec<u8>,
    room: usize,
}

impl Lines {
    fn new(room: usize) -> Result<Lines> {
        let text = asked::room(room)?;
        Ok(Lines { text, room })
    }

    /// Adds the lines of a message from byte `from` on, as far as there is
    /// room.
    fn add(&mut self, record: &Record, text: &[u8], from: usize) {
        let mut skip = from;
        record.write_lines(&text[..record.len], &mut |bytes| {
            let rest = &bytes[skip.min(bytes.len())..];
            skip -= bytes.len() - rest.len();
            let rest = &rest[..rest.len().min(self.room)];
            self.text.extend_from_slice(rest);
            self.room -= rest.len();
        });
    }
}

/// As many whole messages that the one reader has not had as fit `len` bytes,
/// or the beginning of one that does not.
fn take(len: usize) -> Result<Vec<u8>> {
    let mut out = Lines::new(len.min(READ_MAX))?;
    let mut text = [0; TEXT_MAX];
    let mut reader = READER.lock();
    reader.settle();
    loop {
        let found = LOG.lock().read(reader.next, &mut text);
        let Some((record, after)) = found else {
            break;
        };
        let (left, room) = (record.lines_len() - reader.had, out.room);
        if left > room && !out.text.is_empty() {
            break;
        }
        out.add(&record, &text, reader.had);
        if left > room {
            reader.had += room;
            break;
        }
        *reader = Place {
            next: after,
            had: 0,
        };
    }
    Ok(out.text)
}

/// [`take`], once there is a message.
pub fn read(len: usize) -> Result<Vec<u8>> {
    let ready = || match take(len) {
        Ok(taken) if taken.is_empty() => None,
        taken => Some(taken),
    };
    let taken = readers().wait(PollEvents::IN, None, Restart::Sys, ready)?;
    taken.expect("an untimed wait ends with a value")
}

/// How much the one reader has not had.
pub fn unread() -> usize {
    let mut reader = READER.lock();
    reader.settle();
    LOG.lock().lines_len(reader.next) - reader.had
}

/// The last messages that nobody cleared, as many as fit `len` bytes, and
/// where they end.
pub fn last(len: usize) -> Result<(Vec<u8>, Cursor)> {
    let mut next = cleared();
    let total = {
        let log = LOG.lock();
        next = log.last(next, len);
        log.lines_len(next)
    };
    let mut out = Lines::new(total)?;
    let mut text = [0; TEXT_MAX];
    loop {
        let found = LOG.lock().read(next, &mut text);
        let Some((record, after)) = found else {
            break;
        };
        // More may have come.
        if record.lines_len() > out.room {
            break;
        }
        out.add(&record, &text, 0);
        next = after;
    }
    Ok((out.text, next))
}

/// Hides what comes before `end`.
pub fn clear(end: Cursor) {
    *CLEARED.lock() = end;
}

/// Hides what is there.
pub fn clear_all() {
    let end = LOG.lock().end();
    clear(end);
}

/// `/proc/kmsg`, which only who has `CAP_SYSLOG` opens.
pub struct File;

pub fn check_opener() -> Result<()> {
    process::require(Capability::Syslog)
}

/// The place of the reader is not that of an opening.
impl Written for File {
    fn why_not_left(&self) -> Option<&'static str> {
        None
    }

    fn leave(&self) -> Result<Left> {
        Ok(Left::default())
    }
}

impl FileOps for File {
    fn read(&self, file: &OpenFile, buf: &mut [u8]) -> Result<usize> {
        if file.nonblocking() && unread() == 0 {
            return Err(Errno::EAGAIN);
        }
        if buf.is_empty() {
            return Ok(0);
        }
        let taken = read(buf.len())?;
        buf[..taken.len()].copy_from_slice(&taken);
        Ok(taken.len())
    }

    fn write(&self, _file: &OpenFile, _buf: &[u8]) -> Result<usize> {
        Err(Errno::EIO)
    }

    fn seek(&self, _offset: i64, _whence: Whence) -> Result<u64> {
        Ok(0)
    }

    fn poll(&self, _file: &OpenFile) -> PollEvents {
        match unread() {
            0 => PollEvents(0),
            _ => PollEvents::IN | PollEvents::RDNORM,
        }
    }

    fn poll_head(&self) -> Option<Arc<dyn PollHead>> {
        Some(readers())
    }
}
