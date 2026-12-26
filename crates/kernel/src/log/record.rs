//! The log on its way to the next kernel, with the places of those that read
//! it. That one has said something by the time it knows of this log, which it
//! then puts before that.

use alloc::vec::Vec;

use abi::Errno;
use handover::{
    parts::{Log, LogMessage, LogReader},
    section::MOST_BYTES,
    Why,
};
use klog::{Priority, RateLimit, TEXT_MAX};

use super::{kmsg::Kmsg, syslog, LOG, SIZE};
use crate::kexec::memory::{bytes_of, push};

const _: () = assert!(TEXT_MAX == LogMessage::TEXT);
// No message takes more there than in the ring.
const _: () = assert!(SIZE <= MOST_BYTES / 2);

/// All that the log has.
pub fn recorded() -> Result<Log, Errno> {
    let mut messages = Vec::new();
    let mut text = [0; TEXT_MAX];
    let (mut place, mut next) = {
        let log = LOG.lock();
        (log.first(), log.number(log.first()))
    };
    loop {
        // Whoever is out of memory says so, so no lock is held for the rest.
        let found = LOG.lock().read(place, &mut text);
        let Some((record, after)) = found else {
            break;
        };
        // What came meanwhile took the place of some.
        if record.number != next {
            messages.clear();
        }
        let message = LogMessage {
            nanos: record.nanos,
            priority: record.priority.number(),
            text: bytes_of(&text[..record.len])?,
        };
        push(&mut messages, message)?;
        (place, next) = (after, record.number + 1);
    }
    let (shown_from, read_from, had) = syslog::places();
    Ok(Log {
        next,
        messages,
        shown_from,
        read_from,
        had: had as u32,
    })
}

/// Goes on with the log of the last kernel, as far as there is room for it.
pub fn go_on_from(left: &Log) {
    // Without `..`, as whoever adds a field has to see to it here.
    let Log {
        next,
        messages,
        shown_from,
        read_from,
        had,
    } = left;
    {
        let mut log = LOG.lock();
        log.go_on_from(*next);
        for message in messages.iter().rev() {
            let LogMessage {
                nanos,
                priority,
                text,
            } = message;
            if !log.put_before(Priority::from_number(*priority), *nanos, &text.0) {
                break;
            }
        }
    }
    syslog::go_on_at(*shown_from, *read_from, *had as usize);
}

impl Kmsg {
    /// Where the reader is whose opening is `file`.
    pub fn recorded(&self, file: u32) -> LogReader {
        let next = *self.next.lock();
        let RateLimit {
            since,
            spoke,
            missed,
        } = *self.limit.lock();
        LogReader {
            file,
            next: LOG.lock().number(next),
            since,
            spoke,
            missed,
        }
    }

    pub fn go_on_at(&self, left: &LogReader) -> Result<(), Why> {
        let LogReader {
            file: _,
            next,
            since,
            spoke,
            missed,
        } = *left;
        let next = LOG.lock().before(next);
        *self.next.lock() = next.ok_or(Why::Value("a message that nobody said yet"))?;
        *self.limit.lock() = RateLimit {
            since,
            spoke,
            missed,
        };
        Ok(())
    }
}
