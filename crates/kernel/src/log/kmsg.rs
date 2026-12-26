//! `/dev/kmsg`: a read gives one message, and a write adds one. Each opening
//! reads every message once.

use core::sync::atomic::{AtomicBool, AtomicU8, Ordering};

use alloc::{string::String, sync::Arc, vec::Vec};
use klog::{Cursor, RateLimit, Record, TEXT_MAX};
use vfs::{AccessMode, Errno, FileOps, OpenFile, PollEvents, PollHead, Result, Whence};

use super::{readers, say_for_program, syslog, BURST, LOG, PERIOD};
use crate::{log, process::signal::Restart, sched, sync::SpinLock, time};

/// The longest message as a read gives it: each byte as `\xff`, behind the
/// numbers.
const MESSAGE_MAX: usize = 4 * TEXT_MAX + 64;

/// What programs may write.
#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
enum Writers {
    /// [`BURST`] in each [`PERIOD`] for an opening.
    Few,
    All,
    None,
}

const NAMES: [(Writers, &str); 3] = [
    (Writers::Few, "ratelimit"),
    (Writers::All, "on"),
    (Writers::None, "off"),
];

static WRITERS: AtomicU8 = AtomicU8::new(Writers::Few as u8);
/// The command line said which, and nobody changes it.
static FIXED: AtomicBool = AtomicBool::new(false);

fn writers() -> (Writers, &'static str) {
    NAMES[usize::from(WRITERS.load(Ordering::Relaxed))]
}

/// `/proc/sys/kernel/printk_devkmsg`.
pub fn shown_writers() -> String {
    alloc::format!("{}\n", writers().1)
}

pub fn set_writers(text: &[u8]) -> Result<()> {
    let given = text.trim_ascii();
    let found = NAMES.iter().find(|(_, name)| name.as_bytes() == given);
    match found {
        Some(&(writers, _)) if !FIXED.load(Ordering::Relaxed) => {
            WRITERS.store(writers as u8, Ordering::Relaxed);
            Ok(())
        }
        _ => Err(Errno::EINVAL),
    }
}

/// Keeps to what the command line says of them.
pub(super) fn fix_writers(name: &str) {
    if set_writers(name.as_bytes()).is_ok() {
        FIXED.store(true, Ordering::Relaxed);
    }
}

pub struct Kmsg {
    pub(super) next: SpinLock<Cursor>,
    pub(super) limit: SpinLock<RateLimit>,
}

impl Kmsg {
    pub fn open(access: AccessMode) -> Result<Kmsg> {
        if writers().0 == Writers::None {
            return Err(Errno::EPERM);
        }
        if access.readable() {
            syslog::check_reader()?;
        }
        Ok(Kmsg::opened())
    }

    /// One that somebody opened already, before the oldest message.
    pub fn opened() -> Kmsg {
        Kmsg {
            next: SpinLock::new(LOG.lock().first()),
            limit: SpinLock::new(RateLimit::default()),
        }
    }

    /// The next message, with its text in `text`. `EPIPE` if there were
    /// others before it that are gone.
    fn take(&self, text: &mut [u8]) -> Option<Result<Record>> {
        let mut next = self.next.lock();
        let log = LOG.lock();
        let valid = log.valid(*next);
        if valid != *next {
            *next = valid;
            return Some(Err(Errno::EPIPE));
        }
        let (record, after) = log.read(*next, text)?;
        *next = after;
        Some(Ok(record))
    }
}

impl FileOps for Kmsg {
    fn read(&self, file: &OpenFile, buf: &mut [u8]) -> Result<usize> {
        let mut text = [0; TEXT_MAX];
        let record = match self.take(&mut text) {
            Some(taken) => taken?,
            None if file.nonblocking() => return Err(Errno::EAGAIN),
            None => readers()
                .wait(PollEvents::IN, None, Restart::Sys, || self.take(&mut text))?
                .expect("an untimed wait ends with a value")?,
        };
        let mut message = Vec::with_capacity(MESSAGE_MAX);
        record.write_message(&text[..record.len], &mut |bytes| {
            message.extend_from_slice(bytes);
        });
        let room = buf.get_mut(..message.len()).ok_or(Errno::EINVAL)?;
        room.copy_from_slice(&message);
        Ok(message.len())
    }

    fn write(&self, _file: &OpenFile, buf: &[u8]) -> Result<usize> {
        if buf.len() > TEXT_MAX {
            return Err(Errno::EINVAL);
        }
        let now = time::now().as_nanos();
        let admitted = match writers().0 {
            Writers::All => true,
            Writers::None => false,
            Writers::Few => self.limit.lock().admits(now, PERIOD, BURST),
        };
        if admitted {
            say_for_program(buf);
        }
        Ok(buf.len())
    }

    /// To the oldest message, the first since the log was cleared, or past
    /// the last.
    fn seek(&self, offset: i64, whence: Whence) -> Result<u64> {
        if offset != 0 {
            return Err(Errno::ESPIPE);
        }
        let to = match whence {
            Whence::Set => LOG.lock().first(),
            Whence::Data => syslog::cleared(),
            Whence::End => LOG.lock().end(),
            Whence::Cur | Whence::Hole => return Err(Errno::EINVAL),
        };
        *self.next.lock() = to;
        Ok(0)
    }

    fn poll(&self, _file: &OpenFile) -> PollEvents {
        let next = *self.next.lock();
        let log = LOG.lock();
        match next {
            _ if next == log.end() => PollEvents(0),
            _ if next == log.valid(next) => PollEvents::IN | PollEvents::RDNORM,
            _ => PollEvents::IN | PollEvents::RDNORM | PollEvents::ERR | PollEvents::PRI,
        }
    }

    fn poll_head(&self) -> Option<Arc<dyn PollHead>> {
        Some(readers())
    }

    fn release(&self, _file: &OpenFile) {
        let missed = self.limit.lock().missed;
        if missed > 0 {
            // A kernel thread may be the last to have the file, which a message
            // of a socket brought there.
            let name = sched::current().comm();
            let name = String::from_utf8_lossy(&name);
            let name = name.trim_end_matches('\0');
            log!(Warning, "Epitaph log: dropped {missed} messages of {name}");
        }
    }
}
