//! `eventfd`: a 64-bit counter as a file. A write adds to it; a read takes
//! all of it, or one in semaphore mode, and waits while it is zero.

use alloc::{sync::Arc, vec::Vec};
use core::{
    fmt,
    sync::atomic::{AtomicU64, Ordering},
};

use abi::Errno;
use handover::parts;
use vfs::{FileOps, OpenFile, PollEvents, PollHead};

use crate::{poll::Head, process::signal::Restart, sync::IrqSpinLock};

/// The largest value a program may write. Kernel signals can go one higher.
const MAX: u64 = u64::MAX - 1;

static NEXT_ID: AtomicU64 = AtomicU64::new(0);

/// The number that the next one gets.
pub fn next() -> u64 {
    NEXT_ID.load(Ordering::Relaxed)
}

/// Has no number below `next` given out any more.
pub fn go_on_from(next: u64) {
    NEXT_ID.fetch_max(next, Ordering::Relaxed);
}

pub struct EventFd {
    /// Identifies this counter across duplicated descriptors in fdinfo.
    id: u64,
    count: IrqSpinLock<u64>,
    semaphore: bool,
    /// Readers wait for `IN`, writers for `OUT`.
    head: Arc<Head>,
}

impl EventFd {
    pub fn new(initial: u64, semaphore: bool) -> Arc<EventFd> {
        Arc::new(EventFd {
            id: NEXT_ID.fetch_add(1, Ordering::Relaxed),
            count: IrqSpinLock::new(initial),
            semaphore,
            head: Arc::new(Head::new()),
        })
    }

    /// What the next kernel makes the same one of. Those who wait make their
    /// calls again.
    pub fn recorded(&self, number: u32) -> parts::EventFd {
        // Without `..`, as whoever adds a field has to see to it here.
        let Self {
            id,
            count,
            semaphore,
            head: _,
        } = self;
        parts::EventFd {
            number,
            id: *id,
            count: *count.lock(),
            is_semaphore: *semaphore,
        }
    }

    pub fn arrived(left: &parts::EventFd) -> Arc<EventFd> {
        let parts::EventFd {
            number: _,
            id,
            count,
            is_semaphore,
        } = *left;
        Arc::new(EventFd {
            id,
            count: IrqSpinLock::new(count),
            semaphore: is_semaphore,
            head: Arc::new(Head::new()),
        })
    }

    /// What a read gets. Whoever is not a reader leaves those that wait to
    /// write asleep with it, and may call it as the file is announced.
    pub fn take(&self) -> Option<u64> {
        let mut count = self.count.lock();
        let taken = match *count {
            0 => return None,
            _ if self.semaphore => 1,
            all => all,
        };
        *count -= taken;
        Some(taken)
    }

    /// Adds 1 to the count, which stays at its highest once it is there. May
    /// be called from an interrupt handler. `by` is `poll::BY_RING` if a ring
    /// does.
    pub fn signal(&self, by: PollEvents) {
        {
            let mut count = self.count.lock();
            *count = count.saturating_add(1);
        }
        self.head.echo(PollEvents::IN | by);
    }

    fn add(&self, value: u64) -> bool {
        let mut count = self.count.lock();
        if u64::MAX - *count <= value {
            return false;
        }
        *count += value;
        true
    }
}

impl FileOps for EventFd {
    fn copies(&self) -> bool {
        true
    }

    fn read(&self, file: &OpenFile, buf: &mut [u8]) -> vfs::Result<usize> {
        let out = buf.get_mut(..8).ok_or(Errno::EINVAL)?;
        let value = match self.take() {
            Some(value) => value,
            None if file.nonblocking() => return Err(Errno::EAGAIN),
            None => self
                .head
                .wait(PollEvents::IN, None, Restart::Sys, || self.take())?
                .expect("an untimed wait ends with a value"),
        };
        out.copy_from_slice(&value.to_ne_bytes());
        self.head.notify(PollEvents::OUT);
        Ok(8)
    }

    fn write(&self, file: &OpenFile, buf: &[u8]) -> vfs::Result<usize> {
        let value = u64::from_ne_bytes(buf.try_into().map_err(|_| Errno::EINVAL)?);
        if value == u64::MAX {
            return Err(Errno::EINVAL);
        }
        if !self.add(value) {
            if file.nonblocking() {
                return Err(Errno::EAGAIN);
            }
            self.head.wait(PollEvents::OUT, None, Restart::Sys, || {
                self.add(value).then_some(())
            })?;
        }
        self.head.notify(PollEvents::IN);
        Ok(8)
    }

    fn poll(&self, _file: &OpenFile) -> PollEvents {
        let count = *self.count.lock();
        let mut events = PollEvents(0);
        if count > 0 {
            events = events | PollEvents::IN;
        }
        if count == u64::MAX {
            events = events | PollEvents::ERR;
        }
        if count < MAX {
            events = events | PollEvents::OUT;
        }
        events
    }

    fn poll_head(&self) -> Option<Arc<dyn PollHead>> {
        Some(self.head.clone())
    }

    /// The count is hexadecimal even though the identifier is decimal.
    fn fdinfo(&self, out: &mut dyn fmt::Write) -> fmt::Result {
        let count = *self.count.lock();
        write!(
            out,
            "eventfd-count: {count:16x}\neventfd-id: {}\neventfd-semaphore: {}\n",
            self.id,
            u8::from(self.semaphore)
        )
    }

    fn name(&self) -> Vec<u8> {
        b"anon_inode:[eventfd]".to_vec()
    }
}
