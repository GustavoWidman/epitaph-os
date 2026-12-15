//! Linux AIO as a program without `libaio` uses it.

use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use super::identity::must;
use super::raw::{call, Sys, EINTR};

pub const PREAD: u16 = 0;
pub const PWRITE: u16 = 1;
pub const FSYNC: u16 = 2;
pub const FDSYNC: u16 = 3;
pub const POLL: u16 = 5;
pub const PREADV: u16 = 7;
pub const PWRITEV: u16 = 8;

pub const RESFD: u32 = 1;

/// `struct iocb`
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct Iocb {
    pub data: u64,
    pub key: u32,
    pub rw_flags: u32,
    pub opcode: u16,
    pub reqprio: i16,
    pub fd: u32,
    pub buf: u64,
    pub nbytes: u64,
    pub offset: i64,
    pub reserved: u64,
    pub flags: u32,
    pub resfd: u32,
}

impl Iocb {
    pub fn new(opcode: u16, fd: i32, data: u64) -> Iocb {
        Iocb {
            data,
            opcode,
            fd: fd as u32,
            ..Iocb::default()
        }
    }

    /// With the buffer `buf` of `len` bytes, at `offset` of the file.
    pub fn with(self, buf: *const u8, len: usize, offset: i64) -> Iocb {
        Iocb {
            buf: buf as u64,
            nbytes: len as u64,
            offset,
            ..self
        }
    }

    /// Adds one to the `eventfd` `fd` once it is over.
    pub fn signals(self, fd: i32) -> Iocb {
        Iocb {
            flags: self.flags | RESFD,
            resfd: fd as u32,
            ..self
        }
    }
}

/// `struct io_event`
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Event {
    pub data: u64,
    pub obj: u64,
    pub res: i64,
    pub res2: i64,
}

/// What a ring starts with.
#[repr(C)]
pub struct Ring {
    pub id: u32,
    pub nr: u32,
    pub head: AtomicU32,
    pub tail: AtomicU32,
    pub magic: u32,
    pub compat_features: u32,
    pub incompat_features: u32,
    pub header_length: u32,
}

pub struct Context(pub u64);

impl Context {
    pub fn create(requests: u32) -> Result<Context, i32> {
        let mut id = 0u64;
        call(Sys::io_setup, [requests.into(), &raw mut id as u64])?;
        Ok(Context(id))
    }

    pub fn new(requests: u32) -> Context {
        must(Context::create(requests), "io_setup")
    }

    pub fn submit(&self, iocbs: &mut [Iocb]) -> Result<u64, i32> {
        let iocbs: Vec<u64> = iocbs.iter_mut().map(|iocb| &raw mut *iocb as u64).collect();
        self.submit_at(&iocbs)
    }

    /// Submits the `iocb`s at these addresses.
    pub fn submit_at(&self, iocbs: &[u64]) -> Result<u64, i32> {
        let args = [self.0, iocbs.len() as u64, iocbs.as_ptr() as u64];
        call(Sys::io_submit, args)
    }

    pub fn events(
        &self,
        least: i64,
        most: usize,
        timeout: Option<Duration>,
    ) -> Result<Vec<Event>, i32> {
        let mut events = vec![Event::default(); most];
        let time = timeout.map(|timeout| [timeout.as_secs(), timeout.subsec_nanos().into()]);
        let time = time.as_ref().map_or(0, |time| time.as_ptr() as u64);
        let room = events.as_mut_ptr() as u64;
        let args = [self.0, least as u64, most as u64, room, time];
        let count = call(Sys::io_getevents, args)?;
        events.truncate(count as usize);
        Ok(events)
    }

    /// The results of exactly `count` events, by what their requests carry.
    pub fn results(&self, count: usize) -> Vec<(u64, i64)> {
        let mut events = Vec::new();
        // What an earlier ring left the thread to do may interrupt the call,
        // which returns the events there are, and fails if there is none.
        while events.len() < count {
            let left = count - events.len();
            match self.events(left as i64, left, None) {
                Err(EINTR) => {}
                found => events.extend(must(found, "io_getevents")),
            }
        }
        let mut results: Vec<_> = events.iter().map(|event| (event.data, event.res)).collect();
        results.sort();
        results
    }

    /// Calls off the request of the `iocb` at `address`.
    pub fn cancel(&self, address: u64) -> Result<u64, i32> {
        let mut unused = Event::default();
        call(Sys::io_cancel, [self.0, address, &raw mut unused as u64])
    }

    pub fn destroy(&self) -> Result<u64, i32> {
        call(Sys::io_destroy, [self.0])
    }

    /// The ring that the context's address is.
    pub fn ring(&self) -> &Ring {
        // SAFETY: the kernel mapped it there, and only its indexes change.
        unsafe { &*(self.0 as *const Ring) }
    }

    /// Takes the next event out of the ring with no call, as `libaio` does.
    pub fn take(&self) -> Option<Event> {
        let ring = self.ring();
        let head = ring.head.load(Ordering::Relaxed);
        if head == ring.tail.load(Ordering::Acquire) {
            return None;
        }
        let events = self.0 as usize + size_of::<Ring>();
        // SAFETY: the event is in the ring, and the kernel is done with it.
        let event = unsafe { *(events as *const Event).add(head as usize) };
        ring.head.store((head + 1) % ring.nr, Ordering::Release);
        Some(event)
    }
}
