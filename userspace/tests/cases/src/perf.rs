//! `perf_event_open` and what is done with an event.

use super::identity::must;
use super::raw::{call, Sys, KEEP};

pub const CPU_CLOCK: u64 = 0;
pub const TASK_CLOCK: u64 = 1;
pub const PAGE_FAULTS: u64 = 2;
pub const SWITCHES: u64 = 3;
pub const MIGRATIONS: u64 = 4;
pub const MINOR_FAULTS: u64 = 5;
pub const MAJOR_FAULTS: u64 = 6;
pub const DUMMY: u64 = 9;

pub const DISABLED: u64 = 1 << 0;
pub const INHERIT: u64 = 1 << 1;
pub const PINNED: u64 = 1 << 2;
pub const EXCLUDE_USER: u64 = 1 << 4;
pub const EXCLUDE_KERNEL: u64 = 1 << 5;
pub const COMM: u64 = 1 << 9;
pub const FREQ: u64 = 1 << 10;
pub const ENABLE_ON_EXEC: u64 = 1 << 12;
pub const TASK: u64 = 1 << 13;
pub const SAMPLE_ID_ALL: u64 = 1 << 18;
pub const MMAP: u64 = 1 << 8;
pub const MMAP2: u64 = 1 << 23;
pub const CONTEXT_SWITCH: u64 = 1 << 26;
pub const INHERIT_THREAD: u64 = 1 << 35;
pub const REMOVE_ON_EXEC: u64 = 1 << 36;

/// The bits of `sample_type`.
pub const IP: u64 = 1 << 0;
pub const TID: u64 = 1 << 1;
pub const TIME: u64 = 1 << 2;
pub const ADDR: u64 = 1 << 3;
pub const CALLCHAIN: u64 = 1 << 5;
pub const OWN_ID: u64 = 1 << 6;
pub const CPU: u64 = 1 << 7;
pub const PERIOD: u64 = 1 << 8;
pub const REGS_USER: u64 = 1 << 12;
pub const STACK_USER: u64 = 1 << 13;

/// The bits of `read_format`.
pub const TIMES: u64 = 0b11;
pub const WITH_ID: u64 = 1 << 2;
pub const OF_GROUP: u64 = 1 << 3;

pub const ENABLE: u64 = 0x2400;
pub const DISABLE: u64 = 0x2401;
pub const REFRESH: u64 = 0x2402;
pub const RESET: u64 = 0x2403;
pub const SET_PERIOD: u64 = 0x4008_2404;
pub const SET_OUTPUT: u64 = 0x2405;
pub const ID: u64 = 0x8008_2407;
/// The argument of the first three for a whole group.
pub const WHOLE_GROUP: u64 = 1;

/// No other event, no thread, no CPU.
pub const NONE: i32 = -1;

/// `struct perf_event_attr` in its longest version here, 136 bytes.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Attr {
    pub kind: u32,
    pub size: u32,
    pub config: u64,
    pub period: u64,
    pub sample_type: u64,
    pub read_format: u64,
    pub flags: u64,
    pub rest: [u64; 11],
}

impl Attr {
    /// For the kernel's own counter `config`.
    pub fn software(config: u64, flags: u64) -> Attr {
        Attr {
            kind: 1,
            size: size_of::<Attr>() as u32,
            config,
            period: 0,
            sample_type: 0,
            read_format: TIMES,
            flags,
            rest: [0; 11],
        }
    }

    pub fn reads(self, read_format: u64) -> Attr {
        Attr {
            read_format,
            ..self
        }
    }

    /// With a sample of these fields after each `period`.
    pub fn samples(self, period: u64, sample_type: u64) -> Attr {
        Attr {
            period,
            sample_type,
            ..self
        }
    }

    /// Whoever waits is told of every `samples` samples.
    pub fn wakes_after(mut self, samples: u32) -> Attr {
        self.rest[0] = samples.into();
        self
    }

    /// Samples have these registers, a bit for each, and as many bytes of the
    /// stack.
    pub fn of_program(mut self, registers: u64, stack: u32) -> Attr {
        (self.rest[4], self.rest[5]) = (registers, stack.into());
        self
    }

    /// `perf_event_open`, which returns a descriptor.
    pub fn open(&self, pid: i32, cpu: i32, group: i32, flags: u64) -> Result<Event, i32> {
        let args = [
            std::ptr::from_ref(self) as u64,
            pid as u64,
            cpu as u64,
            group as u64,
            flags,
        ];
        call(Sys::perf_event_open, args).map(|fd| Event(fd as i32))
    }

    /// Opens it for the calling thread, in no group.
    pub fn open_own(&self) -> Event {
        must(self.open(0, NONE, NONE, 0), "an event of the caller")
    }
}

/// An open event.
pub struct Event(pub i32);

/// What an event with [`TIMES`] says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Count {
    pub value: u64,
    pub enabled: u64,
    pub running: u64,
}

impl Event {
    /// Up to 16 words.
    pub fn words(&self) -> Vec<u64> {
        let mut words = [0u64; 16];
        let args = [self.0 as u64, words.as_mut_ptr() as u64, 128];
        let len = must(call(Sys::read, args), "reading an event");
        words[..len as usize / 8].to_vec()
    }

    pub fn count(&self) -> Count {
        let words = self.words();
        let [value, enabled, running] = words[..] else {
            super::fail(format!("an event gave {words:?}"))
        };
        Count {
            value,
            enabled,
            running,
        }
    }

    pub fn value(&self) -> u64 {
        self.count().value
    }

    pub fn control(&self, what: u64, argument: u64) {
        must(self.try_control(what, argument), "an ioctl of an event");
    }

    pub fn try_control(&self, what: u64, argument: u64) -> Result<u64, i32> {
        call(Sys::ioctl, [self.0 as u64, what, argument])
    }

    pub fn id(&self) -> u64 {
        let mut id = 0u64;
        self.control(ID, &raw mut id as u64);
        id
    }
}

impl Drop for Event {
    fn drop(&mut self) {
        let _ = call(Sys::close, [self.0 as u64]);
    }
}

/// Memory of programs that nothing is in yet, in pages of 4 KiB.
pub struct Fresh(u64, usize);

impl Fresh {
    pub fn new(pages: usize) -> Fresh {
        const READ_WRITE: u64 = 3;
        const PRIVATE_ANONYMOUS: u64 = 0x22;
        const MADV_NOHUGEPAGE: u64 = 15;
        let len = pages as u64 * 4096;
        let args = [0, len, READ_WRITE, PRIVATE_ANONYMOUS, KEEP as u64, 0];
        let at = must(call(Sys::mmap, args), "mmap");
        let _ = call(Sys::madvise, [at, len, MADV_NOHUGEPAGE]);
        Fresh(at, pages)
    }

    /// Writes to each page.
    pub fn touch(&self) {
        self.pages().for_each(|page| {
            // SAFETY: the page is mapped, and nobody else has it.
            unsafe { (page as *mut u8).write_volatile(1) };
        });
    }

    /// The addresses of the pages.
    pub fn pages(&self) -> impl Iterator<Item = u64> {
        let first = self.0;
        (0..self.1 as u64).map(move |page| first + page * 4096)
    }
}

impl Drop for Fresh {
    fn drop(&mut self) {
        let _ = call(Sys::munmap, [self.0, self.1 as u64 * 4096]);
    }
}
