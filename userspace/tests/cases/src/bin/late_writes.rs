//! Threads that write to memory without pause while another one takes it from
//! them, by making it read-only, by unmapping it with its page table, or by
//! putting other memory in its place. Once that call has returned, nothing may
//! be written there any more, whatever the TLB of the writer's CPU holds.
//!
//! In a virtual machine this also has to hold for a CPU that the host has off
//! its own just then. A thread that never sleeps and writes nothing for a while
//! is on such a CPU, so the test waits for that half of the time. It comes often
//! on a host with more to run than it has CPUs.
//!
//! The pages belong to a file, which a second mapping shows all the time. Each
//! thread writes one number after the other, so a late write shows as a number
//! that changes.

use std::ffi::{c_int, c_void};
use std::hint::spin_loop;
use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use cases::memory::{
    self, done, Region, MAP_ANONYMOUS, MAP_FIXED, MAP_PRIVATE, MAP_SHARED, PAGE, PROT_NONE,
    PROT_READ, PROT_RW,
};
use cases::sys::{self, SigAction, SA_SIGINFO, SIGSEGV};
use cases::{cpu, fail};

const WRITERS: usize = 3;
/// What one last-level page table maps. Each writer has as much for itself, of
/// which it uses the first page, so its table goes with the mapping.
const PAGES: usize = 512;
const SPAN: usize = PAGES * PAGE;

/// How long the test goes on, and how often it takes memory at least.
const LENGTH: Duration = Duration::from_millis(500);
const LEAST: u64 = 60;
/// A thread that wrote nothing for so long is on a CPU that the host has off
/// its own, or at least not on one of the machine's.
const PAUSE: Duration = Duration::from_micros(20);
/// How long the test waits for that.
const PATIENCE: Duration = Duration::from_millis(4);
/// How long a busy host may keep a CPU waiting.
const LONGEST: Duration = Duration::from_secs(20);

#[derive(Clone, Copy, Debug, PartialEq)]
enum Change {
    Protect,
    Unmap,
    Replace,
}

const CHANGES: [Change; 3] = [Change::Protect, Change::Unmap, Change::Replace];

/// How often each writer found its memory gone, and how often it got it back.
static FAULTS: [AtomicU64; WRITERS] = [const { AtomicU64::new(0) }; WRITERS];
static RETURNS: [AtomicU64; WRITERS] = [const { AtomicU64::new(0) }; WRITERS];
/// Where the memory of the first writer starts.
static START: AtomicUsize = AtomicUsize::new(0);
static IS_OVER: AtomicBool = AtomicBool::new(false);

/// Has the writer wait until it may go on, and try the same write again.
extern "C" fn wait_for_return(_: c_int, info: *const c_void, _: *mut c_void) {
    // SAFETY: the kernel hands a valid siginfo, with the address of a fault
    // after 16 bytes.
    let address = unsafe { info.byte_add(16).cast::<usize>().read() };
    let writer = address.wrapping_sub(START.load(Ordering::SeqCst)) / SPAN;
    let Some(faults) = FAULTS.get(writer) else {
        // SAFETY: `_exit` may be called in a handler.
        unsafe { sys::_exit(3) }
    };
    let faults = faults.fetch_add(1, Ordering::SeqCst) + 1;
    while RETURNS[writer].load(Ordering::SeqCst) < faults {
        spin_loop();
    }
}

fn main() {
    let cpus = cpu::need(2);
    let writers = (cpus.len() - 1).min(WRITERS);
    let action = SigAction {
        handler: wait_for_return as extern "C" fn(_, _, _) as usize,
        mask: [0; 16],
        flags: SA_SIGINFO,
        restorer: 0,
    };
    // SAFETY: the handler only uses atomics.
    let set = done(unsafe { sys::sigaction(SIGSEGV, &action, std::ptr::null_mut()) });
    memory::check("sigaction", set, Ok(()));

    let memory = Memory::new(writers);
    START.store(memory.of(0) as usize, Ordering::SeqCst);
    thread::scope(|scope| {
        for writer in 0..writers {
            let (page, cpu) = (memory.of(writer) as usize, cpus[writer + 1]);
            scope.spawn(move || write(page, cpu));
        }
        cpu::pin(cpus[0]);
        let start = Instant::now();
        let mut turns: Vec<Turn> = (0..writers).map(Turn::new).collect();
        let mut taken = 0;
        while taken < LEAST || start.elapsed() < LENGTH {
            for turn in &mut turns {
                taken += u64::from(turn.go_on(&memory));
            }
        }
        while turns.iter().any(|turn| turn.taken.is_some()) {
            for turn in turns.iter_mut().filter(|turn| turn.taken.is_some()) {
                turn.go_on(&memory);
            }
        }
        IS_OVER.store(true, Ordering::SeqCst);
    });
}

fn write(page: usize, cpu: usize) {
    cpu::pin(cpu);
    let word = page as *mut u64;
    let mut number = 0;
    while !IS_OVER.load(Ordering::Relaxed) {
        number += 1;
        // SAFETY: the memory is the writer's, and the handler waits while it
        // is gone.
        unsafe { word.write_volatile(number) };
    }
}

/// The memory of the writers. Each has two places in the file, of which one is
/// mapped at a time.
struct Memory {
    file: std::fs::File,
    /// The whole file, where the test looks at it.
    shown: Region,
    /// Keeps what the writers do not have free of other mappings.
    room: Region,
}

impl Memory {
    fn new(writers: usize) -> Self {
        let file = memory::file(2 * writers * PAGES);
        let map = |pages, prot, flags, fd| {
            Region::map(pages, prot, flags, fd)
                .unwrap_or_else(|errno| fail(format!("mmap failed with {errno}")))
        };
        let shown = map(2 * writers * PAGES, PROT_READ, MAP_SHARED, file.as_raw_fd());
        let room = map(
            (writers + 1) * PAGES,
            PROT_NONE,
            MAP_PRIVATE | MAP_ANONYMOUS,
            -1,
        );
        let memory = Self { file, shown, room };
        (0..writers).for_each(|writer| memory.map(writer, 0));
        memory
    }

    fn of(&self, writer: usize) -> *mut u8 {
        let start = (self.room.at as usize).next_multiple_of(SPAN);
        self.room.at.with_addr(start + writer * SPAN)
    }

    /// Maps one of the two places of `writer` in the file.
    fn map(&self, writer: usize, place: usize) {
        let offset = (2 * writer + place) * SPAN;
        let flags = MAP_SHARED | MAP_FIXED;
        let at = self.of(writer);
        if let Err(errno) = memory::map_at(at, PAGES, PROT_RW, flags, self.file.as_raw_fd(), offset)
        {
            fail(format!(
                "mmap in the place of a mapping failed with {errno}"
            ));
        }
    }

    /// The pages of `writer`, as part of the region that they lie in.
    fn pages(&self, writer: usize) -> std::ops::Range<usize> {
        let first = (self.of(writer) as usize - self.room.at as usize) / PAGE;
        first..first + PAGES
    }

    /// The number that `writer` wrote last in one of its places.
    fn number(&self, writer: usize, place: usize) -> u64 {
        let page = self.shown.page((2 * writer + place) * PAGES);
        // SAFETY: the file is mapped there, and all accesses are of the word.
        unsafe { page.cast::<u64>().read_volatile() }
    }
}

/// What the test does with one writer. It never waits for one alone, as the
/// host may have the CPU of any of them.
struct Turn {
    writer: usize,
    /// How often its memory was taken, and which of its places it has.
    count: usize,
    place: usize,
    /// What it wrote last, when that was seen first, and when it got its memory
    /// back or had it taken.
    number: u64,
    seen: Instant,
    since: Instant,
    /// Whether it has written since it got its memory back, so that its CPU has
    /// the translation.
    has_written: bool,
    taken: Option<Taken>,
}

/// Memory that a writer may no longer write to.
struct Taken {
    change: Change,
    /// The number that was there when the call returned.
    last: u64,
    /// The faults of the writer until then, and what it had written elsewhere.
    faults: u64,
    elsewhere: u64,
}

impl Turn {
    fn new(writer: usize) -> Self {
        let now = Instant::now();
        Self {
            writer,
            count: 0,
            place: 0,
            number: 0,
            seen: now,
            since: now,
            has_written: false,
            taken: None,
        }
    }

    /// Takes the memory of the writer, or gives it back once the writer has
    /// noticed, if it is time for that. Returns whether it took it.
    fn go_on(&mut self, memory: &Memory) -> bool {
        if self.since.elapsed() > LONGEST {
            fail(format!(
                "writer {} does not go on after {} turns",
                self.writer, self.count
            ));
        }
        if let Some(taken) = &self.taken {
            if self.has_noticed(memory, taken) {
                self.give_back(memory);
            }
            return false;
        }
        let number = memory.number(self.writer, self.place);
        if number != self.number {
            self.has_written = true;
            (self.number, self.seen) = (number, Instant::now());
        }
        let is_time = self.count.is_multiple_of(2)
            || self.seen.elapsed() > PAUSE
            || self.since.elapsed() > PATIENCE;
        let takes = self.has_written && is_time;
        if takes {
            self.take(memory);
        }
        takes
    }

    fn take(&mut self, memory: &Memory) {
        let change = CHANGES[self.count % CHANGES.len()];
        let faults = FAULTS[self.writer].load(Ordering::SeqCst);
        let pages = memory.pages(self.writer);
        match change {
            Change::Protect => memory.room.protect(pages, PROT_READ),
            Change::Unmap => memory.room.unmap(pages),
            Change::Replace => memory.map(self.writer, 1 - self.place),
        }
        self.taken = Some(Taken {
            change,
            last: memory.number(self.writer, self.place),
            faults,
            elsewhere: memory.number(self.writer, 1 - self.place),
        });
        self.count += 1;
        self.since = Instant::now();
    }

    /// Whether the writer waits in the handler, or writes elsewhere. Fails if
    /// it wrote where it may not.
    fn has_noticed(&self, memory: &Memory, taken: &Taken) -> bool {
        let has_noticed = match taken.change {
            Change::Replace => memory.number(self.writer, 1 - self.place) != taken.elsewhere,
            _ => FAULTS[self.writer].load(Ordering::SeqCst) > taken.faults,
        };
        let number = memory.number(self.writer, self.place);
        if number != taken.last {
            fail(format!(
                "turn {} of writer {}: {number} was written after {:?}, and {} before",
                self.count, self.writer, taken.change, taken.last
            ));
        }
        has_noticed
    }

    fn give_back(&mut self, memory: &Memory) {
        let Some(taken) = self.taken.take() else {
            return;
        };
        match taken.change {
            Change::Protect => memory.room.protect(memory.pages(self.writer), PROT_RW),
            Change::Unmap => memory.map(self.writer, self.place),
            Change::Replace => self.place = 1 - self.place,
        }
        if taken.change != Change::Replace {
            RETURNS[self.writer].store(taken.faults + 1, Ordering::SeqCst);
        }
        self.number = memory.number(self.writer, self.place);
        self.has_written = false;
        (self.seen, self.since) = (Instant::now(), Instant::now());
    }
}
