//! Where the CPUs spend their time, for `cargo xtask test --profile`, in
//! kernels built with the `profile` feature, whose functions all keep frame
//! pointers.
//!
//! While a profile runs, a CPU that runs a task takes a sample every
//! [`PERIOD`], from whichever interrupt comes first once it is due: whether
//! the task was in user mode, or the calls on its kernel stack. Interrupts
//! are masked while one is served, and no sample falls in there, so the time
//! they take is measured instead, as are system calls and page faults from
//! their start to their end, waiting included. An idle CPU takes no samples.
//!
//! A sample that comes due while a task has interrupts masked is taken where
//! it lets them in again.

use alloc::{vec, vec::Vec};
use core::{
    ptr,
    sync::atomic::{AtomicBool, AtomicU16, AtomicU64, Ordering},
};

use abi::{Errno, Sysno};

use crate::{
    calls, kprintln,
    mm::{stack::TASK_STACK_PAGES, PAGE_SIZE},
    percpu::{self, PerCpu},
    sched, smp,
    sync::IrqSpinLock,
    time::{self, Instant},
};

/// Whether this kernel can profile itself.
pub(crate) const ON: bool = cfg!(feature = "profile");

/// Nanoseconds between two samples of a CPU: a prime, so that samples do not
/// keep step with work that comes at round intervals.
const PERIOD: u64 = 97_007;
/// How many different samples a CPU holds.
const SAMPLES: usize = 4096;
/// The most calls a sample holds, from the innermost.
const DEPTH: usize = 56;
/// What starts each line of a profile on the console.
const LINE: &str = "\x1eEPP";

static RUNNING: AtomicBool = AtomicBool::new(false);
static STARTED: AtomicU64 = AtomicU64::new(0);

/// What a task entered the kernel for.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Work(u16);

impl Work {
    pub(crate) const PAGE_FAULT: Self = Self(Sysno::COUNT as u16);
    /// Reading a page in for a fault, part of what the fault takes.
    pub(crate) const PAGE_READ: Self = Self(Self::PAGE_FAULT.0 + 1);
    /// None of these.
    const OTHER: Self = Self(Self::PAGE_READ.0 + 1);
    const KINDS: usize = Self::OTHER.0 as usize + 1;

    pub(crate) fn call(sysno: Sysno) -> Self {
        Self(sysno as u16)
    }
}

impl core::fmt::Display for Work {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match Sysno::ALL.get(usize::from(self.0)) {
            Some(sysno) => write!(f, "{sysno:?}"),
            None => f.write_str(match *self {
                Self::PAGE_FAULT => "page-fault",
                Self::PAGE_READ => "page-read",
                _ => "other",
            }),
        }
    }
}

/// What a task is in the kernel for, part of the task.
pub(crate) struct TaskWork(AtomicU16);

impl TaskWork {
    pub(crate) const fn new() -> Self {
        Self(AtomicU16::new(Work::OTHER.0))
    }
}

/// How often something happened and how long that took.
#[derive(Clone, Copy, Default)]
struct Spent {
    count: u64,
    nanos: u64,
}

impl Spent {
    fn add(&mut self, nanos: u64) {
        self.count += 1;
        self.nanos += nanos;
    }
}

/// One place a CPU was sampled at, and how often. Code addresses are offsets
/// in the kernel's code.
#[derive(Clone, Copy)]
struct Sample {
    /// 0 in an entry that is free.
    ticks: u32,
    place: Place,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Place {
    work: Work,
    user: bool,
    /// The task's name, padded with zeros.
    name: [u8; 16],
    /// The link register, on a machine with one.
    link: u32,
    /// The instruction, then the return addresses on the stack; zeros after
    /// the last.
    calls: [u32; DEPTH],
}

impl Place {
    const NOWHERE: Self = Self {
        work: Work::OTHER,
        user: false,
        name: [0; 16],
        link: 0,
        calls: [0; DEPTH],
    };

    fn hash(&self) -> usize {
        let name = self.name.as_chunks::<4>().0;
        let words = name.iter().map(|&word| u32::from_ne_bytes(word));
        let calls = self.calls.iter().copied().take_while(|&call| call != 0);
        let seed = u64::from(self.work.0) << 1 | u64::from(self.user);
        let hash = words.chain(calls).fold(seed, |hash, word| {
            (hash ^ u64::from(word))
                .wrapping_mul(0x9e37_79b9_7f4a_7c15)
                .rotate_left(29)
        });
        hash as usize
    }
}

/// What one CPU has seen since the profile started.
struct Seen {
    samples: Vec<Sample>,
    /// Samples there was no room for.
    lost: u64,
    /// Indexed by [`Work`].
    work: Vec<Spent>,
    interrupts: Spent,
}

impl Seen {
    const EMPTY: Self = Self {
        samples: Vec::new(),
        lost: 0,
        work: Vec::new(),
        interrupts: Spent { count: 0, nanos: 0 },
    };

    fn new() -> Self {
        let free = Sample {
            ticks: 0,
            place: Place::NOWHERE,
        };
        Self {
            samples: vec![free; SAMPLES],
            work: vec![Spent::default(); Work::KINDS],
            ..Self::EMPTY
        }
    }

    fn add(&mut self, place: &Place, ticks: u32) {
        let first = place.hash();
        for probe in 0..self.samples.len() {
            let at = (first + probe) % SAMPLES;
            let sample = &mut self.samples[at];
            if sample.ticks == 0 {
                sample.place = *place;
            }
            if sample.place == *place {
                sample.ticks += ticks;
                return;
            }
        }
        self.lost += u64::from(ticks);
    }
}

/// One CPU's part of the profile.
pub(crate) struct CpuProfile {
    /// When the next sample is due, in nanoseconds; 0 for a CPU that takes
    /// none. Only the CPU itself writes it, with interrupts masked.
    next: AtomicU64,
    seen: IrqSpinLock<Seen>,
}

impl CpuProfile {
    pub(crate) const fn new() -> Self {
        Self {
            next: AtomicU64::new(0),
            seen: IrqSpinLock::new(Seen::EMPTY),
        }
    }

    /// How many samples came due, the next being after `now`.
    fn take_due(&self, now: u64) -> u32 {
        let next = self.next.load(Ordering::Relaxed);
        if next == 0 || now < next {
            return 0;
        }
        let due = (now - next) / PERIOD + 1;
        self.next.store(next + due * PERIOD, Ordering::Relaxed);
        due as u32
    }
}

/// Where an interrupt found the CPU.
pub(crate) enum Interrupted {
    User,
    Kernel {
        pc: u64,
        /// The link register, on a machine with one.
        link: Option<u64>,
        /// The frame pointer.
        frame: u64,
    },
}

/// An interrupt being served.
pub(crate) struct Interrupt {
    start: u64,
    sampled: bool,
}

impl Interrupt {
    /// Takes the sample that is due, if one is. Runs on the interrupted
    /// task's stack or the interrupt stack, with interrupts masked.
    pub(crate) fn enter(from: &Interrupted) -> Self {
        let start = time::now().as_nanos();
        let cpu = percpu::this();
        let due = cpu.profile.take_due(start);
        let sampled = due != 0 && RUNNING.load(Ordering::Relaxed);
        if sampled {
            let place = place(cpu, from);
            cpu.profile.seen.lock().add(&place, due);
        }
        Self { start, sampled }
    }

    /// Counts the interrupt, unless most of it went into the sample.
    pub(crate) fn leave(self) {
        let cpu = percpu::this();
        let now = time::now().as_nanos();
        cpu.profile.take_due(now);
        if !self.sampled && RUNNING.load(Ordering::Relaxed) {
            cpu.profile.seen.lock().interrupts.add(now - self.start);
        }
    }
}

/// Runs `body`, which does `work` for the calling task, perhaps as part of
/// other work, and measures it.
pub(crate) fn measure<R>(work: Work, body: impl FnOnce() -> R) -> R {
    if !ON {
        return body();
    }
    // Not held over `body`, which may never return.
    let set = |work: u16| sched::current().work.0.swap(work, Ordering::Relaxed);
    let outer = set(work.0);
    let start = time::now().as_nanos();
    let result = body();
    let spent = time::now().as_nanos() - start;
    set(outer);
    if RUNNING.load(Ordering::Relaxed) {
        let mut seen = percpu::this().profile.seen.lock();
        seen.work[usize::from(work.0)].add(spent);
    }
    result
}

/// When the calling CPU is to take its next sample.
pub(crate) fn next_sample() -> Option<Instant> {
    if !ON {
        return None;
    }
    let next = percpu::this().profile.next.load(Ordering::Relaxed);
    (next != 0).then(|| Instant::from_nanos(next))
}

/// Has the calling CPU, which is about to run its idle task or another, take
/// samples or not. Interrupts are masked.
pub(crate) fn follow(idle: bool) {
    if !ON {
        return;
    }
    let next = &percpu::this().profile.next;
    if idle || !RUNNING.load(Ordering::Relaxed) {
        next.store(0, Ordering::Relaxed);
    } else if next.load(Ordering::Relaxed) == 0 {
        let now = time::now().as_nanos();
        next.store((now / PERIOD + 1) * PERIOD, Ordering::Relaxed);
    }
}

/// Starts a profile, which forgets the last one.
pub(crate) fn start() {
    if !ON {
        return;
    }
    RUNNING.store(false, Ordering::Relaxed);
    for cpu in percpu::all() {
        let seen = Seen::new();
        *cpu.profile.seen.lock() = seen;
    }
    STARTED.store(time::now().as_nanos(), Ordering::Relaxed);
    RUNNING.store(true, Ordering::SeqCst);
    percpu::all().for_each(smp::kick);
    sched::rearm();
}

/// Ends the profile and prints it on the console, one line for each thing
/// seen, as `docs/testing.md` describes them.
pub(crate) fn stop() {
    if !ON || !RUNNING.swap(false, Ordering::SeqCst) {
        return;
    }
    let nanos = time::now().as_nanos() - STARTED.load(Ordering::Relaxed);
    let base = calls::text().base;
    kprintln!(
        "{LINE} start cpus={} ns={nanos} period={PERIOD}",
        percpu::all().count()
    );
    for cpu in percpu::all() {
        // The profile is over: nothing but this reads or writes it.
        let seen = core::mem::replace(&mut *cpu.profile.seen.lock(), Seen::EMPTY);
        print(&seen, base);
    }
    kprintln!("{LINE} end");
}

fn print(seen: &Seen, base: u64) {
    let Spent { count, nanos } = seen.interrupts;
    kprintln!("{LINE} interrupts {count} {nanos}");
    if seen.lost != 0 {
        kprintln!("{LINE} lost {}", seen.lost);
    }
    for (kind, Spent { count, nanos }) in seen.work.iter().enumerate() {
        if *count != 0 {
            kprintln!("{LINE} work {} {count} {nanos}", Work(kind as u16));
        }
    }
    for Sample { ticks, place } in seen.samples.iter().filter(|sample| sample.ticks != 0) {
        kprintln!("{LINE} sample {ticks} {}", Shown { place, base });
    }
}

/// `<task> <work> user`, or `<task> <work> <link> <pc> <return address>...`
/// with a link of 0 for none.
struct Shown<'a> {
    place: &'a Place,
    base: u64,
}

impl core::fmt::Display for Shown<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let Place {
            work, user, name, ..
        } = self.place;
        for &byte in name.iter().take_while(|&&byte| byte != 0) {
            let shown = if byte.is_ascii_graphic() { byte } else { b'_' };
            write!(f, "{}", char::from(shown))?;
        }
        write!(f, " {work}")?;
        if *user {
            return f.write_str(" user");
        }
        let address = |offset: u32| match offset {
            0 => 0,
            offset => self.base + u64::from(offset),
        };
        write!(f, " {:x}", address(self.place.link))?;
        let calls = self.place.calls.iter().take_while(|&&call| call != 0);
        calls
            .copied()
            .try_for_each(|call| write!(f, " {:x}", address(call)))
    }
}

/// Where the CPU was: its task, and in the kernel the calls on its stack.
fn place(cpu: &PerCpu, from: &Interrupted) -> Place {
    // SAFETY: the CPU's reference keeps its current task.
    let task = unsafe { &*cpu.current.load(Ordering::Relaxed) };
    let mut place = Place {
        work: Work(task.work.0.load(Ordering::Relaxed)),
        name: task.comm(),
        ..Place::NOWHERE
    };
    let Interrupted::Kernel { pc, link, frame } = *from else {
        place.work = Work::OTHER;
        place.user = true;
        return place;
    };
    let text = calls::text();
    let offset = |address: u64| text.contains(address).then(|| (address - text.base) as u32);
    place.link = link.and_then(offset).unwrap_or(0);
    place.calls[0] = offset(pc).unwrap_or(0);
    let top = cpu.kernel_stack_top.load(Ordering::Relaxed) as u64;
    let bottom = top - (TASK_STACK_PAGES * PAGE_SIZE) as u64;
    // Below the last frame is one the user's frame pointer, or whatever an
    // assembly entry left there, makes up; it lies on no stack.
    let mut at = frame;
    for call in &mut place.calls[1..] {
        if at % 8 != 0 || !(bottom..top - 15).contains(&at) {
            break;
        }
        // SAFETY: the two words lie on the task's stack, which is mapped.
        let [outer, back] = unsafe { ptr::read_volatile(at as *const [u64; 2]) };
        let Some(back) = offset(back) else { break };
        *call = back;
        if outer <= at {
            break;
        }
        at = outer;
    }
    place
}

/// `/proc/profile`: takes `start` and `stop`.
#[cfg_attr(not(feature = "profile"), allow(dead_code))]
pub(crate) fn control(text: &[u8]) -> vfs::Result<()> {
    match text.trim_ascii() {
        b"start" => start(),
        b"stop" => stop(),
        _ => return Err(Errno::EINVAL),
    }
    Ok(())
}
