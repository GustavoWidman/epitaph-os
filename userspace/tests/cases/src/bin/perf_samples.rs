//! What an event of `perf_event_open` writes to its ring: samples with their
//! fields, what threads do beside, and who is told of it when.

use std::fs;
use std::hint::black_box;
use std::io;
use std::os::fd::BorrowedFd;
use std::os::unix::process::CommandExt;
use std::sync::atomic::{AtomicI32, AtomicU32, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use cases::fail;
use cases::identity::{expect, isolated, must};
use cases::net;
use cases::perf::{
    Attr, Event, Fresh, ADDR, CALLCHAIN, COMM, CONTEXT_SWITCH, CPU, CPU_CLOCK, DISABLE, DISABLED,
    DUMMY, ENABLE, EXCLUDE_KERNEL, FREQ, INHERIT, IP, MMAP, MMAP2, NONE, OWN_ID, PAGE_FAULTS,
    PERIOD, REFRESH, REGS_USER, SAMPLE_ID_ALL, SET_OUTPUT, SET_PERIOD, STACK_USER, TASK,
    TASK_CLOCK, TID, TIME,
};
use cases::perf_ring::{self as ring, halves, try_map, Record, Ring, READ_WRITE, SHARED};
use cases::raw::{call, Sys, EBADF, EINVAL};

/// What the kernel and a program have in a header.
const CPU_MODES: u16 = 7;
const IN_KERNEL: u16 = 1;
const IN_PROGRAM: u16 = 2;

/// How long to wait for what has to come.
const PATIENCE: Duration = Duration::from_secs(10);

const POLLIN: i16 = 1;
const POLLHUP: i16 = 0x10;

fn check(holds: bool, what: &str, seen: impl std::fmt::Debug) {
    if !holds {
        fail(format!("{what}: {seen:?}"));
    }
}

#[inline(never)]
fn spin(length: Duration) {
    let start = Instant::now();
    while start.elapsed() < length {
        black_box(0);
    }
}

/// Spins until `ring` had `least` samples, however little of a CPU the machine
/// has for the thread.
fn spin_for(ring: &Ring, least: usize) -> Vec<Record> {
    let start = Instant::now();
    let mut samples = Vec::new();
    while samples.len() < least {
        check(start.elapsed() < PATIENCE, "samples", samples.len());
        spin(Duration::from_millis(5));
        samples.extend(ring.take_kind(ring::SAMPLE));
    }
    samples
}

fn own() -> (u32, u32) {
    let tid = must(call(Sys::gettid, []), "gettid") as u32;
    (std::process::id(), tid)
}

fn now() -> u64 {
    let mut time = [0u64; 2];
    let args = [1, time.as_mut_ptr() as u64];
    must(call(Sys::clock_gettime, args), "the monotonic clock");
    time[0] * 1_000_000_000 + time[1]
}

/// A thread that spins is sampled at the pace that the program asks for.
fn clocks() {
    for (clock, flags, period) in [
        (CPU_CLOCK, FREQ, 1000),
        (TASK_CLOCK, FREQ, 1000),
        (TASK_CLOCK, 0, 1_000_000),
    ] {
        let fields = IP | TID | TIME | CPU | PERIOD;
        // Times by the monotonic clock.
        let mut attr = Attr::software(clock, flags | 1 << 25).samples(period, fields);
        attr.rest[5] = 1 << 32;
        let from = now();
        let event = attr.open_own();
        let ring = Ring::new(&event, 8);
        let samples = spin_for(&ring, 100);
        event.control(DISABLE, 0);
        let to = now();
        drop(event);
        let most = (to - from) / 1_000_000 + 2;
        check(
            samples.len() as u64 <= most,
            "samples, and the most in that time",
            (samples.len(), most),
        );
        let mut last = from;
        let mut in_program = 0;
        for sample in &samples {
            let [ip, thread, time, cpu, period] = sample.words()[..] else {
                fail(format!("a sample of other fields: {sample:?}"));
            };
            expect(halves(thread), own(), "whose the sample is");
            check(
                last <= time && time <= to,
                "times in order",
                (last, time, to),
            );
            last = time;
            expect(period, 1_000_000, "the period of a sample");
            check(cpu < 1024, "a CPU", cpu);
            match sample.misc & CPU_MODES {
                IN_PROGRAM => {
                    in_program += 1;
                    check(ip != 0 && ip >> 56 == 0, "an address of a program", ip);
                }
                IN_KERNEL => check(ip >> 63 == 1, "an address of the kernel", ip),
                mode => fail(format!("a sample of mode {mode}")),
            }
        }
        check(
            in_program > samples.len() / 2,
            "samples of the program",
            in_program,
        );
    }
}

/// Every page fault is a sample with the address and the registers of it.
fn faults() {
    const PAGES: usize = 50;
    #[cfg(target_arch = "x86_64")]
    const SP_AND_PC: u64 = 1 << 7 | 1 << 8;
    #[cfg(target_arch = "aarch64")]
    const SP_AND_PC: u64 = 1 << 31 | 1 << 32;
    const STACK: usize = 512;
    let fields = IP | ADDR | CALLCHAIN | REGS_USER | STACK_USER;
    let event = Attr::software(PAGE_FAULTS, EXCLUDE_KERNEL)
        .samples(1, fields)
        .of_program(SP_AND_PC, STACK as u32)
        .open_own();
    let ring = Ring::new(&event, 32);
    let fresh = Fresh::new(PAGES);
    ring.take();
    fresh.touch();
    let samples = ring.take_kind(ring::SAMPLE);
    let mut addresses = Vec::new();
    for sample in &samples {
        expect(sample.misc & CPU_MODES, IN_PROGRAM, "where the fault was");
        let words = sample.words();
        let (ip, address, calls) = (words[0], words[1], words[2] as usize);
        addresses.push(address);
        const USER: u64 = -512i64 as u64;
        expect(&words[3..5], &[USER, ip][..], "the start of the chain");
        check((2..=128).contains(&calls), "calls", calls);
        let rest = &words[3 + calls..];
        const ABI_64: u64 = 2;
        expect(rest[0], ABI_64, "the kind of registers");
        let (sp, pc) = (rest[1], rest[2]);
        expect(pc, ip, "the program counter");
        let here = 0u8;
        let distance = (&raw const here as u64).abs_diff(sp);
        check(distance < 1 << 16, "the stack pointer", distance);
        expect(rest[3], STACK as u64, "the size of the stack");
        expect(
            rest[4 + STACK / 8],
            STACK as u64,
            "how much of that was read",
        );
    }
    for page in fresh.pages() {
        let count = addresses.iter().filter(|&&address| address & !4095 == page);
        expect(count.count(), 1, "samples of one page");
    }
}

/// What finds no room is counted, and a record says so once there is room.
fn losses() {
    const LOST: u64 = 1 << 4;
    const PAGES: usize = 1000;
    let event = Attr::software(PAGE_FAULTS, EXCLUDE_KERNEL)
        .samples(1, IP | TID | TIME | ADDR)
        .reads(LOST)
        .open_own();
    let ring = Ring::new(&event, 1);
    Fresh::new(PAGES).touch();
    let kept = ring.take_kind(ring::SAMPLE).len();
    let lost = event.words()[1];
    check(
        kept <= 4096 / 40 && lost != 0,
        "kept and lost",
        (kept, lost),
    );
    check(
        kept as u64 + lost >= PAGES as u64,
        "all samples",
        (kept, lost),
    );
    Fresh::new(1).touch();
    let records = ring.take();
    let first = &records[0];
    expect(first.kind, ring::LOST, "the record of lost ones");
    let words = first.words();
    expect(words[1], lost, "how many were lost");
}

/// The second event writes to the ring of the first.
fn one_ring_for_two() {
    let of = |config, period| {
        Attr::software(config, EXCLUDE_KERNEL | SAMPLE_ID_ALL)
            .samples(period, OWN_ID)
            .open_own()
    };
    let (first, second) = (of(DUMMY, 1), of(PAGE_FAULTS, 1));
    let none = second.try_control(SET_OUTPUT, first.0 as u64);
    expect(none, Err(EINVAL), "the ring of an event without one");
    let ring = Ring::new(&first, 8);
    second.control(SET_OUTPUT, first.0 as u64);
    Fresh::new(10).touch();
    let ids: Vec<u64> = ring.take().iter().map(|record| record.words()[0]).collect();
    check(ids.len() >= 10, "samples of the second", ids.len());
    check(
        ids.iter().all(|&id| id == second.id()),
        "whose they are",
        ids,
    );
    let none = second.try_control(SET_OUTPUT, NONE as u32 as u64);
    expect(none, Err(EBADF), "a descriptor that is too short for none");
    second.control(SET_OUTPUT, NONE as u64);
    ring.take();
    Fresh::new(10).touch();
    expect(ring.take().len(), 0, "records after that");
    let itself = first.try_control(SET_OUTPUT, first.0 as u64);
    expect(itself, Err(EINVAL), "the ring of itself");
    let elsewhere = must(
        Attr::software(DUMMY, 0).open(0, 0, NONE, 0),
        "one for a CPU",
    );
    let other = elsewhere.try_control(SET_OUTPUT, first.0 as u64);
    expect(other, Err(EINVAL), "the ring of an event for another CPU");
}

fn mappings() {
    let event = Attr::software(DUMMY, 0).samples(1, IP).open_own();
    const PRIVATE: u64 = 2;
    for (pages, protection, flags) in [(4, READ_WRITE, SHARED), (3, READ_WRITE, PRIVATE)] {
        let mapped = try_map(&event, pages, protection, flags);
        expect(mapped, Err(EINVAL), "a mapping of another shape");
    }
    let ring = Ring::new(&event, 2);
    expect(ring.field(1040), 4096, "where records are");
    expect(ring.field(1048), 2 * 4096, "how many bytes");
    let other = try_map(&event, 1 + 4, READ_WRITE, SHARED);
    expect(other, Err(EINVAL), "a second one of another size");
    drop(Ring::new(&event, 2));
    let family = Attr::software(DUMMY, INHERIT).samples(1, IP).open_own();
    let mapped = try_map(&family, 3, READ_WRITE, SHARED);
    expect(mapped, Err(EINVAL), "one ring for a family on all CPUs");
}

fn poll(event: &Event, wait: i32) -> i16 {
    // SAFETY: the event is open.
    let fd = unsafe { BorrowedFd::borrow_raw(event.0) };
    must(
        net::poll_one(&fd, POLLIN, wait).map_err(|err| err.raw_os_error().unwrap_or(0)),
        "poll",
    )
}

/// Whoever polls hears of so many samples, and of the end of the thread.
fn waiters() {
    let attr = Attr::software(PAGE_FAULTS, EXCLUDE_KERNEL)
        .samples(1, IP)
        .wakes_after(5);
    let event = attr.open_own();
    expect(poll(&event, 0), POLLHUP, "an event without a ring");
    let ring = Ring::new(&event, 8);
    // Whatever the calls until here brought.
    while poll(&event, 0) == POLLIN {
        ring.take();
    }
    Fresh::new(20).touch();
    expect(poll(&event, 1000), POLLIN, "after some samples");
    ring.take();
    drop(event);

    let (mut from, to) = must_io(io::pipe());
    let sleeper = thread::spawn(move || {
        let tid = must(call(Sys::gettid, []), "gettid") as i32;
        SLEEPER.store(tid, Ordering::SeqCst);
        let _ = io::Read::read(&mut from, &mut [0]);
    });
    while SLEEPER.load(Ordering::SeqCst) == 0 {
        thread::yield_now();
    }
    let tid = SLEEPER.load(Ordering::SeqCst);
    let event = must(attr.open(tid, NONE, NONE, 0), "an event of a thread");
    let _ring = Ring::new(&event, 1);
    expect(poll(&event, 0), 0, "one of a thread that sleeps");
    drop(to);
    let _ = sleeper.join();
    expect(
        poll(&event, 1000) & POLLHUP,
        POLLHUP,
        "one of a thread that ended",
    );
}

static SLEEPER: AtomicI32 = AtomicI32::new(0);

fn must_io<T>(result: io::Result<T>) -> T {
    result.unwrap_or_else(|err| fail(err))
}

static SIGNALS: AtomicU32 = AtomicU32::new(0);
static SIGNAL_FD: AtomicI32 = AtomicI32::new(-1);
static SIGNAL_CODE: AtomicI32 = AtomicI32::new(0);

extern "C" fn on_signal(_signal: i32, info: *const u8, _context: *const u8) {
    // SAFETY: the kernel passes 128 bytes, with the code at 8 and the
    // descriptor at 24.
    let word = |at: usize| unsafe { info.add(at).cast::<i32>().read() };
    SIGNAL_CODE.store(word(8), Ordering::SeqCst);
    SIGNAL_FD.store(word(24), Ordering::SeqCst);
    SIGNALS.fetch_add(1, Ordering::SeqCst);
}

/// A signal comes with the sample, and says when it was the last one.
fn signals() {
    const SIGPROF: i32 = 27;
    const SA_SIGINFO: i32 = 4;
    const F_SETFL: u64 = 4;
    const F_SETSIG: u64 = 10;
    const F_SETOWN_EX: u64 = 15;
    const O_ASYNC: u64 = 0o20000;
    const POLL_HUP: i32 = 6;
    extern "C" {
        fn sigaction(signal: i32, new: *const Action, old: *mut Action) -> i32;
    }
    #[repr(C)]
    struct Action {
        handler: extern "C" fn(i32, *const u8, *const u8),
        mask: [u64; 16],
        flags: i32,
        restorer: usize,
    }
    let action = Action {
        handler: on_signal,
        mask: [0; 16],
        flags: SA_SIGINFO,
        restorer: 0,
    };
    // SAFETY: the handler only stores numbers.
    let set = unsafe { sigaction(SIGPROF, &action, std::ptr::null_mut()) };
    expect(set, 0, "sigaction");
    let event = Attr::software(TASK_CLOCK, DISABLED)
        .samples(1_000_000, IP)
        .wakes_after(1)
        .open_own();
    let _ring = Ring::new(&event, 1);
    let owner = [0i32, own().1 as i32];
    for (command, argument) in [
        (F_SETFL, O_ASYNC),
        (F_SETSIG, SIGPROF as u64),
        (F_SETOWN_EX, owner.as_ptr() as u64),
    ] {
        must(
            call(Sys::fcntl, [event.0 as u64, command, argument]),
            "fcntl",
        );
    }
    let refresh_until = |count| {
        event.control(REFRESH, 1);
        let start = Instant::now();
        while SIGNALS.load(Ordering::SeqCst) < count {
            check(start.elapsed() < PATIENCE, "a signal", "none came");
        }
        spin(Duration::from_millis(10));
        expect(SIGNALS.load(Ordering::SeqCst), count, "signals");
    };
    refresh_until(1);
    expect(
        SIGNAL_FD.load(Ordering::SeqCst),
        event.0,
        "whose signal it is",
    );
    expect(
        SIGNAL_CODE.load(Ordering::SeqCst),
        POLL_HUP,
        "the last sample",
    );
    refresh_until(2);
}

/// What a family does beside: names, programs, mappings, its beginning and end.
fn families() {
    let flags = INHERIT | COMM | TASK | MMAP | MMAP2 | SAMPLE_ID_ALL | EXCLUDE_KERNEL;
    let cpu = 0;
    must(pin(cpu), "one CPU");
    let attr = Attr::software(DUMMY, flags).samples(1, TID | TIME);
    let event = must(attr.open(0, cpu as i32, NONE, 0), "an event on a CPU");
    let ring = Ring::new(&event, 16);
    let program = must_io(std::env::current_exe());
    // A program with many tests in it knows by its name which one it is.
    let name = std::env::args_os().next().unwrap();
    let mut command = std::process::Command::new(&program);
    let mut child = must_io(command.arg0(name).arg("child").spawn());
    let pid = child.id();
    check(must_io(child.wait()).success(), "the child", pid);
    let records = ring.take();
    drop(event);
    let of = |kind| -> Vec<&Record> {
        let of_child = |record: &&Record| {
            let first = record.words()[0];
            record.kind == kind && halves(first).0 == pid
        };
        records.iter().filter(of_child).collect()
    };
    let (parent, _) = own();
    let forks = of(ring::FORK);
    expect(forks.len(), 1, "forks");
    expect(halves(forks[0].words()[0]), (pid, parent), "who made it");
    let ends = of(ring::EXIT);
    expect(ends.len(), 1, "ends");
    expect(halves(ends[0].words()[0]), (pid, parent), "whose end it is");
    const BY_EXEC: u16 = 1 << 13;
    let names: Vec<(bool, String)> = of(ring::COMM)
        .iter()
        .map(|record| (record.misc & BY_EXEC != 0, record.text(8)))
        .collect();
    let has = |by_exec, name: &str| names.contains(&(by_exec, name.into()));
    let own = program.file_name().unwrap().to_string_lossy();
    let own = &own[..own.len().min(15)];
    check(has(true, own) && has(false, "renamed"), "names", &names);
    let file = program.to_string_lossy();
    let mapped = of(ring::MMAP2);
    let code = mapped.iter().find(|record| record.text(64) == file);
    let Some(code) = code else {
        fail(format!("no mapping of {file} in {mapped:?}"));
    };
    let words = code.words();
    let inode = must_io(fs::metadata(&program));
    expect(
        words[5],
        std::os::unix::fs::MetadataExt::ino(&inode),
        "the inode",
    );
    const EXEC: u32 = 4;
    let (protection, _) = halves(words[7]);
    check(protection & EXEC != 0, "a mapping of code", protection);
}

/// What the program does that `families` runs.
fn child() {
    const PR_SET_NAME: u64 = 15;
    let name = c"renamed";
    must(
        call(Sys::prctl, [PR_SET_NAME, name.as_ptr() as u64]),
        "prctl",
    );
}

fn pin(cpu: usize) -> Result<u64, i32> {
    let mask = 1u64 << cpu;
    call(Sys::sched_setaffinity, [0, 8, &raw const mask as u64])
}

/// A thread that sleeps leaves its CPU and comes back.
fn turns() {
    const SLEEPS: usize = 10;
    const OUT: u16 = 1 << 13;
    let flags = CONTEXT_SWITCH | SAMPLE_ID_ALL | EXCLUDE_KERNEL;
    let event = Attr::software(DUMMY, flags).samples(1, TID).open_own();
    let ring = Ring::new(&event, 8);
    for _ in 0..SLEEPS {
        thread::sleep(Duration::from_millis(1));
    }
    let turns = ring.take_kind(ring::SWITCH);
    let out = turns.iter().filter(|turn| turn.misc & OUT != 0).count();
    check(out >= SLEEPS, "switches from the thread", out);
    check(
        turns.len() - out >= SLEEPS,
        "switches to it",
        turns.len() - out,
    );
    for turn in &turns {
        expect(halves(turn.words()[0]), own(), "whose turn it is");
    }
}

fn periods() {
    let event = Attr::software(TASK_CLOCK, 0)
        .samples(1_000_000_000_000, PERIOD)
        .open_own();
    let ring = Ring::new(&event, 8);
    spin(Duration::from_millis(5));
    expect(ring.take().len(), 0, "samples of a long period");
    let period = 1_000_000u64;
    event.control(SET_PERIOD, &raw const period as u64);
    spin_for(&ring, 10);
    let zero = 0u64;
    let refused = event.try_control(SET_PERIOD, &raw const zero as u64);
    expect(refused, Err(EINVAL), "no period");
}

/// A program that wants more samples than a CPU can take gets on all the same.
fn too_many() {
    const EVENTS: usize = 400;
    const STACK: u32 = 8192;
    const LENGTH: Duration = Duration::from_millis(100);
    const READ: u64 = 1;
    let rounds = || {
        let start = Instant::now();
        let mut rounds = 0u64;
        while start.elapsed() < LENGTH {
            rounds = black_box(rounds) + 1;
        }
        rounds as f64 / start.elapsed().as_secs_f64()
    };
    let alone = rounds();
    let attr = Attr::software(CPU_CLOCK, DISABLED | EXCLUDE_KERNEL)
        .samples(10_000, STACK_USER)
        .of_program(0, STACK);
    let first = attr.open_own();
    // One that is mapped to be read alone keeps the newest records.
    must(try_map(&first, 1 + 16, READ, SHARED), "a ring");
    let events: Vec<Event> = (1..EVENTS).map(|_| attr.open_own()).collect();
    for event in &events {
        event.control(SET_OUTPUT, first.0 as u64);
    }
    events.iter().for_each(|event| event.control(ENABLE, 0));
    let sampled = rounds();
    events.iter().for_each(|event| event.control(DISABLE, 0));
    check(
        sampled > alone / 50.0,
        "rounds in a second with samples and without",
        (sampled, alone),
    );
}

fn main() {
    if std::env::args().nth(1).is_some() {
        return child();
    }
    for case in [
        clocks,
        faults,
        losses,
        one_ring_for_two,
        mappings,
        waiters,
        signals,
        periods,
        turns,
        families,
        too_many,
    ] {
        isolated(case);
    }
}
