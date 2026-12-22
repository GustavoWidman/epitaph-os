//! Many timers on CPU time: each runs out once, in order, on the clock of a
//! process or a thread, the caller's or another's.

use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use cases::cputime::{clock, clock_of, compute, CLOCK_PROCESS, CLOCK_THREAD};
use cases::identity::{expect, must};
use cases::raw::{call, Sys};
use cases::signals::{block, pending, take, take_within};
use cases::supervise::put_down;
use cases::{fail, sys};

const SIGNAL: i32 = 40;
const MS: Duration = Duration::from_millis(1);
/// How many run out at once.
const TOGETHER: usize = 500;
/// How many are far off.
const FAR_OFF: usize = 20_000;
/// Bounds how many timers a user has.
const RLIMIT_SIGPENDING: u64 = 11;

/// The kernel's `struct sigevent`.
#[repr(C)]
struct Event {
    value: u64,
    signal: i32,
    notify: i32,
    rest: [i32; 12],
}

struct Timer(i32);

impl Timer {
    /// One that says `value` once `clock` has gone on for `time`.
    fn new(clock: i32, value: usize, time: Duration) -> Timer {
        let event = Event {
            value: value as u64,
            signal: SIGNAL,
            notify: 0,
            rest: [0; 12],
        };
        let mut id = -1i32;
        let args = [clock as u64, &raw const event as u64, &raw mut id as u64];
        must(call(Sys::timer_create, args), "timer_create");
        let timer = Timer(id);
        timer.set(time);
        timer
    }

    fn set(&self, time: Duration) {
        let value = [0, 0, time.as_secs(), time.subsec_nanos().into()];
        let args = [self.0 as u64, 0, value.as_ptr() as u64, 0];
        must(call(Sys::timer_settime, args), "timer_settime");
    }
}

impl Drop for Timer {
    fn drop(&mut self) {
        let _ = call(Sys::timer_delete, [self.0 as u64]);
    }
}

/// The thread's clock for others, as `pthread_getcpuclockid` makes it.
fn clock_of_thread(tid: i32) -> i32 {
    (!tid << 3) | 6
}

/// Computes until a timer has run out.
fn until_one() {
    let start = Instant::now();
    while !pending(SIGNAL) {
        if start.elapsed() > Duration::from_secs(20) {
            fail("no timer ran out");
        }
        compute(MS / 4);
    }
}

fn expect_none(what: &str) {
    let more = take_within(SIGNAL, Duration::ZERO);
    expect(more.map(|taken| taken.value), None, what);
}

fn at_once() {
    for clock in [CLOCK_PROCESS, CLOCK_THREAD] {
        let timers: Vec<_> = (0..TOGETHER)
            .map(|value| Timer::new(clock, value, 100 * MS))
            .collect();
        // A few are set anew, and some never run out.
        timers[7].set(105 * MS);
        for timer in timers.iter().skip(1).step_by(10) {
            timer.set(Duration::ZERO);
        }
        let mut came = Vec::new();
        while came.len() < TOGETHER - TOGETHER / 10 {
            until_one();
            came.push(take(SIGNAL).value as usize);
        }
        compute(10 * MS);
        expect_none("a timer that ran out twice");
        came.sort_unstable();
        let wanted: Vec<_> = (0..TOGETHER).filter(|value| value % 10 != 1).collect();
        expect(came == wanted, true, "each once");
    }
}

fn in_order() {
    // Set in another order than they run out in.
    let times = [30, 10, 50, 20, 40];
    let timers = times.map(|time| Timer::new(CLOCK_PROCESS, time, time as u32 * MS));
    let start = clock(CLOCK_PROCESS);
    for time in 1..=5 {
        until_one();
        expect(take(SIGNAL).value, time * 10, "the next timer");
    }
    let ran = clock(CLOCK_PROCESS) - start;
    expect(ran >= 49 * MS, true, "the time they took");
    drop(timers);
}

/// The clock of a process has the time of its threads, those that ended too.
fn threads() {
    let start = clock(CLOCK_PROCESS);
    let _timer = Timer::new(CLOCK_PROCESS, 1, 100 * MS);
    for _ in 0..4 {
        must(
            thread::spawn(|| compute(20 * MS)).join().map_err(|_| ""),
            "a thread",
        );
    }
    let early = take_within(SIGNAL, Duration::ZERO);
    // Making the threads may take a slow machine the rest of the time.
    if clock(CLOCK_PROCESS) - start < 100 * MS {
        let early = early.as_ref().map(|taken| taken.value);
        expect(early, None, "a timer that ran out early");
    }
    let workers = [(); 3].map(|()| thread::spawn(|| compute(20 * MS)));
    for worker in workers {
        must(worker.join().map_err(|_| ""), "a thread");
    }
    let taken = early.unwrap_or_else(|| take(SIGNAL));
    expect(taken.value, 1, "the timer");
}

/// The clock of another thread stands while that one sleeps, and goes with it.
fn other_thread() {
    static TID: AtomicI32 = AtomicI32::new(0);
    static GO: AtomicBool = AtomicBool::new(false);
    let other = thread::spawn(|| {
        block(&[SIGNAL]);
        TID.store(
            must(call(Sys::gettid, []), "gettid") as i32,
            Ordering::Release,
        );
        while !GO.load(Ordering::Acquire) {
            thread::sleep(MS);
        }
        compute(60 * MS);
    });
    while TID.load(Ordering::Acquire) == 0 {
        thread::sleep(MS);
    }
    let other_clock = clock_of_thread(TID.load(Ordering::Acquire));
    let _soon = Timer::new(other_clock, 2, 40 * MS);
    let _never = Timer::new(other_clock, 3, 10_000 * MS);
    compute(60 * MS);
    expect_none("a timer of a thread that sleeps");
    GO.store(true, Ordering::Release);
    expect(take(SIGNAL).value, 2, "the timer of the other thread");
    must(other.join().map_err(|_| ""), "the other thread");
    expect_none("a timer of a thread that is gone");
}

fn other_process() {
    let child = sys::spawn(|| loop {
        compute(MS);
    });
    let _timer = Timer::new(clock_of(child), 4, 50 * MS);
    expect(take(SIGNAL).value, 4, "the timer of a child");
    expect(clock(clock_of(child)) >= 49 * MS, true, "its time");
    put_down(child);
}

/// Those that are far off stay so, and one before all of them comes in time.
fn far_off() {
    let far = |value| {
        let clock = [CLOCK_PROCESS, CLOCK_THREAD][value % 2];
        Timer::new(clock, value, Duration::from_secs(1000))
    };
    let mut timers: Vec<_> = (0..FAR_OFF).map(far).collect();
    compute(30 * MS);
    expect_none("a timer that is far off");
    timers[FAR_OFF / 2].set(10 * MS);
    until_one();
    expect(
        take(SIGNAL).value,
        FAR_OFF as u64 / 2,
        "the one that is not",
    );
    timers.truncate(10);
    compute(30 * MS);
    expect_none("a timer that is gone");
}

fn main() {
    let limits = [2 * FAR_OFF as u64; 2];
    let args = [0, RLIMIT_SIGPENDING, limits.as_ptr() as u64, 0];
    must(call(Sys::prlimit64, args), "prlimit");
    block(&[SIGNAL]);
    at_once();
    in_order();
    threads();
    other_thread();
    other_process();
    far_off();
}
