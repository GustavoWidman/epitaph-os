//! Timers of `timer_create` go on under one kernel after another: on each
//! clock, with each way to tell of them, and with a signal that waits, that is
//! ignored, or that a thread waits for. No period may get lost or come twice,
//! and the time in which the machine stands still counts.

use std::fs;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use cases::cputime::{clock_of, clock_of_thread};
use cases::identity::{expect, must};
use cases::raw::{call, Sys, EINTR};
use cases::signals::{block, pending, take, take_any, take_within, unblock, Taken, SI_TIMER};
use cases::timers::{
    create_with, delete, get, now, overrun, set, ABSTIME, BOOTTIME, MONOTONIC, MS, PROCESS_CPU,
    REALTIME, SIGEV_NONE, SIGEV_SIGNAL, SIGEV_THREAD_ID, TAI,
};
use cases::{fail, sys};
use disk::next::{self, say, with_proc, Next, INIT};
use disk::objects::{read_signal, signalfd};
use disk::together::{at, now as since_boot, timeout, Timed, Words, Worker};

/// How many kernels they go on under.
const KERNELS: u32 = 4;
const SECOND: i64 = 1000 * MS;
const HOUR: i64 = 3600 * SECOND;

/// The first signal of those that nobody else uses. Each timer has its own.
const FIRST: i32 = 40;
const IGNORED: i32 = 50;
const TO_THREAD: i32 = 51;
const SILENT: i32 = 52;

fn main() {
    match std::env::args().next().as_deref() {
        Some(INIT) => go_on(),
        _ => next::start_again(),
    }
}

/// A timer whose periods are counted.
struct Periodic {
    id: i32,
    clock: i32,
    signal: i32,
    began: i64,
    interval: i64,
    /// How many periods its signals told of.
    told: i64,
}

impl Periodic {
    fn new(clock: i32, signal: i32, interval: i64) -> Self {
        Self::telling(SIGEV_SIGNAL, 0, clock, signal, interval)
    }

    fn telling(kind: i32, thread: i32, clock: i32, signal: i32, interval: i64) -> Self {
        let value = value_of(signal);
        let id = must(
            create_with(clock, kind, signal, thread, value),
            "timer_create",
        );
        let began = now(clock);
        must(
            set(id, ABSTIME, began + interval, interval),
            "timer_settime",
        );
        Self {
            id,
            clock,
            signal,
            began,
            interval,
            told: 0,
        }
    }

    /// Its signal, once it comes, tells of each period up to then.
    fn hear(&mut self, wait: impl FnOnce(i32) -> Taken) {
        let periods = |time: i64| (time - self.began) / self.interval;
        let first = periods(now(self.clock));
        let taken = wait(self.signal);
        let last = periods(now(self.clock));
        expect(
            (taken.signo, taken.code, taken.first, taken.value),
            (self.signal, SI_TIMER, self.id, value_of(self.signal)),
            "the signal of a timer",
        );
        self.told += 1 + i64::from(taken.second);
        if !(first..=last).contains(&self.told) {
            let (told, clock) = (self.told, self.clock);
            fail(format!(
                "a timer on clock {clock} told of {told} periods, not {first} to {last}"
            ));
        }
        let overruns = overrun(self.id);
        expect(overruns, Ok(taken.second as u64), "timer_getoverrun");
    }

    /// Waits until the timer, whose signal is ignored, has run out and stands
    /// still. The C library blocks all signals for a moment to start a thread or
    /// a process, and an ignored one that comes just then takes its period along.
    fn stand_still(&self) {
        thread::sleep(Duration::from_nanos(2 * self.interval as u64));
    }

    /// The same twice: what waited, and what comes after that.
    fn look(&mut self) {
        for _ in 0..2 {
            if self.clock == PROCESS_CPU {
                compute_until(self.signal);
            }
            self.hear(take);
        }
    }
}

/// What a timer has its signal say.
fn value_of(signal: i32) -> u64 {
    0x1234_5678_0000 + signal as u64
}

fn compute_until(signal: i32) {
    let start = Instant::now();
    while !pending(signal) {
        if start.elapsed() > Duration::from_secs(20) {
            fail(format!("signal {signal} does not come"));
        }
    }
}

/// A timer that runs out long after the last kernel.
struct Far {
    id: i32,
    /// The clock that its time is on.
    clock: i32,
    /// The first and the last time that it may be.
    due: [i64; 2],
}

impl Far {
    fn new(clock: i32, kind: i32) -> Self {
        let id = must(create_with(clock, kind, SILENT, 0, 1), "timer_create");
        let due = now(clock) + HOUR;
        must(set(id, ABSTIME, due, 0), "timer_settime");
        let due = [due; 2];
        Self { id, clock, due }
    }

    /// A time from now on the wall clock does not change with that.
    fn after_a_while() -> Self {
        let id = must(
            create_with(REALTIME, SIGEV_SIGNAL, SILENT, 0, 2),
            "timer_create",
        );
        let first = now(MONOTONIC);
        must(set(id, 0, HOUR, 0), "timer_settime");
        let due = [first, now(MONOTONIC)].map(|time| time + HOUR);
        let clock = MONOTONIC;
        Self { id, clock, due }
    }

    fn look(&self, what: &str) {
        let last = self.due[1] - now(self.clock);
        let [_, _, seconds, nanos] = get(self.id);
        let left = seconds * SECOND + nanos;
        let first = self.due[0] - now(self.clock);
        if !(first..=last).contains(&left) {
            fail(format!("{what} has {left} ns left, not {first} to {last}"));
        }
    }
}

/// How many signals the other thread took.
static HEARD: AtomicU64 = AtomicU64::new(0);

/// Has a second thread wait for one signal of a timer after the other.
fn listen() -> i32 {
    let (tell, told) = std::sync::mpsc::channel();
    thread::spawn(move || {
        let own = must(call(Sys::gettid, []), "gettid") as i32;
        let mut timer = Periodic::telling(SIGEV_THREAD_ID, own, MONOTONIC, TO_THREAD, 50 * MS);
        must(tell.send(own), "telling a thread's number");
        loop {
            timer.hear(|signal| {
                let taken = take_any(&[signal], Duration::from_secs(3600));
                taken.unwrap_or_else(|| fail("a thread's timer does not go on"))
            });
            HEARD.fetch_add(1, Ordering::SeqCst);
        }
    });
    must(told.recv(), "a thread's number")
}

/// The other thread hears of its timer.
fn look_at_thread() {
    let (heard, start) = (HEARD.load(Ordering::SeqCst), Instant::now());
    while HEARD.load(Ordering::SeqCst) < heard + 2 {
        if start.elapsed() > Duration::from_secs(20) {
            fail("a thread hears no more of its timer");
        }
        thread::sleep(Duration::from_millis(1));
    }
}

/// Has [`IGNORED`] ignored, which a signal that is blocked is not.
fn ignore() {
    sys::set_handler(IGNORED, sys::SIG_IGN, 0);
    unblock(&[IGNORED]);
}

/// A timer whose signal is ignored tells of all periods once it is not.
fn look_at_ignored(timer: &mut Periodic) {
    expect(pending(IGNORED), false, "an ignored signal waits");
    block(&[IGNORED]);
    sys::set_handler(IGNORED, sys::SIG_DFL, 0);
    timer.look();
    ignore();
    timer.stand_still();
}

/// Those that run out while the next kernel starts.
fn timed(words: &mut Words) -> Vec<Timed> {
    let start = |clock: i32, signal: i32| {
        let id = must(
            create_with(clock, SIGEV_SIGNAL, signal, 0, 3),
            "timer_create",
        );
        let value = timeout().as_nanos() as i64;
        must(set(id, 0, value, 0), "timer_settime");
    };
    extern "C" fn nothing(_: i32) {}
    vec![
        Timed::new("rt_sigtimedwait for a timer", Ok(3), words, || {
            start(MONOTONIC, FIRST);
            let taken = take_within(FIRST, Duration::from_secs(60));
            Ok(taken.map_or(0, |taken| taken.value))
        }),
        Timed::new("a signalfd and a timer", Ok(FIRST as u64), words, || {
            let signals = signalfd(FIRST, 0);
            start(REALTIME, FIRST);
            read_signal(&signals)
        }),
        Timed::new("a handler and a timer", Err(EINTR), words, || {
            sys::set_handler(FIRST, nothing as extern "C" fn(i32) as usize, 0);
            start(BOOTTIME, FIRST);
            call(Sys::rt_sigsuspend, [at(&0u64), 8])
        }),
    ]
}

/// What `/proc` has on the timers of the process, and how many signals its
/// user is charged for.
fn shown() -> [String; 2] {
    let read = |path| must(fs::read_to_string(path), path);
    let status = read("/proc/self/status");
    let queued = status.lines().find(|line| line.starts_with("SigQ"));
    [read("/proc/self/timers"), queued.unwrap_or_default().into()]
}

/// Setting the wall clock moves a time on it, and no other.
fn set_wall_clock(on_it: &Far, others: &[&Far]) {
    const STEP: i64 = 1000 * SECOND;
    let step = |by: i64| {
        let time = now(REALTIME) + by;
        let time = [time / SECOND, time % SECOND];
        must(
            call(Sys::clock_settime, [REALTIME as u64, at(&time)]),
            "clock_settime",
        );
    };
    let left = |timer: &Far| get(timer.id)[2];
    let before = left(on_it);
    step(STEP);
    let is_moved = (before - 1020..=before - 1000).contains(&left(on_it));
    expect(is_moved, true, "a timer on the wall clock moves with it");
    others.iter().for_each(|one| one.look("one that does not"));
    step(-STEP);
}

fn go_on() -> ! {
    let own: Vec<i32> = (FIRST..=SILENT).collect();
    block(&own);
    let next = Next::found();
    let mut words = Words::shared();
    let mut worker = Worker::new("computed", &mut words, || {
        thread::sleep(Duration::from_micros(100));
        let start = now(PROCESS_CPU);
        while now(PROCESS_CPU) - start < MS / 10 {}
    });
    let listener = listen();
    let clocks = [
        MONOTONIC,
        BOOTTIME,
        REALTIME,
        TAI,
        PROCESS_CPU,
        clock_of(worker.pid),
    ];
    let mut periodic: Vec<Periodic> = clocks
        .into_iter()
        .zip(FIRST + 1..)
        .map(|(clock, signal)| Periodic::new(clock, signal, 30 * MS))
        .collect();
    ignore();
    let mut ignored = Periodic::new(MONOTONIC, IGNORED, 30 * MS);
    ignored.stand_still();
    let far = [
        ("a timer", Far::new(MONOTONIC, SIGEV_SIGNAL)),
        ("one on the wall clock", Far::new(REALTIME, SIGEV_SIGNAL)),
        ("one after a while", Far::after_a_while()),
        ("one that tells nobody", Far::new(BOOTTIME, SIGEV_NONE)),
        (
            "one on a thread's time",
            Far::new(clock_of_thread(listener), SIGEV_SIGNAL),
        ),
    ];
    let off = must(
        create_with(MONOTONIC, SIGEV_SIGNAL, SILENT, 0, 0),
        "timer_create",
    );
    let used = words.used();
    for number in 1..=KERNELS {
        next.load(number);
        let before = with_proc(shown);
        let timed = timed(&mut words);
        // By then the signal of each has come, and that of one is ignored.
        thread::sleep(Duration::from_millis(100));
        periodic.iter_mut().for_each(Periodic::look);
        thread::sleep(Duration::from_millis(200));
        let overruns: Vec<_> = periodic.iter().map(|one| overrun(one.id)).collect();
        expect(next::reboot(), Ok(0), "starting the next kernel");
        let after = since_boot();
        next::look_at_count(number);
        let again: Vec<_> = periodic.iter().map(|one| overrun(one.id)).collect();
        expect(again, overruns, "the overruns of the last signals");

        periodic.iter_mut().for_each(Periodic::look);
        look_at_ignored(&mut ignored);
        look_at_thread();
        far.iter().for_each(|(what, timer)| timer.look(what));
        expect(get(off), [0; 4], "a timer that was never set");
        expect(pending(SILENT), false, "a timer that is not due");
        worker.look();
        let made = create_with(MONOTONIC, SIGEV_SIGNAL, SILENT, 0, 0);
        let id = off + number as i32;
        expect(made, Ok(id), "the id of another timer");
        delete(id);
        timed.into_iter().for_each(|one| one.end(after));
        // Those had timers of the same user.
        expect(with_proc(shown), before, "what /proc has on timers");
        words.free(used);
        say(&format!("timers go on under kernel {number}"));
    }
    Timed::all_went_on();
    periodic.iter().for_each(|one| delete(one.id));
    worker.end();
    let [(_, plain), (_, walled), (_, relative), ..] = &far;
    set_wall_clock(walled, &[plain, relative]);
    say(&format!("timers went on under {KERNELS} kernels"));
    loop {
        thread::park();
    }
}
