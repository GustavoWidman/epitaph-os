//! CPU time: the clocks and `getrusage` agree with each other and with the
//! work done, tell user from system time, count children once they are
//! waited for, and drive `ITIMER_VIRTUAL`, `ITIMER_PROF` and `RLIMIT_CPU`.

use std::ffi::c_int;
use std::fs;
use std::ops::Range;
use std::sync::atomic::{AtomicU32, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use cases::cputime::{
    clock, clock_of, compute, toil, try_clock, Usage, CLOCK_PROCESS, CLOCK_THREAD, RUSAGE_CHILDREN,
    RUSAGE_SELF, RUSAGE_THREAD,
};
use cases::identity::{expect, isolated, must};
use cases::raw::{call, Sys, EINVAL};
use cases::{fail, sys};

const SIGXCPU: c_int = 24;
const SIGVTALRM: c_int = 26;
const SIGPROF: c_int = 27;
const VIRTUAL: u64 = 1;
const PROF: u64 = 2;
const RLIMIT_CPU: u64 = 0;
const WNOWAIT: u64 = 0x100_0000;

fn ms(milliseconds: u64) -> Duration {
    Duration::from_millis(milliseconds)
}

fn main() {
    isolated(kinds);
    isolated(sleeping);
    isolated(threads);
    isolated(children);
    isolated(others);
    isolated(resolutions);
    isolated(stat_files);
    isolated(timers);
    limits();
}

/// Fails unless `got` is between `low` and `high`.
fn within(got: Duration, low: Duration, high: Duration, what: &str) {
    if !(low..=high).contains(&got) {
        fail(format!("{what}: {got:?}, not in {low:?}..{high:?}"));
    }
}

/// Work in user mode is user time and work in the kernel system time, and
/// together they are what the clock of the process says. Linux tells the two
/// apart by what each tick finds, and a host with other work takes ticks
/// away, so each kind only has to be most of its work.
fn kinds() {
    let start = Usage::of(RUSAGE_SELF);
    compute(ms(200));
    let user = Usage::of(RUSAGE_SELF);
    toil(ms(200));
    let before = clock(CLOCK_PROCESS);
    let end = Usage::of(RUSAGE_SELF);
    let after = clock(CLOCK_PROCESS);

    within(
        user.user - start.user,
        ms(110),
        ms(300),
        "user time of work",
    );
    within(user.system - start.system, ms(0), ms(90), "its system time");
    within(
        end.system - user.system,
        ms(80),
        ms(300),
        "system time of reads",
    );
    within(end.total(), before - ms(2), after, "both against the clock");
}

/// Waiting takes no CPU time, and leaves the CPUs idle.
fn sleeping() {
    let start = (clock(CLOCK_THREAD), clock(CLOCK_PROCESS), Instant::now());
    let idle = system_ticks(3..4);
    while start.2.elapsed() < ms(100) {
        thread::sleep(ms(20));
    }
    within(clock(CLOCK_THREAD) - start.0, ms(0), ms(30), "a sleep");
    within(clock(CLOCK_PROCESS) - start.1, ms(0), ms(30), "a sleep");
    let idle = ms(10 * (system_ticks(3..4) - idle));
    within(idle, ms(60), Duration::MAX, "idle time");
}

/// The process has the time of every thread, ended ones too, and a thread
/// has its own.
fn threads() {
    let own = clock(CLOCK_THREAD);
    let workers: Vec<_> = (0..3)
        .map(|_| {
            thread::spawn(|| {
                let start = clock(CLOCK_THREAD);
                within(start, ms(0), ms(50), "a new thread");
                compute(ms(60));
                within(
                    Usage::of(RUSAGE_THREAD).total(),
                    ms(58),
                    clock(CLOCK_THREAD),
                    "RUSAGE_THREAD",
                );
            })
        })
        .collect();
    for worker in workers {
        worker.join().unwrap_or_else(|_| fail("a worker failed"));
    }
    within(
        clock(CLOCK_THREAD) - own,
        ms(0),
        ms(50),
        "a thread that waited",
    );
    let total = clock(CLOCK_PROCESS);
    within(total, ms(180), ms(1000), "the time of ended threads");
    within(
        Usage::of(RUSAGE_SELF).total(),
        total - ms(2),
        clock(CLOCK_PROCESS),
        "RUSAGE_SELF",
    );
}

/// `times`: the clock ticks of user and system time, then those of the
/// children.
fn times() -> [i64; 4] {
    let mut times = [-1i64; 4];
    must(
        call(Sys::times, [&mut times as *mut [i64; 4] as u64]),
        "times",
    );
    times
}

fn children() {
    let child = sys::spawn(|| {
        let grandchild = sys::spawn(|| {
            compute(ms(60));
            0
        });
        compute(ms(60));
        sys::wait(grandchild)
    });
    // Ended, but not yet waited for.
    let usage = Usage::read(|address| {
        let options = cases::supervise::WEXITED | WNOWAIT;
        let args = [1, child as u64, 0, options, address];
        must(call(Sys::waitid, args), "waitid");
    });
    within(usage.total(), ms(118), ms(400), "a child left as it is");
    expect(
        Usage::of(RUSAGE_CHILDREN).total(),
        ms(0),
        "children before a wait",
    );
    expect(times()[2..] == [0, 0], true, "times of them");
    let usage = Usage::read(|address| {
        must(call(Sys::wait4, [child as u64, 0, 0, address]), "wait4");
    });
    within(usage.total(), ms(118), ms(400), "a child and its child");
    let total = Usage::of(RUSAGE_CHILDREN);
    expect(
        (total.user, total.system),
        (usage.user, usage.system),
        "children after it",
    );
    let ticks = times();
    let both = ms(10 * (ticks[2] + ticks[3]) as u64);
    within(both, usage.total() - ms(20), usage.total(), "times of them");

    // A child nobody waits for is nobody's.
    sys::set_handler(sys::SIGCHLD, sys::SIG_IGN, 0);
    let child = sys::spawn(|| {
        compute(ms(30));
        0
    });
    expect(
        call(Sys::wait4, [child as u64, 0, 0, 0]),
        Err(sys::ECHILD),
        "a child that went by itself",
    );
    expect(
        Usage::of(RUSAGE_CHILDREN).total(),
        usage.total(),
        "children after that",
    );
}

/// The clock of another process, for as long as there is one.
fn others() {
    let (ready, tell) = sys::pipe_pair();
    let child = sys::spawn(|| {
        compute(ms(30));
        let _ = sys::write_all(tell, b"x");
        loop {
            compute(ms(5));
        }
    });
    let mut byte = 0u8;
    // SAFETY: one byte of room.
    unsafe { sys::read(ready, (&mut byte as *mut u8).cast(), 1) };
    let first = clock(clock_of(child));
    within(first, ms(30), ms(1000), "another process's clock");
    let start = Instant::now();
    while clock(clock_of(child)) < first + ms(20) {
        if start.elapsed() > ms(4000) {
            fail("the clock of a busy process stands still");
        }
        thread::sleep(ms(2));
    }
    within(
        clock(clock_of(0)),
        ms(0),
        clock(CLOCK_PROCESS),
        "clock of 0",
    );
    // Of a thread that is not the caller's.
    let thread = clock_of(child) | 4;
    expect(try_clock(thread), Err(EINVAL), "another's thread clock");
    let mine = clock(clock_of(0) | 4);
    within(mine, ms(0), clock(CLOCK_THREAD), "the caller's by 0");
    must(call(Sys::kill, [child as u64, 9]), "kill");
    sys::wait(child);
    expect(
        try_clock(clock_of(child)),
        Err(EINVAL),
        "the clock of nobody",
    );
    expect(try_clock(clock_of(child) | 3), Err(EINVAL), "no such kind");
}

/// The clocks are as fine as they say, also while a thread runs.
fn resolutions() {
    for id in [CLOCK_PROCESS, CLOCK_THREAD] {
        // Linux may read the same time over and over until the next tick, so
        // the reads go on until they saw enough of the short steps.
        let start = Instant::now();
        let mut last = clock(id);
        let mut steps = 0;
        while steps < 50 {
            let time = clock(id);
            expect(time >= last, true, "a clock that never goes back");
            steps += usize::from(time > last && time - last < ms(1));
            last = time;
            if start.elapsed() > ms(4000) {
                fail(format!("{steps} short steps of a clock in 4 s"));
            }
        }
    }
    let resolution = |id: i32| {
        let mut spec = [-1i64; 2];
        let args = [id as u64, &mut spec as *mut [i64; 2] as u64];
        call(Sys::clock_getres, args).map(|_| spec)
    };
    for id in [CLOCK_PROCESS, CLOCK_THREAD, clock_of(0)] {
        expect(resolution(id), Ok([0, 1]), "clock_getres");
    }
    // Those of both kinds of time and of user time count ticks.
    for id in [clock_of(0) & !3, clock_of(0) & !3 | 1] {
        let tick = resolution(id).map(|[seconds, nanos]| seconds == 0 && nanos >= 1_000_000);
        expect(tick, Ok(true), "clock_getres of ticks");
    }
    expect(
        resolution(clock_of(0x3fff_fff0)),
        Err(EINVAL),
        "clock_getres of nobody",
    );
}

/// Fields of `/proc/self/stat`, counted as proc(5) does.
fn stat_field(path: &str, number: usize) -> u64 {
    let text = fs::read_to_string(path).unwrap_or_else(|err| fail(format!("{path}: {err}")));
    let after = text.rsplit(") ").next().unwrap_or_default();
    let field = after.split_whitespace().nth(number - 3);
    let field = field.and_then(|field| field.parse().ok());
    field.unwrap_or_else(|| fail(format!("{path} has no field {number}")))
}

/// The sum of some `kinds` of ticks of all CPUs in `/proc/stat`: user, nice,
/// system, idle.
fn system_ticks(kinds: Range<usize>) -> u64 {
    let text = fs::read_to_string("/proc/stat").unwrap_or_else(|err| fail(err));
    let line = text.lines().next().unwrap_or_default();
    let fields = line
        .split_whitespace()
        .skip(1 + kinds.start)
        .take(kinds.len());
    fields.filter_map(|field| field.parse::<u64>().ok()).sum()
}

fn stat_files() {
    let before = system_ticks(0..3);
    compute(ms(120));
    sys::wait(sys::spawn(|| {
        compute(ms(60));
        0
    }));
    let field = |number| ms(10 * stat_field("/proc/self/stat", number));
    let usage = Usage::of(RUSAGE_SELF);
    within(
        field(14) + field(15),
        usage.total() - ms(30),
        clock(CLOCK_PROCESS),
        "utime and stime",
    );
    let children = Usage::of(RUSAGE_CHILDREN).total();
    within(
        field(16) + field(17),
        children - ms(20),
        children,
        "cutime and cstime",
    );
    // Of 180 ms, for a busy host takes ticks away.
    within(
        ms(10 * (system_ticks(0..3) - before)),
        ms(60),
        Duration::MAX,
        "/proc/stat",
    );
}

static SIGNALS: AtomicU32 = AtomicU32::new(0);

extern "C" fn count(_: c_int) {
    SIGNALS.fetch_add(1, Ordering::SeqCst);
}

/// Computes until the first signal or for `limit`, and returns how long the
/// process had run by then. Linux counts ticks for what sends the signals,
/// of which an emulated machine loses some, so they may come late.
fn until_signal(limit: Duration) -> Duration {
    loop {
        let came = SIGNALS.load(Ordering::SeqCst) != 0;
        let now = clock(CLOCK_PROCESS);
        if came || now > limit {
            return now;
        }
        compute(ms(1));
    }
}

/// Microseconds between signals and to the next; returns the old ones.
fn set_timer(which: u64, interval: i64, value: i64) -> [i64; 2] {
    let (new, mut old) = ([0, interval, 0, value], [-1i64; 4]);
    let args = [which, new.as_ptr() as u64, &mut old as *mut [i64; 4] as u64];
    must(call(Sys::setitimer, args), "setitimer");
    [old[0] * 1_000_000 + old[1], old[2] * 1_000_000 + old[3]]
}

fn timer(which: u64) -> [i64; 2] {
    let mut old = [-1i64; 4];
    let args = [which, &mut old as *mut [i64; 4] as u64];
    must(call(Sys::getitimer, args), "getitimer");
    [old[0] * 1_000_000 + old[1], old[2] * 1_000_000 + old[3]]
}

fn timers() {
    for (which, signal, name) in [
        (VIRTUAL, SIGVTALRM, "ITIMER_VIRTUAL"),
        (PROF, SIGPROF, "ITIMER_PROF"),
    ] {
        SIGNALS.store(0, Ordering::SeqCst);
        sys::set_handler(signal, count as *const () as usize, sys::SA_RESTART);
        let signals = || SIGNALS.load(Ordering::SeqCst);

        expect(set_timer(which, 0, 60_000), [0, 0], name);
        thread::sleep(ms(90));
        expect(signals(), 0, &format!("{name} while asleep"));
        let left = timer(which)[1];
        expect(
            (20_000..=70_000).contains(&left),
            true,
            &format!("{name} left {left}"),
        );
        isolated(|| expect(timer(which), [0, 0], "a child's timer"));
        let start = clock(CLOCK_PROCESS);
        let ran = until_signal(start + ms(500)) - start;
        within(ran, ms(20), ms(500), &format!("{name} due"));
        compute(ms(70));
        expect(signals(), 1, &format!("{name} once"));
        expect(timer(which), [0, 0], &format!("{name} when done"));

        // A tick of Linux that finds the timer due more than once says so
        // once, and a busy host takes ticks away.
        set_timer(which, 20_000, 20_000);
        let start = clock(CLOCK_PROCESS);
        while signals() < 4 && clock(CLOCK_PROCESS) - start < ms(2000) {
            compute(ms(20));
        }
        let most = (clock(CLOCK_PROCESS) - start).as_millis() as u32 / 20 + 2;
        let old = set_timer(which, 0, 0);
        expect(
            (19_000..=24_000).contains(&old[0]),
            true,
            &format!("{name} interval {}", old[0]),
        );
        let count = signals() - 1;
        expect(
            (3..=most).contains(&count),
            true,
            &format!("{name} again and again, {count} times of {most}"),
        );
        let seen = signals();
        compute(ms(50));
        expect(signals(), seen, &format!("{name} once taken back"));
    }
    // Time in the kernel is not for ITIMER_VIRTUAL.
    SIGNALS.store(0, Ordering::SeqCst);
    set_timer(VIRTUAL, 0, 80_000);
    toil(ms(120));
    expect(SIGNALS.load(Ordering::SeqCst), 0, "ITIMER_VIRTUAL in calls");
}

/// `RLIMIT_CPU`: `SIGXCPU` at the soft limit and each second after it, and
/// `SIGKILL` at the hard one. A child has the limits of its parent, but
/// time of its own.
fn limits() {
    let set_limits = |soft: u64, hard: u64| {
        let limit = [soft, hard];
        let args = [0, RLIMIT_CPU, limit.as_ptr() as u64, 0];
        must(call(Sys::prlimit64, args), "prlimit64");
    };
    let caught = sys::spawn(|| {
        sys::set_handler(SIGXCPU, count as *const () as usize, 0);
        set_limits(1, 60);
        within(until_signal(ms(4000)), ms(950), ms(4000), "SIGXCPU");
        compute(ms(30));
        expect(SIGNALS.load(Ordering::SeqCst), 1, "SIGXCPU once");
        let mut limit = [0u64; 2];
        let args = [0, RLIMIT_CPU, 0, limit.as_mut_ptr() as u64];
        must(call(Sys::prlimit64, args), "prlimit64");
        expect(limit, [2, 60], "the limit for the next");
        0
    });
    let killed = sys::spawn(|| {
        set_limits(1, 1);
        let child = sys::spawn(|| {
            compute(ms(4000));
            0
        });
        let end = sys::term_signal(sys::wait(child));
        expect(end, Some(sys::SIGKILL), "the end at a hard limit");
        0
    });
    expect(sys::exit_code(sys::wait(caught)), Some(0), "SIGXCPU once");
    expect(sys::exit_code(sys::wait(killed)), Some(0), "a hard limit");
}
