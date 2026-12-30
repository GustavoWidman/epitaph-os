//! `clock_nanosleep` on clocks of CPU time: a thread sleeps until other
//! threads have run for as long as it asks.

use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::time::Duration;

use cases::cputime::{clock, clock_of, clock_of_thread, compute, CLOCK_PROCESS};
use cases::identity::{expect, must};
use cases::ipc::{until, until_asleep};
use cases::raw::{call, Sys, EFAULT, EINTR, EINVAL};
use cases::signals::interrupt_after;
use cases::sys;
use cases::timers::ABSTIME;

const SIGCONT: i32 = 18;
const SIGSTOP: i32 = 19;
const WUNTRACED: i32 = 2;
const WNOHANG: i32 = 1;

const HOUR: Duration = Duration::from_secs(3600);

fn millis(millis: u64) -> Duration {
    Duration::from_millis(millis)
}

fn sleep(id: i32, flags: u64, time: Duration, left: Option<&mut [i64; 2]>) -> Result<u64, i32> {
    let time = [time.as_secs() as i64, time.subsec_nanos().into()];
    let left = left.map_or(0, |left| left.as_mut_ptr() as u64);
    let args = [id as u64, flags, time.as_ptr() as u64, left];
    call(Sys::clock_nanosleep, args)
}

/// Sleeps that end at once, and those that the kernel refuses.
fn at_once() {
    let zero = Duration::ZERO;
    expect(sleep(CLOCK_PROCESS, 0, zero, None), Ok(0), "no time");
    let past = clock(CLOCK_PROCESS);
    let slept = sleep(CLOCK_PROCESS, ABSTIME, past, None);
    expect(slept, Ok(0), "until a time in the past");
    let tid = must(call(Sys::gettid, []), "gettid") as i32;
    for (id, what) in [
        (clock_of_thread(0), "on the thread's own clock"),
        (clock_of_thread(tid), "on the same by its number"),
        (clock_of(i32::MAX >> 4), "on the clock of nobody"),
        (10, "on a clock that does not exist"),
    ] {
        expect(sleep(id, 0, zero, None), Err(EINVAL), what);
    }
    let bad = [0i64, 1_000_000_000];
    let id = CLOCK_PROCESS as u64;
    let slept = call(Sys::clock_nanosleep, [id, 0, bad.as_ptr() as u64, 0]);
    expect(slept, Err(EINVAL), "for a second of nanoseconds");
    let slept = call(Sys::clock_nanosleep, [id, 0, 8, 0]);
    expect(slept, Err(EFAULT), "for a time that is not there");
}

/// Another thread spends the time that this one sleeps for.
fn beside_a_thread() {
    let (tid, is_done) = (AtomicI32::new(0), AtomicBool::new(false));
    std::thread::scope(|scope| {
        scope.spawn(|| {
            let own = must(call(Sys::gettid, []), "gettid");
            tid.store(own as i32, Ordering::Relaxed);
            while !is_done.load(Ordering::Relaxed) {
                compute(millis(1));
            }
        });
        until("a thread's start", || tid.load(Ordering::Relaxed) != 0);
        let thread = clock_of_thread(tid.load(Ordering::Relaxed));
        for id in [CLOCK_PROCESS, thread, clock_of(std::process::id() as i32)] {
            let end = clock(id) + millis(30);
            let mut left = [7; 2];
            let slept = sleep(id, 0, millis(30), Some(&mut left));
            expect(slept, Ok(0), "for a time");
            expect(clock(id) >= end, true, "the time has passed");
            expect(left, [7; 2], "nothing is told of what is left");
            let end = clock(id) + millis(30);
            expect(sleep(id, ABSTIME, end, None), Ok(0), "until a time");
            expect(clock(id) >= end, true, "the time has come");
        }
        is_done.store(true, Ordering::Relaxed);
    });
}

/// Nobody spends any time, so only a signal ends the sleep.
fn interrupted() {
    let mut left = [0; 2];
    interrupt_after(millis(20));
    let slept = sleep(CLOCK_PROCESS, 0, HOUR, Some(&mut left));
    expect(slept, Err(EINTR), "a sleep that a handler ends");
    let left = Duration::new(left[0] as u64, left[1] as u32);
    let range = HOUR - Duration::from_secs(1)..=HOUR;
    expect(range.contains(&left), true, "what is left");
    let mut left = [7; 2];
    interrupt_after(millis(20));
    let slept = sleep(CLOCK_PROCESS, ABSTIME, HOUR, Some(&mut left));
    expect(slept, Err(EINTR), "one until a time that a handler ends");
    expect(left, [7; 2], "nothing is told of what is left of that");
}

/// A child sleeps on the clock of its parent. A stop in the middle does not
/// make the sleep begin anew.
fn stopped() {
    // Long, as the host may take the CPU from this thread at any point, and
    // that counts too.
    let half = millis(200);
    let id = clock_of(std::process::id() as i32);
    let child = sys::spawn(|| match sleep(id, 0, half * 2, None) {
        Ok(0) => 0,
        _ => 1,
    });
    until_asleep(child);
    compute(half);
    let status = |options| {
        let mut status = 0;
        // SAFETY: the pointer is to the status.
        let found = unsafe { sys::waitpid(child, &mut status, options) };
        (found == child).then_some(status)
    };
    expect(status(WNOHANG), None, "the child still sleeps");
    // SAFETY: the signals go to the child.
    unsafe { sys::kill(child, SIGSTOP) };
    let stopped = Some(SIGSTOP << 8 | 0x7f);
    expect(status(WUNTRACED), stopped, "the child stops");
    let anew = clock(id) + half * 2;
    // SAFETY: as before.
    unsafe { sys::kill(child, SIGCONT) };
    // The sleep ends at a tick that finds this thread on its CPU.
    let ended = loop {
        let ended = status(WNOHANG);
        expect(clock(id) < anew, true, "the child goes on with its sleep");
        if let Some(ended) = ended {
            break ended;
        }
        compute(millis(1));
    };
    expect(sys::exit_code(ended), Some(0), "the child");
}

fn main() {
    at_once();
    beside_a_thread();
    interrupted();
    stopped();
}
