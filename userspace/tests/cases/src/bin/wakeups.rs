//! A thread that wakes up takes the CPU from one that never sleeps, and one
//! that naps all the time gets no more of it than its part.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::sync::Barrier;
use std::thread;
use std::time::{Duration, Instant};

use cases::cputime::clock;
use cases::{cpu, fail};

const CLOCK_THREAD_CPUTIME_ID: i32 = 3;
/// The spins between two looks of the hog at the clock.
const TURN: u64 = 1 << 10;

fn main() {
    let one = cpu::usable()[0];
    cpu::pin(one);
    wakes_at_once();
    naps_earn_nothing();
}

/// Runs `test` next to a thread on the same CPU that never sleeps, and calls
/// `turn` over and over. Returns what the CPU ran of that thread.
fn next_to_a_hog(turn: impl Fn() + Send, test: impl FnOnce()) -> Duration {
    let (start, is_over) = (Barrier::new(2), AtomicBool::new(false));
    thread::scope(|scope| {
        let (start, is_over) = (&start, &is_over);
        let hog = scope.spawn(move || {
            start.wait();
            let began = clock(CLOCK_THREAD_CPUTIME_ID);
            while !is_over.load(Relaxed) {
                turn();
            }
            clock(CLOCK_THREAD_CPUTIME_ID) - began
        });
        start.wait();
        test();
        is_over.store(true, Relaxed);
        hog.join().unwrap_or_else(|_| fail("the hog panicked"))
    })
}

/// A thread that has to wait for the hog waits for the end of its turn, every
/// time, and the hog works all the while. The clock of a virtual machine can
/// wake the thread late as well, but the hog's CPU stands still then too, so
/// what counts is the work of the hog and not the time. A thread that need not
/// wait lets it work for a small part of a millisecond.
fn wakes_at_once() {
    const PERIOD: Duration = Duration::from_millis(1);
    const NAPS: usize = 80;
    let millisecond = cpu::spins_in(Duration::from_millis(1));
    let began = Instant::now();
    // When the nap is over, in nanoseconds, and what the hog did since.
    let (due, spins) = (AtomicU64::new(u64::MAX), AtomicU64::new(0));
    let nanoseconds = |time: Duration| time.as_nanos() as u64;
    let turn = || {
        cpu::spin(TURN);
        if nanoseconds(began.elapsed()) > due.load(Relaxed) {
            spins.fetch_add(TURN, Relaxed);
        }
    };
    let mut waits = Vec::new();
    next_to_a_hog(turn, || {
        for _ in 0..NAPS {
            spins.store(0, Relaxed);
            due.store(nanoseconds(began.elapsed() + PERIOD), Relaxed);
            thread::sleep(PERIOD);
            due.store(u64::MAX, Relaxed);
            waits.push(spins.load(Relaxed));
        }
    });
    waits.sort();
    let work = waits[NAPS / 2] as f64 / millisecond as f64;
    if work >= 0.5 {
        fail(format!(
            "a hog worked for {work:.1} ms before a thread that woke up ran"
        ));
    }
}

fn naps_earn_nothing() {
    let mut napper = Duration::ZERO;
    let hog = next_to_a_hog(
        || _ = cpu::spin(TURN),
        || {
            let began = clock(CLOCK_THREAD_CPUTIME_ID);
            let start = Instant::now();
            while start.elapsed() < Duration::from_millis(600) {
                let work = clock(CLOCK_THREAD_CPUTIME_ID) + Duration::from_millis(2);
                while clock(CLOCK_THREAD_CPUTIME_ID) < work {
                    cpu::spin(TURN);
                }
                thread::sleep(Duration::from_micros(200));
            }
            napper = clock(CLOCK_THREAD_CPUTIME_ID) - began;
        },
    );
    let part = napper.as_secs_f64() / (napper + hog).as_secs_f64();
    if !(0.3..0.6).contains(&part) {
        fail(format!(
            "a thread that naps got {napper:?} of a CPU, and one that does not {hog:?}"
        ));
    }
}
