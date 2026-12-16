//! A thread that wakes up takes the CPU from one that never sleeps, and one
//! that naps all the time gets no more of it than its part.

use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::Barrier;
use std::thread;
use std::time::{Duration, Instant};

use cases::cputime::clock;
use cases::{cpu, fail};

const CLOCK_THREAD_CPUTIME_ID: i32 = 3;

fn main() {
    let one = cpu::usable()[0];
    cpu::pin(one);
    wakes_at_once();
    naps_earn_nothing();
}

/// Runs `test` next to a thread on the same CPU that never sleeps. Returns
/// what the CPU ran of that.
fn next_to_a_hog(test: impl FnOnce()) -> Duration {
    let (start, is_over) = (Barrier::new(2), AtomicBool::new(false));
    thread::scope(|scope| {
        let hog = scope.spawn(|| {
            start.wait();
            let began = clock(CLOCK_THREAD_CPUTIME_ID);
            while !is_over.load(Relaxed) {
                cpu::spin(1 << 10);
            }
            clock(CLOCK_THREAD_CPUTIME_ID) - began
        });
        start.wait();
        test();
        is_over.store(true, Relaxed);
        hog.join().unwrap_or_else(|_| fail("the hog panicked"))
    })
}

fn wakes_at_once() {
    const PERIOD: Duration = Duration::from_millis(3);
    let mut late = Vec::new();
    next_to_a_hog(|| {
        for _ in 0..80 {
            let due = Instant::now() + PERIOD;
            thread::sleep(PERIOD);
            late.push(due.elapsed());
        }
    });
    late.sort();
    let median = late[late.len() / 2];
    if median >= Duration::from_millis(2) {
        fail(format!("a thread that woke up waited {median:?} for a hog"));
    }
}

fn naps_earn_nothing() {
    let mut napper = Duration::ZERO;
    let hog = next_to_a_hog(|| {
        let began = clock(CLOCK_THREAD_CPUTIME_ID);
        let start = Instant::now();
        while start.elapsed() < Duration::from_millis(600) {
            let work = clock(CLOCK_THREAD_CPUTIME_ID) + Duration::from_millis(2);
            while clock(CLOCK_THREAD_CPUTIME_ID) < work {
                cpu::spin(1 << 10);
            }
            thread::sleep(Duration::from_micros(200));
        }
        napper = clock(CLOCK_THREAD_CPUTIME_ID) - began;
    });
    let part = napper.as_secs_f64() / (napper + hog).as_secs_f64();
    if !(0.3..0.6).contains(&part) {
        fail(format!(
            "a thread that naps got {napper:?} of a CPU, and one that does not {hog:?}"
        ));
    }
}
