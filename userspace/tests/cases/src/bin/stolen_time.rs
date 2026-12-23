//! A thread that has a CPU to itself runs for all the time that passes but
//! what the host of the virtual machine takes. `/proc/stat` counts that apart,
//! and the clock of the thread leaves it out.

use std::time::{Duration, Instant};

use cases::cputime::{clock, stolen};
use cases::{cpu, fail};

const CLOCK_THREAD_CPUTIME_ID: i32 = 3;
/// How long the thread runs, and before that, for Linux to count what was
/// stolen earlier: it does so in the ticks of a CPU that runs something.
const LENGTH: Duration = Duration::from_millis(500);
const LEAD: Duration = Duration::from_millis(50);
/// The column has whole ticks of 10 ms, and is late by one or two.
const SLACK: Duration = Duration::from_millis(50);

fn run_for(length: Duration) {
    let start = Instant::now();
    while start.elapsed() < length {
        cpu::spin(1 << 10);
    }
}

fn main() {
    let one = cpu::usable()[0];
    cpu::pin(one);
    run_for(LEAD);
    let start = Instant::now();
    let (ran, taken) = (clock(CLOCK_THREAD_CPUTIME_ID), stolen(one));
    run_for(LENGTH);
    let ran = clock(CLOCK_THREAD_CPUTIME_ID) - ran;
    let taken = stolen(one).checked_sub(taken);
    let passed = start.elapsed();
    let taken = taken.unwrap_or_else(|| fail("the time stolen from a CPU went back"));
    if ran + taken > passed + SLACK {
        fail(format!(
            "a thread ran for {ran:?} of {passed:?}, of which {taken:?} were stolen"
        ));
    }
}
