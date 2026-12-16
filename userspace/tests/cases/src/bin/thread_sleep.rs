//! The raw clock_nanosleep call cannot sleep on the calling thread's CPU clock.

use cases::identity::expect;
use cases::raw::{call, Sys, EOPNOTSUPP};

fn main() {
    const CLOCK_THREAD_CPUTIME_ID: u64 = 3;
    let ts = [0u64; 2];
    expect(
        call(
            Sys::clock_nanosleep,
            [CLOCK_THREAD_CPUTIME_ID, 0, ts.as_ptr() as u64, 0],
        ),
        Err(EOPNOTSUPP),
        "sleep on thread CPU time",
    );
}
