//! A null pathname selects futimens only with a file descriptor.

use cases::identity::expect;
use cases::raw::{call, Sys, EFAULT};

fn main() {
    let args = [(-100i64) as u64, 0, 0, 0];
    expect(
        call(Sys::utimensat, args),
        Err(EFAULT),
        "utimensat without a path or descriptor",
    );
}
