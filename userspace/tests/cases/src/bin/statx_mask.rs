//! The high bit of the statx request mask is reserved.

use cases::identity::expect;
use cases::raw::{call, Sys, EINVAL};

fn main() {
    let mut stat = [0u64; 32];
    let args = [
        (-100i64) as u64,
        c".".as_ptr() as u64,
        0,
        1 << 31,
        stat.as_mut_ptr() as u64,
    ];
    expect(call(Sys::statx, args), Err(EINVAL), "reserved statx mask");
}
