//! An oversized write must leave the event counter alone.

use cases::ev::{read_bytes, write_bytes};
use cases::identity::{expect, must};
use cases::raw::{call, Sys, EINVAL};

fn main() {
    let fd = must(call(Sys::eventfd2, [3, 0]), "counter") as i32;
    let values = [1u64, 2];
    let write = call(
        Sys::write,
        [
            fd as u64,
            values.as_ptr() as u64,
            size_of_val(&values) as u64,
        ],
    );
    expect(write, Err(EINVAL), "two values in one write");
    expect(write_bytes(fd, &2u64.to_ne_bytes()), 8, "one value");
    let mut bytes = [0; 16];
    expect(read_bytes(fd, &mut bytes), 8, "a large read");
    expect(&bytes[..8], &5u64.to_ne_bytes()[..], "counter");
}
