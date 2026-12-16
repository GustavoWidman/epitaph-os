//! A blocking eventfd writer can proceed once a reader makes room for its whole value.

use std::thread;
use std::time::Duration;

use cases::ev::{read_bytes, write_bytes};
use cases::identity::{expect, must};
use cases::raw::{call, Sys};
use cases::supervise::close;

fn main() {
    let fd = must(call(Sys::eventfd2, [0, 0]), "eventfd") as i32;
    let full = u64::MAX - 1;
    expect(write_bytes(fd, &full.to_ne_bytes()), 8, "fill counter");
    let writer = thread::spawn(move || write_bytes(fd, &2u64.to_ne_bytes()));
    thread::sleep(Duration::from_millis(10));
    assert!(!writer.is_finished(), "write completed without room");
    let take = || {
        let mut value = [0; 8];
        expect(read_bytes(fd, &mut value), 8, "read");
        u64::from_ne_bytes(value)
    };
    expect(take(), full, "before waiting write");
    expect(writer.join().expect("writer"), 8, "waiting write");
    expect(take(), 2, "after waiting write");
    close(fd);
}
