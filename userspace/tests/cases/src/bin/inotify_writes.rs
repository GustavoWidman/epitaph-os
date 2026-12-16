//! File allocation and writes submitted through io_uring reach file watchers.

use std::fs::{self, File};
use std::os::fd::AsRawFd;

use cases::identity::{expect, must};
use cases::raw::{call, Sys};
use cases::uring::{Op, Ring, Sqe};
use cases::watches::{shown, Inotify, IN_MODIFY};

fn main() {
    let path = "/tmp/inotify-writes";
    let file = must(File::create(path), "file");
    let ring = Ring::new(2);
    let notify = Inotify::open();
    let watches = [(notify.add(path, IN_MODIFY), "file")];
    let check = |what| {
        expect(
            shown(&notify.events(), &watches),
            "file: MODIFY".into(),
            what,
        )
    };
    must(
        call(Sys::fallocate, [file.as_raw_fd() as u64, 0, 0, 4096]),
        "allocate",
    );
    check("fallocate");
    let write = Sqe::new(Op::WRITE, 1).on(&file).from(b"changed");
    expect(ring.run(write), 7, "write");
    check("io_uring");
    must(fs::remove_file(path), "unlink");
}
