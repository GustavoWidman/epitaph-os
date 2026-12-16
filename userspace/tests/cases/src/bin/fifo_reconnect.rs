//! A FIFO reader remembers whether it has seen a writer since its own open.

use std::fs::{self, File, OpenOptions};
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;

use cases::ev::O_NONBLOCK;
use cases::identity::{expect, must};
use cases::raw::{at, call, text, Sys, CWD};
use cases::supervise::{ready, POLLHUP, POLLIN};

const S_IFIFO: u64 = 0o010000;

fn main() {
    let path = "/tmp/fifo-reconnect";
    let name = text(path);
    must(
        call(Sys::mknodat, [CWD, at(&name), S_IFIFO | 0o600, 0]),
        "FIFO",
    );
    let open = |read| {
        must(
            OpenOptions::new()
                .read(read)
                .write(!read)
                .custom_flags(O_NONBLOCK)
                .open(path),
            "open FIFO",
        )
    };
    let poll = |file: &File| ready(file.as_raw_fd(), POLLIN);
    let first = open(true);
    drop(open(false));
    let second = open(true);
    expect(
        (poll(&first), poll(&second)),
        (POLLHUP, 0),
        "old and new readers",
    );
    let writer = open(false);
    expect((poll(&first), poll(&second)), (0, 0), "writer returns");
    drop(writer);
    expect(
        (poll(&first), poll(&second)),
        (POLLHUP, POLLHUP),
        "writer leaves again",
    );
    must(fs::remove_file(path), "unlink");
}
