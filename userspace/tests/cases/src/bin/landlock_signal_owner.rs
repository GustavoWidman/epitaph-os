//! Landlock: a confined thread may have the signals of a file sent to its own
//! process, whose other threads took no limits.

use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::thread;
use std::time::Duration;

use cases::identity::{expect, must};
use cases::landlock::{Rules, SIGNAL};
use cases::pty;
use cases::raw::{call, Sys};
use cases::signals::{block, take_within};
use cases::{fail, sys};

const SIGIO: i32 = 29;
const F_SETOWN: u64 = 8;
const FIOASYNC: u64 = 0x5452;

fn main() {
    block(&[SIGIO]);
    // SAFETY: plain libc call.
    let process = unsafe { sys::getpid() } as u64;
    let (read, write) = sys::pipe_pair();
    // SAFETY: the pipe is new and nothing else closes it.
    let read = unsafe { OwnedFd::from_raw_fd(read) };
    let fd = read.as_raw_fd();
    let asking = thread::spawn(move || {
        Rules::new(0, 0, SIGNAL).enforce();
        must(call(Sys::fcntl, [fd as u64, F_SETOWN, process]), "F_SETOWN");
        must(pty::set(fd, FIOASYNC, 1), "FIOASYNC");
    });
    if asking.join().is_err() {
        fail("the confined thread panicked");
    }
    must(sys::write_all(write, b"x").map_err(|_| 0), "write");
    let took = take_within(SIGIO, Duration::from_secs(1));
    expect(took.is_some(), true, "the signal for something to read");
}
