//! Pipes, eventfds, timers and signalfds, as the programs use them that go on
//! under one kernel after another.

use std::fs::File;
use std::io::{pipe, PipeReader, PipeWriter, Read};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::time::Duration;

use cases::ev::epoll_add;
use cases::identity::{expect, must};
use cases::raw::{call, Sys};

use crate::together::{at, out, timespec, Answer};

pub const REALTIME: u64 = 0;
pub const O_NONBLOCK: i32 = 0o4000;
pub const EFD_SEMAPHORE: u64 = 1;
pub const ABSOLUTE: u64 = 1;
pub const IN: u64 = 1;
pub const OUT: u64 = 4;
pub const ERR: u64 = 8;
pub const HUP: u64 = 0x10;

pub fn number<T: AsRawFd>(file: &T) -> u64 {
    file.as_raw_fd() as u64
}

/// A file for the descriptor that a call returned.
pub fn file(made: Answer, what: &str) -> File {
    let descriptor = must(made, what) as i32;
    // SAFETY: the call made it for the caller alone.
    unsafe { OwnedFd::from_raw_fd(descriptor) }.into()
}

pub fn read(file: &impl AsRawFd, into: &mut [u8]) -> Answer {
    call(Sys::read, [number(file), out(into), into.len() as u64])
}

pub fn write(file: &impl AsRawFd, bytes: &[u8]) -> Answer {
    call(Sys::write, [number(file), at(bytes), bytes.len() as u64])
}

/// The 64 bits that an eventfd or a timerfd has.
pub fn read_count(file: &impl AsRawFd) -> Answer {
    let mut count = [0; 8];
    expect(read(file, &mut count)?, 8, "the length of a count");
    Ok(u64::from_ne_bytes(count))
}

pub fn add(eventfd: &impl AsRawFd, count: u64) -> Answer {
    write(eventfd, &count.to_ne_bytes())
}

/// Waits for `events`, and returns those that came.
pub fn poll(file: &impl AsRawFd, events: u64) -> Answer {
    let mut polled = [file.as_raw_fd(), events as i32];
    let count = call(Sys::ppoll, [out(&mut polled), 1, 0, 0, 0])?;
    expect(count, 1, "how many files are ready");
    Ok(polled[1] as u64 >> 16)
}

pub fn eventfd(count: u64, flags: u64) -> File {
    let made = file(call(Sys::eventfd2, [0, flags]), "eventfd2");
    if count > 0 {
        expect(add(&made, count), Ok(8), "a write to an eventfd");
    }
    made
}

pub fn epoll() -> File {
    file(call(Sys::epoll_create1, [0]), "epoll_create1")
}

/// Has `epoll` tell of `events` at `file`, with this `data`.
pub fn watch(epoll: &File, file: &impl AsRawFd, events: u32, data: u64) {
    epoll_add(epoll.as_raw_fd(), file.as_raw_fd(), events, data);
}

pub fn timerfd(clock: u64) -> File {
    let flags = O_NONBLOCK as u64;
    file(call(Sys::timerfd_create, [clock, flags]), "timerfd_create")
}

/// Sets `timer` to `value`, and then every `interval`.
pub fn set(timer: &File, flags: u64, value: Duration, interval: Duration) {
    let [[a, b], [c, d]] = [interval, value].map(timespec);
    let setting = [a, b, c, d];
    let args = [number(timer), flags, at(&setting), 0];
    must(call(Sys::timerfd_settime, args), "timerfd_settime");
}

pub fn realtime() -> Duration {
    let mut now = [0; 2];
    must(
        call(Sys::clock_gettime, [REALTIME, out(&mut now)]),
        "the time",
    );
    Duration::new(now[0], now[1] as u32)
}

pub fn signalfd(signal: i32, flags: i32) -> File {
    let set = 1u64 << (signal - 1);
    must(call(Sys::rt_sigprocmask, [0, at(&set), 0, 8]), "the mask");
    let made = call(Sys::signalfd4, [u64::MAX, at(&set), 8, flags as u64]);
    file(made, "signalfd4")
}

pub fn read_signal(signals: &File) -> Answer {
    let mut info = [0; 128];
    expect(read(signals, &mut info)?, 128, "the length of a signal");
    Ok(info[0].into())
}

pub fn new_pipe() -> (PipeReader, PipeWriter) {
    must(pipe(), "pipe")
}

pub fn read_all(mut reader: &PipeReader, count: usize) -> Vec<u8> {
    let mut bytes = vec![0; count];
    must(reader.read_exact(&mut bytes), "reading a pipe");
    bytes
}

/// Closes all but the first three descriptors and `kept`. The end of a pipe
/// comes only once nobody has the other side.
pub fn keep_only(kept: &[u64]) {
    for descriptor in (3..200).filter(|one| !kept.contains(one)) {
        let _ = call(Sys::close, [descriptor]);
    }
}
