//! Signal-driven I/O on sockets and pipes: who gets `SIGIO`, and when.

use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicU32, Ordering};

use cases::fail;
use cases::identity::{expect, must};
use cases::raw::{call, Sys, EINVAL, ENOTTY, ESRCH};
use cases::sys;

const FIOASYNC: u64 = 0x5452;
const F_GETFL: u64 = 3;
const F_SETFL: u64 = 4;
const F_SETOWN: u64 = 8;
const F_GETOWN: u64 = 9;
const F_SETOWN_EX: u64 = 15;
const F_GETOWN_EX: u64 = 16;
const F_OWNER_PID: i32 = 1;
const F_OWNER_PGRP: i32 = 2;
const O_ASYNC: u64 = 0o20000;
const SIGIO: i32 = 29;

static HEARD: AtomicU32 = AtomicU32::new(0);

extern "C" fn heard(_signal: i32) {
    HEARD.fetch_add(1, Ordering::SeqCst);
}

/// How many signals came since the last time it was asked.
fn signals() -> u32 {
    HEARD.swap(0, Ordering::SeqCst)
}

fn fcntl(file: &impl AsRawFd, command: u64, arg: u64) -> Result<u64, i32> {
    call(Sys::fcntl, [file.as_raw_fd() as u64, command, arg])
}

fn set_async(file: &impl AsRawFd, on: i32) -> Result<u64, i32> {
    let args = [file.as_raw_fd() as u64, FIOASYNC, &raw const on as u64];
    call(Sys::ioctl, args)
}

fn owner(file: &impl AsRawFd) -> [i32; 2] {
    let mut owner = [0i32; 2];
    let address = &raw mut owner as u64;
    must(fcntl(file, F_GETOWN_EX, address), "F_GETOWN_EX");
    owner
}

fn ok<T>(result: std::io::Result<T>, what: &str) -> T {
    result.unwrap_or_else(|err| fail(format!("{what}: {err}")))
}

fn chosen_signal() {
    const F_SETSIG: u64 = 10;
    const F_GETSIG: u64 = 11;
    let (read, write) = sys::pipe_pair();
    let pid = std::process::id();
    cases::signals::block(&[sys::SIGUSR1, SIGIO]);
    expect(fcntl(&read, F_GETSIG, 0), Ok(0), "default signal");
    expect(fcntl(&read, F_SETSIG, 65), Err(EINVAL), "invalid signal");
    must(fcntl(&read, F_SETSIG, sys::SIGUSR1 as u64), "choose signal");
    expect(
        fcntl(&read, F_GETSIG, 0),
        Ok(sys::SIGUSR1 as u64),
        "chosen signal",
    );
    let thread = [0u32, pid];
    must(
        fcntl(&read, F_SETOWN_EX, thread.as_ptr() as u64),
        "own as a thread",
    );
    expect(owner(&read), [0, pid as i32], "thread owner");
    must(fcntl(&read, F_SETFL, O_ASYNC), "asynchronous pipe");
    ok(sys::write_all(write, b"a"), "write");
    let info = cases::signals::take(sys::SIGUSR1);
    expect(
        (info.code, info.first, info.value),
        (1, 0x41, read as u64),
        "POLL_IN, band and fd",
    );
    let mut byte = 0u8;
    must(
        call(Sys::read, [read as u64, &raw mut byte as u64, 1]),
        "drain pipe",
    );
    assert!(!cases::signals::pending(sys::SIGUSR1));
    must(fcntl(&read, F_SETSIG, 0), "reset");
    ok(sys::write_all(write, b"b"), "write");
    expect(cases::signals::take(SIGIO).code, 128, "default SIGIO");
}

/// A process and a group own a file until somebody has waited for the last of
/// them.
fn owner_that_ended() {
    let (read, _write) = sys::pipe_pair();
    let get = || fcntl(&read, F_GETOWN, 0).map(|owner| owner as i32);
    let child = sys::spawn(|| 0);
    let args = [child as u64, child as u64];
    must(call(Sys::setpgid, args), "a group of the child's own");
    for kind in [F_OWNER_PID, F_OWNER_PGRP] {
        let chosen = [kind, child];
        let address = &raw const chosen as u64;
        must(fcntl(&read, F_SETOWN_EX, address), "F_SETOWN_EX");
        expect(owner(&read), chosen, "a child that owns it");
    }
    expect(sys::exit_code(sys::wait(child)), Some(0), "the child");
    expect(get(), Ok(0), "a group that is gone");
    expect(owner(&read), [F_OWNER_PGRP, 0], "a group that is gone");

    let child = sys::spawn(|| 0);
    must(fcntl(&read, F_SETOWN, child as u64), "F_SETOWN");
    expect(get(), Ok(child), "a child");
    expect(sys::exit_code(sys::wait(child)), Some(0), "the child");
    expect(get(), Ok(0), "a child that is gone");
    expect(owner(&read), [F_OWNER_PID, 0], "a child that is gone");
}

fn main() {
    cases::identity::isolated(chosen_signal);
    sys::set_handler(SIGIO, heard as *const () as usize, 0);
    let me = std::process::id() as i32;
    let (mut near, mut far) = ok(UnixStream::pair(), "socketpair");

    expect(owner(&near)[1], 0, "the owner of a new socket");
    must(set_async(&near, 1), "FIOASYNC");
    let flags = must(fcntl(&near, F_GETFL, 0), "F_GETFL");
    expect(flags & O_ASYNC, O_ASYNC, "the flag FIOASYNC sets");
    ok(far.write_all(b"a"), "write");
    expect(signals(), 0, "signals without an owner");

    must(fcntl(&near, F_SETOWN, me as u64), "F_SETOWN");
    expect(owner(&near), [F_OWNER_PID, me], "the owner");
    ok(far.write_all(b"b"), "write");
    expect(signals() > 0, true, "a signal for what arrived");
    let mut bytes = [0; 8];
    expect(ok(near.read(&mut bytes), "read"), 2, "what arrived");
    signals();

    // The whole group owns it.
    must(call(Sys::setpgid, [0, 0]), "setpgid");
    let group = [F_OWNER_PGRP, me];
    let address = &raw const group as u64;
    must(fcntl(&near, F_SETOWN_EX, address), "F_SETOWN_EX");
    expect(owner(&near), group, "a group that owns it");
    ok(far.write_all(b"c"), "write");
    expect(signals() > 0, true, "a signal to the group");

    must(set_async(&near, 0), "FIOASYNC off");
    ok(far.write_all(b"d"), "write");
    expect(signals(), 0, "signals once turned off");

    // The same through the flag, on a pipe.
    let (read, write) = sys::pipe_pair();
    must(fcntl(&read, F_SETOWN, me as u64), "F_SETOWN");
    must(fcntl(&read, F_SETFL, O_ASYNC), "F_SETFL");
    ok(sys::write_all(write, b"e"), "write");
    expect(signals() > 0, true, "a signal for a pipe");

    expect(
        fcntl(&near, F_SETOWN, 1 << 30),
        Err(ESRCH),
        "an owner that is not there",
    );
    let least = i64::from(i32::MIN) as u64;
    expect(fcntl(&near, F_SETOWN, least), Err(EINVAL), "no such group");
    owner_that_ended();
    let null = ok(std::fs::File::open("/dev/null"), "/dev/null");
    expect(set_async(&null, 1), Err(ENOTTY), "a device without signals");
}
