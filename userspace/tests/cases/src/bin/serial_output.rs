//! Output of the serial port's terminal: what waits, how much and for whom,
//! what waits for it in turn, and what ends either wait. A machine's line
//! may be fast, so the tests stop the output first.

use std::ffi::c_int;
use std::fs::File;
use std::io;
use std::os::fd::FromRawFd;
use std::time::{Duration, Instant};

use cases::ev::{self, EPOLLOUT};
use cases::identity::{expect, must};
use cases::pty::{self, Termios, ICANON, O_NOCTTY, O_NONBLOCK, O_RDWR, POLLOUT};
use cases::raw::{call, Sys, EAGAIN, EINTR};
use cases::{fail, sys};

#[cfg(target_arch = "aarch64")]
const SERIAL: &str = "/dev/ttyAMA0";
#[cfg(target_arch = "x86_64")]
const SERIAL: &str = "/dev/ttyS0";

const TIOCOUTQ: u64 = 0x5411;
const TIOCSTI: u64 = 0x5412;
const TCSETSW: u64 = 0x5403;
const TCOOFF: u64 = 0;
const TCOON: u64 = 1;
const TCOFLUSH: u64 = 1;
const IXON: u32 = 0o2000;

/// What a serial line holds.
const ALL: usize = 4096;
/// A writer goes on once fewer are left.
const FEW: usize = 256;
const SIGALRM: c_int = 14;
/// How long the output stays stopped for those that wait.
const HELD: Duration = Duration::from_millis(100);

fn main() {
    let line = must(pty::open(SERIAL, O_RDWR | O_NOCTTY), SERIAL);
    let before = pty::termios(line);
    // The console must work again whatever comes of the tests. It may be the
    // line that they stop, so what they say waits until it does.
    let (said, says) = sys::pipe_pair();
    let child = sys::spawn(|| {
        for output in [1, 2] {
            must(call(Sys::dup3, [says as u64, output, 0]), "dup3");
        }
        test(line);
        0
    });
    pty::close(says);
    let status = sys::wait(child);
    // This starts what `^S` has stopped as well, which `TCOON` alone does not.
    flow(line, TCOOFF);
    flow(line, TCOON);
    must(pty::set_termios(line, before), "TCSETS");
    // SAFETY: the descriptor is nobody else's.
    let mut said = unsafe { File::from_raw_fd(said) };
    must(io::copy(&mut said, &mut io::stderr()), "what the tests say");
    if sys::exit_code(status) != Some(0) {
        fail(format!("the tests ended with status {status:#x}"));
    }
}

fn test(line: c_int) {
    let quick = must(
        pty::open(SERIAL, O_RDWR | O_NOCTTY | O_NONBLOCK),
        "without blocking",
    );
    // Bytes go out as they are, and ^S is no input.
    let mut plain = pty::termios(line);
    plain.oflag = 0;
    plain.lflag &= !ICANON;
    plain.iflag |= IXON;
    must(pty::set_termios(line, plain), "TCSETS");

    counts(line, quick);
    readiness(line, quick);
    flushing(line, quick);
    keys(line, quick);
    waiting(line, quick, plain);
    signals(line, quick, plain);
}

fn flow(line: c_int, action: u64) {
    must(pty::control(line, pty::TCXONC, action), "TCXONC");
}

fn unsent(line: c_int) -> usize {
    must(pty::get(line, TIOCOUTQ), "TIOCOUTQ") as usize
}

/// Output of `count` bytes that leaves the cursor at the start of a line.
fn text(count: usize) -> Vec<u8> {
    let line = b"......... ......... ......... .........\r\n";
    let mut text = line.repeat(count / line.len() + 1);
    text.truncate(count);
    let end = count.saturating_sub(2);
    text[end..].copy_from_slice(&b"\r\n"[..count - end]);
    text
}

/// Writes until the line takes no more. Returns how much it took.
fn fill(quick: c_int) -> usize {
    let mut taken = 0;
    loop {
        match pty::write(quick, &text(1000)) {
            Ok(count) => taken += count,
            Err(errno) => {
                expect(errno, EAGAIN, "a write to a full line");
                return taken;
            }
        }
    }
}

/// `TIOCOUTQ` counts what waits.
fn counts(line: c_int, quick: c_int) {
    must(pty::drain(line), "tcdrain");
    expect(unsent(line), 0, "unsent after tcdrain");
    flow(line, TCOOFF);
    expect(
        pty::write(quick, &text(100)),
        Ok(100),
        "a write while stopped",
    );
    expect(unsent(line), 100, "unsent after a write");
    expect(fill(quick), ALL - 100, "what a stopped line takes");
    expect(unsent(line), ALL, "unsent on a full line");
    flow(line, TCOON);
    must(pty::drain(line), "tcdrain");
    expect(unsent(line), 0, "unsent in the end");
}

/// `poll` and `epoll` find a line ready while little is left to send.
fn readiness(line: c_int, quick: c_int) {
    // SAFETY: plain call.
    let watch = unsafe { ev::epoll_create1(0) };
    ev::must(watch as isize, "epoll_create1");
    ev::epoll_add(watch, line, EPOLLOUT, 0);
    let ready = |timeout| {
        let polled = pty::poll(line, timeout) & POLLOUT != 0;
        let watched = !ev::epoll_events(watch, timeout).is_empty();
        expect(polled, watched, "what poll and epoll say");
        polled
    };
    expect(ready(1000), true, "a line with nothing to send");
    flow(line, TCOOFF);
    must(pty::write(quick, &text(FEW - 1)), "write");
    expect(ready(0), true, "a line with little to send");
    must(pty::write(quick, b"\n"), "write");
    expect(ready(0), false, "a line with more to send");
    fill(quick);
    expect(ready(0), false, "a full line");
    after(
        HELD,
        || flow(line, TCOON),
        || {
            expect(ready(5000), true, "a line that goes on");
        },
    );
    pty::close(watch);
}

/// `tcflush` throws away what waits.
fn flushing(line: c_int, quick: c_int) {
    must(pty::drain(line), "tcdrain");
    flow(line, TCOOFF);
    fill(quick);
    must(pty::control(line, pty::TCFLSH, TCOFLUSH), "TCFLSH");
    expect(unsent(line), 0, "unsent after a flush");
    expect(pty::poll(line, 0) & POLLOUT, POLLOUT, "a flushed line");
    must(pty::drain(line), "tcdrain with nothing to send");
    flow(line, TCOON);
}

/// `^S` stops the output and `^Q` starts it.
fn keys(line: c_int, quick: c_int) {
    let press = |key: u8| {
        must(
            pty::control(line, TIOCSTI, &raw const key as u64),
            "TIOCSTI",
        );
    };
    press(0x13);
    must(pty::write(quick, &text(50)), "write");
    pty::expect_soon(|| unsent(line), 50, "unsent after ^S");
    std::thread::sleep(Duration::from_millis(20));
    expect(unsent(line), 50, "unsent some time after ^S");
    press(0x11);
    must(pty::drain(line), "tcdrain");
    expect(unsent(line), 0, "unsent after ^Q");
}

/// What waits for the output does so until all is sent.
fn waiting(line: c_int, quick: c_int, termios: Termios) {
    let waits = |what: &str, call: &dyn Fn() -> Result<u64, i32>| {
        flow(line, TCOOFF);
        must(pty::write(quick, &text(500)), "write");
        let start = Instant::now();
        after(HELD, || flow(line, TCOON), || must(call(), what));
        expect(start.elapsed() >= HELD, true, what);
        expect(unsent(line), 0, what);
    };
    waits("tcdrain", &|| pty::drain(line));
    waits("TCSETSW", &|| set_after_output(line, termios));
    waits("a write of more than fits", &|| {
        let text = text(3 * ALL);
        expect(pty::write(line, &text), Ok(text.len()), "a long write");
        pty::drain(line)
    });
    // This one does not.
    flow(line, TCOOFF);
    must(pty::write(quick, &text(500)), "write");
    must(pty::set_termios(line, termios), "TCSETS");
    expect(unsent(line), 500, "unsent after TCSETS");
    flow(line, TCOON);
    must(pty::drain(line), "tcdrain");
}

fn set_after_output(line: c_int, termios: Termios) -> Result<u64, i32> {
    pty::control(line, TCSETSW, &raw const termios as u64)
}

/// A signal ends each wait.
fn signals(line: c_int, quick: c_int, termios: Termios) {
    flow(line, TCOOFF);
    let full = fill(quick);
    expect(full, ALL, "what a stopped line takes");
    let write = || pty::write(line, &text(100)).map(|count| count as u64);
    expect(interrupted(0, write), Err(EINTR), "a write that waits");
    // This one goes on after no handler.
    let wait = || pty::drain(line);
    expect(interrupted(sys::SA_RESTART, wait), Err(EINTR), "tcdrain");
    let set = || set_after_output(line, termios);
    expect(interrupted(0, set), Err(EINTR), "TCSETSW");

    must(pty::control(line, pty::TCFLSH, TCOFLUSH), "TCFLSH");
    let write = || pty::write(line, &text(ALL + 1000)).map(|count| count as u64);
    let taken = interrupted(sys::SA_RESTART, write);
    expect(taken, Ok(ALL as u64), "a write that waits for the rest");
    must(pty::control(line, pty::TCFLSH, TCOFLUSH), "TCFLSH");
    flow(line, TCOON);
}

/// Runs `call` while signals come, whose handler has `flags`.
fn interrupted(flags: c_int, call: impl Fn() -> Result<u64, i32>) -> Result<u64, i32> {
    extern "C" fn handle(_: c_int) {}
    sys::set_handler(SIGALRM, handle as extern "C" fn(c_int) as usize, flags);
    every(50_000);
    let result = call();
    every(0);
    result
}

/// Has `SIGALRM` come every so many microseconds, or no more.
fn every(micros: u64) {
    let times = [0, micros, 0, micros];
    let args = [0, times.as_ptr() as u64, 0];
    must(call(Sys::setitimer, args), "setitimer");
}

/// Runs `other` after `delay`, while `work` runs.
fn after<R>(delay: Duration, other: impl FnOnce() + Send, work: impl FnOnce() -> R) -> R {
    std::thread::scope(|scope| {
        scope.spawn(move || {
            std::thread::sleep(delay);
            other();
        });
        work()
    })
}
