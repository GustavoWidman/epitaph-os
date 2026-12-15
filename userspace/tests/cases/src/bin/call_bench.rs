//! Timings of the cheapest system calls, which show what every call pays, and
//! of a terminal. Each prints one line `bench <name> <value> <unit>` to
//! /dev/console, where it lands in the boot's log on any kernel. The numbers
//! are not judged: the test passes whenever it runs to the end.

use std::time::Instant;

use cases::bench::{self, mib_per_second, micros_per};
use cases::identity::must;
use cases::raw::{call, Sys};
use cases::{pty, sys};

const NULL_CALLS: u32 = 5000;
const OPENS: u32 = 1000;
/// The short calls are timed this often, for the round nothing disturbed.
const ROUNDS: usize = 4;
const PTY_BYTES: usize = 2 << 20;
const PTY_CHUNK: usize = 4 << 10;

fn main() {
    let mut report = bench::report();

    report("null_syscall", null_syscall(), "ns");
    report("open_close", least_micros_per(OPENS, open_close), "us");
    if let Ok(master) = pty::open("/dev/ptmx", pty::O_RDWR | pty::O_NOCTTY) {
        pty::close(master);
        report("pty_throughput", pty_throughput(), "MiB/s");
    }
}

/// Nanoseconds per `getppid`, which does next to nothing.
fn null_syscall() -> f64 {
    let none = [0u64; 0];
    least_micros_per(NULL_CALLS, || {
        let _ = call(Sys::getppid, none);
    }) * 1e3
}

/// One round opens a small file and closes it.
fn open_close() {
    let file = must(pty::open("/etc/hosts", 0), "open");
    pty::close(file);
}

/// What a program writes to a terminal in raw mode, read at the master.
fn pty_throughput() -> f64 {
    let (master, terminal) = pty::pair();
    pty::make_raw(terminal);
    let start = Instant::now();
    let child = sys::spawn(|| {
        let chunk = [b'x'; PTY_CHUNK];
        let written = (0..PTY_BYTES / PTY_CHUNK).all(|_| sys::write_all(terminal, &chunk).is_ok());
        i32::from(!written)
    });
    let got = pty::read_exactly(master, PTY_BYTES).len();
    let elapsed = start.elapsed();
    sys::wait(child);
    pty::close(terminal);
    pty::close(master);
    mib_per_second(got, elapsed)
}

/// [`micros_per`], the least of [`ROUNDS`].
fn least_micros_per(rounds: u32, mut round: impl FnMut()) -> f64 {
    (0..ROUNDS)
        .map(|_| micros_per(rounds, &mut round))
        .fold(f64::INFINITY, f64::min)
}
