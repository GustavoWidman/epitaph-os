//! Process, pipe and signal timings. Each prints one line
//! `bench <name> <value> <unit>` to /dev/console, where it lands in the boot's
//! log on any kernel. The numbers are not judged: the test passes whenever it
//! runs to the end.

use std::ffi::c_int;
use std::fs::OpenOptions;
use std::io::{self, Write};
use std::process::Command;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use cases::sys;

const FORKS: u32 = 100;
const SPAWNS: u32 = 30;
const PIPE_BYTES: usize = 8 << 20;
const PIPE_CHUNK: usize = 64 << 10;
const SIGNALS: u32 = 2000;

static HANDLED: AtomicU32 = AtomicU32::new(0);

extern "C" fn handler(_signal: c_int) {
    HANDLED.fetch_add(1, Ordering::Relaxed);
}

fn main() {
    let mut out: Box<dyn Write> = match OpenOptions::new().write(true).open("/dev/console") {
        Ok(console) => Box::new(console),
        Err(_) => Box::new(io::stderr()),
    };
    let mut report = |name: &str, value: f64, unit: &str| {
        let _ = writeln!(out, "bench {name} {value:.1} {unit}");
    };

    report("fork_exit_wait", micros_per(FORKS, fork_exit_wait), "us");
    report("spawn_true_wait", micros_per(SPAWNS, spawn_true_wait), "us");
    report("pipe_throughput", pipe_throughput(), "MiB/s");
    report(
        "signal_roundtrip",
        micros_per(SIGNALS, signal_roundtrip()),
        "us",
    );
}

fn micros_per(rounds: u32, mut round: impl FnMut()) -> f64 {
    let start = Instant::now();
    for _ in 0..rounds {
        round();
    }
    start.elapsed().as_secs_f64() * 1e6 / f64::from(rounds)
}

fn fork_exit_wait() {
    let child = sys::spawn(|| 0);
    sys::wait(child);
}

fn spawn_true_wait() {
    match Command::new("/bin/true").status() {
        Ok(status) if status.success() => {}
        other => cases::fail(format!("/bin/true did not run: {other:?}")),
    }
}

fn pipe_throughput() -> f64 {
    let (read_end, write_end) = sys::pipe_pair();
    let start = Instant::now();
    let child = sys::spawn(|| {
        // SAFETY: closes the child's copy of the read end.
        unsafe { sys::close(read_end) };
        let chunk = vec![0x5au8; PIPE_CHUNK];
        for _ in 0..PIPE_BYTES / PIPE_CHUNK {
            if sys::write_all(write_end, &chunk).is_err() {
                return 1;
            }
        }
        0
    });
    // SAFETY: closes the parent's copy of the write end.
    unsafe { sys::close(write_end) };
    let got = sys::read_to_end(read_end).map_or(0, |data| data.len());
    let elapsed = start.elapsed();
    sys::wait(child);
    // SAFETY: closes a descriptor this program owns.
    unsafe { sys::close(read_end) };
    mib_per_second(got, elapsed)
}

fn mib_per_second(bytes: usize, elapsed: Duration) -> f64 {
    bytes as f64 / (1 << 20) as f64 / elapsed.as_secs_f64()
}

/// One round sends SIGUSR1 to this process and returns once its handler ran.
fn signal_roundtrip() -> impl FnMut() {
    sys::set_handler(sys::SIGUSR1, handler as extern "C" fn(c_int) as usize, 0);
    // SAFETY: plain libc call.
    let me = unsafe { sys::getpid() };
    move || {
        let before = HANDLED.load(Ordering::Relaxed);
        // SAFETY: plain libc call; the handler is installed.
        unsafe { sys::kill(me, sys::SIGUSR1) };
        while HANDLED.load(Ordering::Relaxed) == before {
            std::hint::spin_loop();
        }
    }
}
