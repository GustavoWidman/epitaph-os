//! Multiprocessor timings. Each prints one line `bench <name> <value> <unit>`
//! to /dev/console, where it lands in the boot's log on any kernel. The
//! numbers are not judged: the test passes whenever it runs to the end.
//! Threads number the usable CPUs, at most 4; names carry the count.

use std::ffi::c_int;
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use cases::{bench, cpu, fail, sys};

const MAX_THREADS: usize = 4;
/// The work of one thread in the speedup.
const SPIN: Duration = Duration::from_millis(40);
/// How long each throughput runs.
const WINDOW: Duration = Duration::from_millis(250);
const ROUND_TRIPS: u32 = 1000;

fn main() {
    let mut report = bench::report();
    let cpus = cpu::usable();
    let threads = cpus.len().min(MAX_THREADS);

    let iterations = cpu::calibrate(SPIN);
    let serial = cpu::timed_spin(threads, cpu::mask_of(&cpus[..1]), iterations);
    let parallel = cpu::timed_spin(threads, cpu::mask_of(&cpus), iterations);
    report(
        &format!("spin_speedup_{threads}threads"),
        serial.as_secs_f64() / parallel.as_secs_f64(),
        "x",
    );
    report(
        &format!("futex_lock_unlock_{threads}threads"),
        per_second(threads, futex_pairs) / 1e3,
        "k/s",
    );
    report(
        &format!("fork_exit_wait_{threads}threads"),
        per_second(threads, forks),
        "/s",
    );
    report(
        &format!("thread_start_join_{threads}threads"),
        per_second(threads, starts),
        "/s",
    );
    report(
        "pipe_roundtrip_same_cpu",
        pipe_round_trip(cpus[0], cpus[0]),
        "us",
    );
    if let Some(&other) = cpus.get(1) {
        report(
            "pipe_roundtrip_cross_cpu",
            pipe_round_trip(cpus[0], other),
            "us",
        );
    }
}

/// Operations per second of `threads` threads that each run `work` until
/// told to stop, `WINDOW` after they start; `work` returns its count.
fn per_second(threads: usize, work: fn(&AtomicBool, &Mutex<u64>) -> u64) -> f64 {
    let stop = Arc::new(AtomicBool::new(false));
    let lock = Arc::new(Mutex::new(0u64));
    let start = Instant::now();
    let handles: Vec<_> = (0..threads)
        .map(|_| {
            let (stop, lock) = (Arc::clone(&stop), Arc::clone(&lock));
            thread::spawn(move || work(&stop, &lock))
        })
        .collect();
    thread::sleep(WINDOW);
    stop.store(true, Ordering::Relaxed);
    let total: u64 = handles
        .into_iter()
        .map(|handle| handle.join().unwrap_or_else(|_| fail("a worker panicked")))
        .sum();
    total as f64 / start.elapsed().as_secs_f64()
}

fn futex_pairs(stop: &AtomicBool, lock: &Mutex<u64>) -> u64 {
    let mut count = 0;
    while !stop.load(Ordering::Relaxed) {
        *lock.lock().unwrap() += 1;
        count += 1;
    }
    count
}

fn forks(stop: &AtomicBool, _: &Mutex<u64>) -> u64 {
    let mut count = 0;
    while !stop.load(Ordering::Relaxed) {
        // SAFETY: the child calls only `_exit`, which is safe after a fork
        // from a threaded process.
        let pid = match unsafe { sys::fork() } {
            -1 => fail(format!("fork failed: {}", io::Error::last_os_error())),
            0 => unsafe { sys::_exit(0) },
            pid => pid,
        };
        sys::wait(pid);
        count += 1;
    }
    count
}

fn starts(stop: &AtomicBool, _: &Mutex<u64>) -> u64 {
    let mut count = 0;
    while !stop.load(Ordering::Relaxed) {
        let started = thread::spawn(|| ());
        started.join().unwrap_or_else(|_| fail("a thread panicked"));
        count += 1;
    }
    count
}

/// Microseconds per round trip of a byte between a thread on `here` and
/// one on `there`, over two pipes.
fn pipe_round_trip(here: usize, there: usize) -> f64 {
    let (ping_read, ping_write) = sys::pipe_pair();
    let (pong_read, pong_write) = sys::pipe_pair();
    let echo = thread::spawn(move || {
        cpu::pin(there);
        for _ in 0..ROUND_TRIPS {
            bounce(ping_read, pong_write, false);
        }
    });
    let timer = thread::spawn(move || {
        cpu::pin(here);
        let start = Instant::now();
        for _ in 0..ROUND_TRIPS {
            bounce(pong_read, ping_write, true);
        }
        start.elapsed()
    });
    let elapsed = timer
        .join()
        .unwrap_or_else(|_| fail("the timing thread panicked"));
    echo.join()
        .unwrap_or_else(|_| fail("the echo thread panicked"));
    for fd in [ping_read, ping_write, pong_read, pong_write] {
        // SAFETY: closes descriptors this program owns.
        unsafe { sys::close(fd) };
    }
    elapsed.as_secs_f64() * 1e6 / f64::from(ROUND_TRIPS)
}

fn bounce(input: c_int, out: c_int, send_first: bool) {
    let mut byte = [0u8; 1];
    if send_first {
        let _ = sys::write_all(out, b"x");
    }
    // SAFETY: `byte` is valid for one byte.
    while unsafe { sys::read(input, byte.as_mut_ptr().cast(), 1) } != 1 {}
    if !send_first {
        let _ = sys::write_all(out, b"x");
    }
}
