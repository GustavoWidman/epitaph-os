//! An interrupt that nothing masks and that no device explains, as whoever
//! runs the machine may send. It is counted in `/proc/interrupts` and told in
//! the log, and what the CPU was doing goes on: an idle CPU, a program that
//! computes, and one that makes system calls. On a CPU where programs write the
//! base of GS, these two have the last address there is. `xtask` has QEMU send
//! one for each line that says `nmi-test`. Only x86_64 has them.

use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use cases::raw::{call, Sys};
#[cfg(target_arch = "x86_64")]
use cases::segment;
use cases::{cpu, fail};

const O_NONBLOCK: i32 = 0o4000;
const ROUNDS: usize = 20;
const TRIES: usize = 3;
const PATIENCE: Duration = Duration::from_secs(2);
/// How long the program computes before it looks at the result.
const WORK: Duration = Duration::from_millis(2);

/// Gives GS a base that a kernel could take for one of its own.
fn take_base() {
    #[cfg(target_arch = "x86_64")]
    if segment::is_free() {
        segment::set_gs(u64::MAX);
    }
}

fn has_base() -> bool {
    #[cfg(target_arch = "x86_64")]
    if segment::is_free() {
        return segment::gs() == u64::MAX;
    }
    true
}

fn main() {
    if cfg!(target_arch = "aarch64") {
        return;
    }
    send("an idle CPU");

    let iterations = cpu::calibrate(WORK);
    let result = cpu::spin(iterations);
    send_during("a program that computes", || {
        cpu::spin(iterations) == result
    });

    let parent = call(Sys::getppid, [0; 0]);
    send_during("a program that makes system calls", || {
        (0..1000).all(|_| call(Sys::getppid, [0; 0]) == parent)
    });

    if !is_soon(|| log().contains("NMI received for unknown reason")) {
        fail("no line about it in the log");
    }
}

/// Sends some while a thread does `work`, which says whether it went well.
/// The board sends them to the first CPU, so the thread runs there.
fn send_during(what: &str, work: impl Fn() -> bool + Sync) {
    let is_over = AtomicBool::new(false);
    let went_well = thread::scope(|scope| {
        let worker = scope.spawn(|| {
            cpu::pin(0);
            take_base();
            let mut went_well = true;
            while !is_over.load(Ordering::Relaxed) {
                went_well &= work();
            }
            went_well && has_base()
        });
        send(what);
        is_over.store(true, Ordering::Relaxed);
        worker.join().unwrap_or(false)
    });
    if !went_well {
        fail(format!("{what} got a wrong result"));
    }
}

/// Asks for one after the other, each once the last is counted. A message of
/// the kernel may come in the middle of the line that asks, so it asks again.
fn send(what: &str) {
    let mut console = OpenOptions::new()
        .write(true)
        .open("/dev/console")
        .unwrap_or_else(|err| fail(format!("/dev/console: {err}")));
    for round in 0..ROUNDS {
        let before = count();
        let is_counted = (0..TRIES).any(|_| {
            if let Err(err) = console.write_all(b"\nnmi-test\n") {
                fail(format!("a write to /dev/console: {err}"));
            }
            is_soon(|| count() > before)
        });
        if !is_counted {
            fail(format!("{what}: number {round} is not counted"));
        }
    }
}

fn is_soon(is_so: impl Fn() -> bool) -> bool {
    let start = Instant::now();
    while !is_so() {
        if start.elapsed() > PATIENCE {
            return false;
        }
        thread::sleep(Duration::from_millis(1));
    }
    true
}

/// How many the CPUs have got.
fn count() -> u64 {
    let interrupts = fs::read_to_string("/proc/interrupts")
        .unwrap_or_else(|err| fail(format!("/proc/interrupts: {err}")));
    interrupts
        .lines()
        .find_map(|line| line.trim_start().strip_prefix("NMI:"))
        .unwrap_or_else(|| fail("/proc/interrupts has no row for NMIs"))
        .split_whitespace()
        .map_while(|word| word.parse::<u64>().ok())
        .sum()
}

/// The messages of the kernel.
fn log() -> String {
    let mut messages = OpenOptions::new()
        .read(true)
        .custom_flags(O_NONBLOCK)
        .open("/dev/kmsg")
        .unwrap_or_else(|err| fail(format!("/dev/kmsg: {err}")));
    let mut log = String::new();
    let mut message = [0; 8192];
    loop {
        match messages.read(&mut message) {
            Ok(length) => log.push_str(&String::from_utf8_lossy(&message[..length])),
            Err(err) if err.kind() == ErrorKind::WouldBlock => return log,
            // The oldest ones went while this read them.
            Err(err) if err.kind() == ErrorKind::BrokenPipe => {}
            Err(err) => fail(format!("a read of /dev/kmsg: {err}")),
        }
    }
}
