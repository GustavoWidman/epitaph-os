//! What writing to the serial console costs: how long `write` takes for a
//! line and for a page, and how long 256 KiB are on their way until
//! `tcdrain` returns. Meanwhile a real-time thread on each CPU sleeps for a
//! short time again and again, and the latest that one woke is about how
//! long the kernel kept interrupts from its CPU.
//! Each number is one line `bench <name> <value> <unit>` on /dev/console.
//! They are not judged: the test passes whenever it runs to the end.

use std::ffi::c_int;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use cases::identity::must;
use cases::pty::{self, O_WRONLY};
use cases::raw::{call, Sys};
use cases::{bench, cpu, fail, sched};

const TCSBRK: u64 = 0x5409;
const SAMPLES: usize = 100;
const PERIOD: Duration = Duration::from_micros(200);
const LINE: usize = 64;
const PAGE: usize = 4096;

fn main() {
    let console = must(pty::open("/dev/console", O_WRONLY), "/dev/console");
    let line = [&[b'.'; LINE - 1][..], b"\n"].concat();
    let page = line.repeat(PAGE / LINE);

    let one = percentiles(SAMPLES, || {
        drain(console);
        timed(|| write_all(console, &line))
    });
    let whole = percentiles(SAMPLES, || {
        drain(console);
        timed(|| write_all(console, &page))
    });
    drain(console);
    let idle = latest(|| thread::sleep(Duration::from_millis(500)));
    let mut sent = Duration::ZERO;
    let busy = latest(|| {
        sent = timed(|| {
            for _ in 0..(256 << 10) / PAGE {
                write_all(console, &page);
            }
            drain(console);
        });
    });
    pty::close(console);

    let mut report = bench::report();
    for (name, [median, last]) in [("line", one), ("page", whole)] {
        report(&format!("console_{name}_p50"), micros(median), "us");
        report(&format!("console_{name}_p99"), micros(last), "us");
    }
    report("console_drain_256k", sent.as_secs_f64() * 1e3, "ms");
    report("console_late_idle", micros(idle), "us");
    report("console_late_sending", micros(busy), "us");
}

fn drain(console: c_int) {
    must(call(Sys::ioctl, [console as u64, TCSBRK, 1]), "tcdrain");
}

fn write_all(console: c_int, mut bytes: &[u8]) {
    while !bytes.is_empty() {
        bytes = &bytes[must(pty::write(console, bytes), "write")..];
    }
}

fn timed(work: impl FnOnce()) -> Duration {
    let start = Instant::now();
    work();
    start.elapsed()
}

/// The median and the 99th percentile of `count` samples.
fn percentiles(count: usize, sample: impl FnMut() -> Duration) -> [Duration; 2] {
    let mut all: Vec<_> = std::iter::repeat_with(sample).take(count).collect();
    all.sort();
    [all[count / 2], all[count * 99 / 100]]
}

fn micros(time: Duration) -> f64 {
    time.as_secs_f64() * 1e6
}

/// How late a thread woke at most, of one on each CPU that goes before all
/// others there, while `work` ran.
fn latest(work: impl FnOnce()) -> Duration {
    let done = &AtomicBool::new(false);
    thread::scope(|scope| {
        let sleepers: Vec<_> = cpu::usable()
            .into_iter()
            .map(|cpu| scope.spawn(move || sleeper(cpu, done)))
            .collect();
        thread::sleep(Duration::from_millis(20));
        work();
        done.store(true, Ordering::Relaxed);
        let late = sleepers
            .into_iter()
            .map(|sleeper| sleeper.join().unwrap_or_else(|_| fail("a thread panicked")));
        late.max().unwrap_or_default()
    })
}

fn sleeper(cpu: usize, done: &AtomicBool) -> Duration {
    cpu::pin(cpu);
    must(sched::set(0, sched::FIFO, 50), "SCHED_FIFO");
    let mut late = Duration::ZERO;
    while !done.load(Ordering::Relaxed) {
        let due = Instant::now() + PERIOD;
        thread::sleep(PERIOD);
        late = late.max(due.elapsed());
    }
    late
}
