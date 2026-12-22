//! `/proc/stat` divides the time of a processor: what it waits for a disk
//! goes to iowait and what its interrupts take to irq and softirq, neither to
//! idle as well.
use std::fs::{self, OpenOptions};
use std::os::unix::fs::{FileExt, OpenOptionsExt};
use std::thread;
use std::time::{Duration, Instant};

use cases::{cpu, fail};
use disk::{
    device::{Aligned, O_DIRECT},
    RANDOM_PATH,
};

/// A disk is slow enough for so many ticks to come at once. The interrupts of
/// some ten thousand sleeps take one or two.
const DISK_TICKS: u64 = 5;
const INTERRUPT_TICKS: u64 = 2;
const HZ: f64 = 100.0;
/// How far the ticks may be from the clock, which they round.
const SLACK: f64 = 5.0;

/// The ticks of processor 0: user, nice, system, idle, iowait, irq, softirq
/// and what a hypervisor took.
fn ticks() -> [u64; 8] {
    let text = fs::read_to_string("/proc/stat").unwrap_or_else(|err| fail(err));
    let line = text
        .lines()
        .find_map(|line| line.strip_prefix("cpu0 "))
        .unwrap_or_else(|| fail("no line of processor 0"));
    let mut fields = line.split_whitespace();
    [(); 8].map(|()| {
        let field = fields.next().and_then(|field| field.parse().ok());
        field.unwrap_or_else(|| fail(format!("too few numbers: {line}")))
    })
}

fn since(before: [u64; 8]) -> [u64; 8] {
    let mut now = ticks();
    for (now, before) in now.iter_mut().zip(before) {
        *now = now.saturating_sub(before);
    }
    now
}

/// Does `work` until `counted` of the ticks since are `enough`.
fn grows(what: &str, enough: u64, mut work: impl FnMut(), counted: impl Fn([u64; 8]) -> u64) {
    let limit = Duration::from_secs(if cases::emulated() { 15 } else { 4 });
    let (before, start) = (ticks(), Instant::now());
    while counted(since(before)) < enough {
        if start.elapsed() > limit {
            fail(format!("no {what} in {limit:?}: {:?}", since(before)));
        }
        work();
    }
}

fn main() {
    cpu::pin(0);
    let (before, start) = (ticks(), Instant::now());

    let file = OpenOptions::new()
        .read(true)
        .custom_flags(O_DIRECT)
        .open(RANDOM_PATH)
        .unwrap_or_else(|err| fail(err));
    let mut buffer = Aligned::new(4096);
    let mut offset = 0;
    let reads = || {
        for _ in 0..64 {
            let read = file.read_exact_at(&mut buffer, offset);
            read.unwrap_or_else(|err| fail(err));
            offset = (offset + (1 << 20) + 4096) % (64 << 20);
        }
    };
    grows("wait for a disk", DISK_TICKS, reads, |ticks| ticks[4]);

    let naps = || {
        for _ in 0..200 {
            thread::sleep(Duration::from_micros(20));
        }
    };
    grows("time of interrupts", INTERRUPT_TICKS, naps, |ticks| {
        ticks[5] + ticks[6]
    });

    thread::sleep(Duration::from_secs(1));
    let all = since(before).iter().sum::<u64>() as f64;
    let passed = start.elapsed().as_secs_f64() * HZ;
    if !(passed * 0.8 - SLACK..passed * 1.2 + SLACK).contains(&all) {
        fail(format!("{all} ticks passed in the time of {passed}"));
    }
}
