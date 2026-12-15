//! What `getrusage` and `/proc` say a process used besides CPU time: the
//! most memory it had, its page faults, and how often it left a CPU. What
//! a process used goes to its parent once that waited for it.

use std::thread;
use std::time::{Duration, Instant};

use cases::memory::{kib, Region, MAP_PRIVATE, PAGE};
use cases::raw::{call, Sys};
use cases::{cpu, fail, sys};

const SELF: i32 = 0;
const CHILDREN: i32 = -1;
const THREAD: i32 = 1;

const MADV_NOHUGEPAGE: i32 = 15;
/// 8 MiB.
const PAGES: usize = 2048;
/// How far a kernel may be off that counts pages on each CPU and adds them
/// up now and then, in kB.
const SLACK: u64 = 1024;

struct Usage {
    /// In kB.
    peak: u64,
    minor: u64,
    major: u64,
    waits: u64,
    turns: u64,
}

fn usage(who: i32) -> Usage {
    let mut usage = [0u64; 18];
    let args = [who as u64, usage.as_mut_ptr() as u64];
    if let Err(errno) = call(Sys::getrusage, args) {
        fail(format!("getrusage of {who} failed with {errno}"));
    }
    Usage {
        peak: usage[4],
        minor: usage[8],
        major: usage[9],
        waits: usage[16],
        turns: usage[17],
    }
}

fn at_least(what: &str, got: u64, wanted: u64) {
    if got < wanted {
        fail(format!("{what}: got {got}, wanted {wanted} or more"));
    }
}

/// Maps `pages` pages and writes to each of them.
fn touch(pages: usize) -> Region {
    let region = Region::anonymous(pages, MAP_PRIVATE);
    let _ = region.advise(0..pages, MADV_NOHUGEPAGE);
    region.number();
    region
}

fn main() {
    let child = sys::spawn(|| {
        peaks();
        0
    });
    let before = usage(CHILDREN);
    if sys::exit_code(sys::wait(child)) != Some(0) {
        fail("the child that maps memory failed");
    }
    let after = usage(CHILDREN);
    let size = (PAGES * PAGE / 1024) as u64;
    at_least("the peak of a child", after.peak + SLACK, size);
    let faults = after.minor - before.minor;
    at_least("the faults of a child", faults, PAGES as u64);

    faults_count();
    threads_count();
    switches_count();
}

fn peaks() {
    let size = (PAGES * PAGE / 1024) as u64;
    let (resident, mapped) = (kib("status", "VmRSS"), kib("status", "VmSize"));
    let region = touch(PAGES);
    let full = kib("status", "VmRSS");
    at_least("VmRSS with the memory", full + SLACK, resident + size);
    drop(region);
    let left = kib("status", "VmRSS");
    at_least("what goes with the memory", full - left + SLACK, size);
    let peak = kib("status", "VmHWM");
    at_least("VmHWM", peak + SLACK, resident + size);
    at_least("VmPeak", kib("status", "VmPeak"), mapped + size);
    at_least("ru_maxrss", usage(SELF).peak + SLACK, peak);
}

fn faults_count() {
    let before = usage(SELF);
    let region = touch(PAGES);
    let after = usage(SELF);
    let faults = after.minor - before.minor;
    at_least("the faults of new memory", faults, PAGES as u64);
    at_least("the pages of new memory", PAGES as u64 + 64, faults);
    if after.major != before.major {
        fail("new memory was read from somewhere");
    }
    drop(region);

    let stat = std::fs::read_to_string("/proc/self/stat").unwrap_or_default();
    // After the name, which may hold spaces, comes the third field.
    let fields = stat.rsplit(')').next().unwrap_or_default();
    let minor = fields.split_whitespace().nth(7);
    let minor = minor.and_then(|field| field.parse().ok()).unwrap_or(0);
    at_least("the faults in stat", minor, after.minor);
}

fn threads_count() {
    let before = usage(SELF);
    let thread = thread::spawn(|| {
        let start = usage(THREAD);
        drop(touch(PAGES));
        usage(THREAD).minor - start.minor
    });
    let faults = thread.join().unwrap_or(0);
    at_least("the faults of a thread", faults, PAGES as u64);
    let total = usage(SELF).minor - before.minor;
    at_least("the faults with those of a thread", total, faults);
}

fn switches_count() {
    let before = usage(SELF);
    // A sleep that is over before the thread came to wait for it is no wait,
    // as on a busy host.
    let waits = || usage(SELF).waits - before.waits;
    for _ in 0..100 {
        thread::sleep(Duration::from_millis(1));
        if waits() >= 5 {
            break;
        }
    }
    at_least("the waits", waits(), 5);
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let shown = status
        .lines()
        .find_map(|line| line.strip_prefix("voluntary_ctxt_switches:"))
        .and_then(|count| count.trim().parse().ok())
        .unwrap_or(0);
    at_least("the waits in status", shown, 5);

    // Two that never wait take turns on one CPU.
    cpu::pin(cpu::current());
    let other = sys::spawn(|| spin(Duration::from_secs(60)));
    let end = Instant::now() + Duration::from_secs(5);
    while usage(SELF).turns < before.turns + 2 {
        if Instant::now() > end {
            fail("no CPU was taken away from a process that shares it");
        }
    }
    // SAFETY: the child is this test's.
    unsafe { sys::kill(other, 9) };
    sys::wait(other);
}

fn spin(time: Duration) -> i32 {
    let end = Instant::now() + time;
    while Instant::now() < end {}
    0
}
