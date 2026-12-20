//! The load averages of `/proc/loadavg` and `sysinfo`, and the counts of
//! `/proc/stat` beside them: their format, and the load that busy threads
//! add in one sample.
use std::fs;
use std::hint::black_box;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::{self, sleep};
use std::time::{Duration, Instant};

/// How many threads spin while the averages take a sample.
const BUSY: u64 = 3;
/// How long a sample can take to come: five seconds and a tick, and room
/// for a late timer.
const SAMPLE: Duration = Duration::from_secs(6);
/// The weight of the old averages in each sample, out of 2048, as in
/// Linux's fixed point.
const KEEP: [f64; 3] = [1884.0, 2014.0, 2037.0];

/// `struct sysinfo` on 64-bit Linux.
#[repr(C)]
struct SysInfo {
    uptime: i64,
    loads: [u64; 3],
    totalram: u64,
    freeram: u64,
    sharedram: u64,
    bufferram: u64,
    totalswap: u64,
    freeswap: u64,
    procs: u16,
    pad: u16,
    totalhigh: u64,
    freehigh: u64,
    mem_unit: u32,
    reserved: [u8; 4],
}

const _: () = assert!(size_of::<SysInfo>() == 112);

extern "C" {
    fn sysinfo(info: *mut SysInfo) -> i32;
}

fn system() -> SysInfo {
    // SAFETY: `SysInfo` is plain data, valid when zeroed.
    let mut info: SysInfo = unsafe { std::mem::zeroed() };
    // SAFETY: `info` is a valid out pointer of the kernel's layout.
    let status = unsafe { sysinfo(&mut info) };
    assert_eq!(status, 0, "{}", std::io::Error::last_os_error());
    info
}

/// One reading of `/proc/loadavg`.
#[derive(Clone, Copy, Debug, PartialEq)]
struct Load {
    averages: [f64; 3],
    runnable: u64,
    threads: u64,
    last: u64,
}

fn load() -> Load {
    let text = fs::read_to_string("/proc/loadavg").unwrap();
    let line = text.strip_suffix('\n').expect("a line");
    let fields: Vec<&str> = line.split(' ').collect();
    let [one, five, fifteen, tasks, last] = fields[..] else {
        panic!("{line:?}");
    };
    let average = |field: &str| {
        let (whole, hundredths) = field.split_once('.').expect("a fraction");
        assert_eq!(hundredths.len(), 2, "{line:?}");
        let whole: u64 = whole.parse().unwrap();
        let hundredths: u64 = hundredths.parse().unwrap();
        whole as f64 + hundredths as f64 / 100.0
    };
    let (runnable, threads) = tasks.split_once('/').expect("tasks");
    let load = Load {
        averages: [one, five, fifteen].map(average),
        runnable: runnable.parse().unwrap(),
        threads: threads.parse().unwrap(),
        last: last.parse().unwrap(),
    };
    assert!(
        load.runnable >= 1 && load.runnable <= load.threads,
        "{line:?}"
    );
    load
}

/// The number on the line of `/proc/stat` that `name` begins.
fn stat(name: &str) -> u64 {
    let text = fs::read_to_string("/proc/stat").unwrap();
    let value = text
        .lines()
        .find_map(|line| line.strip_prefix(name)?.strip_prefix(' '));
    value
        .unwrap_or_else(|| panic!("no {name} in /proc/stat"))
        .parse()
        .unwrap()
}

fn main() {
    let before = load();
    assert!(u64::from(std::process::id()) <= before.last, "{before:?}");

    // Each sleep is two switches at least: away and back.
    let switches = stat("ctxt");
    sleep(Duration::from_millis(10));
    assert!(stat("ctxt") >= switches + 2);
    assert!(stat("procs_running") >= 1);
    stat("procs_blocked");

    // sysinfo has the same averages, with sixteen fractional bits.
    let (info, around) = loop {
        let first = load();
        let info = system();
        if load().averages == first.averages {
            break (info, first);
        }
    };
    for (load, average) in info.loads.iter().zip(around.averages) {
        let load = *load as f64 / 65536.0;
        assert!(
            (load - average).abs() <= 0.0101,
            "sysinfo {:?} beside {around:?}",
            info.loads
        );
    }
    let procs = u64::from(info.procs);
    assert!(
        procs >= around.threads / 2 && procs <= around.threads * 2,
        "sysinfo says {procs} threads beside {around:?}"
    );

    // Busy threads run all along, and the next sample counts each.
    let stop = Arc::new(AtomicBool::new(false));
    let busy: Vec<_> = (0..BUSY)
        .map(|_| {
            let stop = stop.clone();
            thread::spawn(move || {
                while !stop.load(Ordering::Relaxed) {
                    black_box(0);
                }
            })
        })
        .collect();
    let start = Instant::now();
    while stat("procs_running") < BUSY + 1 || load().runnable < BUSY + 1 {
        assert!(start.elapsed() < SAMPLE, "the busy threads are not running");
        sleep(Duration::from_millis(10));
    }
    sleep(Duration::from_millis(100));
    let base = load();
    let start = Instant::now();
    let mut after = load();
    while after.averages == base.averages && start.elapsed() < SAMPLE {
        sleep(Duration::from_millis(20));
        after = load();
    }
    stop.store(true, Ordering::Relaxed);
    for thread in busy {
        thread.join().unwrap();
    }
    for ((keep, old), new) in KEEP.iter().zip(base.averages).zip(after.averages) {
        let least = old * keep / 2048.0 + BUSY as f64 * (2048.0 - keep) / 2048.0;
        assert!(
            new >= least - 0.02,
            "the load went from {base:?} to {after:?} with {BUSY} threads busy"
        );
    }
}
