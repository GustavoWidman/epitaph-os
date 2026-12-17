//! Queued direct reads are visible while outstanding and contribute to
//! service time on the whole disk as well as the partition.
use disk::device;
use std::{
    fs,
    time::{Duration, Instant},
};

fn fields(path: &str) -> Vec<u64> {
    fs::read_to_string(path)
        .unwrap()
        .split_whitespace()
        .map(|s| s.parse().unwrap())
        .collect()
}

/// Reads, sectors, read time, busy time and weighted time. The weighted
/// time is a sum of nanoseconds shown in milliseconds, so it can trail the
/// read time by one.
const MOVING: [usize; 5] = [0, 2, 3, 9, 10];

fn main() {
    cases::namespaces::with_sys(check);
}

fn check() {
    let part = device::of("/");
    let disk = device::whole(part);
    let path = format!("/sys/block/{}", device::name(disk));
    let stat = format!("{path}/stat");
    let pending = format!("{path}/inflight");
    let input = || {
        fs::read_to_string("/proc/vmstat")
            .unwrap()
            .lines()
            .find_map(|line| line.strip_prefix("pgpgin "))
            .unwrap()
            .parse::<u64>()
            .unwrap()
    };
    let kib = input();
    let before = fields(&stat);
    let start = device::counters(part);
    let mut seen = false;
    device::while_busy(|| {
        // A loaded host can be slow to start the readers; the wait ends
        // as soon as every counter moves.
        let until = Instant::now() + Duration::from_secs(5);
        while Instant::now() < until {
            seen |= fields(&pending)[0] > 0;
            let current = fields(&stat);
            if seen && MOVING.iter().all(|&i| current[i] > before[i]) {
                break;
            }
        }
    });
    let after = fields(&stat);
    assert!(input() > kib);
    assert!(seen, "no reads in flight");
    for i in MOVING {
        assert!(after[i] > before[i], "field {i} in {before:?} -> {after:?}");
    }
    assert!(device::counters(part).read_sectors > start.read_sectors);
    assert!(device::counters(disk).read_sectors >= after[2]);
}
