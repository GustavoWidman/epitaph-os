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
        let until = Instant::now() + Duration::from_millis(500);
        while Instant::now() < until {
            seen |= fields(&pending)[0] > 0;
            let current = fields(&stat);
            if seen && current[3] > before[3] && current[9] > before[9] {
                break;
            }
        }
    });
    let after = fields(&stat);
    assert!(input() > kib);
    assert!(seen, "no reads in flight");
    for i in [0, 2, 3, 9, 10] {
        assert!(after[i] > before[i], "field {i} in {before:?} -> {after:?}");
    }
    assert!(device::counters(part).read_sectors > start.read_sectors);
    assert!(device::counters(disk).read_sectors >= after[2]);
}
