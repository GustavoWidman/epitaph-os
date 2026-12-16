//! An untouched private mapping commits memory. Writing to it faults in
//! anonymous pages and releasing it gives the commitment back.
use cases::memory::{Region, MAP_PRIVATE, PAGE};
use std::fs;

fn read(path: &str, name: &str) -> u64 {
    let text = fs::read_to_string(path).unwrap();
    let row = text
        .lines()
        .find(|line| line.split_whitespace().next() == Some(name))
        .unwrap();
    row.split_whitespace().nth(1).unwrap().parse().unwrap()
}

fn main() {
    let committed = || read("/proc/meminfo", "Committed_AS:");
    let faults = || read("/proc/vmstat", "pgfault");
    let anon = || read("/proc/vmstat", "nr_anon_pages");
    let start = committed();
    let pages = (64 << 20) / PAGE;
    let memory = Region::anonymous(pages, MAP_PRIVATE);
    let reserved = committed();
    assert!(
        reserved >= start + (32 << 10),
        "commit {start} -> {reserved}"
    );
    let before = (faults(), anon());
    for page in 0..pages {
        memory.set(page, 42);
    }
    let after = (faults(), anon());
    assert!(
        after.0 > before.0 && after.1 >= before.1 + pages as u64 / 2,
        "{before:?} -> {after:?}"
    );
    drop(memory);
    assert!(committed() + (32 << 10) <= reserved);
}
