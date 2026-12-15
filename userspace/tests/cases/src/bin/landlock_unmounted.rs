//! Landlock: a rule on a filesystem does not keep its memory once it is
//! unmounted.

use std::fs;

use cases::identity::{expect, must};
use cases::landlock::{errno, path, tree, Rules, READ_FILE};
use cases::namespaces::{mount, umount};
use cases::supervise::until;

const SIZE: usize = 64 << 20;
/// What other memory may change by meanwhile.
const SLACK: u64 = 16 << 10;

/// The free memory of the machine in kB.
fn free() -> u64 {
    let text = must(errno(fs::read_to_string("/proc/meminfo")), "meminfo");
    let line = text.lines().find_map(|line| line.strip_prefix("MemFree:"));
    let number = line.and_then(|rest| rest.split_whitespace().next()?.parse().ok());
    must(number.ok_or(0), "MemFree")
}

fn main() {
    tree(&["m/"]);
    let place = path("m");
    must(mount("tmpfs", &place, "tmpfs", 0), "mount");
    must(errno(fs::write(path("m/file"), vec![1; SIZE])), "a file");
    let rules = Rules::files(READ_FILE).beneath("m", READ_FILE);
    let before = free();
    expect(umount(&place, 0), Ok(0), "unmount");
    let back = before + (SIZE as u64 >> 10) - SLACK;
    until("the memory of the file is free", || free() > back);
    drop(rules);
}
