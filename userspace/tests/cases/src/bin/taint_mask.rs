//! The kernel exposes its taint flags as a decimal bit mask.

use std::fs;

use cases::identity::must;

fn main() {
    let flags = must(
        fs::read_to_string("/proc/sys/kernel/tainted"),
        "read kernel taint flags",
    );
    must(flags.trim().parse::<u64>(), "kernel taint mask");
}
