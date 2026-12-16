//! The pipe size limit exposed to unprivileged programs.

use std::fs;

use cases::identity::{expect, must};

fn main() {
    let limit = must(
        fs::read_to_string("/proc/sys/fs/pipe-max-size"),
        "read the pipe size limit",
    );
    expect(limit.trim(), "1048576", "default pipe size limit");
}
