//! An event counter's identity follows the open file across duplicates.

use std::fs;

use cases::identity::{expect, must};
use cases::raw::{call, Sys};

const EFD_SEMAPHORE: u64 = 1;
const F_DUPFD: u64 = 0;

/// Reads the eventfd fields as a monitor of another process would.
fn info(fd: u64) -> (u64, u64, bool) {
    let text = must(
        fs::read_to_string(format!("/proc/self/fdinfo/{fd}")),
        "fdinfo",
    );
    let field = |key: &str| {
        text.lines()
            .find_map(|line| line.strip_prefix(key))
            .unwrap_or_else(|| cases::fail(&text))
            .trim()
    };
    (
        must(u64::from_str_radix(field("eventfd-count:"), 16), "count"),
        must(field("eventfd-id:").parse(), "id"),
        field("eventfd-semaphore:") == "1",
    )
}

fn main() {
    let fd = must(call(Sys::eventfd2, [31, EFD_SEMAPHORE]), "semaphore");
    let other = must(call(Sys::eventfd2, [0, 0]), "counter");
    let duplicate = must(call(Sys::fcntl, [fd, F_DUPFD, 0]), "duplicate");
    let (count, id, semaphore) = info(fd);
    expect((count, semaphore), (31, true), "semaphore state");
    let (count, other_id, semaphore) = info(other);
    expect((count, semaphore), (0, false), "counter state");
    assert_ne!(id, other_id);
    let mut value = 0u64;
    must(call(Sys::read, [fd, &raw mut value as u64, 8]), "take one");
    expect(info(duplicate), (30, id, true), "same counter");
}
