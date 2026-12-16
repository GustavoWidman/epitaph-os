//! A pending timer shows the first tick until a read counts the overruns.

use std::fs;
use std::thread;
use std::time::Duration;

use cases::identity::{expect, must};
use cases::raw::{call, Sys};
use cases::supervise::{close, poll, PATIENCE, POLLIN};

const CLOCK_MONOTONIC: u64 = 1;
const PERIOD_NS: u64 = 5_000_000;

fn main() {
    let timer = must(call(Sys::timerfd_create, [CLOCK_MONOTONIC, 0]), "timer");
    let spec = [0, PERIOD_NS, 0, PERIOD_NS];
    must(
        call(Sys::timerfd_settime, [timer, 0, spec.as_ptr() as u64, 0]),
        "arm",
    );
    expect(poll(timer as i32, POLLIN, PATIENCE), POLLIN, "first tick");
    thread::sleep(Duration::from_nanos(5 * PERIOD_NS));
    let info = must(
        fs::read_to_string(format!("/proc/self/fdinfo/{timer}")),
        "fdinfo",
    );
    assert!(info.lines().any(|line| line == "ticks: 1"), "{info}");
    assert!(
        info.lines().any(|line| line == "it_value: (0, 0)"),
        "{info}"
    );
    let mut ticks = 0u64;
    expect(
        call(Sys::read, [timer, &raw mut ticks as u64, 8]),
        Ok(8),
        "read",
    );
    assert!(ticks >= 5, "only {ticks} ticks");
    close(timer as i32);
}
