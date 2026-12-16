//! fdinfo shows a timer's clock, last settings and unread expirations.

use std::fs;

use cases::identity::{expect, must};
use cases::raw::{call, Sys};
use cases::supervise::{poll, PATIENCE, POLLIN};

const CLOCK_BOOTTIME: u64 = 7;
const TFD_TIMER_ABSTIME: u64 = 1;
const TFD_TIMER_CANCEL_ON_SET: u64 = 2;

fn main() {
    let fd = must(call(Sys::timerfd_create, [CLOCK_BOOTTIME, 0]), "timer");
    let check = |ticks, flags, interval: &str| {
        let info = must(
            fs::read_to_string(format!("/proc/self/fdinfo/{fd}")),
            "fdinfo",
        );
        for field in [
            format!("clockid: {CLOCK_BOOTTIME}"),
            format!("ticks: {ticks}"),
            format!("settime flags: 0{flags:o}"),
            "it_value: (0, 0)".into(),
            format!("it_interval: {interval}"),
        ] {
            assert!(
                info.lines().any(|line| line == field),
                "missing {field} in {info}"
            );
        }
    };
    let set = |spec: [u64; 4], flags| {
        must(
            call(Sys::timerfd_settime, [fd, flags, spec.as_ptr() as u64, 0]),
            "set timer",
        )
    };
    set([0, 0, 0, 1], TFD_TIMER_ABSTIME);
    expect(poll(fd as i32, POLLIN, PATIENCE), POLLIN, "expired");
    check(1, TFD_TIMER_ABSTIME, "(0, 0)");
    set([3, 20, 0, 0], TFD_TIMER_CANCEL_ON_SET);
    check(0, TFD_TIMER_CANCEL_ON_SET, "(3, 20)");
}
