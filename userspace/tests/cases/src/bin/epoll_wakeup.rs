//! An interest keeps `EPOLLWAKEUP` only from a program that may keep the
//! machine awake.

use std::fs;
use std::io::pipe;
use std::os::fd::AsRawFd;

use cases::ev::{epoll_add, EPOLLIN};
use cases::identity::{all_caps, cap, capset, expect, must};
use cases::raw::{call, Sys};
use cases::turns::is_epitaph;

const EPOLLWAKEUP: u32 = 1 << 29;
const CAP_BLOCK_SUSPEND: u32 = 36;

/// Whether a new interest has the flag that it is made with.
fn is_kept() -> bool {
    let epoll = must(call(Sys::epoll_create1, [0]), "epoll");
    let (reader, _writer) = must(pipe(), "pipe");
    epoll_add(epoll as i32, reader.as_raw_fd(), EPOLLIN | EPOLLWAKEUP, 0);
    let info = must(
        fs::read_to_string(format!("/proc/self/fdinfo/{epoll}")),
        "fdinfo",
    );
    let events = info
        .split_once("events:")
        .map(|(_, rest)| rest.trim_start());
    let events = events.and_then(|rest| rest.split(' ').next());
    let events = events.and_then(|events| u32::from_str_radix(events, 16).ok());
    must(events.ok_or(info), "the events in fdinfo") & EPOLLWAKEUP != 0
}

fn main() {
    // A Linux that never sleeps takes it from everybody.
    if is_epitaph() {
        expect(is_kept(), true, "the flag of one who may");
    }
    let rest = all_caps() & !cap(CAP_BLOCK_SUSPEND);
    must(capset(rest, rest, 0), "capset");
    expect(is_kept(), false, "the flag of one who may not");
}
