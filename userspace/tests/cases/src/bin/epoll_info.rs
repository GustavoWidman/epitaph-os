//! The interests in fdinfo retain their original descriptor numbers and user data.

use std::fs;
use std::io::{pipe, Write};
use std::os::fd::AsRawFd;

use cases::ev::{epoll_add, epoll_events, EPOLLERR, EPOLLET, EPOLLHUP, EPOLLIN, EPOLLONESHOT};
use cases::identity::{expect, must};
use cases::raw::{call, Sys};

fn main() {
    let epoll = must(call(Sys::epoll_create1, [0]), "epoll") as i32;
    let (reader, mut writer) = must(pipe(), "pipe");
    let duplicate = must(reader.try_clone(), "duplicate");
    let original = reader.as_raw_fd();
    let other = duplicate.as_raw_fd();
    let tag = 0x1234_5678_9abc_def0;
    epoll_add(epoll, original, EPOLLIN | EPOLLONESHOT, tag);
    epoll_add(epoll, other, EPOLLIN | EPOLLET, 2);
    drop(reader);
    let check = |oneshot| {
        let info = must(
            fs::read_to_string(format!("/proc/self/fdinfo/{epoll}")),
            "fdinfo",
        );
        let lines: Vec<_> = info
            .lines()
            .filter(|line| line.starts_with("tfd:"))
            .collect();
        let ready = EPOLLIN | EPOLLERR | EPOLLHUP;
        for (fd, mask, data) in [(original, oneshot, tag), (other, ready | EPOLLET, 2)] {
            let prefix = format!("tfd: {fd:8} events: {mask:8x} data: {data:16x} ");
            assert!(
                lines.iter().any(|line| line.starts_with(&prefix)),
                "missing {prefix} in {info}"
            );
        }
        expect(lines.len(), 2, "two interests");
    };
    check(EPOLLONESHOT | EPOLLIN | EPOLLERR | EPOLLHUP);
    must(writer.write_all(b"x"), "write");
    let mut events = epoll_events(epoll, 0);
    events.sort_unstable();
    expect(
        events,
        vec![(EPOLLIN, 2), (EPOLLIN, tag)],
        "both descriptors",
    );
    check(EPOLLONESHOT);
    drop(duplicate);
    let info = must(
        fs::read_to_string(format!("/proc/self/fdinfo/{epoll}")),
        "after close",
    );
    assert!(!info.contains("tfd:"), "{info}");
}
