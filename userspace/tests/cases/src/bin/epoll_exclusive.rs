//! Exclusive watches accept only a subset of events and cannot be modified.

use std::io::pipe;
use std::os::fd::AsRawFd;

use cases::ev::{
    EpollEvent, EPOLLERR, EPOLLET, EPOLLHUP, EPOLLIN, EPOLLONESHOT, EPOLLOUT, EPOLLRDHUP,
    EPOLL_CTL_ADD, EPOLL_CTL_MOD,
};
use cases::identity::{expect, must};
use cases::raw::{call, Sys, EINVAL};

const EPOLLEXCLUSIVE: u32 = 1 << 28;

fn main() {
    let epoll = must(call(Sys::epoll_create1, [0]), "epoll");
    let inner = must(call(Sys::epoll_create1, [0]), "inner epoll");
    let (reader, _writer) = must(pipe(), "pipe");
    let fd = reader.as_raw_fd() as u64;
    let change = |operation: i32, target, events| {
        let event = EpollEvent { events, data: 1 };
        call(
            Sys::epoll_ctl,
            [epoll, operation as u64, target, &raw const event as u64],
        )
    };
    let exclusive = EPOLLIN | EPOLLEXCLUSIVE;
    for flag in [EPOLLRDHUP, EPOLLONESHOT] {
        expect(
            change(EPOLL_CTL_ADD, fd, exclusive | flag),
            Err(EINVAL),
            "incompatible flags",
        );
    }
    expect(
        change(EPOLL_CTL_ADD, inner, exclusive),
        Err(EINVAL),
        "exclusive nested epoll",
    );
    expect(
        change(
            EPOLL_CTL_ADD,
            fd,
            exclusive | EPOLLET | EPOLLOUT | EPOLLHUP | EPOLLERR,
        ),
        Ok(0),
        "exclusive pipe",
    );
    for mask in [EPOLLIN, exclusive] {
        expect(
            change(EPOLL_CTL_MOD, fd, mask),
            Err(EINVAL),
            "modify exclusive interest",
        );
    }
}
