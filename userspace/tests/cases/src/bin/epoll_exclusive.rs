//! Exclusive watches accept only a subset of events and cannot be modified,
//! and an event wakes one of those who wait for it with them.

use std::io::{pipe, Write};
use std::os::fd::AsRawFd;
use std::sync::atomic::Ordering;
use std::time::Duration;

use cases::ev::{
    EpollEvent, EPOLLERR, EPOLLET, EPOLLHUP, EPOLLIN, EPOLLONESHOT, EPOLLOUT, EPOLLRDHUP,
    EPOLL_CTL_ADD, EPOLL_CTL_MOD,
};
use cases::identity::{expect, must};
use cases::ipc::until_asleep;
use cases::raw::{call, Sys, EINVAL};
use cases::supervise::{shared, until};
use cases::sys;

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
    one_at_a_time();
}

/// Each process has an epoll of its own with the same pipe in it, as the
/// workers of a server do with its listening socket.
fn one_at_a_time() {
    const WAITERS: u64 = 8;
    let [woken] = shared::<1>();
    let (reader, mut writer) = must(pipe(), "pipe");
    let mut children = Vec::new();
    for _ in 0..WAITERS {
        children.push(sys::spawn(|| {
            let epoll = must(call(Sys::epoll_create1, [0]), "epoll");
            let events = EPOLLIN | EPOLLET | EPOLLEXCLUSIVE;
            let mut event = EpollEvent { events, data: 1 };
            let at = &raw mut event as u64;
            let args = [epoll, EPOLL_CTL_ADD as u64, reader.as_raw_fd() as u64, at];
            must(call(Sys::epoll_ctl, args), "epoll_ctl");
            let patience = [20u64, 0];
            let args = [epoll, at, 1, patience.as_ptr() as u64, 0, 8];
            let got = call(Sys::epoll_pwait2, args);
            expect(got, Ok(1), "an event");
            woken.fetch_add(1, Ordering::SeqCst);
            0
        }));
    }
    children.iter().for_each(|&child| until_asleep(child));
    let mut sent = 0;
    for events in [1, 1, 2, 3, 1] {
        // The next may come before who was woken by one has run.
        (0..events).for_each(|_| must(writer.write_all(b"x"), "write"));
        sent += events;
        let hear = || woken.load(Ordering::SeqCst) >= sent;
        until("as many to wake up as there were events", hear);
        std::thread::sleep(Duration::from_millis(10));
        expect(woken.load(Ordering::SeqCst), sent, "those that woke up");
    }
    for child in children {
        expect(sys::exit_code(sys::wait(child)), Some(0), "a child");
    }
}
