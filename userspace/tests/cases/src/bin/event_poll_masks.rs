//! Counter, signal, timer and BPF map descriptors report only their own
//! readiness bits.

use cases::ev::{self, epoll_add, epoll_events, write_bytes, EPOLLERR, EPOLLIN};
use cases::identity::{expect, must};
use cases::ip_bpf::{map, ARRAY, TRIE};
use cases::raw::{call, Sys};
use cases::supervise::{poll, ready, PATIENCE, POLLERR, POLLIN, POLLOUT, POLLRDNORM};
use cases::sys::SIGUSR1;

const POLLWRNORM: u32 = 0x100;
const HASH: u32 = 1;
const CLOCK_MONOTONIC: u64 = 1;
const TFD_TIMER_ABSTIME: u64 = 1;

fn main() {
    let counter = must(call(Sys::eventfd2, [0, 0]), "counter") as i32;
    let timer = must(call(Sys::timerfd_create, [CLOCK_MONOTONIC, 0]), "timer") as i32;
    cases::signals::block(&[SIGUSR1]);
    let mask = 1u64 << (SIGUSR1 - 1);
    let signals = must(
        call(Sys::signalfd4, [u64::MAX, &raw const mask as u64, 8, 0]),
        "signalfd",
    ) as i32;
    let events = POLLIN | POLLOUT | POLLRDNORM | POLLWRNORM;
    expect(ready(counter, events), POLLOUT, "empty counter");
    expect(write_bytes(counter, &1u64.to_ne_bytes()), 8, "write");
    expect(ready(counter, events), POLLIN | POLLOUT, "counter");
    must(
        call(Sys::kill, [std::process::id() as u64, SIGUSR1 as u64]),
        "signal",
    );
    expect(ready(signals, events), POLLIN, "pending signal");
    let past = [0u64, 0, 0, 1];
    must(
        call(
            Sys::timerfd_settime,
            [timer as u64, TFD_TIMER_ABSTIME, past.as_ptr() as u64, 0],
        ),
        "absolute deadline in the past",
    );
    expect(poll(timer, events, PATIENCE), POLLIN, "expired timer");

    // A map has nothing to wait for, which it says as an error.
    for (kind, key) in [(ARRAY, 4), (HASH, 4), (TRIE, 8)] {
        let map = must(map(kind, key, 2), "map");
        expect(ready(map, events), POLLERR, "map");
        // SAFETY: no pointers.
        let epoll = ev::must(unsafe { ev::epoll_create1(0) } as isize, "epoll") as i32;
        epoll_add(epoll, map, EPOLLIN, u64::from(kind));
        let heard = epoll_events(epoll, 0);
        expect(heard, vec![(EPOLLERR, u64::from(kind))], "map in an epoll");
    }
}
