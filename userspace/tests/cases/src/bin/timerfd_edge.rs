//! A periodic timer counts overruns without sending a new edge for each tick.

use cases::ev::{epoll_add, epoll_events, EPOLLET, EPOLLIN, O_NONBLOCK};
use cases::identity::{expect, must};
use cases::raw::{call, Sys};
use std::time::Duration;

const CLOCK_MONOTONIC: u64 = 1;
const PERIOD_NS: u64 = 5_000_000;

fn main() {
    let timer = must(
        call(Sys::timerfd_create, [CLOCK_MONOTONIC, O_NONBLOCK as u64]),
        "timer",
    );
    let epoll = must(call(Sys::epoll_create1, [0]), "epoll") as i32;
    epoll_add(epoll, timer as i32, EPOLLIN | EPOLLET, timer);
    let spec = [0, PERIOD_NS, 0, PERIOD_NS];
    must(
        call(Sys::timerfd_settime, [timer, 0, spec.as_ptr() as u64, 0]),
        "arm",
    );
    expect(
        epoll_events(epoll, 5000),
        vec![(EPOLLIN, timer)],
        "first tick",
    );
    std::thread::sleep(Duration::from_nanos(5 * PERIOD_NS));
    expect(epoll_events(epoll, 0), vec![], "still unread");
    let mut ticks = 0u64;
    expect(
        call(Sys::read, [timer, &raw mut ticks as u64, 8]),
        Ok(8),
        "ticks",
    );
    assert!(ticks >= 5, "only {ticks} expirations");
    expect(
        epoll_events(epoll, 5000),
        vec![(EPOLLIN, timer)],
        "new tick after a read",
    );
    cases::supervise::close(timer as i32);
    cases::supervise::close(epoll);
}
