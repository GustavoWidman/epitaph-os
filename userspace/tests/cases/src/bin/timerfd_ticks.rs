//! Restoring a timer's expiration count wakes epoll and replaces unread ticks.

use cases::ev::{epoll_add, epoll_events, EPOLLET, EPOLLIN, O_NONBLOCK};
use cases::identity::{expect, must};
use cases::raw::{call, Sys, EAGAIN, EFAULT, EINVAL};

const TFD_IOC_SET_TICKS: u64 = 0x4008_5400;
const CLOCK_MONOTONIC: u64 = 1;

fn main() {
    let timer = must(
        call(Sys::timerfd_create, [CLOCK_MONOTONIC, O_NONBLOCK as u64]),
        "timer",
    );
    let epoll = must(call(Sys::epoll_create1, [0]), "epoll") as i32;
    epoll_add(epoll, timer as i32, EPOLLIN | EPOLLET, timer);
    let restore = |ticks: u64| {
        call(
            Sys::ioctl,
            [timer, TFD_IOC_SET_TICKS, &raw const ticks as u64],
        )
    };
    expect(restore(0), Err(EINVAL), "zero ticks");
    expect(
        call(Sys::ioctl, [timer, TFD_IOC_SET_TICKS, 0]),
        Err(EFAULT),
        "no count",
    );
    for count in [4, u64::MAX] {
        expect(restore(count), Ok(0), "restore ticks");
        expect(epoll_events(epoll, 0), vec![(EPOLLIN, timer)], "new ticks");
    }
    let mut ticks = 0u64;
    let args = [timer, &raw mut ticks as u64, 8];
    expect(call(Sys::read, args), Ok(8), "read ticks");
    expect(ticks, u64::MAX, "last count");
    expect(call(Sys::read, args), Err(EAGAIN), "consumed");
}
