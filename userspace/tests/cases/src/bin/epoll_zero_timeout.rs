//! `epoll_pwait` with a timeout of zero looks once and returns. A signal that
//! its mask lets through does not interrupt it, and stays pending. Only a call
//! that would wait fails for it.

use cases::ev::{self, EpollEvent};
use cases::identity::{expect, must};
use cases::raw::{call, Sys, EINTR};
use cases::{signals, sys};

const SIGUSR1: i32 = 10;

fn main() {
    extern "C" fn nothing(_signal: i32) {}
    sys::set_handler(SIGUSR1, nothing as extern "C" fn(i32) as usize, 0);
    signals::block(&[SIGUSR1]);
    let pid = u64::from(std::process::id());
    must(call(Sys::kill, [pid, SIGUSR1 as u64]), "kill");

    let epoll = must(call(Sys::epoll_create1, [0]), "epoll_create1");
    let wait = |millis: u64| {
        let mut event = EpollEvent::default();
        let none_blocked = 0u64;
        let mask = &raw const none_blocked as u64;
        let args = [epoll, &raw mut event as u64, 1, millis, mask, 8];
        call(Sys::epoll_pwait, args)
    };
    expect(wait(0), Ok(0), "a look with nothing ready");
    expect(signals::pending(SIGUSR1), true, "the signal is still there");

    let event = must(call(Sys::eventfd2, [1, 0]), "eventfd2");
    ev::epoll_add(epoll as i32, event as i32, ev::EPOLLIN, 0);
    expect(wait(0), Ok(1), "a look with something ready");
    expect(signals::pending(SIGUSR1), true, "the signal is still there");

    must(call(Sys::close, [event]), "close");
    expect(wait(10_000), Err(EINTR), "a wait");
    expect(signals::pending(SIGUSR1), false, "the signal was delivered");
}
