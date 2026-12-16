//! A regular file cannot be the target of any epoll_ctl operation.

use std::fs::File;
use std::os::fd::AsRawFd;

use cases::ev::{EpollEvent, EPOLLIN, EPOLL_CTL_ADD, EPOLL_CTL_DEL, EPOLL_CTL_MOD};
use cases::identity::{expect, must};
use cases::raw::{call, Sys, EPERM};

fn main() {
    let epoll = must(call(Sys::epoll_create1, [0]), "epoll");
    let file = must(File::open("/proc/self/exe"), "regular file");
    let event = EpollEvent {
        events: EPOLLIN,
        data: 1,
    };
    for op in [EPOLL_CTL_ADD, EPOLL_CTL_MOD, EPOLL_CTL_DEL] {
        let args = [
            epoll,
            op as u64,
            file.as_raw_fd() as u64,
            &raw const event as u64,
        ];
        expect(
            call(Sys::epoll_ctl, args),
            Err(EPERM),
            &format!("operation {op}"),
        );
    }
}
