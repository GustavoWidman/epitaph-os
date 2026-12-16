//! epoll_ctl reads the event before looking up either file.

use cases::ev::{EPOLL_CTL_ADD, EPOLL_CTL_DEL, EPOLL_CTL_MOD};
use cases::identity::expect;
use cases::raw::{call, Sys, EBADF, EFAULT};

fn main() {
    let control = |op: i32| call(Sys::epoll_ctl, [u64::MAX, op as u64, u64::MAX, 0]);
    expect(control(EPOLL_CTL_ADD), Err(EFAULT), "missing event on add");
    expect(
        control(EPOLL_CTL_MOD),
        Err(EFAULT),
        "missing event on modify",
    );
    expect(
        control(EPOLL_CTL_DEL),
        Err(EBADF),
        "delete ignores the pointer",
    );
}
