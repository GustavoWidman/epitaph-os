//! An O_PATH descriptor names a file but cannot be used for socket, epoll or xattr operations.

use cases::identity::{expect, must};
use cases::raw::{call, Sys, EBADF};

fn main() {
    const O_PATH: u64 = 0o10000000;
    let path = must(
        call(
            Sys::openat,
            [(-100i64) as u64, c"/dev/null".as_ptr() as u64, O_PATH, 0],
        ),
        "open a path",
    );
    let epoll = must(call(Sys::epoll_create1, [0]), "epoll_create1");
    let event = [1u64, 0];
    for (sys, args) in [
        (Sys::accept4, [path, 0, 0, 0]),
        (Sys::epoll_ctl, [epoll, 1, path, event.as_ptr() as u64]),
        (Sys::fgetxattr, [path, c"user.a".as_ptr() as u64, 0, 0]),
    ] {
        expect(call(sys, args), Err(EBADF), "operation on O_PATH");
    }
}
