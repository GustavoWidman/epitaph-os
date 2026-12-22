//! An O_PATH descriptor names a file but cannot be used for ioctl, socket, epoll or xattr operations.
//! fcntl takes only the commands about the descriptor itself, for one of open_tree too.

use cases::identity::{expect, must};
use cases::raw::{call, Sys, EBADF};

fn main() {
    const O_PATH: u64 = 0o10000000;
    const FIOCLEX: u64 = 0x5451;
    const FIONBIO: u64 = 0x5421;
    const TCGETS: u64 = 0x5401;
    const FS_IOC_GETFLAGS: u64 = 0x8008_6601;
    const FITRIM: u64 = 0xc018_5879;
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
    let mut buffer = [0u64; 8];
    for request in [FIOCLEX, FIONBIO, TCGETS, FS_IOC_GETFLAGS, FITRIM] {
        let args = [path, request, buffer.as_mut_ptr() as u64];
        expect(call(Sys::ioctl, args), Err(EBADF), "ioctl on O_PATH");
    }
    let tree = must(
        call(Sys::open_tree, [(-100i64) as u64, c"/".as_ptr() as u64, 0]),
        "open_tree",
    );
    for named in [path, tree] {
        only_names(named);
    }
    // A description of its own, which is of a directory like any other.
    let own = format!("/proc/self/fd/{tree}\0");
    let opened = must(
        call(Sys::openat, [(-100i64) as u64, own.as_ptr() as u64, 0, 0]),
        "open the tree",
    );
    expect(call(Sys::fcntl, [opened, F_GETOWN, 0]), Ok(0), "F_GETOWN");
    must(call(Sys::fcntl, [opened, F_SETSIG, 10]), "F_SETSIG");
    expect(call(Sys::fcntl, [opened, F_GETSIG, 0]), Ok(10), "F_GETSIG");
}

const F_DUPFD: u64 = 0;
const F_GETFD: u64 = 1;
const F_SETFD: u64 = 2;
const F_GETFL: u64 = 3;
const F_GETOWN: u64 = 9;
const F_SETSIG: u64 = 10;
const F_GETSIG: u64 = 11;
const F_DUPFD_QUERY: u64 = 1027;
const F_CREATED_QUERY: u64 = 1028;
const F_DUPFD_CLOEXEC: u64 = 1030;

/// Tries every number that a command has or may get.
fn only_names(named: u64) {
    let allowed = [
        F_DUPFD,
        F_GETFD,
        F_SETFD,
        F_GETFL,
        F_DUPFD_QUERY,
        F_CREATED_QUERY,
        F_DUPFD_CLOEXEC,
    ];
    let mut buffer = [0u64; 32];
    for command in (0..2048).filter(|command| !allowed.contains(command)) {
        let args = [named, command, buffer.as_mut_ptr() as u64];
        let what = format!("fcntl {command} on O_PATH");
        expect(call(Sys::fcntl, args), Err(EBADF), &what);
    }
    must(call(Sys::fcntl, [named, F_SETFD, 1]), "F_SETFD");
    expect(call(Sys::fcntl, [named, F_GETFD, 0]), Ok(1), "F_GETFD");
    must(call(Sys::fcntl, [named, F_GETFL, 0]), "F_GETFL");
    must(
        call(Sys::fcntl, [named, F_CREATED_QUERY, 0]),
        "F_CREATED_QUERY",
    );
    for command in [F_DUPFD, F_DUPFD_CLOEXEC] {
        let copy = must(call(Sys::fcntl, [named, command, 0]), "a copy");
        must(call(Sys::close, [copy]), "close");
    }
}
