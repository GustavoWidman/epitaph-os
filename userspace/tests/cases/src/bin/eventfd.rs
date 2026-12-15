//! eventfd: the counter, semaphore mode, the overflow limit, readiness, and
//! a blocking read that another process's write ends.

use cases::ev::*;
use cases::identity::expect;
use cases::raw::{call, Sys};
use cases::{fail, sys};

const EFD_SEMAPHORE: i32 = 1;

fn read_value(fd: i32) -> std::io::Result<u64> {
    let mut buf = [0u8; 8];
    check(read_bytes(fd, &mut buf))?;
    Ok(u64::from_ne_bytes(buf))
}

fn write_value(fd: i32, value: u64) -> std::io::Result<isize> {
    check(write_bytes(fd, &value.to_ne_bytes()))
}

fn expect_value(fd: i32, want: u64, what: &str) {
    match read_value(fd) {
        Ok(got) if got == want => {}
        other => fail(format!("{what}: read gave {other:?}, expected {want}")),
    }
}

fn expect_errno<T: std::fmt::Debug>(result: std::io::Result<T>, errno: i32, what: &str) {
    match result {
        Err(err) if err.raw_os_error() == Some(errno) => {}
        other => fail(format!("{what}: {other:?}, expected errno {errno}")),
    }
}

fn main() {
    // SAFETY: plain calls.
    let counter = must(unsafe { eventfd(3, O_NONBLOCK) } as isize, "eventfd") as i32;
    let _ = write_value(counter, 2);
    expect_value(counter, 5, "counter");
    expect_errno(read_value(counter), EAGAIN, "reading an empty counter");
    let mut short = [0u8; 4];
    must_fail(read_bytes(counter, &mut short), EINVAL, "a 4-byte read");
    expect_errno(write_value(counter, u64::MAX), EINVAL, "writing u64::MAX");
    let nothing = call(Sys::write, [counter as u64, 0, 0]);
    expect(nothing, Err(EINVAL), "writing nothing");
    let _ = write_value(counter, u64::MAX - 1);
    expect_errno(write_value(counter, 1), EAGAIN, "overflowing the counter");
    expect_value(counter, u64::MAX - 1, "the full counter");

    // SAFETY: plain call.
    let semaphore = must(
        unsafe { eventfd(3, O_NONBLOCK | EFD_SEMAPHORE) } as isize,
        "eventfd",
    ) as i32;
    for _ in 0..3 {
        expect_value(semaphore, 1, "semaphore");
    }
    expect_errno(read_value(semaphore), EAGAIN, "an empty semaphore");

    // SAFETY: plain call.
    let ep = must(unsafe { epoll_create1(0) } as isize, "epoll_create1") as i32;
    epoll_add(ep, semaphore, EPOLLIN | EPOLLOUT, 1);
    let events = epoll_events(ep, 0);
    if events != [(EPOLLOUT, 1)] {
        fail(format!("an empty eventfd polls as {events:x?}"));
    }
    let _ = write_value(semaphore, 1);
    let events = epoll_events(ep, 0);
    if events != [(EPOLLIN | EPOLLOUT, 1)] {
        fail(format!("a nonzero eventfd polls as {events:x?}"));
    }

    // SAFETY: plain call.
    let blocking = must(unsafe { eventfd(0, 0) } as isize, "eventfd") as i32;
    let child = sys::spawn(|| {
        // SAFETY: plain call.
        unsafe { usleep(50_000) };
        write_value(blocking, 7).is_err() as i32
    });
    expect_value(blocking, 7, "a blocking read");
    if sys::exit_code(sys::wait(child)) != Some(0) {
        fail("the writer failed");
    }
}
