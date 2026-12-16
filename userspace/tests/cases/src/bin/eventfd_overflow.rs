//! An io_uring completion can put an eventfd past its user write limit.

use cases::ev::{read_bytes, write_bytes};
use cases::identity::{expect, must};
use cases::raw::{call, Sys, EAGAIN};
use cases::supervise::{ready, POLLERR, POLLIN, POLLOUT};
use cases::uring::{register, Ring, Sqe};

fn main() {
    let ring = Ring::new(2);
    let fd = must(
        call(Sys::eventfd2, [0, cases::ev::O_NONBLOCK as u64]),
        "eventfd",
    ) as i32;
    must(
        ring.register_all(register::EVENTFD, &[fd]),
        "register eventfd",
    );
    expect(
        write_bytes(fd, &(u64::MAX - 1).to_ne_bytes()),
        8,
        "fill counter",
    );
    expect(ready(fd, POLLIN | POLLOUT), POLLIN, "full");
    for _ in 0..2 {
        expect(ring.run(Sqe::nop(1)), 0, "completion");
        expect(ready(fd, POLLIN | POLLOUT), POLLIN | POLLERR, "overflow");
    }
    let one = 1u64;
    expect(
        call(Sys::write, [fd as u64, &raw const one as u64, 8]),
        Err(EAGAIN),
        "still full",
    );
    let mut bytes = [0; 8];
    expect(read_bytes(fd, &mut bytes), 8, "read counter");
    expect(u64::from_ne_bytes(bytes), u64::MAX, "overflow value");
    expect(ready(fd, POLLIN | POLLOUT), POLLOUT, "drained");
}
