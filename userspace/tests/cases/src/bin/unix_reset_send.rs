//! A reset reaches the sender of a packet once, and whoever waits to write to
//! a stream.

use std::os::fd::AsRawFd;

use cases::ipc::until_asleep;
use cases::net::*;
use cases::supervise::close;
use cases::sys;
use cases::unix::*;

const ECONNRESET: i32 = 104;

/// A writer waits for room when the other end closes with bytes unread.
fn waits_for_room() {
    let [a, b] = pair(SOCK_STREAM);
    while send(&a, &[0; 4096], MSG_DONTWAIT).is_ok() {}
    let child = sys::spawn(|| {
        close(b.as_raw_fd());
        must_fail(send(&a, b"x", 0), ECONNRESET, "a write that waits");
        assert_eq!(get_int(&a, SOL_SOCKET, SO_ERROR).unwrap(), 0);
        must_fail(send(&a, b"x", MSG_NOSIGNAL), EPIPE, "the next write");
        0
    });
    until_asleep(child);
    drop(b);
    assert_eq!(sys::exit_code(sys::wait(child)), Some(0));
}

fn main() {
    for _ in 0..10 {
        let [a, b] = pair(SOCK_SEQPACKET);
        send(&a, b"unread", 0).unwrap();
        drop(b);
        must_fail(send(&a, b"x", MSG_NOSIGNAL), ECONNRESET, "reset");
        must_fail(send(&a, b"x", MSG_NOSIGNAL), EPIPE, "after reset");
        assert_eq!(get_int(&a, SOL_SOCKET, SO_ERROR).unwrap(), 0);
        waits_for_room();
    }
}
