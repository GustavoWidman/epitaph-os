//! A shut datagram writer gets EPIPE without a signal and can still read.

use cases::net::*;
use cases::sys;
use cases::unix::*;

fn main() {
    sys::set_handler(sys::SIGPIPE, sys::SIG_DFL, 0);
    for _ in 0..10 {
        let [a, b] = pair(SOCK_DGRAM);
        shutdown(&a, SHUT_WR).unwrap();
        must_fail(send(&a, b"late", 0), EPIPE, "send after SHUT_WR");
        must_fail(recv(&b, &mut [0], MSG_DONTWAIT), EAGAIN, "nothing was sent");
        assert_eq!(send(&b, b"reply", 0).unwrap(), 5);
        assert_eq!(recv(&a, &mut [0; 5], MSG_DONTWAIT).unwrap(), 5);
    }
}
