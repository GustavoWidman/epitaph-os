//! Internet socket pairs check the socket type and protocol before rejecting the pair.

use cases::identity::{become_user, expect};
use cases::raw::{call, Sys, EINVAL, EOPNOTSUPP};

fn main() {
    const EPROTONOSUPPORT: i32 = 93;
    let mut fds = [0i32; 2];
    for (kind, protocol, error) in [
        (0x41, 0, EINVAL),
        (2, 6, EPROTONOSUPPORT),
        (1, 1, EPROTONOSUPPORT),
        (1, 6, EOPNOTSUPP),
    ] {
        expect(
            call(
                Sys::socketpair,
                [2, kind, protocol, fds.as_mut_ptr() as u64],
            ),
            Err(error),
            "IPv4 socketpair",
        );
    }
    // A raw socket without a protocol is none, whoever asks for it.
    become_user(1000, 1000, &[]);
    for (call_, args) in [
        (Sys::socket, [2, 3, 0, 0]),
        (Sys::socketpair, [2, 3, 0, fds.as_mut_ptr() as u64]),
    ] {
        expect(
            call(call_, args),
            Err(EPROTONOSUPPORT),
            "a raw socket of protocol 0",
        );
    }
}
