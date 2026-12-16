//! A write that will fail immediately still polls writable.

use cases::net::*;
use cases::unix::*;

const POLLRDHUP: i16 = 0x2000;
const EVENTS: i16 = POLLIN | POLLOUT | POLLRDHUP;

fn main() {
    for _ in 0..10 {
        for kind in KINDS {
            let [a, b] = pair(kind);
            shutdown(&a, SHUT_WR).unwrap();
            assert_eq!(poll_one(&a, EVENTS, 0).unwrap(), POLLOUT, "type {kind}");
            if kind == SOCK_DGRAM {
                assert_eq!(poll_one(&b, EVENTS, 0).unwrap(), POLLOUT);
            } else {
                assert_eq!(poll_one(&b, EVENTS, 0).unwrap(), EVENTS);
            }
            shutdown(&a, SHUT_RD).unwrap();
            assert_eq!(poll_one(&a, EVENTS, 0).unwrap(), EVENTS | POLLHUP);
            drop(a);
            let expected = if kind == SOCK_DGRAM {
                POLLOUT
            } else {
                EVENTS | POLLHUP
            };
            assert_eq!(poll_one(&b, EVENTS, 0).unwrap(), expected);
            if kind != SOCK_DGRAM {
                let idle = socket(AF_UNIX, kind).unwrap();
                assert_eq!(poll_one(&idle, EVENTS, 0).unwrap(), POLLOUT | POLLHUP);
            }
        }
    }
}
