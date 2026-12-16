//! A sequenced socket reports a reset before the next record, a stream after its bytes.

use cases::net::*;
use cases::unix::*;

const ECONNRESET: i32 = 104;

fn main() {
    for _ in 0..10 {
        for kind in [SOCK_STREAM, SOCK_SEQPACKET] {
            let [a, b] = pair(kind);
            send(&a, b"unread", 0).unwrap();
            send(&b, b"reply", 0).unwrap();
            drop(b);
            if kind == SOCK_SEQPACKET {
                must_fail(
                    recv(&a, &mut [0; 8], MSG_DONTWAIT),
                    ECONNRESET,
                    "before the packet",
                );
            }
            assert_eq!(recv(&a, &mut [0; 8], MSG_DONTWAIT).unwrap(), 5);
            if kind == SOCK_STREAM {
                must_fail(
                    recv(&a, &mut [0; 8], MSG_DONTWAIT),
                    ECONNRESET,
                    "after the bytes",
                );
            }
            assert_eq!(recv(&a, &mut [0; 8], MSG_DONTWAIT).unwrap(), 0);
            let [a, b] = pair(kind);
            send(&a, b"x", 0).unwrap();
            drop(b);
            assert_eq!(get_int(&a, SOL_SOCKET, SO_ERROR).unwrap(), ECONNRESET);
            assert_eq!(get_int(&a, SOL_SOCKET, SO_ERROR).unwrap(), 0);
            assert_eq!(recv(&a, &mut [0], MSG_DONTWAIT).unwrap(), 0);
        }
    }
}
