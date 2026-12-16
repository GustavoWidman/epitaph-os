//! A datagram socket rejects new arrivals after SHUT_RD but keeps queued ones.

use cases::net::*;
use cases::unix::*;

fn main() {
    for _ in 0..10 {
        let [a, b] = pair(SOCK_DGRAM);
        send(&a, b"old", 0).unwrap();
        shutdown(&b, SHUT_RD).unwrap();
        must_fail(send(&a, b"new", MSG_NOSIGNAL), EPIPE, "send after SHUT_RD");
        assert_eq!(recv(&b, &mut [0; 4], MSG_DONTWAIT).unwrap(), 3);
        must_fail(
            recv(&b, &mut [0], MSG_DONTWAIT),
            EAGAIN,
            "empty datagram queue",
        );
        assert_eq!(send(&b, b"reply", 0).unwrap(), 5);
    }
}
