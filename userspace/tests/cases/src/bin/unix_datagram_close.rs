//! A send to a closed datagram peer disconnects the sender.

use cases::net::*;
use std::os::unix::net::UnixDatagram;

fn main() {
    for _ in 0..10 {
        let (a, b) = UnixDatagram::pair().unwrap();
        b.send(b"old").unwrap();
        drop(b);
        must_fail(a.send(b"first"), ECONNREFUSED, "first send after close");
        must_fail(a.send(b"second"), ENOTCONN, "second send after close");
        must_fail(a.peer_addr(), ENOTCONN, "peer after refusal");
        must_fail(
            recv(&a, &mut [0; 4], MSG_DONTWAIT),
            EAGAIN,
            "old peer's queue",
        );
    }
}
