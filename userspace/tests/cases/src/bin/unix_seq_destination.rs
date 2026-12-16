//! A sequenced socket always sends to its peer even with a destination.

use cases::net::*;
use cases::unix::*;

fn main() {
    for _ in 0..10 {
        let [a, b] = pair(SOCK_SEQPACKET);
        let destination = [1u8, 0, 0, b'x'];
        assert_eq!(send_to_raw(&a, b"abc", &destination).unwrap(), 3);
        assert_eq!(recv(&b, &mut [0; 4], MSG_DONTWAIT).unwrap(), 3);
        let [a, _b] = pair(SOCK_STREAM);
        must_fail(
            send_to_raw(&a, b"x", &destination),
            EISCONN,
            "stream sendto",
        );
    }
}
