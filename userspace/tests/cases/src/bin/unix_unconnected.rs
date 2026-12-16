//! A receive before connect fails without waiting for a writer.

use cases::net::*;
use cases::raw::EINVAL;
use cases::unix::*;

fn main() {
    for _ in 0..10 {
        for (kind, error) in [(SOCK_STREAM, EINVAL), (SOCK_SEQPACKET, ENOTCONN)] {
            let end = socket(AF_UNIX, kind).unwrap();
            must_fail(
                recv(&end, &mut [0], MSG_DONTWAIT),
                error,
                "unconnected receive",
            );
            bind_raw(&end, &(AF_UNIX as u16)).unwrap();
            listen(&end, 1).unwrap();
            must_fail(
                recv(&end, &mut [0], MSG_DONTWAIT),
                error,
                "receive on a listener",
            );
        }
    }
}
