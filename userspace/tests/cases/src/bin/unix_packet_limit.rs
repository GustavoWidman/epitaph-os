//! SO_SNDBUF gives the largest datagram or sequenced packet, plus 32.

use cases::net::*;
use cases::raw::EMSGSIZE;
use cases::unix::*;

fn main() {
    for _ in 0..10 {
        for kind in [SOCK_DGRAM, SOCK_SEQPACKET] {
            let [a, b] = pair(kind);
            set_int(&a, SOL_SOCKET, SO_SNDBUF, 8192).unwrap();
            let limit = get_int(&a, SOL_SOCKET, SO_SNDBUF).unwrap() as usize - 32;
            assert_eq!(limit, 16352);
            let packet = vec![7; limit + 1];
            must_fail(
                send(&a, &packet, MSG_DONTWAIT),
                EMSGSIZE,
                "one byte too many",
            );
            assert_eq!(send(&a, &packet[..limit], MSG_DONTWAIT).unwrap(), limit);
            assert_eq!(recv(&b, &mut [], MSG_TRUNC | MSG_DONTWAIT).unwrap(), limit);
        }
    }
}
