//! A pending sequenced packet error reaches the sender once.

use cases::net::*;
use cases::unix::*;

fn main() {
    for _ in 0..10 {
        let [a, b] = pair(SOCK_SEQPACKET);
        send(&a, b"unread", 0).unwrap();
        drop(b);
        must_fail(send(&a, b"x", MSG_NOSIGNAL), 104, "reset");
        must_fail(send(&a, b"x", MSG_NOSIGNAL), EPIPE, "after reset");
        assert_eq!(get_int(&a, SOL_SOCKET, SO_ERROR).unwrap(), 0);
    }
}
