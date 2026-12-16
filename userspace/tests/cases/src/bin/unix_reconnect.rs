//! Reconnecting to the same datagram peer preserves messages. Changing peers discards them.

use cases::net::*;
use std::os::linux::net::SocketAddrExt;
use std::os::unix::net::{SocketAddr, UnixDatagram};

fn main() {
    let one = SocketAddr::from_abstract_name("one").unwrap();
    let two = SocketAddr::from_abstract_name("two").unwrap();
    let local = SocketAddr::from_abstract_name("local").unwrap();
    for _ in 0..10 {
        let a = UnixDatagram::bind_addr(&one).unwrap();
        let b = UnixDatagram::bind_addr(&two).unwrap();
        let client = UnixDatagram::bind_addr(&local).unwrap();
        client.connect_addr(&one).unwrap();
        a.send_to_addr(b"x", &local).unwrap();
        client.connect_addr(&one).unwrap();
        assert_eq!(recv(&client, &mut [0], MSG_DONTWAIT).unwrap(), 1);
        a.send_to_addr(b"old", &local).unwrap();
        client.connect_addr(&two).unwrap();
        must_fail(
            recv(&client, &mut [0; 3], MSG_DONTWAIT),
            EAGAIN,
            "old messages",
        );
        client.send(b"new").unwrap();
        assert_eq!(recv(&b, &mut [0; 3], MSG_DONTWAIT).unwrap(), 3);
    }
}
