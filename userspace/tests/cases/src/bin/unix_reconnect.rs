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
        // An explicit destination overrides the peer for this packet
        // only. Both receivers see the same source address.
        client.send_to_addr(b"other", &two).unwrap();
        client.send(b"default").unwrap();
        for (receiver, expected) in [(&b, &b"other"[..]), (&a, &b"default"[..])] {
            let mut buf = [0u8; 8];
            let (len, sender) = receiver.recv_from(&mut buf).unwrap();
            assert_eq!(&buf[..len], expected);
            assert_eq!(sender.as_abstract_name(), local.as_abstract_name());
        }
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
