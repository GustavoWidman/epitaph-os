//! A datagram receiver connected to one sender refuses a different peer, at connect
//! and for one datagram.

use cases::net::must_fail;
use cases::raw::EPERM;
use std::os::linux::net::SocketAddrExt;
use std::os::unix::net::{SocketAddr, UnixDatagram};

fn main() {
    let name = SocketAddr::from_abstract_name("exclusive").unwrap();
    let other = SocketAddr::from_abstract_name("permitted").unwrap();
    for _ in 0..10 {
        let receiver = UnixDatagram::bind_addr(&name).unwrap();
        let _peer = UnixDatagram::bind_addr(&other).unwrap();
        receiver.connect_addr(&other).unwrap();
        let third = UnixDatagram::unbound().unwrap();
        must_fail(
            third.connect_addr(&name),
            EPERM,
            "connect to someone else's peer",
        );
        must_fail(
            third.send_to_addr(b"x", &name),
            EPERM,
            "a datagram to someone else's peer",
        );
    }
}
