//! A listener shut down for reading refuses new connections.

use cases::net::*;
use std::os::linux::net::SocketAddrExt;
use std::os::unix::net::{SocketAddr, UnixListener, UnixStream};

fn main() {
    let name = SocketAddr::from_abstract_name(b"shut\0listener").unwrap();
    for _ in 0..10 {
        let listener = UnixListener::bind_addr(&name).unwrap();
        assert_eq!(get_int(&listener, SOL_SOCKET, SO_ACCEPTCONN).unwrap(), 1);
        shutdown(&listener, SHUT_RD).unwrap();
        must_fail(
            UnixStream::connect_addr(&name),
            ECONNREFUSED,
            "connect after SHUT_RD",
        );
    }
}
