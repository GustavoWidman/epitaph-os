//! A sender asking for credentials acquires an abstract return address.

use cases::net::*;
use std::os::linux::net::SocketAddrExt;
use std::os::unix::net::{SocketAddr, UnixDatagram};

fn main() {
    let name = SocketAddr::from_abstract_name(b"return\0address").unwrap();
    let server = UnixDatagram::bind_addr(&name).unwrap();
    for _ in 0..10 {
        for connected in [true, false] {
            let client = UnixDatagram::unbound().unwrap();
            set_int(&client, SOL_SOCKET, 16, 1).unwrap();
            assert!(client.local_addr().unwrap().is_unnamed());
            if connected {
                client.connect_addr(&name).unwrap();
                assert!(!client.local_addr().unwrap().is_unnamed());
                client.send(b"x").unwrap();
            } else {
                client.send_to_addr(b"x", &name).unwrap();
            }
            let local = client.local_addr().unwrap();
            let address = local.as_abstract_name().unwrap();
            assert_eq!(address.len(), 5);
            assert!(address.iter().all(u8::is_ascii_hexdigit));
            let (_, from) = server.recv_from(&mut [0]).unwrap();
            assert_eq!(from.as_abstract_name(), Some(address));
            server.send_to_addr(b"r", &from).unwrap();
            assert_eq!(client.recv(&mut [0]).unwrap(), 1);
        }
    }
}
