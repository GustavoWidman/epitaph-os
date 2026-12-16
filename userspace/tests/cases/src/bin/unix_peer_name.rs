//! getpeername still reports the remote address after the peer closes.

use std::os::linux::net::SocketAddrExt;
use std::os::unix::net::{SocketAddr, UnixListener, UnixStream};

fn main() {
    let name = SocketAddr::from_abstract_name(b"peer\0name\0").unwrap();
    for _ in 0..10 {
        let listener = UnixListener::bind_addr(&name).unwrap();
        let client = UnixStream::connect_addr(&name).unwrap();
        let (server, from) = listener.accept().unwrap();
        assert!(from.is_unnamed());
        assert!(server.peer_addr().unwrap().is_unnamed());
        assert_eq!(
            server.local_addr().unwrap().as_abstract_name(),
            name.as_abstract_name()
        );
        drop(server);
        drop(listener);
        assert_eq!(
            client.peer_addr().unwrap().as_abstract_name(),
            name.as_abstract_name()
        );
        let _new = UnixListener::bind_addr(&name).unwrap();
    }
}
