//! SO_PASSCRED on a listener applies to the connection before accept.

use cases::net::*;
use std::os::linux::net::SocketAddrExt;
use std::os::unix::net::{SocketAddr, UnixListener, UnixStream};

const SO_PASSCRED: i32 = 16;

fn main() {
    let name = SocketAddr::from_abstract_name("passcred").unwrap();
    let listener = UnixListener::bind_addr(&name).unwrap();
    for _ in 0..10 {
        set_int(&listener, SOL_SOCKET, SO_PASSCRED, 1).unwrap();
        let client = UnixStream::connect_addr(&name).unwrap();
        send(&client, b"x", 0).unwrap();
        set_int(&listener, SOL_SOCKET, SO_PASSCRED, 0).unwrap();
        let (server, _) = listener.accept().unwrap();
        assert_eq!(get_int(&server, SOL_SOCKET, SO_PASSCRED).unwrap(), 1);
        assert_eq!(get_int(&client, SOL_SOCKET, SO_PASSCRED).unwrap(), 0);
    }
}
