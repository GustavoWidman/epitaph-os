//! A zero backlog admits one client. The next waits for accept or gets EAGAIN.

use cases::net::*;
use cases::raw::{call, Sys};
use cases::unix::*;
use std::os::fd::AsRawFd;
use std::os::linux::net::SocketAddrExt;
use std::os::unix::net::{SocketAddr, UnixListener, UnixStream};

fn main() {
    let address = [1u8, 0, 0, b'a', 0, b'z'];
    let name = SocketAddr::from_abstract_name(&address[3..]).unwrap();
    for _ in 0..10 {
        let listener = UnixListener::bind_addr(&name).unwrap();
        listen(&listener, 0).unwrap();
        let _first = UnixStream::connect_addr(&name).unwrap();
        let second = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK).unwrap();
        let args = [
            second.as_raw_fd() as u64,
            address.as_ptr() as u64,
            address.len() as u64,
        ];
        assert_eq!(call(Sys::connect, args), Err(EAGAIN));
        std::thread::scope(|scope| {
            let pending = scope.spawn(|| UnixStream::connect_addr(&name).unwrap());
            let _accepted = listener.accept().unwrap();
            let client = pending.join().unwrap();
            let (server, _) = listener.accept().unwrap();
            send(&client, b"x", 0).unwrap();
            assert_eq!(recv(&server, &mut [0], MSG_DONTWAIT).unwrap(), 1);
        });
        assert_eq!(call(Sys::connect, args), Ok(0));
    }
}
