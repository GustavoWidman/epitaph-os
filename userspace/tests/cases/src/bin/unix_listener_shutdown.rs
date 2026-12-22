//! A listener shut down for reading refuses new connections, hands out those
//! it has, and then keeps nobody waiting.

use cases::net::*;
use std::os::linux::net::SocketAddrExt;
use std::os::unix::net::{SocketAddr, UnixListener, UnixStream};

const EINVAL: i32 = 22;
const SHUT_RDWR: i32 = 2;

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

    let listener = UnixListener::bind_addr(&name).unwrap();
    let _client = UnixStream::connect_addr(&name).unwrap();
    std::thread::scope(|scope| {
        let accepts = scope.spawn(|| {
            listener.accept().unwrap();
            must_fail(listener.accept(), EINVAL, "accept cut short");
        });
        std::thread::sleep(std::time::Duration::from_millis(100));
        shutdown(&listener, SHUT_RDWR).unwrap();
        accepts.join().unwrap();
    });
    must_fail(listener.accept(), EINVAL, "accept after SHUT_RDWR");
    listener.set_nonblocking(true).unwrap();
    must_fail(listener.accept(), EAGAIN, "accept that does not wait");
}
