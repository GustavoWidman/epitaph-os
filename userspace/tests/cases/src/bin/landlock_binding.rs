//! Landlock: a socket that is just being bound to an abstract name is out of
//! reach for a domain outside like one that has the name for long.

use std::os::linux::net::SocketAddrExt;
use std::os::unix::net::{SocketAddr, UnixDatagram};
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::thread;

use cases::fail;
use cases::identity::must;
use cases::landlock::{errno, Rules, ABSTRACT_SOCKET};
use cases::net::ECONNREFUSED;
use cases::raw::EPERM;

const TRIES: usize = 20_000;

fn main() {
    let name = must(SocketAddr::from_abstract_name("landlock-binding"), "a name");
    let is_done = AtomicBool::new(false);
    let (mut refused, mut kept) = (0, 0);
    thread::scope(|scope| {
        scope.spawn(|| {
            while !is_done.load(Relaxed) {
                drop(must(UnixDatagram::bind_addr(&name), "bind"));
            }
        });
        // The limits are those of this thread alone.
        Rules::new(0, 0, ABSTRACT_SOCKET).enforce();
        let socket = must(UnixDatagram::unbound(), "a socket");
        for _ in 0..TRIES {
            let sent = errno(socket.send_to_addr(b"x", &name)).map(|_| ());
            let connected = errno(socket.connect_addr(&name));
            for (what, result) in [("a datagram", sent), ("a connection", connected)] {
                match result {
                    Err(ECONNREFUSED) => refused += 1,
                    Err(EPERM) => kept += 1,
                    other => fail(format!("{what} to a socket outside: {other:?}")),
                }
            }
        }
        is_done.store(true, Relaxed);
    });
    println!("{refused} found nobody and {kept} were kept from the socket");
}
