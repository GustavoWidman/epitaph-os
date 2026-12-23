//! `accept` gives out a connection that its client reset while it waited, and
//! names the client. The program learns of the reset as it reads, after the data
//! that came before.

use std::io::{ErrorKind, Read, Write};
use std::net::{TcpListener, TcpStream};

use cases::identity::{expect, must};
use cases::net::{poll_one, set_opt, POLLIN, SOL_SOCKET, SO_LINGER};

fn main() {
    for address in ["127.0.0.1:0", "[::1]:0"] {
        for data in [&b""[..], b"the last words"] {
            let listener = must(TcpListener::bind(address), "a listener");
            let to = must(listener.local_addr(), "its address");
            let mut near = must(TcpStream::connect(to), "a connection");
            let from = must(near.local_addr(), "the client's address");
            must(near.write_all(data), "a write");
            must(set_opt(&near, SOL_SOCKET, SO_LINGER, &[1, 0]), "SO_LINGER");
            drop(near);

            let ready = must(poll_one(&listener, POLLIN, 8000), "poll");
            expect(ready, POLLIN, "a listener with a connection that was reset");
            let (mut far, peer) = must(listener.accept(), "accept after a reset");
            expect(peer, from, "the peer that accept names");
            let gone = far.peer_addr().map_err(|error| error.kind());
            expect(gone, Err(ErrorKind::NotConnected), "getpeername");
            let mut got = Vec::new();
            let end = far.read_to_end(&mut got).map_err(|error| error.kind());
            expect(end, Err(ErrorKind::ConnectionReset), "the end of the data");
            expect(&got[..], data, "what came before the reset");
        }
    }
}
