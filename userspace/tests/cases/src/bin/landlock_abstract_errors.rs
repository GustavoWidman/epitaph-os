//! Landlock: a connection to a socket outside that could not be made anyway
//! fails for its own reason. Only one that would be made is refused for the
//! limits.

use cases::identity::{expect, must};
use cases::landlock::{limited, Rules, ABSTRACT_SOCKET};
use cases::net::{ECONNREFUSED, EISCONN};
use cases::raw::{call, Sys, EAGAIN, EPERM};

const AF_UNIX: u16 = 1;
const STREAM: u64 = 1;
const DATAGRAM: u64 = 2;
const SOCK_NONBLOCK: u64 = 0o4000;

fn socket(kind: u64) -> u64 {
    must(call(Sys::socket, [AF_UNIX.into(), kind, 0]), "socket")
}

/// Makes `sys` of `socket` with the abstract name `name`.
fn with(sys: Sys, socket: u64, name: &str) -> Result<u64, i32> {
    let mut address = AF_UNIX.to_ne_bytes().to_vec();
    address.push(0);
    address.extend(name.bytes());
    call(sys, [socket, address.as_ptr() as u64, address.len() as u64])
}

fn outside(name: &str, kind: u64, backlog: Option<u64>) {
    let socket = socket(kind);
    must(with(Sys::bind, socket, name), name);
    if let Some(backlog) = backlog {
        must(call(Sys::listen, [socket, backlog]), name);
    }
}

fn main() {
    outside("landlock-silent", STREAM, None);
    outside("landlock-open", STREAM, Some(8));
    outside("landlock-full", STREAM, Some(0));
    outside("landlock-letters", DATAGRAM, None);
    let connect = |socket, name| with(Sys::connect, socket, name);
    must(connect(socket(STREAM), "landlock-full"), "fill the queue");
    let connected = socket(STREAM);
    must(connect(connected, "landlock-open"), "connect before");
    limited("sockets outside", || {
        Rules::new(0, 0, ABSTRACT_SOCKET).enforce();
        let open = connect(socket(STREAM), "landlock-open");
        expect(open, Err(EPERM), "a socket that listens");
        let letters = connect(socket(DATAGRAM), "landlock-letters");
        expect(letters, Err(EPERM), "a socket for datagrams");
        let silent = connect(socket(STREAM), "landlock-silent");
        expect(silent, Err(ECONNREFUSED), "a socket that does not listen");
        let full = connect(socket(STREAM | SOCK_NONBLOCK), "landlock-full");
        expect(full, Err(EAGAIN), "a socket whose queue is full");
        let other = connect(socket(STREAM), "landlock-letters");
        expect(other, Err(ECONNREFUSED), "a stream to datagrams");
        let again = connect(connected, "landlock-open");
        expect(again, Err(EISCONN), "a socket with a connection");
    });
}
