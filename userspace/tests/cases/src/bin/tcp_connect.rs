//! TCP connection setup: refusal by a port without a listener and by port 0,
//! blocking and non-blocking, a non-blocking connect completed through `poll` and
//! `SO_ERROR`, the names both ends see, `accept4` flags and its `EAGAIN`,
//! `EISCONN` for a second connect, and a blocking write to a socket that is
//! still connecting.

use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::os::fd::OwnedFd;
use std::time::Duration;

use cases::net::*;
use cases::{fail, sys};

fn main() {
    let (unbound, closed) = closed_port();
    blocking_refused(closed);
    blocking_refused(localhost(0));
    nonblocking_connect();
    nonblocking_refused(closed);
    accept_nothing_pending();
    connect_twice();
    write_while_connecting();
    drop(unbound);
}

fn localhost(port: u16) -> SocketAddr {
    SocketAddr::from((Ipv4Addr::LOCALHOST, port))
}

/// A socket bound to a port of 127.0.0.1 that does not listen, which keeps
/// the port from anything else, and its address.
fn closed_port() -> (OwnedFd, SocketAddr) {
    let socket = must(socket(AF_INET, SOCK_STREAM), "socket");
    must(bind(&socket, localhost(0)), "bind");
    let addr = must(local_addr(&socket), "getsockname");
    (socket, addr)
}

/// A listener on 127.0.0.1 and its address.
fn listener(flags: i32) -> (OwnedFd, SocketAddr) {
    let socket = must(socket(AF_INET, SOCK_STREAM | flags), "socket");
    must(bind(&socket, localhost(0)), "bind");
    must(listen(&socket, 16), "listen");
    let addr = must(local_addr(&socket), "getsockname");
    (socket, addr)
}

fn blocking_refused(closed: SocketAddr) {
    let socket = must(socket(AF_INET, SOCK_STREAM), "socket");
    must_fail(
        connect(&socket, closed),
        ECONNREFUSED,
        &format!("connect to {closed}, which has no listener"),
    );
}

fn nonblocking_connect() {
    let (listener, addr) = listener(0);
    let client = must(socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK), "socket");
    match connect(&client, addr) {
        Ok(()) => {}
        Err(err) if err.raw_os_error() == Some(EINPROGRESS) => {}
        Err(err) => fail(format!(
            "a non-blocking connect to a listener failed with {err}, expected EINPROGRESS or success"
        )),
    }
    let revents = must(poll_one(&client, POLLOUT, 5000), "poll");
    if revents != POLLOUT {
        fail(format!(
            "poll for POLLOUT on a connecting socket gave {revents:#x}, expected POLLOUT {POLLOUT:#x}"
        ));
    }
    let error = must(
        get_int(&client, SOL_SOCKET, SO_ERROR),
        "getsockopt(SO_ERROR)",
    );
    if error != 0 {
        fail(format!("SO_ERROR after a connect is {error}, expected 0"));
    }

    let (server, peer) = must(accept(&listener, SOCK_CLOEXEC | SOCK_NONBLOCK), "accept4");
    let fd_flags = must(fcntl_get(&server, F_GETFD), "fcntl(F_GETFD)");
    if fd_flags & FD_CLOEXEC == 0 {
        fail(format!(
            "accept4 with SOCK_CLOEXEC gave descriptor flags {fd_flags:#x}"
        ));
    }
    let fl_flags = must(fcntl_get(&server, F_GETFL), "fcntl(F_GETFL)");
    if fl_flags & O_NONBLOCK == 0 {
        fail(format!(
            "accept4 with SOCK_NONBLOCK gave file flags {fl_flags:#o}"
        ));
    }

    let client_name = must(local_addr(&client), "getsockname of the client");
    let client_peer = must(peer_addr(&client), "getpeername of the client");
    let server_name = must(local_addr(&server), "getsockname of the accepted socket");
    let server_peer = must(peer_addr(&server), "getpeername of the accepted socket");
    if client_peer != addr || server_name != addr {
        fail(format!(
            "the listener is {addr}, the client's peer {client_peer}, the accepted socket's name {server_name}"
        ));
    }
    if peer != client_name || server_peer != client_name {
        fail(format!(
            "the client is {client_name}, accept4 said {peer}, the accepted socket's peer {server_peer}"
        ));
    }
}

fn nonblocking_refused(closed: SocketAddr) {
    let client = must(socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK), "socket");
    match connect(&client, closed) {
        // Linux may have the refusal before connect returns.
        Err(err) if err.raw_os_error() == Some(ECONNREFUSED) => return,
        Err(err) if err.raw_os_error() == Some(EINPROGRESS) => {}
        other => fail(format!(
            "a non-blocking connect to {closed}, which has no listener, gave {other:?}, expected EINPROGRESS"
        )),
    }
    let revents = must(poll_one(&client, POLLOUT, 5000), "poll");
    if revents & (POLLERR | POLLHUP) == 0 {
        fail(format!(
            "poll on a refused connect gave {revents:#x}, expected POLLERR {POLLERR:#x} or POLLHUP {POLLHUP:#x}"
        ));
    }
    let error = must(
        get_int(&client, SOL_SOCKET, SO_ERROR),
        "getsockopt(SO_ERROR)",
    );
    if error != ECONNREFUSED {
        fail(format!(
            "SO_ERROR after a refused connect is {error}, expected ECONNREFUSED {ECONNREFUSED}"
        ));
    }
}

fn accept_nothing_pending() {
    let (listener, _) = listener(SOCK_NONBLOCK);
    must_fail(
        accept(&listener, 0).map(|(_, peer)| peer),
        EAGAIN,
        "accept4 on a non-blocking listener with nothing pending",
    );
}

fn connect_twice() {
    let (_listener, addr) = listener(0);
    let client = must(socket(AF_INET, SOCK_STREAM), "socket");
    must(connect(&client, addr), "connect");
    must_fail(connect(&client, addr), EISCONN, "a second connect");
}

/// A write waits for the end of the handshake, or for a signal.
fn write_while_connecting() {
    let (listener, addr) = listener(0);
    must(listen(&listener, 0), "listen");
    // Those that fit wait to be accepted. The next gets no answer.
    let mut fitting = Vec::new();
    let connecting = loop {
        let client = must(socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK), "socket");
        let _ = connect(&client, addr);
        if must(poll_one(&client, POLLOUT, 100), "poll") == 0 {
            break client;
        }
        fitting.push(client);
        if fitting.len() > 16 {
            fail("a listener with a backlog of 0 takes any number of connections");
        }
    };
    let mut stream = TcpStream::from(connecting);
    must(stream.set_nonblocking(false), "a blocking socket");
    let mut write = || i32::from(stream.write_all(b"x").is_err());
    let killed = sys::spawn(&mut write);
    let writer = sys::spawn(&mut write);
    std::thread::sleep(Duration::from_millis(100));
    // SAFETY: a plain call for a child of this process.
    unsafe { sys::kill(killed, sys::SIGKILL) };
    if sys::term_signal(sys::wait(killed)) != Some(sys::SIGKILL) {
        fail("a write to a connecting socket did not wait");
    }
    for _ in &fitting {
        must(accept(&listener, 0), "accept");
    }
    if sys::wait(writer) != 0 {
        fail("a write to a connecting socket failed once it was connected");
    }
    let (server, _) = must(accept(&listener, 0), "accept");
    let mut byte = [0];
    must(
        TcpStream::from(server).read_exact(&mut byte),
        "the byte written",
    );
}
