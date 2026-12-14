//! A single-threaded edge-triggered epoll echo server on non-blocking
//! sockets serving 16 client threads, each doing 32 request and response
//! rounds. On every edge the server reads and writes until `EAGAIN`, since
//! no further edge comes for what is left. Each client then shuts down its
//! writing side, which the server sees as `EPOLLRDHUP`.

use std::io::{ErrorKind, Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::os::fd::AsRawFd;
use std::thread;

use cases::ev::{self, EPOLLERR, EPOLLET, EPOLLHUP, EPOLLIN, EPOLLOUT, EPOLLRDHUP, O_CLOEXEC};
use cases::fail;
use cases::net::{must, pattern};

const CLIENTS: usize = 16;
const ROUNDS: usize = 32;
const LISTENER: u64 = u64::MAX;
/// How long the server waits for any event before it gives up.
const IDLE_MS: i32 = 5000;

/// A connection the server holds: what it read and has yet to write back,
/// and whether the client has shut down its side.
struct Connection {
    stream: TcpStream,
    unsent: Vec<u8>,
    eof: bool,
    rdhup: bool,
}

fn main() {
    let listener = must(TcpListener::bind((Ipv4Addr::LOCALHOST, 0)), "bind");
    must(listener.set_nonblocking(true), "O_NONBLOCK on the listener");
    let addr = must(listener.local_addr(), "getsockname");
    // SAFETY: plain call.
    let epoll = unsafe { ev::epoll_create1(O_CLOEXEC) };
    if epoll < 0 {
        fail(format!(
            "epoll_create1 failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    ev::epoll_add(epoll, listener.as_raw_fd(), EPOLLIN | EPOLLET, LISTENER);

    let clients: Vec<_> = (0..CLIENTS)
        .map(|client| thread::spawn(move || run_client(addr, client)))
        .collect();
    serve(epoll, &listener);
    for client in clients {
        client
            .join()
            .unwrap_or_else(|_| fail("a client thread panicked"));
    }
}

fn serve(epoll: i32, listener: &TcpListener) {
    let mut connections: Vec<Option<Connection>> = Vec::new();
    let mut closed = 0;
    let mut buf = vec![0u8; 64 << 10];
    while closed < CLIENTS {
        let events = ev::epoll_events(epoll, IDLE_MS);
        if events.is_empty() {
            fail(format!(
                "no epoll event for {IDLE_MS} ms with {} connections accepted and {closed} closed",
                connections.len()
            ));
        }
        for (events, data) in events {
            if data == LISTENER {
                accept_all(epoll, listener, &mut connections);
                continue;
            }
            let slot = &mut connections[data as usize];
            let Some(connection) = slot else {
                fail(format!("an event {events:#x} for closed connection {data}"));
            };
            if events & EPOLLRDHUP != 0 {
                connection.rdhup = true;
            }
            if events & (EPOLLIN | EPOLLRDHUP | EPOLLHUP | EPOLLERR) != 0 {
                read_all(connection, &mut buf, data);
            }
            write_all(connection, data);
            // The end of the stream may be read on an edge before the one
            // that reports EPOLLRDHUP, which is still to come.
            if connection.eof && connection.rdhup && connection.unsent.is_empty() {
                *slot = None;
                closed += 1;
            }
        }
    }
}

fn accept_all(epoll: i32, listener: &TcpListener, connections: &mut Vec<Option<Connection>>) {
    loop {
        let stream = match listener.accept() {
            Ok((stream, _)) => stream,
            Err(err) if err.kind() == ErrorKind::WouldBlock => return,
            Err(err) => fail(format!("accept failed: {err}")),
        };
        must(stream.set_nonblocking(true), "O_NONBLOCK on a connection");
        ev::epoll_add(
            epoll,
            stream.as_raw_fd(),
            EPOLLIN | EPOLLOUT | EPOLLET | EPOLLRDHUP,
            connections.len() as u64,
        );
        connections.push(Some(Connection {
            stream,
            unsent: Vec::new(),
            eof: false,
            rdhup: false,
        }));
    }
}

/// Reads until `EAGAIN` or the end of the stream.
fn read_all(connection: &mut Connection, buf: &mut [u8], id: u64) {
    while !connection.eof {
        match connection.stream.read(buf) {
            Ok(0) => connection.eof = true,
            Ok(n) => connection.unsent.extend_from_slice(&buf[..n]),
            Err(err) if err.kind() == ErrorKind::WouldBlock => return,
            Err(err) => fail(format!("connection {id}: read failed: {err}")),
        }
    }
}

/// Writes until `EAGAIN` or nothing is left.
fn write_all(connection: &mut Connection, id: u64) {
    while !connection.unsent.is_empty() {
        match connection.stream.write(&connection.unsent) {
            Ok(n) => {
                connection.unsent.drain(..n);
            }
            Err(err) if err.kind() == ErrorKind::WouldBlock => return,
            Err(err) => fail(format!("connection {id}: write failed: {err}")),
        }
    }
}

fn run_client(addr: SocketAddr, client: usize) {
    let mut stream = must(TcpStream::connect(addr), "connect");
    let mut echo = vec![0u8; 8192];
    for round in 0..ROUNDS {
        let len = 1 + (round * 997 + client * 131) % echo.len();
        let request = pattern((client * ROUNDS + round) as u64, len);
        must(stream.write_all(&request), "client: write");
        must(stream.read_exact(&mut echo[..len]), "client: read the echo");
        if echo[..len] != request[..] {
            fail(format!(
                "client {client} round {round}: the echo of {len} bytes differs"
            ));
        }
    }
    must(
        stream.shutdown(Shutdown::Write),
        "client: shutdown(SHUT_WR)",
    );
    let mut rest = Vec::new();
    must(stream.read_to_end(&mut rest), "client: read to EOF");
    if !rest.is_empty() {
        fail(format!(
            "client {client} read {} bytes after its last echo",
            rest.len()
        ));
    }
}
