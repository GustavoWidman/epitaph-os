//! Port reuse: a port bound twice, a port held by a connection in
//! `TIME_WAIT` with and without `SO_REUSEADDR`, `SO_REUSEPORT` listeners
//! sharing the connections to one port, the range a port 0 bind picks
//! from, and a connection that takes the addresses of one in `TIME_WAIT`.

use std::collections::BTreeSet;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::os::fd::{AsRawFd, OwnedFd};
use std::time::Duration;

use cases::fail;
use cases::net::*;
use cases::networks::Machine;

const REUSEPORT_LISTENERS: usize = 4;
const REUSEPORT_CONNECTIONS: usize = 64;
/// Linux's default `net.ipv4.ip_local_port_range`.
const DEFAULT_PORT_RANGE: (u16, u16) = (32768, 60999);

fn main() {
    // How many connections may wait in `TIME_WAIT` is limited in each network
    // namespace, and other tests leave thousands in theirs.
    Machine::new().on(|| {
        bound_twice();
        time_wait();
        reuseport();
        ephemeral_range();
        time_wait_recycled();
    });
}

fn localhost(port: u16) -> SocketAddr {
    SocketAddr::from((Ipv4Addr::LOCALHOST, port))
}

fn tcp_socket() -> OwnedFd {
    must(socket(AF_INET, SOCK_STREAM), "socket")
}

fn bound_twice() {
    let first = tcp_socket();
    must(bind(&first, localhost(0)), "bind");
    let addr = must(local_addr(&first), "getsockname");
    let second = tcp_socket();
    must_fail(
        bind(&second, addr),
        EADDRINUSE,
        &format!("a second bind to {addr}"),
    );
}

/// The server closes an accepted connection first, so that its end waits in
/// `TIME_WAIT` on the listener's port after the listener is gone. The
/// listener sets `SO_REUSEADDR` as servers do: Linux lets a socket bind over
/// a `TIME_WAIT` one only when both have it.
fn time_wait() {
    let listener = tcp_socket();
    must(
        set_int(&listener, SOL_SOCKET, SO_REUSEADDR, 1),
        "SO_REUSEADDR",
    );
    must(bind(&listener, localhost(0)), "bind");
    must(listen(&listener, 4), "listen");
    let addr = must(local_addr(&listener), "getsockname");
    let mut client = must(TcpStream::connect(addr), "connect");
    let (server, _) = must(accept(&listener, 0), "accept4");
    drop(server);
    let mut rest = Vec::new();
    must(client.read_to_end(&mut rest), "the client reading to EOF");
    drop(client);
    drop(listener);
    // The server's end takes the client's FIN and enters TIME_WAIT.
    std::thread::sleep(Duration::from_millis(50));

    let plain = tcp_socket();
    must_fail(
        bind(&plain, addr),
        EADDRINUSE,
        &format!("a bind without SO_REUSEADDR to {addr}, which a connection in TIME_WAIT holds"),
    );
    let reuse = tcp_socket();
    must(set_int(&reuse, SOL_SOCKET, SO_REUSEADDR, 1), "SO_REUSEADDR");
    must(
        bind(&reuse, addr),
        &format!("a bind with SO_REUSEADDR to {addr}, which a connection in TIME_WAIT holds"),
    );
    must(listen(&reuse, 4), "listen on the rebound port");
}

/// Four listeners on one port: every connection lands on exactly one of
/// them, and each takes some.
fn reuseport() {
    let mut listeners = Vec::new();
    let mut addr = localhost(0);
    for _ in 0..REUSEPORT_LISTENERS {
        let listener = must(socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK), "socket");
        must(
            set_int(&listener, SOL_SOCKET, SO_REUSEPORT, 1),
            "SO_REUSEPORT",
        );
        must(
            bind(&listener, addr),
            &format!("bind with SO_REUSEPORT to {addr}"),
        );
        must(listen(&listener, REUSEPORT_CONNECTIONS as i32), "listen");
        addr = must(local_addr(&listener), "getsockname");
        listeners.push(listener);
    }
    let mut clients = Vec::new();
    for n in 0..REUSEPORT_CONNECTIONS {
        let mut client = must(TcpStream::connect(addr), &format!("connect {n} to {addr}"));
        must(client.write_all(&[n as u8]), "write");
        clients.push(client);
    }

    let mut seen = BTreeSet::new();
    let mut per_listener = [0usize; REUSEPORT_LISTENERS];
    while seen.len() < REUSEPORT_CONNECTIONS {
        let mut fds: Vec<PollFd> = listeners
            .iter()
            .map(|listener| PollFd {
                fd: listener.as_raw_fd(),
                events: POLLIN,
                revents: 0,
            })
            .collect();
        // SAFETY: `fds` holds `fds.len()` valid pollfds.
        let ready = unsafe { raw::poll(fds.as_mut_ptr(), fds.len() as u64, 5000) };
        if ready <= 0 {
            fail(format!(
                "{} of {REUSEPORT_CONNECTIONS} connections were accepted, poll then gave {ready}",
                seen.len()
            ));
        }
        for (i, listener) in listeners.iter().enumerate() {
            loop {
                let (server, _) = match accept(listener, 0) {
                    Ok(accepted) => accepted,
                    Err(err) if err.raw_os_error() == Some(EAGAIN) => break,
                    Err(err) => fail(format!("accept4 on listener {i} failed: {err}")),
                };
                let mut server = TcpStream::from(server);
                must(server.set_nonblocking(false), "clearing O_NONBLOCK");
                let mut n = [0u8];
                must(server.read_exact(&mut n), "reading the connection's number");
                if !seen.insert(n[0]) {
                    fail(format!("connection {} was accepted twice", n[0]));
                }
                per_listener[i] += 1;
            }
        }
    }
    if per_listener.contains(&0) {
        fail(format!(
            "{REUSEPORT_CONNECTIONS} connections spread over the SO_REUSEPORT listeners as {per_listener:?}"
        ));
    }
}

fn ephemeral_range() {
    let (low, high) = match std::fs::read_to_string("/proc/sys/net/ipv4/ip_local_port_range") {
        Ok(text) => {
            let ports: Vec<u16> = text
                .split_whitespace()
                .filter_map(|port| port.parse().ok())
                .collect();
            match ports[..] {
                [low, high] => (low, high),
                _ => fail(format!("ip_local_port_range holds {text:?}")),
            }
        }
        Err(_) => DEFAULT_PORT_RANGE,
    };
    for _ in 0..16 {
        let socket = tcp_socket();
        must(bind(&socket, localhost(0)), "bind to port 0");
        let port = must(local_addr(&socket), "getsockname").port();
        if !(low..=high).contains(&port) {
            fail(format!(
                "a bind to port 0 picked {port}, outside {low}..={high}"
            ));
        }
    }
}

const PORT_RANGE: &str = "/proc/sys/net/ipv4/ip_local_port_range";

/// With one ephemeral port, a client that closed first holds it in
/// `TIME_WAIT`. A new connection to the same server takes the port and
/// the addresses back once the old one has waited a second, as Linux's
/// `tcp_tw_reuse` lets connections over loopback.
fn time_wait_recycled() {
    let listener = tcp_socket();
    must(bind(&listener, localhost(0)), "bind");
    must(listen(&listener, 4), "listen");
    let addr = must(local_addr(&listener), "getsockname");
    let range = must(
        std::fs::read_to_string(PORT_RANGE),
        "reading the port range",
    );
    let port = if addr.port() == 45000 { 45001 } else { 45000 };
    must(
        std::fs::write(PORT_RANGE, format!("{port} {port}")),
        "narrowing the port range",
    );
    let client = must(TcpStream::connect(addr), "connect");
    let first = must(client.local_addr(), "getsockname").port();
    let (server, _) = must(accept(&listener, 0), "accept4");
    drop(client);
    let mut server = TcpStream::from(server);
    let mut rest = Vec::new();
    must(server.read_to_end(&mut rest), "the server reading to EOF");
    drop(server);
    std::thread::sleep(Duration::from_millis(1100));
    let again = TcpStream::connect(addr);
    must(
        std::fs::write(PORT_RANGE, range),
        "restoring the port range",
    );
    let again = must(
        again,
        &format!("a connect while the only port, {port}, waits in TIME_WAIT"),
    );
    let second = must(again.local_addr(), "getsockname").port();
    if first != port || second != port {
        fail(format!(
            "the connections took ports {first} and {second}, the range holds only {port}"
        ));
    }
}
