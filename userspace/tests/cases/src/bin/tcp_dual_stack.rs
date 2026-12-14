//! A TCP listener on the IPv6 wildcard address: with `IPV6_V6ONLY` 0 it
//! accepts IPv4 clients as v4-mapped addresses, with 1 it refuses them and
//! still takes ::1.

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
use std::os::fd::OwnedFd;

use cases::fail;
use cases::net::*;

fn main() {
    dual_stack();
    v6_only();
}

/// A listener on `[::]` with `IPV6_V6ONLY` set to `v6only`, and its port.
fn listener(v6only: i32) -> (OwnedFd, u16) {
    let socket = must(socket(AF_INET6, SOCK_STREAM), "socket(AF_INET6)");
    must(
        set_int(&socket, IPPROTO_IPV6, IPV6_V6ONLY, v6only),
        "setsockopt(IPV6_V6ONLY)",
    );
    let read = must(
        get_int(&socket, IPPROTO_IPV6, IPV6_V6ONLY),
        "getsockopt(IPV6_V6ONLY)",
    );
    if read != v6only {
        fail(format!("IPV6_V6ONLY set to {v6only} reads back as {read}"));
    }
    must(
        bind(&socket, SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0))),
        "bind to [::]:0",
    );
    must(listen(&socket, 8), "listen");
    let port = must(local_addr(&socket), "getsockname").port();
    (socket, port)
}

fn dual_stack() {
    let (listener, port) = listener(0);
    let v4 = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let client = must(
        TcpStream::connect(v4),
        &format!("connect to {v4} with a dual-stack listener on [::]:{port}"),
    );
    let client_addr = must(client.local_addr(), "getsockname of the client");
    let (server, peer) = must(accept(&listener, 0), "accept4");
    let mapped = Ipv4Addr::LOCALHOST.to_ipv6_mapped();
    if peer != SocketAddr::from((mapped, client_addr.port())) {
        fail(format!(
            "accept4 named the IPv4 client {client_addr} as {peer}, expected [{mapped}]:{}",
            client_addr.port()
        ));
    }
    let name = must(local_addr(&server), "getsockname of the accepted socket");
    if name != SocketAddr::from((mapped, port)) {
        fail(format!(
            "the accepted socket of an IPv4 client is named {name}, expected [{mapped}]:{port}"
        ));
    }

    let v6 = SocketAddr::from((Ipv6Addr::LOCALHOST, port));
    must(TcpStream::connect(v6), &format!("connect to {v6}"));
    let (_, peer) = must(accept(&listener, 0), "accept4");
    if peer.ip() != Ipv6Addr::LOCALHOST {
        fail(format!("accept4 named a ::1 client {peer}"));
    }
}

fn v6_only() {
    let (listener, port) = listener(1);
    let v4 = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    must_fail(
        TcpStream::connect(v4),
        ECONNREFUSED,
        &format!("connect to {v4} with only an IPV6_V6ONLY listener on [::]:{port}"),
    );
    let v6 = SocketAddr::from((Ipv6Addr::LOCALHOST, port));
    must(TcpStream::connect(v6), &format!("connect to {v6}"));
    let (_, peer) = must(accept(&listener, 0), "accept4");
    if peer.ip() != Ipv6Addr::LOCALHOST {
        fail(format!("accept4 named a ::1 client {peer}"));
    }
}
