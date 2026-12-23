//! Which of the UDP sockets with one address, which they share through
//! `SO_REUSEADDR`, gets a datagram: the one that was bound last, whichever of
//! the others were closed meanwhile.

use std::cell::Cell;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::time::Duration;

use cases::identity::{expect, must};
use cases::net::*;

fn main() {
    let v4 = |ip: Ipv4Addr| IpAddr::V4(ip);
    let v6 = |ip: Ipv6Addr| IpAddr::V6(ip);
    order(v4(Ipv4Addr::LOCALHOST), v4(Ipv4Addr::LOCALHOST));
    order(v4(Ipv4Addr::UNSPECIFIED), v4(Ipv4Addr::LOCALHOST));
    order(v6(Ipv6Addr::LOCALHOST), v6(Ipv6Addr::LOCALHOST));
    order(v6(Ipv6Addr::UNSPECIFIED), v6(Ipv6Addr::LOCALHOST));
}

fn order(at: IpAddr, to: IpAddr) {
    let port = Cell::new(0);
    let sharer = || -> UdpSocket {
        let family = if at.is_ipv4() { AF_INET } else { AF_INET6 };
        let socket = must(socket(family, SOCK_DGRAM), "socket");
        must(set_int(&socket, SOL_SOCKET, SO_REUSEADDR, 1), "reuse");
        must(bind(&socket, SocketAddr::new(at, port.get())), "bind");
        let socket = UdpSocket::from(socket);
        port.set(must(socket.local_addr(), "an address").port());
        must(
            socket.set_read_timeout(Some(Duration::from_millis(50))),
            "a timeout",
        );
        socket
    };
    let mut sockets: Vec<_> = (0..5).map(|n| (n, sharer())).collect();
    let to = SocketAddr::new(to, port.get());
    let sender = must(UdpSocket::bind((to.ip(), 0)), "a sender");
    let gets = |sockets: &[(i32, UdpSocket)], what: &str| {
        must(sender.send_to(b"one", to), "send");
        let got: Vec<i32> = (sockets.iter())
            .filter(|(_, socket)| socket.recv(&mut [0; 8]).is_ok())
            .map(|&(n, _)| n)
            .collect();
        println!("{at} {what}: {got:?}");
        got
    };
    let mut all = Vec::new();
    let mut check = |sockets: &[(i32, UdpSocket)], what: &str| {
        all.push((gets(sockets, what), sockets.iter().map(|s| s.0).max()));
    };
    check(&sockets, "five");
    sockets.remove(1);
    check(&sockets, "without the second");
    sockets.pop();
    check(&sockets, "without the last");
    sockets.remove(0);
    check(&sockets, "without the first");
    sockets.push((9, sharer()));
    check(&sockets, "with another");
    for (got, newest) in all {
        expect(got, newest.into_iter().collect::<Vec<_>>(), "the newest");
    }
}
