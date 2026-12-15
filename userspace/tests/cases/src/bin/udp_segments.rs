//! `UDP_SEGMENT` cuts what one send has into datagrams of one length, and
//! `UDP_GRO` lets one receive have them together again, also after a router
//! passed them on. Whoever does not ask gets each by itself.

use std::net::{SocketAddr, UdpSocket};
use std::time::Duration;

use cases::identity::expect;
use cases::net::{get_int, must, set_int};
use cases::networks::*;
use cases::raw::EINVAL;

const EMSGSIZE: i32 = 90;
const IPPROTO_UDP: i32 = 17;
const UDP_SEGMENT: i32 = 103;
const UDP_GRO: i32 = 104;

const PORT: u16 = 7000;

fn bytes(length: usize) -> Vec<u8> {
    (0..length).map(|at| (at * 7 + at / 251) as u8).collect()
}

fn errno<T>(result: std::io::Result<T>) -> Option<i32> {
    result.err().and_then(|error| error.raw_os_error())
}

fn main() {
    let [client, router, server] = [Machine::new(), Machine::new(), Machine::new()];
    client.join("up", &router, "near");
    router.join("far", &server, "up");
    for (machine, name, net, host) in [
        (&client, "up", 1, 2),
        (&router, "near", 1, 1),
        (&router, "far", 2, 1),
        (&server, "up", 2, 2),
    ] {
        machine.address(name, &format!("10.{net}.0.{host}/24"));
        machine.address(name, &format!("fd0{net}::{host}/64"));
    }
    client.route("default", "10.1.0.1");
    client.route("default6", "fd01::1");
    router.set("ipv4/ip_forward", 1);
    router.set("ipv6/conf/all/forwarding", 1);

    for (from, to) in [("0.0.0.0", "10.2.0.2"), ("::", "fd02::2")] {
        let sender = must(client.on(|| UdpSocket::bind((from, 0))), "a sender");
        let receiver = must(server.on(|| UdpSocket::bind((to, PORT))), "a receiver");
        let timeout = Some(Duration::from_secs(3));
        must(receiver.set_read_timeout(timeout), "a timeout");
        both_ways(&sender, &receiver, (to, PORT));
    }
    smaller_link(&client, &router, &server);
    refusals(&client);
}

fn both_ways(sender: &UdpSocket, receiver: &UdpSocket, to: (&str, u16)) {
    let data = bytes(10_500);
    let mut room = vec![0; 65536];
    let address = SocketAddr::new(to.0.parse().unwrap(), to.1);
    let segment = (IPPROTO_UDP, UDP_SEGMENT);
    let each = |room: &mut [u8], size: usize| {
        for piece in data.chunks(size) {
            let length = must(receiver.recv(room), "one datagram");
            expect(&room[..length], piece, "its bytes");
        }
    };
    let asked = 1000u16.to_ne_bytes();
    must(send_with(sender, address, segment, &asked, &data), "a send");
    each(&mut room, 1000);

    expect(
        get_int(sender, IPPROTO_UDP, UDP_SEGMENT).ok(),
        Some(0),
        "none",
    );
    must(set_int(sender, IPPROTO_UDP, UDP_SEGMENT, 1300), "a length");
    must(sender.send_to(&data, to), "a send");
    each(&mut room, 1300);

    expect(get_int(receiver, IPPROTO_UDP, UDP_GRO).ok(), Some(0), "off");
    must(set_int(receiver, IPPROTO_UDP, UDP_GRO, 1), "UDP_GRO");
    expect(get_int(receiver, IPPROTO_UDP, UDP_GRO).ok(), Some(1), "on");
    must(sender.send_to(&data, to), "a send");
    let (length, size, _) = told(receiver, &mut room, IPPROTO_UDP, UDP_GRO);
    expect(size, 1300i32.to_ne_bytes().to_vec(), "the length of each");
    expect(&room[..length], &data[..], "all of them");

    // No longer than one, and with the socket's length put aside.
    must(sender.send_to(&data[..1300], to), "a send");
    expect(must(receiver.recv(&mut room), "it"), 1300, "one datagram");
    must(set_int(sender, IPPROTO_UDP, UDP_SEGMENT, 0), "none");
    must(sender.send_to(&data[..1400], to), "a send");
    expect(must(receiver.recv(&mut room), "it"), 1400, "one datagram");
}

/// Datagrams that pass the sender's link and not the router's other one are
/// cut on their own.
fn smaller_link(client: &Machine, router: &Machine, server: &Machine) {
    router.mtu("far", 1000);
    server.mtu("up", 1000);
    const IP_MTU_DISCOVER: i32 = 10;
    const DONT: i32 = 0;
    let sender = must(client.on(|| UdpSocket::bind("0.0.0.0:0")), "a sender");
    must(
        set_int(&sender, 0, IP_MTU_DISCOVER, DONT),
        "any router cuts",
    );
    must(set_int(&sender, IPPROTO_UDP, UDP_SEGMENT, 1200), "a length");
    let receiver = must(server.on(|| UdpSocket::bind("10.2.0.2:0")), "a receiver");
    let timeout = Some(Duration::from_secs(3));
    must(receiver.set_read_timeout(timeout), "a timeout");
    let data = bytes(5000);
    let to = must(receiver.local_addr(), "its address");
    must(sender.send_to(&data, to), "a send");
    let mut room = [0; 2000];
    for piece in data.chunks(1200) {
        let length = must(receiver.recv(&mut room), "one datagram");
        expect(&room[..length], piece, "its bytes");
    }
}

fn refusals(client: &Machine) {
    let socket = must(client.on(|| UdpSocket::bind("0.0.0.0:0")), "a socket");
    let to = ("10.1.0.1", 9);
    let set = |size| set_int(&socket, IPPROTO_UDP, UDP_SEGMENT, size);
    expect(errno(set(-1)), Some(EINVAL), "a length below zero");
    expect(errno(set(65536)), Some(EINVAL), "more than 16 bits");
    must(set(1473), "more than the link takes");
    let sent = errno(socket.send_to(&[0; 3000], to));
    expect(sent, Some(EMSGSIZE), "a send of those");
    must(set(1), "a byte each");
    let sent = errno(socket.send_to(&[0; 200], to));
    expect(sent, Some(EINVAL), "more datagrams than 128");
    let asked = (IPPROTO_UDP, UDP_SEGMENT);
    let address = "10.1.0.1:9".parse().unwrap();
    let sent = errno(send_with(&socket, address, asked, &[0; 4], &[0; 9]));
    expect(sent, Some(EINVAL), "a length of four bytes");
}
