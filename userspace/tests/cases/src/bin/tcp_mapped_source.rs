//! A listener answers a SYN over IPv6, but not one from an IPv4-mapped address,
//! which no host sends from.

use std::net::{IpAddr, Ipv6Addr, SocketAddr, TcpListener};
use std::thread::sleep;
use std::time::{Duration, Instant};

use cases::identity::{expect, must};
use cases::networks::*;
use cases::tunnel::{checksum, Tunnel, IFF_NO_PI, IFF_TUN};

const HERE: Ipv6Addr = Ipv6Addr::new(0xfd05, 0, 0, 0, 0, 0, 0, 1);
const THERE: Ipv6Addr = Ipv6Addr::new(0xfd05, 0, 0, 0, 0, 0, 0, 2);
const MAPPED: Ipv6Addr = Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0xc000, 0x0201);
const PORT: u16 = 7000;
const TCP: u8 = 6;
const SYN: u8 = 2;
const SYN_ACK: u8 = 0x12;

fn main() {
    let machine = Machine::new();
    let tunnel = machine.on(|| Tunnel::nonblocking("tun0", IFF_TUN | IFF_NO_PI));
    machine.address("tun0", &format!("{HERE}/64"));
    machine.raise("tun0");
    eventually("the address", || ipv6_ready(&machine, "tun0", 1));
    machine.routes("tun0", [IpAddr::V6(MAPPED)]);
    let listen = || TcpListener::bind(SocketAddr::from((Ipv6Addr::UNSPECIFIED, PORT)));
    let _listener = must(machine.on(listen), "a listener");

    for from in [MAPPED, THERE] {
        must(tunnel.write(&syn(from)), "a SYN");
    }
    let answers = answers(&tunnel);
    expect(answers, vec![(THERE, SYN_ACK)], "the answers");
}

/// The first segment of a connection from port 9 of `from`.
fn syn(from: Ipv6Addr) -> Vec<u8> {
    let mut segment = [9u16.to_be_bytes(), PORT.to_be_bytes()].concat();
    segment.extend([0, 0, 0, 1, 0, 0, 0, 0, 5 << 4, SYN, 0xff, 0xff, 0, 0, 0, 0]);
    let ends = [from.octets(), HERE.octets()].concat();
    let summed = [&ends[..], &[0, 0, 0, 20, 0, 0, 0, TCP], &segment].concat();
    segment[16..18].copy_from_slice(&checksum(&summed).to_be_bytes());
    [&[0x60, 0, 0, 0, 0, 20, TCP, 64], &ends[..], &segment].concat()
}

/// To whom the segments go that come within a moment, and their flags.
fn answers(tunnel: &Tunnel) -> Vec<(Ipv6Addr, u8)> {
    let mut all = Vec::new();
    let until = Instant::now() + Duration::from_millis(500);
    while Instant::now() < until {
        let Ok(packet) = tunnel.read_up_to(2048) else {
            sleep(Duration::from_millis(1));
            continue;
        };
        if packet.len() >= 60 && packet[0] >> 4 == 6 && packet[6] == TCP {
            let to: [u8; 16] = packet[24..40].try_into().unwrap();
            all.push((to.into(), packet[53]));
        }
    }
    all
}
