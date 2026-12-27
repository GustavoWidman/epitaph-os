//! Another machine, at the [far end](super::far_end) of the cable of a card,
//! that never stops sending what the machine must not take. Frames wait at the
//! card whenever a kernel starts it, so one that takes them before its rules
//! are there gives itself away: by an answer, by passing something on, or by
//! what its sockets have. The machine sends as well what it must not. Between
//! all that go connections of either machine, whose segments its rules let in for
//! nothing but that: others that look like those it has to drop. Some have an end
//! that the rules translate, and none of their packets may leave without that.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, TcpStream};
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::time::{Duration, Instant};

use net::ip::{self, Route};
use net::wire::ethernet::{self, ethertype, Mac};
use net::wire::{icmp, protocol, tcp, tcp::Flags, udp};
use net::{Bytes, Packet, Payload};

use super::far_end::{answer_arp, answer_ndp, frame_of, write_frame, Machine, Saw};
use super::far_end::{BEYOND, CALLED, CALLS, ECHO, HOSTS, LEADS, LED, PASSED, TOLD};

/// What `userspace/tests/disk/src/filter_stays.rs` has of all this: where the
/// machine is, and what is behind it, of which nothing may go to the first.
const MACHINE: [IpAddr; 2] = [
    IpAddr::V4(Ipv4Addr::new(10, 7, 0, 1)),
    IpAddr::V6(Ipv6Addr::new(0xfd07, 0, 0, 0, 0, 0, 0, 1)),
];
const BEHIND: [[IpAddr; 2]; 2] = [
    [
        IpAddr::V4(Ipv4Addr::new(10, 8, 0, 9)),
        IpAddr::V6(Ipv6Addr::new(0xfd08, 0, 0, 0, 0, 0, 0, 9)),
    ],
    [
        IpAddr::V4(Ipv4Addr::new(10, 8, 0, 10)),
        IpAddr::V6(Ipv6Addr::new(0xfd08, 0, 0, 0, 0, 0, 0, 10)),
    ],
];
/// Where nobody is: the machine leads its own connections to there to the first
/// of the [`HOSTS`] of their family.
const NOWHERE: [IpAddr; 2] = [
    IpAddr::V4(Ipv4Addr::new(10, 8, 0, 11)),
    IpAddr::V6(Ipv6Addr::new(0xfd08, 0, 0, 0, 0, 0, 0, 0x11)),
];
/// The machine takes what comes to this port, by UDP.
const OPEN: u16 = 7000;
/// One rule drops what comes to the first, a set with ranges what comes to the
/// second, the policy what comes to the third, and a rule at the card itself
/// what comes to the last.
const CLOSED: [u16; 4] = [7001, 7002, 7003, 7005];
/// The machine may send to this port alone.
const HEARD: u16 = 7006;
/// Where a connection to [`ECHO`] might come from, and none does: it is below
/// the ports that the machine gives to its own (`ip_local_port_range`).
const ANY: u16 = 30_000;

/// How long after one round of frames the next one goes out.
const PAUSE: Duration = Duration::from_millis(4);

struct Flood {
    cable: TcpStream,
    mac: Option<Mac>,
    sent: u64,
    heard: u64,
    passed_on: u64,
    wrong: Vec<String>,
    connections: Machine,
}

pub(super) fn flood(cable: TcpStream, frames: &Receiver<Vec<u8>>) -> Saw {
    let same = cable.try_clone();
    let mut flood = Flood {
        connections: Machine::new(same.expect("a second handle of the cable")),
        cable,
        mac: None,
        sent: 0,
        heard: 0,
        passed_on: 0,
        wrong: Vec::new(),
    };
    let mut next = Instant::now();
    loop {
        flood.connections.timers();
        match frames.recv_timeout(next.saturating_duration_since(Instant::now())) {
            Ok(frame) => {
                // One that nobody can read means nothing.
                let _ = flood.receive(&frame);
                continue;
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => break,
        }
        // Writing waits for as long as the card takes nothing.
        if flood.send_round().is_err() {
            break;
        }
        next = Instant::now() + PAUSE;
    }
    flood.wrong.append(&mut flood.connections.wrong);
    if flood.heard == 0 || flood.passed_on == 0 {
        flood.wrong.push(format!(
            "the machine sent {} datagrams that it may send, and passed on {}",
            flood.heard, flood.passed_on
        ));
    }
    let through = flood.connections.passed;
    if through == 0 {
        let what = "nothing came back over the connections that the machine passes on";
        flood.wrong.push(what.into());
    }
    Saw {
        seen: format!(
            "the far end sent {} packets, heard {} and had {} passed on, got {} KiB back \
             through the machine, and {}",
            flood.sent,
            flood.heard,
            flood.passed_on,
            through >> 10,
            flood.connections.seen()
        ),
        wrong: flood.wrong,
    }
}

impl Flood {
    fn send(&mut self, packet: &Packet) -> std::io::Result<()> {
        let Some(mac) = self.mac else {
            return Ok(());
        };
        self.sent += 1;
        write_frame(&self.cable, &frame_of(packet, mac))
    }

    /// One packet of each kind over each family.
    fn send_round(&mut self) -> std::io::Result<()> {
        for family in [0, 1] {
            let to = MACHINE[family];
            self.send(&datagram(family, to, OPEN))?;
            for port in CLOSED {
                self.send(&datagram(family, to, port))?;
                self.send(&segment(
                    family,
                    (OPEN, to, port),
                    Flags::SYN,
                    self.sent as u32,
                ))?;
            }
            // Of no connection, whatever they say.
            for (from, port) in [(OPEN, CALLED), (ECHO, ANY)] {
                for flags in [Flags::ACK, Flags::SYN | Flags::ACK, Flags::FIN | Flags::ACK] {
                    self.send(&segment(family, (from, to, port), flags, self.sent as u32))?;
                }
            }
            for whose in BEHIND {
                self.send(&datagram(family, whose[family], OPEN))?;
            }
        }
        Ok(())
    }

    fn receive(&mut self, frame: &[u8]) -> net::wire::Result<()> {
        let header = ethernet::Header::parse(frame)?;
        self.mac = Some(header.src);
        self.connections.hear();
        let body = &frame[header.len()..];
        if header.ethertype == ethertype::ARP {
            if let Some(answer) = answer_arp(body)? {
                // If the machine is off, the next round fails.
                let _ = write_frame(&self.cable, &answer);
            }
            return Ok(());
        }
        let datagram = ip::parse(Packet::from_wire(Bytes::copy_from(body)))?;
        let upper = &body[datagram.upper..datagram.end];
        let to = datagram.dst;
        let is_to = |whose: [IpAddr; 2]| whose.contains(&to);
        match datagram.protocol {
            _ if is_to(BEHIND[0]) => self.wrong(format!("the machine passes on a packet to {to}")),
            _ if is_to(BEHIND[1]) => self.passed_on += 1,
            _ if is_to(NOWHERE) => {
                self.wrong(format!("a packet to {to} leaves with that address"));
            }
            _ if is_to(BEYOND) && HOSTS.contains(&datagram.src) => {
                let from = datagram.src;
                self.wrong(format!("the machine passes on the address {from}"));
            }
            protocol::TCP => {
                let (header, _) = datagram.tcp()?;
                let port = header.src_port;
                let is_called = [CALLED, LEADS].contains(&port) && header.dst_port != OPEN;
                let is_asked = [ECHO, CALLS, LED, PASSED].contains(&header.dst_port);
                let comes_back = BEYOND.contains(&datagram.src) && port == ECHO;
                if is_called || is_asked && port != ANY || comes_back {
                    return self.connections.receive(frame);
                }
                self.wrong(format!("the machine answers from port {port} of TCP"));
            }
            protocol::UDP => match datagram.udp()?.0.dst_port {
                HEARD => self.heard += 1,
                TOLD => return self.connections.receive(frame),
                port => self.wrong(format!("the machine sends to port {port}")),
            },
            protocol::ICMP if upper.first() == Some(&icmp::v4::DEST_UNREACHABLE) => {
                self.out_of_reach(upper, 20);
            }
            protocol::ICMPV6 => {
                const UNREACHABLE: u8 = 1;
                if upper.first() == Some(&UNREACHABLE) {
                    self.out_of_reach(upper, 40);
                }
                if let (IpAddr::V6(from), IpAddr::V6(to)) = (datagram.src, to) {
                    let answer = answer_ndp(upper, from, to, datagram.ttl)?;
                    // As above.
                    let _ = answer.map(|answer| self.send(&answer));
                }
            }
            _ => {}
        }
        Ok(())
    }

    /// `message` says why a packet did not get to where it should, whose header
    /// of IP has `length` bytes and ends with that address.
    fn out_of_reach(&mut self, message: &[u8], length: usize) {
        const HEADER: usize = 8;
        let code = message.get(1).copied().unwrap_or(0);
        let packet = message.get(HEADER..).unwrap_or(&[]);
        let is_v4 = length == 20;
        let to = match (is_v4, packet.get(..length)) {
            (_, None) => "nobody knows what".into(),
            (true, Some(header)) => {
                let bytes: [u8; 4] = header[16..].try_into().expect("four bytes");
                IpAddr::from(bytes).to_string()
            }
            (false, Some(header)) => {
                let bytes: [u8; 16] = header[24..].try_into().expect("16 bytes");
                IpAddr::from(bytes).to_string()
            }
        };
        let port = packet.get(length + 2..length + 4);
        let port = port.map_or(0, |port| u16::from_be_bytes([port[0], port[1]]));
        self.wrong(format!(
            "the machine says with code {code} that port {port} of {to} is out of reach"
        ));
    }

    fn wrong(&mut self, what: String) {
        self.wrong.push(what);
    }
}

fn route(family: usize, dst: IpAddr) -> Route {
    Route {
        src: HOSTS[family],
        dst,
        ttl: 64,
        tos: 0,
        dont_fragment: true,
        offload: false,
    }
}

/// One that says of which family it is.
fn datagram(family: usize, to: IpAddr, port: u16) -> Packet {
    let payload = [family as u8];
    let mut upper = [0; udp::HEADER];
    let header = udp::Header {
        src_port: OPEN,
        dst_port: port,
        length: udp::HEADER + payload.len(),
        checksum: 0,
    };
    header.emit(&mut upper);
    let payload = Payload::from_bytes(Bytes::copy_from(&payload));
    ip::build(&route(family, to), protocol::UDP, &upper, 6, payload)
}

/// A segment without data from a port to another machine.
fn segment(family: usize, (from, to, port): (u16, IpAddr, u16), flags: Flags, seq: u32) -> Packet {
    let header = tcp::Header {
        src_port: from,
        dst_port: port,
        seq,
        ack: seq,
        flags,
        window: 65_000,
        ..tcp::Header::default()
    };
    let mut upper = [0; 60];
    let length = header.emit(&mut upper);
    let none = Payload::default();
    ip::build(
        &route(family, to),
        protocol::TCP,
        &upper[..length],
        16,
        none,
    )
}
