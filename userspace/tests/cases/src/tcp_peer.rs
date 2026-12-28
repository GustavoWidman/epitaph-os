//! The peer of TCP connections, played by the test packet by packet: it says
//! what it likes, when it likes, or nothing at all.

use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::thread::sleep;
use std::time::{Duration, Instant};

use crate::identity::{expect, must};
use crate::net::*;
use crate::netlink::*;
use crate::networks::*;
use crate::tunnel::{checksum, Tunnel, IFF_NO_PI, IFF_TUN};

pub const FIN: u8 = 1;
pub const SYN: u8 = 2;
pub const RST: u8 = 4;
pub const PSH: u8 = 8;
pub const ACK: u8 = 16;

pub const FIN_WAIT_2: u8 = 5;
pub const TIME_WAIT: u8 = 6;

pub const HERE: Ipv4Addr = Ipv4Addr::new(10, 5, 0, 1);
pub const PEER: Ipv4Addr = Ipv4Addr::new(10, 5, 0, 2);
pub const PORT: u16 = 7000;

/// How long an answer may take that has to come, and how long to wait for one
/// that must not.
pub const PATIENCE: Duration = Duration::from_secs(5);
pub const SILENCE: Duration = Duration::from_millis(100);

/// The machine under test, and the wire to a peer that the test plays.
pub struct Scene {
    pub machine: Machine,
    pub tunnel: Tunnel,
}

#[derive(Clone, Copy, Debug)]
pub struct Heard {
    pub ports: (u16, u16),
    pub seq: u32,
    pub ack: u32,
    pub flags: u8,
}

/// The peer of one connection.
pub struct Peer<'a> {
    pub scene: &'a Scene,
    pub port: u16,
    /// What it sends next, and what it expects.
    pub seq: u32,
    pub ack: u32,
    pub stamp: u32,
}

impl Peer<'_> {
    pub fn say(&self, flags: u8, seq: u32, stamp: u32, data: &[u8]) {
        let mut segment = Vec::new();
        segment.extend(self.port.to_be_bytes());
        segment.extend(PORT.to_be_bytes());
        segment.extend(seq.to_be_bytes());
        segment.extend(self.ack.to_be_bytes());
        // Eight words of header, a window, no checksum yet, not urgent.
        segment.extend([8 << 4, flags, 0xff, 0xff, 0, 0, 0, 0]);
        segment.extend([1, 1, 8, 10]);
        segment.extend(stamp.to_be_bytes());
        segment.extend([0; 4]);
        segment.extend(data);
        let length = segment.len() as u16;
        let mut summed = [PEER.octets(), HERE.octets()].concat();
        summed.extend([0, 6]);
        summed.extend(length.to_be_bytes());
        summed.extend(&segment);
        let sum = checksum(&summed);
        segment[16..18].copy_from_slice(&sum.to_be_bytes());

        let mut packet = vec![0x45, 0];
        packet.extend((20 + length).to_be_bytes());
        packet.extend([0, 0, 0x40, 0, 64, 6, 0, 0]);
        packet.extend([PEER.octets(), HERE.octets()].concat());
        let sum = checksum(&packet);
        packet[10..12].copy_from_slice(&sum.to_be_bytes());
        packet.extend(segment);
        must(self.scene.tunnel.write(&packet), "a packet");
    }

    /// A router says that the segment `heard` did not get there, with the `code`
    /// that has the reason, and for one that was too big how much fits.
    pub fn refused(&self, heard: Heard, code: u8, fits: u16) {
        let mut quoted = vec![0x45, 0, 0, 60, 0, 0, 0x40, 0, 64, 6, 0, 0];
        quoted.extend([HERE.octets(), PEER.octets()].concat());
        quoted.extend(heard.ports.0.to_be_bytes());
        quoted.extend(heard.ports.1.to_be_bytes());
        quoted.extend(heard.seq.to_be_bytes());
        let mut message = vec![3, code, 0, 0, 0, 0];
        message.extend(fits.to_be_bytes());
        message.extend(quoted);
        let sum = checksum(&message);
        message[2..4].copy_from_slice(&sum.to_be_bytes());

        let length = 20 + message.len() as u8;
        let mut packet = vec![0x45, 0, 0, length, 0, 0, 0, 0, 64, 1, 0, 0];
        packet.extend([PEER.octets(), HERE.octets()].concat());
        let sum = checksum(&packet);
        packet[10..12].copy_from_slice(&sum.to_be_bytes());
        packet.extend(message);
        must(self.scene.tunnel.write(&packet), "a message of a router");
    }

    /// The next segment to this peer within `wait`.
    pub fn hear(&self, wait: Duration) -> Option<Heard> {
        let until = Instant::now() + wait;
        while Instant::now() < until {
            let Ok(packet) = self.scene.tunnel.read_up_to(2048) else {
                sleep(Duration::from_micros(200));
                continue;
            };
            if packet.len() < 40 || packet[0] != 0x45 || packet[9] != 6 {
                continue;
            }
            let short = |at: usize| u16::from_be_bytes(packet[at..at + 2].try_into().unwrap());
            let word = |at: usize| u32::from_be_bytes(packet[at..at + 4].try_into().unwrap());
            let heard = Heard {
                ports: (short(20), short(22)),
                seq: word(24),
                ack: word(28),
                flags: packet[33],
            };
            if heard.ports == (PORT, self.port) {
                return Some(heard);
            }
        }
        None
    }

    pub fn expect(&self, flags: u8, what: &str) -> Heard {
        let heard = self.hear(PATIENCE);
        let heard = heard.unwrap_or_else(|| crate::fail(format!("{what}: nothing came")));
        expect(heard.flags, flags, what);
        heard
    }

    pub fn silent(&self, what: &str) {
        let heard = self.hear(SILENCE);
        assert!(heard.is_none(), "{what}: {heard:?}");
    }

    /// The acknowledgment of everything, as the closed connection gives it.
    pub fn acknowledged(&self, what: &str) {
        let heard = self.expect(ACK, what);
        expect((heard.seq, heard.ack), (self.ack, self.seq), what);
    }

    /// The state of the connection as `ss` has it, with the inode number of its
    /// socket, its timer and the milliseconds that has left.
    pub fn listed(&self) -> Option<(u8, u32, u8, u32)> {
        let all = sockets(&self.scene.machine);
        let ports = [PORT.to_be_bytes(), self.port.to_be_bytes()].concat();
        let own = all.iter().find(|found| found.body[4..8] == ports)?;
        let word = |at: usize| u32::from_ne_bytes(own.body[at..at + 4].try_into().unwrap());
        Some((own.body[1], word(68), own.body[2], word(52)))
    }

    /// The milliseconds that are left of the wait in `state`.
    pub fn left(&self, state: u8) -> u32 {
        let (now, inode, timer, left) = self.listed().expect("the closed connection");
        // The third timer is that of the wait.
        expect((now, inode, timer), (state, 0, 3), "a closed connection");
        left
    }

    /// Whether the connection is gone, soon.
    pub fn is_gone(&self, what: &str) {
        eventually(what, || self.listed().is_none());
    }
}

/// The TCP sockets as `ss` lists them.
pub fn sockets(machine: &Machine) -> Vec<Message> {
    const NETLINK_SOCK_DIAG: i32 = 4;
    const BY_FAMILY: u16 = 20;
    let mut body = vec![AF_INET as u8, 6, 0, 0];
    body.extend(u32::MAX.to_ne_bytes());
    body.extend([0; 48]);
    let diag = machine.on(|| open_of(NETLINK_SOCK_DIAG, 0));
    let request = Request::new(BY_FAMILY, NLM_F_DUMP, 5, &body);
    dump(&diag, request, BY_FAMILY, 5)
}

impl Default for Scene {
    fn default() -> Scene {
        let machine = Machine::new();
        let tunnel = machine.on(|| Tunnel::nonblocking("tun0", IFF_TUN | IFF_NO_PI));
        machine.address("tun0", &format!("{HERE}/24"));
        machine.raise("tun0");
        Scene { machine, tunnel }
    }
}

impl Scene {
    pub fn listen(&self) -> TcpListener {
        self.machine.on(|| {
            let socket = must(socket(AF_INET, SOCK_STREAM), "socket");
            must(set_int(&socket, SOL_SOCKET, SO_REUSEADDR, 1), "reuse");
            let address = SocketAddr::from((HERE, PORT));
            must(bind(&socket, address), "bind");
            must(listen(&socket, 16), "listen");
            socket.into()
        })
    }

    /// A connection from `port` of the peer that waits to be accepted.
    pub fn greet(&self, port: u16) -> Peer<'_> {
        let mut peer = Peer {
            scene: self,
            port,
            seq: 1000,
            ack: 0,
            stamp: 500,
        };
        peer.say(SYN, peer.seq, peer.stamp, &[]);
        let answer = peer.expect(SYN | ACK, "a handshake");
        peer.seq += 1;
        peer.ack = answer.seq.wrapping_add(1);
        peer.say(ACK, peer.seq, peer.stamp, &[]);
        peer
    }

    /// One from `port` of the peer, and its end here.
    pub fn connect(&self, listener: &TcpListener, port: u16) -> (Peer<'_>, TcpStream) {
        let peer = self.greet(port);
        let (stream, _) = must(listener.accept(), "accept");
        (peer, stream)
    }

    /// A connection that this end closed and the peer did not yet.
    pub fn half_closed(&self, listener: &TcpListener, port: u16) -> Peer<'_> {
        let (mut peer, stream) = self.connect(listener, port);
        drop(stream);
        peer.expect(FIN | ACK, "the end");
        peer.ack = peer.ack.wrapping_add(1);
        peer.say(ACK, peer.seq, peer.stamp, &[]);
        eventually("the end taken", || {
            peer.listed().is_some_and(|(state, ..)| state == FIN_WAIT_2)
        });
        peer
    }

    /// A connection in `TIME_WAIT`.
    pub fn closed(&self, listener: &TcpListener, port: u16) -> Peer<'_> {
        let mut peer = self.half_closed(listener, port);
        peer.say(FIN | ACK, peer.seq, peer.stamp, &[]);
        peer.seq += 1;
        peer.acknowledged("the peer's end");
        assert!(peer.left(TIME_WAIT) > 58_000, "a minute");
        peer
    }
}
