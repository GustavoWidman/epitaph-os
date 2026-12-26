//! Two hosts and the link between them, on a simulated clock.
//!
//! Each host keeps its connections by address pair and its listeners by
//! port, as the kernel does. Every packet crosses the link as wire bytes,
//! so checksums are computed and checked, and the link may lose, delay,
//! reorder, duplicate or corrupt it.

#![allow(dead_code)]

use std::collections::{BTreeMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use net::gso;
use net::ip;
use net::tcp::{
    self, parts::Parts, waiting::Reply, Config, Connection, Events, Room, Segment, Seq, State,
};
use net::wire::tcp::Flags;
use net::{Bytes, Instant, Packet};

/// What `connection` consists of. Its lists fit once the room has grown for them.
pub fn parts_of(connection: &Connection, now: Instant) -> Parts {
    let mut room = Room::default();
    let parts = connection.parts(now, &mut room).or_else(|| {
        room.grow().expect("memory for the parts");
        connection.parts(now, &mut room)
    });
    parts.expect("room for the parts")
}

/// A deterministic generator, xorshift64*.
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Rng {
        Rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1)
    }

    pub fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    /// True with probability `p`.
    pub fn chance(&mut self, p: f64) -> bool {
        (self.next() >> 11) as f64 / (1u64 << 53) as f64 <= p && p > 0.0
    }

    pub fn below(&mut self, n: u64) -> u64 {
        self.next() % n.max(1)
    }
}

/// What the link does to packets.
#[derive(Clone, Copy, Default)]
pub struct Faults {
    pub loss: f64,
    pub duplicate: f64,
    pub corrupt: f64,
    /// Extra delay drawn up to this, which reorders packets.
    pub jitter: Duration,
}

pub type Key = (SocketAddr, SocketAddr);

/// Picks packets to drop: whether it goes to b, and what it carries.
pub type Filter = Box<dyn FnMut(bool, &tcp_trace::Seen) -> bool>;

pub struct Listener {
    pub backlog: usize,
    pub accepted: VecDeque<Key>,
    pub pending: usize,
}

pub struct Host {
    pub addr: IpAddr,
    pub config: Config,
    pub connections: BTreeMap<Key, Connection>,
    pub listeners: BTreeMap<u16, Listener>,
    /// Connections a listener made, until they are accepted.
    pub children: BTreeMap<Key, u16>,
    pub events: Vec<(Key, Events)>,
    pub resets_sent: usize,
    next_iss: u32,
}

impl Host {
    pub fn new(addr: IpAddr, config: Config) -> Host {
        Host {
            addr,
            config,
            connections: BTreeMap::new(),
            listeners: BTreeMap::new(),
            children: BTreeMap::new(),
            events: Vec::new(),
            resets_sent: 0,
            next_iss: 1_000_000 + (u32::from(matches!(addr, IpAddr::V6(_))) << 20),
        }
    }

    fn iss(&mut self) -> Seq {
        // Near the wrap, so sequence arithmetic is exercised.
        self.next_iss = self.next_iss.wrapping_add(0x4000_0000);
        Seq(self.next_iss.wrapping_sub(5000))
    }

    pub fn conn(&mut self, key: Key) -> &mut Connection {
        self.connections.get_mut(&key).expect("a connection")
    }

    pub fn listen(&mut self, port: u16, backlog: usize) {
        self.listeners.insert(
            port,
            Listener {
                backlog,
                accepted: VecDeque::new(),
                pending: 0,
            },
        );
    }

    pub fn accept(&mut self, port: u16) -> Option<Key> {
        self.listeners.get_mut(&port)?.accepted.pop_front()
    }

    fn record(&mut self, key: Key, events: Events) {
        if events != Events::NONE {
            self.events.push((key, events));
        }
        if events.has(Events::ESTABLISHED) {
            if let Some(port) = self.children.remove(&key) {
                if let Some(listener) = self.listeners.get_mut(&port) {
                    listener.pending -= 1;
                    listener.accepted.push_back(key);
                }
            }
        }
        if events.has(Events::CLOSED) {
            if let Some(port) = self.children.remove(&key) {
                if let Some(listener) = self.listeners.get_mut(&port) {
                    listener.pending -= 1;
                }
            }
        }
    }

    /// Receives one packet off the wire.
    pub fn receive(&mut self, now: Instant, packet: Packet, out: &mut Vec<Packet>) {
        let Ok(datagram) = ip::parse(packet) else {
            return;
        };
        if datagram.protocol != ip::TCP || datagram.dst != self.addr {
            return;
        }
        let Ok(segment) = Segment::parse(&datagram) else {
            return;
        };
        let local = SocketAddr::new(datagram.dst, segment.header.dst_port);
        let remote = SocketAddr::new(datagram.src, segment.header.src_port);
        let key = (local, remote);
        let mut begin = None;
        if let Some(connection) = self.connections.get_mut(&key) {
            let mut reply = Reply::Nothing;
            if connection.is_over() {
                reply = connection.waiting(now).input(now, &segment, false);
            }
            if let Reply::Begin(iss) = reply {
                begin = Some(iss);
                self.connections.remove(&key);
            } else {
                let parts = connection.parts(now).unwrap();
                let end = segment.seq() + segment.payload.len();
                let is_inside = !parts.state.synchronized() || end <= parts.rcv_adv;
                assert!(is_inside || segment.payload.is_empty());
                let events = connection.input(now, &segment, out);
                self.record(key, events);
                return;
            }
        }
        let syn_only =
            segment.has(Flags::SYN) && !segment.has(Flags::ACK) && !segment.has(Flags::RST);
        if let Some(listener) = self.listeners.get_mut(&local.port()) {
            if syn_only {
                if listener.pending + listener.accepted.len() >= listener.backlog {
                    return;
                }
                listener.pending += 1;
                let iss = begin.unwrap_or_else(|| self.iss());
                let mut connection =
                    Connection::accept(self.config, local, remote, &segment, iss, 77, now);
                connection.output(now, out);
                self.connections.insert(key, connection);
                self.children.insert(key, local.port());
                return;
            }
        }
        if let Some(reset) = tcp::reset_for(&segment, local, remote, false) {
            self.resets_sent += 1;
            out.push(reset);
        }
    }

    pub fn connect(
        &mut self,
        now: Instant,
        local_port: u16,
        remote: SocketAddr,
        out: &mut Vec<Packet>,
    ) -> Key {
        let local = SocketAddr::new(self.addr, local_port);
        let iss = self.iss();
        let mut connection = Connection::connect(self.config, local, remote, iss, 1234, now);
        connection.output(now, out);
        self.connections.insert((local, remote), connection);
        (local, remote)
    }

    pub fn timers(&mut self, now: Instant, out: &mut Vec<Packet>) {
        let due: Vec<Key> = self
            .connections
            .iter()
            .filter(|(_, c)| c.deadline().is_some_and(|d| d <= now))
            .map(|(k, _)| *k)
            .collect();
        for key in due {
            let connection = self.conn(key);
            let events = connection.on_timer(now, out);
            // Or the timer would go off for ever.
            assert!(connection.deadline().is_none_or(|at| at > now));
            self.record(key, events);
        }
    }

    pub fn deadline(&self) -> Option<Instant> {
        self.connections
            .values()
            .filter_map(Connection::deadline)
            .min()
    }

    /// Takes every connection apart and puts it together again, which changes
    /// nothing, whatever happened to it before.
    fn remake(&mut self, now: Instant) {
        for connection in self.connections.values_mut() {
            let parts = connection.parts(now).unwrap();
            let memory = connection.memory();
            let made = Connection::from_parts(parts.clone());
            *connection = made.unwrap_or_else(|wrong| panic!("{wrong}: {parts:#?}"));
            assert_eq!(connection.parts(now).unwrap(), parts);
            assert_eq!(connection.memory(), memory);
        }
    }

    /// Drops connections that reached `CLOSED`.
    pub fn reap(&mut self) {
        self.connections.retain(|_, c| c.state() != State::Closed);
    }

    /// Writes as much of `data[*at..]` as fits.
    pub fn write(
        &mut self,
        now: Instant,
        key: Key,
        data: &[u8],
        at: &mut usize,
        out: &mut Vec<Packet>,
    ) {
        let connection = self.conn(key);
        if *at < data.len() && connection.can_send() {
            *at += connection.write(&data[*at..], false);
            connection.output(now, out);
        }
    }

    /// Reads everything ready into `sink`.
    pub fn read(&mut self, now: Instant, key: Key, sink: &mut Vec<u8>, out: &mut Vec<Packet>) {
        let Some(connection) = self.connections.get_mut(&key) else {
            return;
        };
        let mut read = false;
        while let Some(bytes) = connection.read(usize::MAX) {
            sink.extend_from_slice(bytes.as_slice());
            read = true;
        }
        if read && connection.answer_read() {
            connection.output(now, out);
        }
    }
}

struct InFlight {
    at: Instant,
    order: u64,
    to_b: bool,
    bytes: Vec<u8>,
}

pub struct Net {
    pub now: Instant,
    pub a: Host,
    pub b: Host,
    pub faults: Faults,
    /// A link that drops everything, as a cut cable does.
    pub cut: bool,
    pub delay: Duration,
    pub rng: Rng,
    queue: Vec<InFlight>,
    order: u64,
    pub delivered: usize,
    pub dropped: usize,
    /// Every segment that crossed the link, as (to b, seq, payload length,
    /// flags, time).
    pub trace: Vec<(bool, u32, usize, u8, Instant)>,
    /// Drops the packets for which this returns true, before the faults.
    pub filter: Option<Filter>,
    /// The payload length and MSS of every super-segment split before the
    /// link.
    pub super_segments: Vec<(usize, usize)>,
    /// The link takes super-segments whole, as a pair of `veth` does.
    pub whole: bool,
    /// The host that hears nothing: whether that is a.
    absent: Option<bool>,
}

pub mod tcp_trace {
    /// A segment as the link sees it.
    pub struct Seen {
        pub seq: u32,
        pub len: usize,
        pub flags: u8,
    }
}

pub fn v4(last: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(10, 0, 0, last))
}

pub fn v6(last: u16) -> IpAddr {
    IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, last))
}

impl Net {
    pub fn new(a: IpAddr, b: IpAddr, config: Config, faults: Faults, seed: u64) -> Net {
        Net {
            now: Instant(1_000_000_000),
            a: Host::new(a, config),
            b: Host::new(b, config),
            faults,
            cut: false,
            delay: Duration::from_millis(5),
            rng: Rng::new(seed),
            queue: Vec::new(),
            order: 0,
            delivered: 0,
            dropped: 0,
            trace: Vec::new(),
            filter: None,
            super_segments: Vec::new(),
            whole: false,
            absent: None,
        }
    }

    /// Puts packets on the link, splitting super-segments first as a
    /// device without segmentation offload needs.
    pub fn send(&mut self, from_a: bool, packets: Vec<Packet>) {
        let mut segments = Vec::with_capacity(packets.len());
        for packet in packets {
            match packet.gso {
                Some(mss) => {
                    let mss = usize::from(mss);
                    self.super_segments.push((packet.payload.len(), mss));
                    if self.whole {
                        segments.push(packet);
                        continue;
                    }
                    let split = gso::segment(&packet, mss);
                    segments.extend(split.expect("a TCP super-segment"));
                }
                None => segments.push(packet),
            }
        }
        for mut packet in segments {
            gso::finish_checksum(&mut packet).expect("a TCP segment");
            let bytes = packet.to_wire();
            let mtu = self.host(from_a).config.mtu;
            let longest = packet.gso.map_or(bytes.len(), |mss| {
                bytes.len() - packet.payload.len() + usize::from(mss)
            });
            assert!(longest <= mtu, "{longest} bytes for an MTU of {mtu}");
            let seen = seen(&bytes);
            self.trace
                .push((from_a, seen.seq, seen.len, seen.flags, self.now));
            if self.cut {
                self.dropped += 1;
                continue;
            }
            if let Some(filter) = self.filter.as_mut() {
                if filter(from_a, &seen) {
                    self.dropped += 1;
                    continue;
                }
            }
            if self.rng.chance(self.faults.loss) {
                self.dropped += 1;
                continue;
            }
            let copies = if self.rng.chance(self.faults.duplicate) {
                2
            } else {
                1
            };
            for _ in 0..copies {
                let mut bytes = bytes.clone();
                if self.rng.chance(self.faults.corrupt) {
                    let at = self.rng.below(bytes.len() as u64) as usize;
                    bytes[at] ^= 1 << self.rng.below(8);
                }
                let jitter = self.rng.below(self.faults.jitter.as_nanos() as u64 + 1);
                self.order += 1;
                self.queue.push(InFlight {
                    at: self.now + self.delay + Duration::from_nanos(jitter),
                    order: self.order,
                    to_b: from_a,
                    bytes,
                });
            }
        }
    }

    /// Runs `a` and `b` against each other until `done` holds or nothing is
    /// left to happen, calling `step` after every event so the test can
    /// play the programs. Returns whether `done` held.
    pub fn run(&mut self, limit: Duration, mut step: impl FnMut(&mut Net) -> bool) -> bool {
        let end = self.now + limit;
        loop {
            if step(self) {
                return true;
            }
            let next_packet = self.queue.iter().map(|p| (p.at, p.order)).min();
            let next_timer = [self.a.deadline(), self.b.deadline()]
                .into_iter()
                .flatten()
                .min();
            let next = match (next_packet, next_timer) {
                (Some((p, _)), Some(t)) => p.min(t),
                (Some((p, _)), None) => p,
                (None, Some(t)) => t,
                (None, None) => return step(self),
            };
            if next > end {
                return false;
            }
            self.now = self.now.max(next);
            self.a.remake(self.now);
            self.b.remake(self.now);
            if next_packet.is_some_and(|(p, _)| p <= self.now) {
                let index = self
                    .queue
                    .iter()
                    .enumerate()
                    .min_by_key(|(_, p)| (p.at, p.order))
                    .map(|(i, _)| i)
                    .expect("a packet");
                let packet = self.queue.swap_remove(index);
                if self.absent == Some(!packet.to_b) {
                    self.dropped += 1;
                    continue;
                }
                self.delivered += 1;
                let mut out = Vec::new();
                let wire = Packet::from_wire(Bytes::from_vec(packet.bytes));
                let now = self.now;
                if packet.to_b {
                    self.b.receive(now, wire, &mut out);
                    self.send(false, out);
                } else {
                    self.a.receive(now, wire, &mut out);
                    self.send(true, out);
                }
            } else {
                let now = self.now;
                let mut out = Vec::new();
                self.a.timers(now, &mut out);
                self.send(true, out);
                let mut out = Vec::new();
                self.b.timers(now, &mut out);
                self.send(false, out);
            }
        }
    }

    /// Host `a` hears and sends nothing for `pause`, as while its next kernel
    /// starts, which then goes on with the connections it had. The other one
    /// goes on all the time, and its program does `step` after every event.
    pub fn restart(&mut self, a: bool, pause: Duration, mut step: impl FnMut(&mut Net)) {
        let quiet = self.now;
        let connections = std::mem::take(&mut self.host(a).connections);
        let parts = |(key, connection): (Key, Connection)| (key, connection.parts(quiet).unwrap());
        let parts: Vec<_> = connections.into_iter().map(parts).collect();
        // What it sent before is still on its way.
        self.absent = Some(a);
        self.run(pause, |net| {
            step(net);
            false
        });
        self.absent = None;
        self.now = quiet + pause;
        let now = self.now;
        let mut out = Vec::new();
        for (key, parts) in parts {
            let mut made = Connection::from_parts(parts).unwrap();
            made.resume(quiet, now, &mut out);
            self.host(a).connections.insert(key, made);
        }
        self.send(a, out);
    }

    pub fn host(&mut self, a: bool) -> &mut Host {
        if a {
            &mut self.a
        } else {
            &mut self.b
        }
    }

    /// Lets a host act, sending what it outputs.
    pub fn act<T>(
        &mut self,
        a: bool,
        action: impl FnOnce(&mut Host, Instant, &mut Vec<Packet>) -> T,
    ) -> T {
        let now = self.now;
        let mut out = Vec::new();
        let result = action(self.host(a), now, &mut out);
        self.send(a, out);
        result
    }
}

/// The TCP fields of a packet on the wire.
fn seen(bytes: &[u8]) -> tcp_trace::Seen {
    let offset = if bytes[0] >> 4 == 4 { 20 } else { 40 };
    let total = if bytes[0] >> 4 == 4 {
        u16::from_be_bytes([bytes[2], bytes[3]]) as usize
    } else {
        40 + u16::from_be_bytes([bytes[4], bytes[5]]) as usize
    };
    let header = &bytes[offset..];
    let data_offset = (header[12] >> 4) as usize * 4;
    tcp_trace::Seen {
        seq: u32::from_be_bytes(header[4..8].try_into().unwrap()),
        len: total - offset - data_offset,
        flags: header[13],
    }
}

/// `length` bytes of a pattern that a shifted or repeated copy would not
/// match.
pub fn pattern(length: usize, seed: u64) -> Vec<u8> {
    let mut rng = Rng::new(seed);
    (0..length).map(|_| rng.next() as u8).collect()
}
