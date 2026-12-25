//! Another machine, at the far end of the cable of a card. Its TCP is that of
//! the `net` crate. It echoes what comes over most connections, loses some
//! segments, and all once it hears nothing any more, as the kernels of the
//! machine change. It looks at each frame: a reset or word that something is out
//! of reach tells that a kernel did not know a connection.

use std::collections::BTreeMap;
use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream};
use std::ops::Range;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

use net::tcp::waiting::Reply;
use net::tcp::{Config, Connection, Segment, Seq, State};
use net::wire::ethernet::{self, ethertype, Mac};
use net::wire::ndp::{self, AdvertFlags};
use net::wire::{arp, icmp, protocol, tcp::Flags};
use net::{gso, ip, Bytes, Instant, Packet};

use crate::disk::splitmix64;

const MAC: Mac = Mac([0x52, 0x55, 0, 0, 0, 2]);
/// What it is reached at. `userspace/tests/disk/src/far_end.rs` has the same.
const HOSTS: [IpAddr; 3] = [
    IpAddr::V4(Ipv4Addr::new(10, 7, 0, 2)),
    IpAddr::V6(Ipv6Addr::new(0xfd07, 0, 0, 0, 0, 0, 0, 2)),
    IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 2)),
];
/// Everything that comes to this port goes back.
const ECHO: u16 = 7;
/// Whoever closes a connection to this port first waits for long: its last
/// answer is lost for some time.
const DEAF: u16 = 9;
const DEAF_FOR: Duration = Duration::from_secs(4);
/// Whoever connects to this port is connected to at [`CALLED`], which gets its
/// bytes back as well.
const CALLS: u16 = 10;
const CALLED: u16 = 8000;

/// One of so many segments is lost, either way.
const ONE_LOST_OF: u64 = 50;
/// So long after the last frame of the machine all segments to it are lost, as
/// they would be on a cable while no kernel listens. After that they are sent,
/// as somebody has to speak first.
const SILENCE: Range<Duration> = Duration::from_millis(150)..Duration::from_secs(1);

pub(super) struct FarEnd {
    port: u16,
    is_over: Arc<AtomicBool>,
    thread: JoinHandle<Result<Machine, String>>,
}

impl FarEnd {
    pub(super) fn start() -> Result<Self, String> {
        let failed = |err| format!("no port for the far end of a cable: {err}");
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).map_err(failed)?;
        listener.set_nonblocking(true).map_err(failed)?;
        let port = listener.local_addr().map_err(failed)?.port();
        let is_over = Arc::new(AtomicBool::new(false));
        let ends = is_over.clone();
        Ok(Self {
            port,
            is_over,
            thread: thread::spawn(move || run(&listener, &ends)),
        })
    }

    /// The port of 127.0.0.1 that QEMU has to connect the card to.
    pub(super) fn port(&self) -> u16 {
        self.port
    }

    /// Once the machine is off: what it saw, or what was wrong with it.
    pub(super) fn end(self) -> Result<String, String> {
        self.is_over.store(true, Ordering::Relaxed);
        let ended = self.thread.join();
        let machine = ended.map_err(|_| "the far end of the cable failed")??;
        match machine.wrong.first() {
            None => Ok(machine.seen()),
            Some(first) => Err(format!(
                "{first}, the first of {} at the far end of the cable",
                machine.wrong.len()
            )),
        }
    }
}

fn run(listener: &TcpListener, is_over: &AtomicBool) -> Result<Machine, String> {
    let failed = |err| format!("the far end of the cable: {err}");
    let cable = loop {
        match listener.accept() {
            Ok((cable, _)) => break cable,
            Err(err) if err.kind() == ErrorKind::WouldBlock => {}
            Err(err) => return Err(failed(err)),
        }
        if is_over.load(Ordering::Relaxed) {
            return Err("no card has a cable to the far end".into());
        }
        thread::sleep(Duration::from_millis(10));
    };
    cable.set_nonblocking(false).map_err(failed)?;
    cable.set_nodelay(true).map_err(failed)?;
    let mut from = cable.try_clone().map_err(failed)?;
    let (tx, frames) = mpsc::channel();
    // It never waits for anybody, so that QEMU does not either.
    thread::spawn(move || {
        while let Ok(frame) = read_frame(&mut from) {
            if tx.send(frame).is_err() {
                break;
            }
        }
    });
    let mut machine = Machine::new(cable);
    machine.run(&frames);
    Ok(machine)
}

/// QEMU writes the length of a frame before it.
fn read_frame(from: &mut TcpStream) -> std::io::Result<Vec<u8>> {
    let mut length = [0; 4];
    from.read_exact(&mut length)?;
    let mut frame = vec![0; u32::from_be_bytes(length) as usize];
    from.read_exact(&mut frame)?;
    Ok(frame)
}

type Key = (SocketAddr, SocketAddr);

struct Known {
    connection: Connection,
    /// Until when the machine's segments are lost, once both ends are closed.
    deaf_until: Option<Instant>,
}

struct Machine {
    cable: TcpStream,
    is_cut: bool,
    start: std::time::Instant,
    /// The one of the card at the other end.
    mac: Option<Mac>,
    connections: BTreeMap<Key, Known>,
    /// When something came, and the longest time in which nothing did.
    heard_at: Instant,
    longest: Duration,
    numbers: u64,
    lost: u64,
    lost_in_silence: u64,
    echoed: usize,
    opened: usize,
    wrong: Vec<String>,
}

impl Machine {
    fn new(cable: TcpStream) -> Self {
        Self {
            cable,
            is_cut: false,
            start: std::time::Instant::now(),
            mac: None,
            connections: BTreeMap::new(),
            heard_at: Instant(0),
            longest: Duration::ZERO,
            numbers: 0,
            lost: 0,
            lost_in_silence: 0,
            echoed: 0,
            opened: 0,
            wrong: Vec::new(),
        }
    }

    fn seen(&self) -> String {
        format!(
            "the far end had {} connections and echoed {} KiB, lost {} segments and {} more in \
             silences of up to {} ms",
            self.opened,
            self.echoed >> 10,
            self.lost,
            self.lost_in_silence,
            self.longest.as_millis()
        )
    }

    fn now(&self) -> Instant {
        // A time of 0 is that of something that never was.
        Instant(1_000_000_000 + self.start.elapsed().as_nanos() as u64)
    }

    fn random(&mut self) -> u64 {
        self.numbers += 1;
        splitmix64(0x6361_626c_6500 + self.numbers)
    }

    /// Until the machine is off.
    fn run(&mut self, frames: &Receiver<Vec<u8>>) {
        while !self.is_cut {
            let deadlines = self.connections.values();
            let next = deadlines
                .filter_map(|known| known.connection.deadline())
                .min();
            let now = self.now();
            let wait = next.map_or(Duration::from_millis(100), |at| at.since(now));
            match frames.recv_timeout(wait.min(Duration::from_millis(100))) {
                Ok(frame) => {
                    self.hear();
                    // Those that it does not know mean nothing to it.
                    let _ = self.receive(&frame);
                }
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => return,
            }
            self.timers();
        }
    }

    fn hear(&mut self) {
        let now = self.now();
        if self.mac.is_some() {
            self.longest = self.longest.max(now.since(self.heard_at));
        }
        self.heard_at = now;
    }

    fn receive(&mut self, frame: &[u8]) -> net::wire::Result<()> {
        let header = ethernet::Header::parse(frame)?;
        self.mac = Some(header.src);
        let body = &frame[header.len()..];
        match header.ethertype {
            ethertype::ARP => {
                let message = arp::Message::parse(body)?;
                let is_own = HOSTS.contains(&message.target_ip.into());
                if is_own && message.operation == arp::Operation::Request {
                    let answer = arp::Message::reply_to(&message, MAC);
                    self.send_frame(&answer.frame(message.sender_mac));
                }
            }
            ethertype::IPV4 | ethertype::IPV6 => {
                let packet = Packet::from_wire(Bytes::copy_from(body));
                let datagram = ip::parse(packet)?;
                let upper = &body[datagram.upper..datagram.end];
                match (datagram.protocol, datagram.dst) {
                    (protocol::TCP, dst) if HOSTS.contains(&dst) => {
                        let segment = Segment::parse(&datagram)?;
                        let local = SocketAddr::new(dst, segment.header.dst_port);
                        let remote = SocketAddr::new(datagram.src, segment.header.src_port);
                        self.segment((local, remote), &segment);
                    }
                    (protocol::ICMP, _) if upper.first() == Some(&icmp::v4::DEST_UNREACHABLE) => {
                        self.wrong("the machine says that something is out of reach");
                    }
                    (protocol::ICMPV6, dst) => {
                        self.message6(upper, datagram.src, dst, datagram.ttl)?
                    }
                    _ => {}
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn message6(
        &mut self,
        bytes: &[u8],
        from: IpAddr,
        to: IpAddr,
        hop_limit: u8,
    ) -> net::wire::Result<()> {
        const UNREACHABLE: u8 = 1;
        let (IpAddr::V6(from), IpAddr::V6(to)) = (from, to) else {
            return Ok(());
        };
        if bytes.first() == Some(&UNREACHABLE) {
            self.wrong("the machine says that something of IPv6 is out of reach");
        }
        let message = ndp::Message::parse(bytes, from, to, hop_limit)?;
        let ndp::Message::NeighborSolicitation { target, .. } = message else {
            return Ok(());
        };
        // Nobody has an address before it knows that no other does.
        if HOSTS.contains(&target.into()) && !from.is_unspecified() {
            let answer = ndp::Message::NeighborAdvertisement {
                flags: AdvertFlags {
                    router: false,
                    solicited: true,
                    override_: true,
                },
                target,
                target_mac: Some(MAC),
            };
            self.send_packet(&answer.packet(target, from));
        }
        Ok(())
    }

    fn wrong(&mut self, what: impl Into<String>) {
        let at = self.now().since(Instant(0)).as_millis();
        self.wrong.push(format!("{} at {at} ms", what.into()));
    }

    fn segment(&mut self, key: Key, segment: &Segment) {
        let (now, (local, remote)) = (self.now(), key);
        if segment.has(Flags::RST) {
            self.wrong(format!("the machine resets {remote} to {local}"));
        }
        if self.loses() {
            self.lost += 1;
            return;
        }
        let mut out = Vec::new();
        let opens = segment.has(Flags::SYN) && !segment.has(Flags::ACK);
        if let Some(known) = self.connections.get_mut(&key) {
            if known.deaf_until.is_some_and(|until| now < until) {
                return;
            }
            if known.connection.is_over() {
                let reply = known.connection.waiting(now).input(now, segment, false);
                if !matches!(reply, Reply::Begin(_)) {
                    return;
                }
                self.connections.remove(&key);
            } else {
                known.connection.input(now, segment, &mut out);
            }
        }
        if opens && !self.connections.contains_key(&key) {
            if ![ECHO, DEAF, CALLS].contains(&local.port()) {
                self.wrong(format!("the machine connects to {local}"));
            }
            let config = Config::default();
            let first = Seq(self.random() as u32);
            let mut connection = Connection::accept(config, local, remote, segment, first, 7, now);
            connection.output(now, &mut out);
            self.know(key, connection);
            if local.port() == CALLS {
                self.call(local.ip(), remote.ip());
            }
        } else if !self.connections.contains_key(&key) && !segment.has(Flags::RST) {
            self.wrong(format!("{remote} sends to {local}, which is no connection"));
        }
        self.send_all(&out);
        self.serve(key);
    }

    fn know(&mut self, key: Key, connection: Connection) {
        self.opened += 1;
        let deaf_until = None;
        self.connections.insert(
            key,
            Known {
                connection,
                deaf_until,
            },
        );
    }

    /// Connects to who asked for it.
    fn call(&mut self, own: IpAddr, to: IpAddr) {
        let now = self.now();
        let port = 20_000 + self.opened as u16;
        let key = (SocketAddr::new(own, port), SocketAddr::new(to, CALLED));
        let first = Seq(self.random() as u32);
        let config = Config::default();
        let mut connection = Connection::connect(config, key.0, key.1, first, 9, now);
        let mut out = Vec::new();
        connection.output(now, &mut out);
        self.know(key, connection);
        self.send_all(&out);
    }

    /// Sends back what came, and closes what the machine closed.
    fn serve(&mut self, key: Key) {
        let now = self.now();
        let Some(known) = self.connections.get_mut(&key) else {
            return;
        };
        let (connection, mut out) = (&mut known.connection, Vec::new());
        let is_echoed = key.0.port() != DEAF;
        loop {
            let room = match is_echoed {
                true => connection.send_space(),
                false => usize::MAX,
            };
            if room == 0 {
                break;
            }
            let Some(bytes) = connection.read(room) else {
                break;
            };
            if is_echoed {
                self.echoed += bytes.len();
                connection.write_bytes(bytes, false);
            }
        }
        connection.answer_read();
        let is_read = connection.readable() == 0 && connection.fin_received();
        if is_read && connection.can_send() {
            connection.shutdown();
            if !is_echoed {
                known.deaf_until = Some(now + DEAF_FOR);
            }
        }
        connection.output(now, &mut out);
        if connection.state() == State::Closed {
            self.connections.remove(&key);
        }
        self.send_all(&out);
    }

    fn timers(&mut self) {
        let now = self.now();
        let due = |(key, known): (&Key, &Known)| {
            let is_due = known.connection.deadline().is_some_and(|at| at <= now);
            is_due.then_some(*key)
        };
        let due: Vec<Key> = self.connections.iter().filter_map(due).collect();
        for key in due {
            let mut out = Vec::new();
            let known = self.connections.get_mut(&key).expect("it is there");
            known.connection.on_timer(now, &mut out);
            if let Some(error) = known.connection.take_error() {
                self.wrong(format!("{error:?} of {} to {}", key.0, key.1));
            }
            self.send_all(&out);
            self.serve(key);
        }
    }

    /// Whether the next segment is lost.
    fn loses(&mut self) -> bool {
        self.random().is_multiple_of(ONE_LOST_OF)
    }

    fn send_all(&mut self, packets: &[Packet]) {
        for packet in packets.iter().flat_map(gso::on_wire) {
            if SILENCE.contains(&self.now().since(self.heard_at)) {
                self.lost_in_silence += 1;
            } else if self.loses() {
                self.lost += 1;
            } else {
                self.send_packet(&packet);
            }
        }
    }

    fn send_packet(&mut self, packet: &Packet) {
        let Some(mac) = self.mac else {
            return;
        };
        let bytes = packet.to_wire();
        let kind = match bytes[0] >> 4 {
            4 => ethertype::IPV4,
            _ => ethertype::IPV6,
        };
        self.send_frame(&ethernet::frame(
            &ethernet::Header::new(mac, MAC, kind),
            &bytes,
        ));
    }

    fn send_frame(&mut self, frame: &[u8]) {
        let length = (frame.len() as u32).to_be_bytes();
        // The machine may be off by now.
        self.is_cut |= self.cable.write_all(&[&length, frame].concat()).is_err();
    }
}
