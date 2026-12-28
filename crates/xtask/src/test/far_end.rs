//! Another machine, at the far end of the cable of a card. Its TCP is that of
//! the `net` crate. It echoes what comes over most connections, loses some
//! segments, and all once it hears nothing any more, as the kernels of the
//! machine change. A program of the machine speaks all the while, as those that
//! only wait for an echo are silent too. It looks at each frame: a reset or word
//! that something is out of reach tells that a kernel did not know a connection.
//! [`super::flood`] has another one, which sends what the machine must not take.

use std::collections::{BTreeMap, VecDeque};
use std::fmt::{self, Display, Formatter};
use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream};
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

pub(super) const MAC: Mac = Mac([0x52, 0x55, 0, 0, 0, 2]);
/// What it is reached at. `userspace/tests/disk/src/far_end.rs` has the same.
pub(super) const HOSTS: [IpAddr; 3] = [
    IpAddr::V4(Ipv4Addr::new(10, 7, 0, 2)),
    IpAddr::V6(Ipv6Addr::new(0xfd07, 0, 0, 0, 0, 0, 0, 2)),
    IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 2)),
];
/// Everything that comes to this port goes back, a datagram of UDP to the very
/// station that sent it, in the same VLAN.
pub(super) const ECHO: u16 = 7;
/// Whoever closes a connection to this port first waits for long: its last
/// answer is lost for some time.
const DEAF: u16 = 9;
const DEAF_FOR: Duration = Duration::from_secs(4);
/// Whoever connects to this port is connected to at [`CALLED`], which gets its
/// bytes back as well.
pub(super) const CALLS: u16 = 10;
pub(super) const CALLED: u16 = 8000;
/// The same, but it is connected to at [`LEADS`], which a rule of the machine
/// leads to the other port.
pub(super) const LED: u16 = 11;
pub(super) const LEADS: u16 = 8001;
/// The machine sends a datagram of UDP here if a connection does not go on.
pub(super) const TOLD: u16 = 12;
/// Whoever connects to this port gets a connection to pass on: one that sends
/// all the while, from here to [`BEYOND`], which is here as well. The machine has
/// to give it an address of its own.
pub(super) const PASSED: u16 = 13;
pub(super) const BEYOND: [IpAddr; 2] = [
    IpAddr::V4(Ipv4Addr::new(10, 8, 0, 12)),
    IpAddr::V6(Ipv6Addr::new(0xfd08, 0, 0, 0, 0, 0, 0, 0x12)),
];

/// One of so many segments is lost, either way.
const ONE_LOST_OF: u64 = 50;
/// So long after the last frame of the machine all segments to it are lost, as
/// they would be on a cable while no kernel listens. It speaks three times as
/// often while one runs.
const SILENCE: Duration = Duration::from_millis(150);

pub(super) struct FarEnd {
    port: u16,
    is_over: Arc<AtomicBool>,
    thread: JoinHandle<Result<Saw, String>>,
}

/// What the machine at the far end has to say in the end.
pub(super) struct Saw {
    pub(super) seen: String,
    /// All that was wrong with the machine at the other end.
    pub(super) wrong: Vec<String>,
}

/// Is the far end of a cable, whose frames come one by one, until it is cut.
pub(super) type Serve = fn(TcpStream, &Receiver<Vec<u8>>) -> Saw;

impl FarEnd {
    pub(super) fn start(serve: Serve) -> Result<Self, String> {
        let failed = |err| format!("no port for the far end of a cable: {err}");
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).map_err(failed)?;
        listener.set_nonblocking(true).map_err(failed)?;
        let port = listener.local_addr().map_err(failed)?.port();
        let is_over = Arc::new(AtomicBool::new(false));
        let ends = is_over.clone();
        Ok(Self {
            port,
            is_over,
            thread: thread::spawn(move || run(&listener, &ends, serve)),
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
        let saw = ended.map_err(|_| "the far end of the cable failed")??;
        match saw.wrong.first() {
            None => Ok(saw.seen),
            Some(first) => Err(format!(
                "{first}, the first of {} at the far end of the cable; {}",
                saw.wrong.len(),
                saw.seen
            )),
        }
    }
}

fn run(listener: &TcpListener, is_over: &AtomicBool, serve: Serve) -> Result<Saw, String> {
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
    Ok(serve(cable, &frames))
}

/// Echoes what comes over connections.
pub(super) fn echo(cable: TcpStream, frames: &Receiver<Vec<u8>>) -> Saw {
    let mut machine = Machine::new(cable);
    machine.run(frames);
    Saw {
        seen: machine.seen(),
        wrong: machine.wrong,
    }
}

/// Writes `frame` as QEMU reads it.
pub(super) fn write_frame(mut cable: &TcpStream, frame: &[u8]) -> std::io::Result<()> {
    let length = (frame.len() as u32).to_be_bytes();
    cable.write_all(&[&length, frame].concat())
}

/// The frame that has `packet` for the machine at `mac`.
pub(super) fn frame_of(packet: &Packet, mac: Mac) -> Vec<u8> {
    let bytes = packet.to_wire();
    let kind = match bytes[0] >> 4 {
        4 => ethertype::IPV4,
        _ => ethertype::IPV6,
    };
    ethernet::frame(&ethernet::Header::new(mac, MAC, kind), &bytes)
}

/// The frame with `packet`, a datagram of UDP by IPv4 that came with `header`,
/// back to who sent it. Neither checksum changes with the places of the two
/// addresses and ports.
fn sent_back(header: &ethernet::Header, packet: &[u8]) -> Vec<u8> {
    let mut packet = packet.to_vec();
    let ports = usize::from(packet[0] & 0xf) * 4;
    for (at, length) in [(12, 4), (ports, 2)] {
        let (one, other) = packet[at..at + 2 * length].split_at_mut(length);
        one.swap_with_slice(other);
    }
    let back = ethernet::Header {
        dst: header.src,
        src: MAC,
        ..*header
    };
    ethernet::frame(&back, &packet)
}

/// The answer to who asks by ARP for one of [`HOSTS`].
pub(super) fn answer_arp(body: &[u8]) -> net::wire::Result<Option<Vec<u8>>> {
    let message = arp::Message::parse(body)?;
    let is_own = HOSTS.contains(&message.target_ip.into());
    let is_asked = is_own && message.operation == arp::Operation::Request;
    Ok(is_asked.then(|| arp::Message::reply_to(&message, MAC).frame(message.sender_mac)))
}

/// The answer to who asks for one of [`HOSTS`] by IPv6.
pub(super) fn answer_ndp(
    bytes: &[u8],
    from: Ipv6Addr,
    to: Ipv6Addr,
    hop_limit: u8,
) -> net::wire::Result<Option<Packet>> {
    let message = ndp::Message::parse(bytes, from, to, hop_limit)?;
    let ndp::Message::NeighborSolicitation { target, .. } = message else {
        return Ok(None);
    };
    // Nobody has an address before it knows that no other does.
    if !HOSTS.contains(&target.into()) || from.is_unspecified() {
        return Ok(None);
    }
    let answer = ndp::Message::NeighborAdvertisement {
        flags: AdvertFlags {
            router: false,
            solicited: true,
            override_: true,
        },
        target,
        target_mac: Some(MAC),
    };
    Ok(Some(answer.packet(target, from)))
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

/// What goes over a connection that the machine passes on: a piece, once the
/// last one has come back.
#[derive(Default)]
struct Talk {
    sent: usize,
    came: usize,
    next: Instant,
}

impl Talk {
    const PIECE: usize = 1000;
    const PAUSE: Duration = Duration::from_millis(10);

    fn is_due(&self, now: Instant) -> bool {
        self.came == self.sent && self.next <= now
    }

    /// The bytes from place `at` on.
    fn bytes(at: usize, length: usize) -> Vec<u8> {
        (at..at + length).map(|at| (at % 251) as u8).collect()
    }

    /// Takes what came back, and says whether it is what was sent.
    fn take(&mut self, connection: &mut Connection) -> bool {
        let mut is_right = true;
        while let Some(bytes) = connection.read(usize::MAX) {
            is_right &= bytes[..] == Self::bytes(self.came, bytes.len());
            self.came += bytes.len();
        }
        is_right
    }

    fn go_on(&mut self, connection: &mut Connection, now: Instant) {
        if self.is_due(now) && connection.can_send() {
            let piece = Self::bytes(self.sent, Self::PIECE);
            self.sent += connection.write(&piece, false);
            self.next = now + Self::PAUSE;
        }
    }
}

/// A segment that came or went.
struct Seen {
    at: Instant,
    is_own: bool,
    is_lost: bool,
    flags: Flags,
    seq: Seq,
    ack: Seq,
    window: u16,
    length: usize,
}

impl Seen {
    fn new(at: Instant, is_own: bool, is_lost: bool, segment: &Segment) -> Self {
        let header = &segment.header;
        Self {
            at,
            is_own,
            is_lost,
            flags: header.flags,
            seq: Seq(header.seq),
            ack: Seq(header.ack),
            window: header.window,
            length: segment.payload.len(),
        }
    }

    /// Whether it says no more than up to where all has come.
    fn is_answer(&self) -> bool {
        self.flags == Flags::ACK && self.length == 0
    }

    /// Whether `other` came the same way and is the same segment.
    fn is_same(&self, other: &Seen) -> bool {
        let of = |it: &Seen| (it.is_own, it.flags, it.seq, it.ack, it.length);
        of(self) == of(other)
    }
}

impl Display for Seen {
    fn fmt(&self, f: &mut Formatter) -> fmt::Result {
        let flags = [
            (Flags::SYN, "SYN "),
            (Flags::FIN, "FIN "),
            (Flags::RST, "RST "),
        ];
        let flags = flags.map(|(flag, name)| if self.flags.has(flag) { name } else { "" });
        write!(
            f,
            "{} ms: {} {}seq {} length {} ack {} window {}{}",
            self.at.since(Instant(0)).as_millis(),
            if self.is_own { "sent" } else { "came" },
            flags.concat(),
            self.seq.0,
            self.length,
            self.ack.0,
            self.window,
            if self.is_lost { ", lost" } else { "" },
        )
    }
}

struct Known {
    connection: Connection,
    /// The last segments either way.
    seen: VecDeque<Seen>,
    talk: Option<Talk>,
    /// Until when the machine's segments are lost, once both ends are closed.
    deaf_until: Option<Instant>,
}

/// Its end of all connections.
pub(super) struct Machine {
    cable: TcpStream,
    is_cut: bool,
    start: std::time::Instant,
    /// The one of the card at the other end, which speaks before any other
    /// station there.
    mac: Option<Mac>,
    connections: BTreeMap<Key, Known>,
    /// The last segments of those that are closed.
    closed: BTreeMap<Key, VecDeque<Seen>>,
    /// When something came, and the longest time in which nothing did.
    heard_at: Instant,
    longest: Duration,
    numbers: u64,
    lost: u64,
    lost_in_silence: u64,
    echoed: usize,
    opened: usize,
    /// How many bytes went through the machine and came back.
    pub(super) passed: usize,
    pub(super) wrong: Vec<String>,
}

impl Machine {
    pub(super) fn new(cable: TcpStream) -> Self {
        Self {
            cable,
            is_cut: false,
            start: std::time::Instant::now(),
            mac: None,
            connections: BTreeMap::new(),
            closed: BTreeMap::new(),
            heard_at: Instant(0),
            longest: Duration::ZERO,
            numbers: 0,
            lost: 0,
            lost_in_silence: 0,
            echoed: 0,
            opened: 0,
            passed: 0,
            wrong: Vec::new(),
        }
    }

    pub(super) fn seen(&self) -> String {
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

    pub(super) fn hear(&mut self) {
        let now = self.now();
        if self.mac.is_some() {
            self.longest = self.longest.max(now.since(self.heard_at));
        }
        self.heard_at = now;
    }

    pub(super) fn receive(&mut self, frame: &[u8]) -> net::wire::Result<()> {
        let header = ethernet::Header::parse(frame)?;
        self.mac.get_or_insert(header.src);
        let body = &frame[header.len()..];
        match header.ethertype {
            ethertype::ARP => {
                if let Some(answer) = answer_arp(body)? {
                    self.send_frame(&answer);
                }
            }
            ethertype::IPV4 | ethertype::IPV6 => {
                let packet = Packet::from_wire(Bytes::copy_from(body));
                let datagram = ip::parse(packet)?;
                let upper = &body[datagram.upper..datagram.end];
                match (datagram.protocol, datagram.dst) {
                    (protocol::TCP, dst) if HOSTS.contains(&dst) || BEYOND.contains(&dst) => {
                        let segment = Segment::parse(&datagram)?;
                        let local = SocketAddr::new(dst, segment.header.dst_port);
                        let remote = SocketAddr::new(datagram.src, segment.header.src_port);
                        self.segment((local, remote), &segment);
                    }
                    (protocol::UDP, _) if datagram.udp()?.0.dst_port == TOLD => self.tell(),
                    (protocol::UDP, IpAddr::V4(_)) if datagram.udp()?.0.dst_port == ECHO => {
                        self.send_frame(&sent_back(&header, &body[..datagram.end]));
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
        if let Some(answer) = answer_ndp(bytes, from, to, hop_limit)? {
            self.send_packet(&answer);
        }
        Ok(())
    }

    /// Says what its ends of the connections are like that are not over. What it
    /// is asked for later goes with the first.
    fn tell(&mut self) {
        const WHAT: &str = "a connection does not go on";
        let now = self.now();
        let mut all = format!("{WHAT} at {} ms", now.since(Instant(0)).as_millis());
        for ((local, remote), known) in &self.connections {
            let connection = &known.connection;
            if connection.is_over() {
                continue;
            }
            let (timer, info) = (connection.timer(now), connection.info(now));
            all += &format!("\n{remote} to {local}: {timer:?} {info:?}\n");
            for seen in &known.seen {
                all += &format!("    {seen}\n");
            }
        }
        match self.wrong.iter_mut().find(|one| one.starts_with(WHAT)) {
            Some(first) => first.push_str(&all),
            None => self.wrong.push(all),
        }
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
        let is_lost = self.loses();
        let seen = Seen::new(now, false, is_lost, segment);
        // The machine says again what closed the connection if this end had
        // sent its own last segment again before that came.
        let is_said_again = self.closed.get(&key).is_some_and(|all| {
            let last = all.iter().rfind(|one| !one.is_own && !one.is_lost);
            seen.is_answer()
                && last.is_some_and(|last| (last.seq, last.ack) == (seen.seq, seen.ack))
        });
        // One CPU of the machine may send a segment again while another sends
        // what closes the connection, so that a copy comes last. Each may once.
        let is_copy = !is_lost
            && !is_said_again
            && self.closed.get_mut(&key).is_some_and(|all| {
                let first = all.iter().position(|one| one.is_same(&seen));
                first.and_then(|first| all.remove(first)).is_some()
            });
        let what = seen.to_string();
        self.note(key, seen);
        if is_lost {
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
            if ![ECHO, DEAF, CALLS, LED, PASSED].contains(&local.port()) {
                self.wrong(format!("the machine connects to {local}"));
            }
            let config = Config::default();
            let first = Seq(self.random() as u32);
            let mut connection = Connection::accept(config, local, remote, segment, first, 7, now);
            connection.output(now, &mut out);
            self.know(key, connection, None);
            let beyond = BEYOND[usize::from(local.is_ipv6())];
            match local.port() {
                CALLS => self.call(local.ip(), SocketAddr::new(remote.ip(), CALLED), None),
                LED => self.call(local.ip(), SocketAddr::new(remote.ip(), LEADS), None),
                PASSED => {
                    let talk = Some(Talk::default());
                    self.call(local.ip(), SocketAddr::new(beyond, ECHO), talk);
                }
                _ => {}
            }
        } else if !self.connections.contains_key(&key)
            && !segment.has(Flags::RST)
            && !(is_said_again || is_copy)
        {
            let mut all = format!("{remote} sends to {local}, which is no connection: {what}");
            for seen in self.closed.get(&key).into_iter().flatten() {
                all += &format!("\n    {seen}");
            }
            self.wrong(all);
        }
        self.send_all(key, &out);
        self.serve(key);
    }

    /// Remembers `seen` for a while, if its connection is there.
    fn note(&mut self, key: Key, seen: Seen) {
        const MOST: usize = 16;
        if let Some(known) = self.connections.get_mut(&key) {
            if known.seen.len() == MOST {
                known.seen.pop_front();
            }
            known.seen.push_back(seen);
        }
    }

    fn know(&mut self, key: Key, connection: Connection, talk: Option<Talk>) {
        self.opened += 1;
        let deaf_until = None;
        self.connections.insert(
            key,
            Known {
                connection,
                seen: VecDeque::new(),
                talk,
                deaf_until,
            },
        );
    }

    /// Connects to `to`, for who asked for it.
    fn call(&mut self, own: IpAddr, to: SocketAddr, talk: Option<Talk>) {
        let now = self.now();
        let port = 20_000 + self.opened as u16;
        let key = (SocketAddr::new(own, port), to);
        let first = Seq(self.random() as u32);
        let config = Config::default();
        let mut connection = Connection::connect(config, key.0, key.1, first, 9, now);
        let mut out = Vec::new();
        connection.output(now, &mut out);
        self.know(key, connection, talk);
        self.send_all(key, &out);
    }

    /// Sends back what came, and closes what the machine closed.
    fn serve(&mut self, key: Key) {
        let now = self.now();
        let Some(known) = self.connections.get_mut(&key) else {
            return;
        };
        let (connection, mut out) = (&mut known.connection, Vec::new());
        if let Some(talk) = &mut known.talk {
            let had = talk.came;
            let is_right = talk.take(connection);
            self.passed += talk.came - had;
            talk.go_on(connection, now);
            connection.answer_read();
            connection.output(now, &mut out);
            if !is_right {
                self.wrong(format!("{} gets something else back", key.0));
            }
            return self.send_all(key, &out);
        }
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
        let is_closed = connection.state() == State::Closed;
        self.send_all(key, &out);
        if is_closed {
            let known = self.connections.remove(&key);
            self.closed.extend(known.map(|known| (key, known.seen)));
        }
    }

    pub(super) fn timers(&mut self) {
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
            self.send_all(key, &out);
            self.serve(key);
        }
        let talks = |(key, known): (&Key, &Known)| {
            let is_due = known.talk.as_ref().is_some_and(|talk| talk.is_due(now));
            is_due.then_some(*key)
        };
        let talks: Vec<Key> = self.connections.iter().filter_map(talks).collect();
        for key in talks {
            self.serve(key);
        }
    }

    /// Whether the next segment is lost.
    fn loses(&mut self) -> bool {
        self.random().is_multiple_of(ONE_LOST_OF)
    }

    fn send_all(&mut self, key: Key, packets: &[Packet]) {
        for packet in packets.iter().flat_map(gso::on_wire) {
            let now = self.now();
            let is_silent = now.since(self.heard_at) >= SILENCE;
            let is_lost = is_silent || self.loses();
            let segment = ip::parse(packet.clone()).and_then(|datagram| Segment::parse(&datagram));
            if let Ok(segment) = segment {
                self.note(key, Seen::new(now, true, is_lost, &segment));
            }
            match (is_silent, is_lost) {
                (true, _) => self.lost_in_silence += 1,
                (_, true) => self.lost += 1,
                _ => self.send_packet(&packet),
            }
        }
    }

    fn send_packet(&mut self, packet: &Packet) {
        let Some(mac) = self.mac else {
            return;
        };
        self.send_frame(&frame_of(packet, mac));
    }

    fn send_frame(&mut self, frame: &[u8]) {
        // The machine may be off by now.
        self.is_cut |= write_frame(&self.cable, frame).is_err();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The segments that wait at the end of a cable.
    fn segments(cable: &mut TcpStream) -> Vec<Segment> {
        let mut all = Vec::new();
        while let Ok(frame) = read_frame(cable) {
            let length = ethernet::Header::parse(&frame).expect("a frame").len();
            let packet = Packet::from_wire(Bytes::copy_from(&frame[length..]));
            all.push(Segment::parse(&ip::parse(packet).expect("a packet")).expect("a segment"));
        }
        all
    }

    /// One that closed a connection to its port for echoes, with the segments of
    /// who opened it.
    fn closed() -> (Machine, Key, Vec<Segment>) {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a port");
        let cable = TcpStream::connect(listener.local_addr().expect("its address"));
        let (mut other, _) = listener.accept().expect("the cable");
        let pause = Some(Duration::from_millis(2));
        other.set_read_timeout(pause).expect("a limit");
        let mut machine = Machine::new(cable.expect("a cable"));
        machine.mac = Some(MAC);

        let own = SocketAddr::from(([10, 7, 0, 1], 50_000));
        let key = (SocketAddr::new(HOSTS[0], ECHO), own);
        let (config, now) = (Config::default(), machine.now());
        let mut end = Connection::connect(config, own, key.0, Seq(1), 1, now);
        let mut sent = Vec::new();
        while !machine.closed.contains_key(&key) {
            assert!(machine.now().since(now) < Duration::from_secs(20), "stuck");
            let (now, mut out) = (machine.now(), Vec::new());
            for segment in segments(&mut other) {
                end.input(now, &segment, &mut out);
            }
            if end.deadline().is_some_and(|at| at <= now) {
                end.on_timer(now, &mut out);
            }
            if end.state() == State::Established {
                end.shutdown();
            }
            end.output(now, &mut out);
            machine.hear();
            for packet in out {
                let segment = Segment::parse(&ip::parse(packet).expect("a packet"));
                let segment = segment.expect("a segment");
                machine.segment(key, &segment);
                sent.push(segment);
            }
            machine.timers();
        }
        (machine, key, sent)
    }

    #[test]
    fn a_last_answer_comes_again() {
        let (mut machine, key, mut sent) = closed();
        let mut answer = sent.pop().expect("something closed the connection");
        for _ in 0..5 {
            machine.segment(key, &answer);
        }
        assert_eq!(machine.wrong, [""; 0]);
        answer.header.seq += 1;
        for _ in 0..5 {
            machine.segment(key, &answer);
        }
        assert!(machine.wrong[0].contains("which is no connection"));
    }

    #[test]
    fn a_copy_comes_last() {
        let (mut machine, key, sent) = closed();
        let is_end = |segment: &&Segment| segment.has(Flags::FIN);
        let end = sent.iter().rfind(is_end).expect("the end");
        let is_end = |seen: &&Seen| !seen.is_own && seen.flags.has(Flags::FIN);
        let count = machine.closed[&key].iter().filter(is_end).count();
        // Some of them are lost.
        while machine.closed[&key].iter().any(|seen| is_end(&seen)) {
            machine.segment(key, end);
        }
        assert_eq!((count > 0, machine.wrong.as_slice()), (true, &[][..]));
        for _ in 0..5 {
            machine.segment(key, end);
        }
        assert!(machine.wrong[0].contains("which is no connection"));
    }
}
