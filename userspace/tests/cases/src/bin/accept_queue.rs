//! A connection whose handshake ends while the accept queue is full: the end of
//! the handshake is dropped and works once there is room, with the first data
//! of the client, or `net.ipv4.tcp_abort_on_overflow` has the connection reset.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::os::fd::OwnedFd;
use std::thread;
use std::time::{Duration, Instant};

use cases::fail;
use cases::identity::{expect, must};
use cases::net::{
    accept, bind, listen, poll_one, set_int, socket, AF_INET, EAGAIN, POLLIN, SOCK_NONBLOCK,
    SOCK_STREAM,
};
use cases::networks::{at_once, Machine};
use cases::tunnel::{checksum, Tunnel, IFF_NO_PI, IFF_TUN};

const LOCAL: Ipv4Addr = Ipv4Addr::new(10, 77, 0, 1);
const PEER: Ipv4Addr = Ipv4Addr::new(10, 77, 0, 2);
const TCP_DEFER_ACCEPT: i32 = 9;

const SYN: u8 = 0x02;
const RST: u8 = 0x04;
const PSH: u8 = 0x08;
const ACK: u8 = 0x10;

/// What `listen` is told. The queue takes one more.
const BACKLOG: usize = 4;
/// How many connections there are: a listener takes no more than `BACKLOG`
/// handshakes at a time, so they come in two halves.
const TOTAL: usize = 2 * BACKLOG;
const FIRST_PORT: u16 = 41000;
const START: u32 = 0x1000_0000;

/// A peer that sends what the test tells it to, and a listener.
struct Scene {
    machine: Machine,
    tun: Tunnel,
    listener: OwnedFd,
    port: u16,
    /// The first sequence number of the listener's end, by the peer's port.
    starts: BTreeMap<u16, u32>,
}

/// A segment that arrived at the peer.
struct Seen {
    to: u16,
    sequence: u32,
    flags: u8,
}

impl Scene {
    fn new(port: u16, defer: bool) -> Scene {
        let machine = Machine::new();
        let tun = machine.on(|| Tunnel::nonblocking("tun0", IFF_TUN | IFF_NO_PI));
        machine.address("tun0", "10.77.0.1/24");
        machine.raise("tun0");
        let listener = machine.on(|| {
            let listener = must(socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK), "socket");
            must(bind(&listener, SocketAddr::from((LOCAL, port))), "bind");
            if defer {
                must(set_int(&listener, 6, TCP_DEFER_ACCEPT, 1), "a deferred one");
            }
            must(listen(&listener, BACKLOG as i32), "listen");
            listener
        });
        Scene {
            machine,
            tun,
            listener,
            port,
            starts: BTreeMap::new(),
        }
    }

    fn send(&self, from: u16, sequence: u32, ack: u32, flags: u8, data: &[u8]) {
        let packet = segment((PEER, from), (LOCAL, self.port), sequence, ack, flags, data);
        must(self.tun.write(&packet), "a segment");
    }

    /// The segments that arrive within `wait`, until `enough` of them did.
    fn seen(&self, wait: Duration, enough: impl Fn(&[Seen]) -> bool) -> Vec<Seen> {
        let mut all = Vec::new();
        let end = Instant::now() + wait;
        while !enough(&all) {
            let left = end.saturating_duration_since(Instant::now()).as_millis();
            if left == 0 {
                break;
            }
            must(poll_one(&self.tun.file, POLLIN, left as i32), "poll");
            while let Ok(packet) = self.tun.read() {
                if packet.len() >= 40 && packet[0] == 0x45 && packet[9] == 6 {
                    all.push(Seen {
                        to: u16::from_be_bytes([packet[22], packet[23]]),
                        sequence: u32::from_be_bytes(packet[24..28].try_into().unwrap()),
                        flags: packet[33],
                    });
                }
            }
        }
        all
    }

    /// Has the peer begin the connections `which`.
    fn begin(&mut self, which: std::ops::Range<usize>) {
        for port in which.clone().map(from) {
            self.send(port, START, 0, SYN, &[]);
        }
        // The data of connections before these is acknowledged meanwhile.
        let answers = |seen: &&Seen| seen.flags != ACK && which.clone().any(|i| from(i) == seen.to);
        let all = self.seen(Duration::from_secs(5), |all| {
            all.iter().filter(answers).count() >= which.len()
        });
        for seen in all.iter().filter(answers) {
            expect(seen.flags, SYN | ACK, "the answer to a SYN");
            self.starts.insert(seen.to, seen.sequence);
        }
        for port in which.map(from) {
            if !self.starts.contains_key(&port) {
                fail(format!("no answer to the SYN of port {port}"));
            }
        }
    }

    /// The last segment of the handshake, with the first data if `data`.
    fn finish(&self, port: u16, data: bool) {
        let ack = self.starts[&port].wrapping_add(1);
        if data {
            self.send(port, START + 1, ack, ACK | PSH, &port.to_be_bytes());
        } else {
            self.send(port, START + 1, ack, ACK, &[]);
        }
    }

    /// Takes what waits in the accept queue: the connections and their ports.
    fn accepted(&self) -> Vec<(TcpStream, u16)> {
        let mut all = Vec::new();
        loop {
            match accept(&self.listener, 0) {
                Ok((stream, peer)) => all.push((TcpStream::from(stream), peer.port())),
                Err(error) if error.raw_os_error() == Some(EAGAIN) => return all,
                Err(error) => fail(format!("accept: {error}")),
            }
        }
    }

    fn count(&self, name: &str) -> u64 {
        self.machine.on(|| {
            let text = must(std::fs::read_to_string("/proc/net/netstat"), "netstat");
            let mut lines = text.lines().filter(|line| line.starts_with("TcpExt:"));
            let (names, values) = (lines.next().unwrap(), lines.next().unwrap());
            let mut both = names.split(' ').zip(values.split(' '));
            let found = both.find(|(found, _)| *found == name);
            let Some((_, value)) = found else {
                fail(format!("no count {name}"))
            };
            must(value.parse(), "a count")
        })
    }
}

fn from(index: usize) -> u16 {
    FIRST_PORT + index as u16
}

fn segment(
    from: (Ipv4Addr, u16),
    to: (Ipv4Addr, u16),
    sequence: u32,
    ack: u32,
    flags: u8,
    data: &[u8],
) -> Vec<u8> {
    let length = 20 + data.len() as u16;
    let mut tcp = Vec::new();
    tcp.extend(from.1.to_be_bytes());
    tcp.extend(to.1.to_be_bytes());
    tcp.extend(sequence.to_be_bytes());
    tcp.extend(ack.to_be_bytes());
    tcp.extend([0x50, flags, 0xff, 0xff, 0, 0, 0, 0]);
    tcp.extend(data);
    let mut summed = Vec::new();
    summed.extend(from.0.octets());
    summed.extend(to.0.octets());
    summed.extend([0, 6]);
    summed.extend(length.to_be_bytes());
    summed.extend(&tcp);
    let sum = checksum(&summed);
    tcp[16..18].copy_from_slice(&sum.to_be_bytes());

    let mut packet = vec![0x45, 0];
    packet.extend((20 + length).to_be_bytes());
    packet.extend([0, 0, 0x40, 0, 64, 6, 0, 0]);
    packet.extend(from.0.octets());
    packet.extend(to.0.octets());
    let sum = checksum(&packet);
    packet[10..12].copy_from_slice(&sum.to_be_bytes());
    packet.extend(tcp);
    packet
}

/// Reads the first data of each connection: the port it is from.
fn read_all(accepted: &mut [(TcpStream, u16)]) {
    for (stream, port) in accepted {
        must(stream.set_nonblocking(false), "a blocking socket");
        let wait = Some(Duration::from_secs(10));
        must(stream.set_read_timeout(wait), "a timeout");
        let mut data = [0; 2];
        must(stream.read_exact(&mut data), "the first data");
        expect(u16::from_be_bytes(data), *port, "the first data");
    }
}

/// Ends the handshakes of all, of which `BACKLOG + 1` fit.
fn fill(scene: &mut Scene, data: bool) {
    for half in [0..BACKLOG, BACKLOG..TOTAL] {
        scene.begin(half.clone());
        for port in half.map(from) {
            if !data {
                scene.finish(port, false);
            }
            scene.finish(port, true);
        }
    }
}

/// Those that do not fit get no answer, and their data arrives when it comes
/// again after an `accept`.
fn waits(port: u16, defer: bool) {
    let mut scene = Scene::new(port, defer);
    fill(&mut scene, !defer);
    let seen = scene.seen(Duration::from_millis(300), |_| false);
    if seen.iter().any(|seen| seen.flags & RST != 0) {
        fail("a connection that found the queue full was reset");
    }
    let refused = TOTAL - BACKLOG - 1;
    if scene.count("ListenOverflows") < refused as u64 {
        fail("connections that found the queue full were not counted");
    }
    let mut accepted = scene.accepted();
    expect(accepted.len(), BACKLOG + 1, "the length of a full queue");
    for port in (0..TOTAL).map(from) {
        if !accepted.iter().any(|(_, accepted)| *accepted == port) {
            scene.finish(port, true);
        }
    }
    accepted.extend(scene.accepted());
    expect(accepted.len(), TOTAL, "the connections after an accept");
    read_all(&mut accepted);
}

/// A deferred connection that waited long enough does not go past the limit
/// either.
fn defers(port: u16) {
    let mut scene = Scene::new(port, true);
    scene.begin(0..BACKLOG);
    (0..BACKLOG).for_each(|index| scene.finish(from(index), true));
    scene.begin(BACKLOG..TOTAL);
    (BACKLOG..TOTAL).for_each(|index| scene.finish(from(index), false));
    // The peer answers each SYN-ACK that comes again.
    let end = Instant::now() + Duration::from_millis(2500);
    while Instant::now() < end {
        for seen in scene.seen(Duration::from_millis(100), |all| !all.is_empty()) {
            if seen.flags == SYN | ACK {
                scene.finish(seen.to, false);
            }
        }
    }
    let accepted = scene.accepted().len();
    // The waits of all end at once. Two that end on two CPUs may both see the
    // last place, as two handshakes may on Linux.
    let more = usize::from(must(thread::available_parallelism(), "CPUs").get() > 1);
    if !(BACKLOG + 1..=BACKLOG + 1 + more).contains(&accepted) {
        fail(format!("{accepted} connections in a full queue"));
    }
}

fn resets(port: u16) {
    let mut scene = Scene::new(port, false);
    expect(
        scene.machine.get("ipv4/tcp_abort_on_overflow"),
        "0".into(),
        "tcp_abort_on_overflow at first",
    );
    scene.machine.set("ipv4/tcp_abort_on_overflow", 1);
    fill(&mut scene, true);
    let is_reset = |seen: &&Seen| seen.flags & RST != 0;
    let refused = TOTAL - BACKLOG - 1;
    let seen = scene.seen(Duration::from_secs(5), |all| {
        all.iter().filter(is_reset).count() >= refused
    });
    let reset: Vec<u16> = seen.iter().filter(is_reset).map(|seen| seen.to).collect();
    let last: Vec<u16> = (BACKLOG + 1..TOTAL).map(from).collect();
    expect(reset, last, "the connections that were reset");
    expect(
        scene.count("EmbryonicRsts"),
        refused as u64,
        "EmbryonicRsts",
    );
    let mut accepted = scene.accepted();
    expect(accepted.len(), BACKLOG + 1, "the length of a full queue");
    read_all(&mut accepted);
}

/// Clients of the same machine, more at once than the queue takes. Those that
/// do not fit try again together and wait twice as long each time, so with many
/// of them this takes long on any kernel.
fn crowd() {
    const CLIENTS: u8 = 4;
    let listener = must(TcpListener::bind("127.0.0.1:0"), "a listener");
    must(listen(&listener, 1), "listen");
    let address = must(listener.local_addr(), "its address");
    let clients: Vec<_> = (0..CLIENTS)
        .map(|tag| {
            thread::spawn(move || {
                let mut stream = must(TcpStream::connect(address), "connect");
                must(stream.write_all(&[tag]), "the first data");
                let mut answer = [0];
                must(stream.read_exact(&mut answer), "an answer");
                expect(answer[0], tag, "the answer");
            })
        })
        .collect();
    for _ in 0..CLIENTS {
        thread::sleep(Duration::from_millis(5));
        let (mut stream, _) = must(listener.accept(), "accept");
        let mut tag = [0];
        must(stream.read_exact(&mut tag), "the first data");
        must(stream.write_all(&tag), "an answer");
    }
    for client in clients {
        if client.join().is_err() {
            fail("a client failed");
        }
    }
}

/// Each part waits for seconds.
fn main() {
    at_once(&[
        ("waits", || waits(7001, false)),
        ("waits_deferred", || waits(7002, true)),
        ("defers", || defers(7003)),
        ("resets", || resets(7004)),
        ("crowd", crowd),
    ]);
}
