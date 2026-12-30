//! Connections with another machine go on under one kernel after another. It
//! is at the end of the cable of the first card, sends back what it gets, and
//! loses some segments. Five programs send all the while, by IPv4, by IPv6 and
//! between addresses of the link, over connections that they opened or that the
//! other machine did, and one over two connections that a queue of Epitaph's
//! serves. The first process has others that are full, quiet or
//! closed as a kernel starts the next, and a listener that takes connections
//! by that card alone. The other machine looks whether a kernel resets one. It
//! takes a silence for that between two kernels, so another program never stops
//! speaking. A macvlan or a VLAN on the card has a hardware address of its
//! own, and the other machine sends to that: a card drops such frames unless
//! somebody asks it for them.

use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, SocketAddrV6};
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::os::fd::AsRawFd;
use std::thread;
use std::time::Duration;

use cases::fail;
use cases::identity::{expect, must};
use cases::net::AF_INET;
use cases::netlink::{IFLA_ADDRESS, NLM_F_CREATE, RTM_NEWNEIGH};
use cases::networks::{Machine, IFLA_LINK};
use cases::raw::{call, Sys};
use cases::sys;
use cases::turns::Turns;
use disk::ends;
use disk::next::{self, say, with_proc, Next, INIT};
use disk::paths::settle;
use disk::together::{around, at, comes_back, Words, Worker};
use disk::written::Rng;
use epitaph::{BEHIND, DATA, ROOM};

epitaph::native!();

/// How many kernels they go on under.
const KERNELS: u32 = 6;
const CARD: &str = "eth0";

/// Where the other machine is, and what its ports do, as
/// `crates/xtask/src/test/far_end.rs` has it: one sends back what comes, one
/// hears nothing for some time after a connection is closed, and one has the
/// machine connect to [`CALLED`].
const FAR: Ipv4Addr = Ipv4Addr::new(10, 7, 0, 2);
const FAR6: Ipv6Addr = Ipv6Addr::new(0xfd07, 0, 0, 0, 0, 0, 0, 2);
const NEAR_BY: Ipv6Addr = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 2);
const ECHO: u16 = 7;
const DEAF: u16 = 9;
const CALLS: u16 = 10;
const CALLED: u16 = 8000;
/// The port of UDP at which it hears that a kernel runs.
const SPOKEN_TO: u16 = 11;
/// How often it hears that, which it waits for three times as long.
const OFTEN: Duration = Duration::from_millis(50);

/// A station beside the card, with an address that it chose.
struct Station {
    kind: &'static str,
    name: &'static str,
    mac: [u8; 6],
    /// The network that it is in.
    net: u8,
    /// `IFLA_MACVLAN_MODE` or `IFLA_VLAN_ID`, which have the same number.
    data: &'static [u8],
}

const STATIONS: [Station; 2] = [
    Station {
        kind: "macvlan",
        name: "macvlan0",
        mac: [2, 0, 0, 0, 0x30, 1],
        net: 1,
        // `MACVLAN_MODE_BRIDGE`
        data: &[4, 0, 0, 0],
    },
    Station {
        kind: "vlan",
        name: "vlan0",
        mac: [2, 0, 0, 0, 0x30, 2],
        net: 2,
        data: &[20, 0],
    },
];
/// The hardware address of the other machine.
const FAR_MAC: [u8; 6] = [0x52, 0x55, 0, 0, 0, 2];

fn main() {
    match std::env::args().next().as_deref() {
        Some(INIT) => go_on(),
        _ => next::start_again(),
    }
}

/// The addresses of the other machine, of which one is of the link alone.
struct Far {
    all: [IpAddr; 3],
    card: u32,
}

impl Far {
    /// Gives the card its addresses.
    fn reached() -> Self {
        let card = with_proc(|| {
            let machine = Machine::of(1);
            machine.set(&format!("ipv6/conf/{CARD}/accept_ra"), 0);
            machine.address(CARD, "10.7.0.1/24");
            machine.address(CARD, "fd07::1/64");
            machine.raise(CARD);
            settle(&machine, CARD);
            machine.index(CARD) as u32
        });
        Self {
            all: [FAR.into(), FAR6.into(), NEAR_BY.into()],
            card,
        }
    }

    fn at(&self, which: usize, port: u16) -> SocketAddr {
        match self.all[which] {
            IpAddr::V6(host) if host == NEAR_BY => {
                SocketAddrV6::new(host, port, 0, self.card).into()
            }
            host => (host, port).into(),
        }
    }

    fn connect(&self, which: usize, port: u16) -> TcpStream {
        must(TcpStream::connect(self.at(which, port)), "connect")
    }

    /// A connection that the other machine opens to `listener`.
    fn called(&self, which: usize, listener: &TcpListener) -> TcpStream {
        let _asks = self.connect(which, CALLS);
        let (stream, peer) = must(listener.accept(), "accept");
        let host = self.at(which, 0).ip();
        let is_it = match peer.ip() {
            IpAddr::V6(peer) => peer.to_ipv4_mapped().map_or(peer.into(), IpAddr::V4) == host,
            peer => peer == host,
        };
        expect(is_it, true, "whether the other machine connects");
        stream
    }
}

/// The addresses of a station and of the other machine in the network `net`.
fn ends(net: u8) -> [Ipv4Addr; 2] {
    [1, 2].map(|end| Ipv4Addr::new(10, 9, net, end))
}

/// Makes a station that knows the other machine already, and a socket of it
/// that speaks to that one. While `/proc` is mounted.
fn made(station: &Station) -> UdpSocket {
    const NDA_DST: u16 = 1;
    const NDA_LLADDR: u16 = 2;
    const NUD_PERMANENT: u16 = 0x80;
    let machine = Machine::of(1);
    let Station {
        kind,
        name,
        mac,
        net,
        data,
    } = station;
    let card = machine.index(CARD).to_ne_bytes();
    let more = [(IFLA_LINK, &card[..]), (IFLA_ADDRESS, mac)];
    let made = machine.add(kind, name, &[(1, data)], &more);
    expect(made, 0, name);
    machine.set(&format!("ipv6/conf/{name}/disable_ipv6"), 1);
    let [near, far] = ends(*net);
    machine.address(name, &format!("{near}/24"));
    machine.raise(name);
    let mut body = [0; 12];
    body[0] = AF_INET as u8;
    body[4..8].copy_from_slice(&machine.index(name).to_ne_bytes());
    body[8..10].copy_from_slice(&NUD_PERMANENT.to_ne_bytes());
    let who = [(NDA_DST, &far.octets()[..]), (NDA_LLADDR, &FAR_MAC)];
    let known = machine.ask(RTM_NEWNEIGH, NLM_F_CREATE, &body, &who);
    expect(known, 0, "a neighbor");
    let socket = must(UdpSocket::bind((near, 0)), "bind of a station");
    must(socket.connect((far, ECHO)), "connect of a station");
    let patience = Some(Duration::from_millis(200));
    must(socket.set_read_timeout(patience), "SO_RCVTIMEO");
    socket
}

/// The number that a station sends comes back to its own hardware address. A
/// card may lose a datagram beside all the connections, so it says it a few
/// times.
fn is_reached(station: &UdpSocket, name: &str, number: u32) {
    let sent = number.to_ne_bytes();
    for _ in 0..20 {
        must(station.send(&sent), name);
        let mut came = [0; 8];
        match station.recv(&mut came) {
            Ok(count) if came[..count] == sent => return,
            // One that was said again under the last kernel.
            Ok(_) => {}
            Err(err) if err.kind() == ErrorKind::WouldBlock => {}
            Err(err) => fail(format!("{name}: {err}")),
        }
    }
    fail(format!("{name}: {number} does not come back"));
}

/// What is known of `streams`.
fn state(streams: &[(&str, TcpStream)]) -> String {
    let rows = with_proc(|| ends::FILES.map(|file| must(std::fs::read_to_string(file), file)));
    ends::state(streams, &rows)
}

/// Has the other machine hear all the while that a kernel runs.
fn speak() {
    let socket = must(UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)), "bind for UDP");
    sys::spawn(|| loop {
        must(socket.send_to(b"here", (FAR, SPOKEN_TO)), "speaking");
        thread::sleep(OFTEN);
    });
}

/// Listens at all addresses, for what comes by the card alone.
fn listen() -> TcpListener {
    const SOL_SOCKET: u64 = 1;
    const SO_BINDTODEVICE: u64 = 25;
    let everywhere = (Ipv6Addr::UNSPECIFIED, CALLED);
    let listener = must(TcpListener::bind(everywhere), "bind");
    let args = [
        listener.as_raw_fd() as u64,
        SOL_SOCKET,
        SO_BINDTODEVICE,
        at(CARD),
        CARD.len() as u64,
    ];
    must(call(Sys::setsockopt, args), "SO_BINDTODEVICE");
    listener
}

/// Closes this end, and has the end of the other.
fn over(mut stream: &TcpStream, what: &str) {
    must(stream.shutdown(Shutdown::Write), what);
    expect(must(stream.read(&mut [0; 9]), what), 0, what);
}

/// Writes until there is no room, and returns what it wrote.
fn fill(mut stream: &TcpStream, rng: &mut Rng) -> Vec<u8> {
    must(stream.set_nonblocking(true), "O_NONBLOCK");
    let mut sent = Vec::new();
    loop {
        let piece = rng.bytes(60_000);
        match stream.write(&piece) {
            Ok(count) => sent.extend_from_slice(&piece[..count]),
            Err(err) if err.kind() == ErrorKind::WouldBlock => break,
            Err(err) => fail(format!("writing until there is no room: {err}")),
        }
    }
    must(stream.set_nonblocking(false), "O_NONBLOCK");
    sent
}

/// Connections in one state each, for one start.
struct Moment {
    /// What each had written.
    full: Vec<(TcpStream, Vec<u8>)>,
}

impl Moment {
    fn new(far: &Far, rng: &mut Rng) -> Self {
        let full = (0..far.all.len()).map(|which| {
            let stream = far.connect(which, ECHO);
            let sent = fill(&stream, rng);
            (stream, sent)
        });
        let full = full.collect();
        for which in 0..far.all.len() {
            // Its last answer is lost, so the other machine asks again for
            // some seconds, and nobody but the kernel has the connection.
            let mut stream = far.connect(which, DEAF);
            must(stream.write_all(b"the last"), "write before the end");
            over(&stream, "the end of a connection");
        }
        Self { full }
    }

    fn look(self) {
        for (stream, sent) in self.full {
            comes_back(&stream, &sent, "what a full connection had sent");
            over(&stream, "the end of a full connection");
        }
    }
}

/// Sends over `streams` with a queue, over all at once, and gets it all back.
fn by_queue(streams: [TcpStream; 2], name: &'static str, words: &mut Words) -> Worker {
    const MOST: usize = 100_000;
    let mut rng = Rng(name.len() as u64);
    let bytes: &'static [u8] = rng.bytes(2 * MOST).leak();
    let mut made = None;
    Worker::new(name, words, move || {
        let (turns, handles) = made.get_or_insert_with(|| {
            let turns = Turns::new(4 << 20);
            let handles = streams.each_ref().map(|stream| turns.attach(stream));
            (turns, handles)
        });
        let mut left = handles.map(|handle| {
            let from = rng.below(MOST);
            let some = &bytes[from..][..=rng.below(MOST - 1)];
            turns.send(handle, some);
            (handle, some)
        });
        while left.iter().any(|(_, some)| !some.is_empty()) {
            let event = turns.event();
            if matches!(event.kind, BEHIND | ROOM) {
                continue;
            }
            expect(event.kind, DATA, name);
            let came = turns.lent(&event);
            for (_, some) in left.iter_mut().filter(|(of, _)| *of == event.handle) {
                let rest = some.strip_prefix(came);
                *some = rest.unwrap_or_else(|| fail(format!("{name}: other bytes")));
            }
            turns.release(&event);
        }
    })
}

fn go_on() -> ! {
    let next = Next::found();
    let far = Far::reached();
    speak();
    let listener = listen();
    let (mut words, mut rng) = (Words::shared(), Rng(7));
    let streams = [
        ("sends by IPv4", far.connect(0, ECHO)),
        ("sends by IPv6", far.connect(1, ECHO)),
        ("sends on the link", far.connect(2, ECHO)),
        ("was called by IPv4", far.called(0, &listener)),
        ("was called on the link", far.called(2, &listener)),
    ];
    let of_queue = [0, 1].map(|which| far.connect(which, ECHO));
    let of_all = streams.iter().map(|(name, stream)| (*name, stream));
    let of_all = of_all.chain(["one of a queue"; 2].into_iter().zip(&of_queue));
    let kept: Vec<_> = of_all
        .map(|(name, stream)| (name, must(stream.try_clone(), "dup")))
        .collect();
    let workers = streams.map(|(name, stream)| {
        let mut rng = Rng(name.len() as u64);
        Worker::new(name, &mut words, move || {
            let count = 1 + rng.below(100_000);
            around(&stream, &rng.bytes(count), name);
        })
    });
    let mut workers = Vec::from(workers);
    workers.push(by_queue(of_queue, "sends by a queue", &mut words));
    let quiet = [0, 1, 2].map(|which| far.connect(which, ECHO));
    for number in 1..=KERNELS {
        next.load(number);
        // One at a time, as a card that is asked for one address may take all.
        let station = &STATIONS[number as usize % STATIONS.len()];
        let socket = with_proc(|| made(station));
        is_reached(&socket, station.name, 0);
        let moment = Moment::new(&far, &mut rng);
        expect(next::reboot(), Ok(0), "starting the next kernel");
        is_reached(&socket, station.name, number);
        let gone = with_proc(|| Machine::of(1).remove(station.name));
        expect(gone, 0, station.name);
        for worker in &mut workers {
            worker.look_or(|| state(&kept));
        }
        moment.look();
        for which in 0..far.all.len() {
            let stream = far.called(which, &listener);
            around(&stream, b"called again", "a new connection");
            over(&stream, "the end of a new connection");
        }
        next::look_at_count(number);
        say(&format!(
            "connections by a card go on under kernel {number}"
        ));
    }
    workers.into_iter().for_each(Worker::end);
    for stream in &quiet {
        around(stream, b"still there", "a quiet connection");
        over(stream, "the end of a quiet connection");
    }
    say(&format!(
        "connections by a card went on under {KERNELS} kernels"
    ));
    loop {
        thread::park();
    }
}
