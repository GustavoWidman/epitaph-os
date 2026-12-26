//! Connections with another machine go on under one kernel after another. It
//! is at the end of the cable of the first card, sends back what it gets, and
//! loses some segments. Five programs send all the while, by IPv4, by IPv6 and
//! between addresses of the link, over connections that they opened or that the
//! other machine did. The first process has others that are full, quiet or
//! closed as a kernel starts the next, and a listener that takes connections
//! by that card alone. The other machine looks whether a kernel resets one. It
//! takes a silence for that between two kernels, so a sixth program never stops
//! speaking.

use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, SocketAddrV6};
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::os::fd::AsRawFd;
use std::thread;
use std::time::Duration;

use cases::fail;
use cases::identity::{expect, must};
use cases::net::{get_opt, TcpInfo, IPPROTO_TCP, TCP_INFO};
use cases::networks::Machine;
use cases::raw::{call, Sys};
use cases::sys;
use disk::next::{self, say, with_proc, Next, INIT};
use disk::paths::settle;
use disk::together::{at, Words, Worker};
use disk::written::Rng;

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
/// Ports of UDP: at one it hears that a kernel runs, and at the other that a
/// connection does not go on, so that it says what it knows of all.
const SPOKEN_TO: u16 = 11;
const TOLD: u16 = 12;
/// How often it hears that, which it waits for three times as long.
const OFTEN: Duration = Duration::from_millis(50);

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

    /// What this end of `streams` is like. The other machine says it of its own
    /// ends as the test fails.
    fn state(&self, streams: &[(&str, TcpStream)]) -> String {
        let told = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0));
        let told = told.and_then(|socket| socket.send_to(b"look", (FAR, TOLD)));
        let files = ["/proc/net/tcp", "/proc/net/tcp6"];
        let rows = with_proc(|| files.map(|file| must(std::fs::read_to_string(file), file)));
        let mut all = format!("\nthe other machine is asked: {told:?}");
        for (name, stream) in streams {
            let port = |end: std::io::Result<SocketAddr>| must(end, "the address of an end").port();
            let ports = [port(stream.local_addr()), port(stream.peer_addr())];
            let ends = ports.map(|port| format!(":{port:04X}"));
            let is_its = |row: &&str| {
                let mut fields = row.split_whitespace().skip(1);
                ends.iter()
                    .all(|end| fields.next().is_some_and(|field| field.ends_with(end)))
            };
            let row = rows.iter().flat_map(|rows| rows.lines()).find(is_its);
            let info: std::io::Result<TcpInfo> = get_opt(stream, IPPROTO_TCP, TCP_INFO);
            all += &format!("\n{name}, {ports:?}: {row:?} {info:?}");
        }
        // The other machine answers nothing, and has to hear it before a reset.
        thread::sleep(Duration::from_millis(200));
        all
    }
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

/// What `stream` has next is `sent`.
fn comes_back(mut stream: &TcpStream, sent: &[u8], what: &str) {
    let mut came = vec![0; sent.len()];
    must(stream.read_exact(&mut came), what);
    if let Some(at) = came.iter().zip(sent).position(|(a, b)| a != b) {
        fail(format!("{what}: byte {at} of {} is another", sent.len()));
    }
}

/// Sends `bytes`, and gets them back.
fn around(mut stream: &TcpStream, bytes: &[u8], what: &str) {
    must(stream.write_all(bytes), what);
    comes_back(stream, bytes, what);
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
    let kept = streams
        .each_ref()
        .map(|(name, stream)| (*name, must(stream.try_clone(), "dup")));
    let mut workers = streams.map(|(name, stream)| {
        let mut rng = Rng(name.len() as u64);
        Worker::new(name, &mut words, move || {
            let count = 1 + rng.below(100_000);
            around(&stream, &rng.bytes(count), name);
        })
    });
    let quiet = [0, 1, 2].map(|which| far.connect(which, ECHO));
    for number in 1..=KERNELS {
        next.load(number);
        let moment = Moment::new(&far, &mut rng);
        expect(next::reboot(), Ok(0), "starting the next kernel");
        for worker in &mut workers {
            worker.look_or(|| far.state(&kept));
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
