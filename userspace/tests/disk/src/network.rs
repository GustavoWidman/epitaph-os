//! Programs with sockets of TCP and UDP go on together under one kernel after
//! another. Some wait at a listener for as long as the test runs, and who
//! connects comes only under the last kernel. Two never stop: one takes
//! connections, and the other makes them and sends bytes around. Two more close
//! something over and over, which has to be closed at once. The first
//! process has more sockets, connections and tunnels, each in another state,
//! and looks under each kernel whether they are as it left them. One of the
//! kernels gives up its first starts, once it has written down all, and nobody
//! may see anything of that.

mod closes;
mod datagrams;
mod labels;
mod netlink_sockets;
mod packet_rings;
mod packet_sockets;
mod raw_sockets;
mod streams;
mod tunnels;

use std::fs::{self, File};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::MetadataExt;
use std::thread;
use std::time::{Duration, Instant};

use cases::fail;
use cases::identity::{expect, must};
use cases::raw::{call, Sys, EADDRINUSE, EAGAIN, EBUSY, ECANCELED};
use cases::sys::{self, Pid};
use disk::next::{self, say, with_proc, Next, INIT};
use disk::together::{at, now, out, timeout, timeval, Answer, Timed, Waiter, Words, Worker};
use disk::written::Rng;
use streams::{Endless, Moments};

/// How many kernels they go on under.
const KERNELS: u32 = 6;
/// The one that gives up its first starts. Only the builds of the odd numbers
/// do that.
const REFUSING: u32 = 3;
/// How many of these come with connections in all states.
const REFUSED_WITH_ALL: u32 = 20;

const F_GETFL: u64 = 3;
const NONBLOCK: u64 = 0o4000;
const CLOEXEC: u64 = 0o2_000_000;
const POLLIN: u64 = 1;
const SIGKILL: u64 = 9;

const IP: u64 = 0;
const SOL_SOCKET: u64 = 1;
const TCP: u64 = 6;
const UDP: u64 = 17;
const IPV6: u64 = 41;
const ICMP: u64 = 1;
const ICMP6: u64 = 58;
const OSPF: u64 = 89;
/// `SOL_RAW`
const RAW: u64 = 255;
const DATAGRAMS: u64 = 2;
const SO_REUSEADDR: Name = (SOL_SOCKET, 2);
const SO_REUSEPORT: Name = (SOL_SOCKET, 15);
const SO_RCVTIMEO: Name = (SOL_SOCKET, 20);
const IP_BIND_ADDRESS_NO_PORT: Name = (IP, 24);
const IPV6_V6ONLY: Name = (IPV6, 26);
const IP_HDRINCL: Name = (IP, 3);
const ICMP6_FILTER: Name = (ICMP6, 1);
const TCP_MAXSEG: Name = (TCP, 2);

/// An option by its level and its number.
type Name = (u64, u64);

const LOCALHOST: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
const LOCALHOST6: IpAddr = IpAddr::V6(Ipv6Addr::LOCALHOST);
const EVERYWHERE: IpAddr = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
const EVERYWHERE6: IpAddr = IpAddr::V6(Ipv6Addr::UNSPECIFIED);

/// How many starts that one gives up: each comes at another moment of what
/// everybody does.
fn refused() -> u32 {
    if next::is_emulated() {
        40
    } else {
        300
    }
}

fn main() {
    match std::env::args().next().as_deref() {
        Some(INIT) => go_on(),
        _ => next::start_again(),
    }
}

/// A socket of TCP or UDP, by its descriptor.
struct Socket(OwnedFd);

/// An address as the kernel has it, and its length.
fn raw(address: SocketAddr) -> ([u8; 28], u64) {
    let mut raw = [0; 28];
    raw[2..4].copy_from_slice(&address.port().to_be_bytes());
    let family = match address.ip() {
        IpAddr::V4(host) => {
            raw[4..8].copy_from_slice(&host.octets());
            2u16
        }
        IpAddr::V6(host) => {
            raw[8..24].copy_from_slice(&host.octets());
            10
        }
    };
    raw[..2].copy_from_slice(&family.to_ne_bytes());
    let length = if family == 2 { 16 } else { 28 };
    (raw, length)
}

impl Socket {
    /// One of TCP.
    fn new(host: IpAddr) -> Self {
        const STREAM: u64 = 1;
        Self::of(STREAM, host, 0)
    }

    /// One of UDP.
    fn datagrams(host: IpAddr) -> Self {
        Self::of(DATAGRAMS, host, 0)
    }

    /// One of `protocol` alone.
    fn raw(host: IpAddr, protocol: u64) -> Self {
        const RAW: u64 = 3;
        Self::of(RAW, host, protocol)
    }

    /// One for echo requests of ICMP, if the settings let root have one.
    fn pings(host: IpAddr) -> Self {
        let protocol = if host.is_ipv4() { ICMP } else { ICMP6 };
        Self::of(DATAGRAMS, host, protocol)
    }

    fn of(kind: u64, host: IpAddr, protocol: u64) -> Self {
        let family = if host.is_ipv4() { 2 } else { 10 };
        let made = call(Sys::socket, [family, kind | CLOEXEC, protocol]);
        // SAFETY: the call made it for the caller alone.
        Self(unsafe { OwnedFd::from_raw_fd(must(made, "socket") as i32) })
    }

    /// Another descriptor for it.
    fn again(&self) -> OwnedFd {
        must(self.0.try_clone(), "dup")
    }

    fn number(&self) -> u64 {
        self.0.as_raw_fd() as u64
    }

    fn set<T: ?Sized>(&self, (level, name): Name, value: &T) {
        let length = size_of_val(value) as u64;
        let args = [self.number(), level, name, at(value), length];
        must(call(Sys::setsockopt, args), &format!("{level}:{name}"));
    }

    fn get(&self, (level, name): Name) -> Result<Vec<u8>, i32> {
        let mut value = vec![0; 256];
        let mut length = value.len() as u32;
        let place = out(&mut value[..]);
        let args = [self.number(), level, name, place, out(&mut length)];
        call(Sys::getsockopt, args)?;
        value.truncate(length as usize);
        Ok(value)
    }

    fn bind(&self, address: SocketAddr) -> Answer {
        let (raw, length) = raw(address);
        call(Sys::bind, [self.number(), at(&raw), length])
    }

    fn bound(self, host: IpAddr, port: u16) -> Self {
        must(self.bind((host, port).into()), "bind");
        self
    }

    fn listen(&self, backlog: u64) {
        must(call(Sys::listen, [self.number(), backlog]), "listen");
    }

    fn listening(self, backlog: u64) -> Self {
        self.listen(backlog);
        self
    }

    fn address(&self) -> SocketAddr {
        // It has the same call for all sockets.
        let same = TcpListener::from(self.again());
        must(same.local_addr(), "getsockname")
    }

    fn port(&self) -> u16 {
        self.address().port()
    }

    fn connect(&self, to: SocketAddr) {
        let (raw, length) = raw(to);
        let args = [self.number(), at(&raw), length];
        must(call(Sys::connect, args), "connect");
    }

    fn connected(self, to: SocketAddr) -> TcpStream {
        self.connect(to);
        self.0.into()
    }

    fn accept(&self, flags: u64) -> Result<TcpStream, i32> {
        let made = call(Sys::accept4, [self.number(), 0, 0, flags])?;
        // SAFETY: the call made it for the caller alone.
        Ok(unsafe { OwnedFd::from_raw_fd(made as i32) }.into())
    }

    /// Who connects to `host` at its port gets through to it.
    fn serve(&self, host: IpAddr) {
        let client = connect((host, self.port()).into());
        let server = must(self.accept(0), "accept");
        exchange(client, server);
    }
}

fn connect(to: SocketAddr) -> TcpStream {
    must(TcpStream::connect(to), "connect")
}

/// Sends some bytes both ways and closes both.
fn exchange(mut client: TcpStream, mut server: TcpStream) {
    for (from, to) in [(0, 1), (1, 0)] {
        let ends = [&mut client, &mut server];
        let text = [b"there".as_slice(), b"back"][from];
        must((&*ends[from]).write_all(text), "write");
        must(ends[from].shutdown(Shutdown::Write), "shutdown");
        let mut came = Vec::new();
        must((&*ends[to]).read_to_end(&mut came), "read");
        expect(came, text.to_vec(), "what came through a connection");
    }
}

/// All that a program sees of a socket.
#[derive(Debug, PartialEq)]
struct Shown {
    address: SocketAddr,
    flags: Answer,
    /// Inode number, mode, user, group.
    inode: [u64; 4],
    options: Vec<(Name, Result<Vec<u8>, i32>)>,
    /// Its line in `/proc/net/tcp`, or in one of those for the other sockets.
    line: Option<Vec<String>>,
}

impl Shown {
    /// While `/proc` is mounted.
    fn of(socket: &Socket) -> Self {
        /// The highest number that an option of each level has.
        const LEVELS: [(u64, u64); 7] = [
            (SOL_SOCKET, 90),
            (IP, 60),
            (IPV6, 90),
            (TCP, 45),
            (UDP, 110),
            (RAW, 7),
            (ICMP6, 1),
        ];
        let names = LEVELS
            .into_iter()
            .flat_map(|(level, last)| (1..=last).map(move |name| (level, name)));
        let stat = must(File::from(socket.again()).metadata(), "fstat");
        let owner = [stat.mode(), stat.uid(), stat.gid()].map(u64::from);
        Self {
            address: socket.address(),
            flags: call(Sys::fcntl, [socket.number(), F_GETFL]),
            inode: [stat.ino(), owner[0], owner[1], owner[2]],
            options: names.map(|name| (name, socket.get(name))).collect(),
            line: line_of(stat.ino()),
        }
    }

    fn compare(&self, after: &Self, name: &str) {
        for ((option, before), (_, after)) in self.options.iter().zip(&after.options) {
            if before != after {
                let (level, number) = option;
                say(&format!(
                    "{level}:{number} of {name} is {after:?} and not {before:?}"
                ));
            }
        }
        expect(after, self, name);
    }
}

/// The line of the socket with this inode: its addresses, its state, its user
/// and the inode. The others are times and places.
fn line_of(inode: u64) -> Option<Vec<String>> {
    let files = ["tcp", "tcp6", "udp", "udp6", "raw", "raw6", "icmp", "icmp6"];
    let files = files.map(|name| format!("/proc/net/{name}"));
    let text = files.map(|path| must(fs::read_to_string(&path), &path));
    let lines = text.iter().flat_map(|text| text.lines().skip(1));
    let mut lines = lines.map(|line| line.split_whitespace().collect::<Vec<_>>());
    let own = lines.find(|fields| fields[9] == inode.to_string())?;
    let shown = [1, 2, 3, 7, 9].map(|field| own[field].to_string());
    Some(shown.to_vec())
}

/// The sockets of the first process.
struct Kept {
    all: Vec<(&'static str, Socket, Option<Shown>)>,
    /// Several at one port.
    group: Vec<Socket>,
}

const NEW: &str = "a new socket";
const NEW6: &str = "a new socket of IPv6";
const BOUND: &str = "a socket with a port";
const NO_PORT: &str = "a socket with an address and no port";
const SHUT: &str = "a listener that was shut down";
const LISTENS: &str = "a listener";
const BOTH: &str = "a listener of IPv6 and IPv4";
const ONLY6: &str = "a listener of IPv6 alone";
const ONLY4: &str = "one of IPv4 at the same port";
const UDP_NEW: &str = "a new socket of UDP";
const UDP_BOUND: &str = "a socket of UDP with a port";
const UDP_BOTH: &str = "a socket of UDP for IPv6 and IPv4";
const UDP_PEER: &str = "a socket of UDP with a peer";
const RAW_WHOLE: &str = "a raw socket";
const RAW_ICMP: &str = "a raw socket of ICMPv6";
const PINGS: &str = "a socket for echo requests";

/// Which address a socket without a port of its own has.
const OTHER_HOST: IpAddr = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2));

impl Kept {
    const MEMBERS: usize = 5;

    fn new() -> Self {
        let no_port = Socket::new(OTHER_HOST);
        no_port.set(IP_BIND_ADDRESS_NO_PORT, &1);
        let shut = Socket::new(LOCALHOST).bound(LOCALHOST, 4001).listening(3);
        must(
            TcpStream::from(shut.again()).shutdown(Shutdown::Both),
            "shutdown",
        );
        let only6 = Socket::new(EVERYWHERE6);
        only6.set(IPV6_V6ONLY, &1);
        let only4 = Socket::new(EVERYWHERE);
        let udp = Socket::datagrams(LOCALHOST);
        set_options(&udp, &[SOL_SOCKET, IP, UDP]);
        let udp_both = Socket::datagrams(LOCALHOST6).bound(EVERYWHERE6, 0);
        let udp_peer = Socket::datagrams(LOCALHOST6);
        udp_peer.connect((LOCALHOST6, udp_both.port()).into());
        let whole = Socket::raw(LOCALHOST, OSPF).bound(LOCALHOST, 0);
        whole.set(IP_HDRINCL, &1);
        let of_icmp = Socket::raw(LOCALHOST6, ICMP6);
        of_icmp.set(ICMP6_FILTER, &[!0u32, 0, 1, 2, !2, 4, 5, 6]);
        let pings = Socket::pings(LOCALHOST);
        pings.connect((LOCALHOST, 0).into());
        let all = [
            (NEW, Socket::new(LOCALHOST)),
            (NEW6, Socket::new(LOCALHOST6)),
            (BOUND, Socket::new(LOCALHOST).bound(LOCALHOST, 0)),
            (NO_PORT, no_port.bound(OTHER_HOST, 0)),
            (SHUT, shut),
            (LISTENS, listener()),
            (
                BOTH,
                Socket::new(LOCALHOST6).bound(EVERYWHERE6, 0).listening(5),
            ),
            (ONLY6, only6.bound(EVERYWHERE6, 4002).listening(5)),
            (ONLY4, only4.bound(EVERYWHERE, 4002).listening(5)),
            (UDP_NEW, Socket::datagrams(LOCALHOST6)),
            (UDP_BOUND, udp.bound(LOCALHOST, 0)),
            (UDP_BOTH, udp_both),
            (UDP_PEER, udp_peer),
            (RAW_WHOLE, whole),
            (RAW_ICMP, of_icmp),
            (PINGS, pings),
        ];
        let all: Vec<_> = all
            .into_iter()
            .map(|(name, socket)| (name, socket, None))
            .collect();
        for (at, name) in [(0, NEW), (1, NEW6), (3, NO_PORT)] {
            let own = if name == NEW6 { IPV6 } else { IP };
            set_options(&all[at].1, &[SOL_SOCKET, own, TCP]);
        }
        let member = || {
            let socket = Socket::new(LOCALHOST);
            socket.set(SO_REUSEPORT, &1);
            let socket = socket.bound(LOCALHOST, 4003).listening(200);
            let args = [socket.number(), 4, NONBLOCK];
            must(call(Sys::fcntl, args), "F_SETFL");
            socket
        };
        Self {
            all,
            group: (0..Self::MEMBERS).map(|_| member()).collect(),
        }
    }

    fn get(&self, name: &str) -> &Socket {
        let of_name = |it: &&(&str, Socket, _)| it.0 == name;
        &self.all.iter().find(of_name).expect("it is there").1
    }

    /// Notes what the program sees of each.
    fn note(&mut self) {
        let all = self.all.iter_mut();
        with_proc(|| all.for_each(|(_, socket, shown)| *shown = Some(Shown::of(socket))));
    }

    /// They are as they were noted, and do their work.
    fn look(&self) {
        let fresh = Socket::new(LOCALHOST);
        with_proc(|| {
            let fresh = Shown::of(&fresh).inode[0];
            for (name, socket, before) in &self.all {
                let (before, after) = (before.as_ref().expect("noted"), Shown::of(socket));
                before.compare(&after, name);
                expect(after.inode[0] < fresh, true, "a new inode number");
            }
        });
        for name in [BOUND, SHUT, LISTENS, ONLY6, ONLY4] {
            let address = self.get(name).address();
            let another = Socket::new(address.ip());
            expect(another.bind(address), Err(EADDRINUSE), name);
        }
        for name in [UDP_BOUND, UDP_BOTH, UDP_PEER] {
            let address = self.get(name).address();
            let another = Socket::datagrams(address.ip());
            expect(another.bind(address), Err(EADDRINUSE), name);
        }
        let own = self.get(LISTENS);
        own.serve(LOCALHOST);
        // Those that it accepts have its options, and tell of the largest
        // segment that they send instead of the one that was set.
        let _client = connect(own.address());
        let server = Socket(must(own.accept(0), "accept").into());
        let is_as = |name| expect(server.get(name), own.get(name), "an option of both");
        let names = OPTIONS.iter().map(|(name, _)| *name);
        let names = names.filter(|&name| name != TCP_MAXSEG && name.0 != UDP);
        names.for_each(is_as);

        for host in [LOCALHOST, LOCALHOST6] {
            self.get(BOTH).serve(host);
        }
        self.get(ONLY6).serve(LOCALHOST6);
        self.get(ONLY4).serve(LOCALHOST);
        self.look_at_group();
    }

    /// Each member gets some of the connections, and together they get all.
    fn look_at_group(&self) {
        const CLIENTS: usize = 150;
        let to = self.group[0].address();
        let clients: Vec<_> = (0..CLIENTS).map(|_| connect(to)).collect();
        let count = |member: &Socket| {
            let accepted = std::iter::from_fn(|| match member.accept(0) {
                Err(EAGAIN) => None,
                accepted => Some(must(accepted, "accept")),
            });
            accepted.count()
        };
        // It has all once the last `connect` returns.
        let counts: Vec<usize> = self.group.iter().map(count).collect();
        let is_shared = counts.iter().sum::<usize>() == CLIENTS && !counts.contains(&0);
        if !is_shared {
            fail(format!("the members of a group got {counts:?}"));
        }
        drop(clients);
    }

    /// Those that did nothing yet do so.
    fn end(self) {
        let of_name = |name| Socket(self.get(name).again());
        for name in [BOUND, SHUT] {
            of_name(name).listening(5).serve(LOCALHOST);
        }
        let own = self.get(BOTH);
        for (name, host) in [(NEW, LOCALHOST), (NEW6, LOCALHOST6), (NO_PORT, LOCALHOST)] {
            let client = of_name(name).connected((host, own.port()).into());
            if name == NO_PORT {
                let address = must(client.local_addr(), "getsockname");
                expect(address.ip(), OTHER_HOST, "the address of a client");
                expect(address.port() != 0, true, "it has a port");
            }
            exchange(client, must(own.accept(0), "accept"));
        }
    }
}

/// Options with a value that none of them has at first.
const OPTIONS: [(Name, u32); 31] = [
    (SO_REUSEADDR, 1),
    // `SO_DONTROUTE`, `SO_SNDBUF`, `SO_RCVBUF`, `SO_KEEPALIVE`
    ((SOL_SOCKET, 5), 1),
    ((SOL_SOCKET, 7), 70_000),
    ((SOL_SOCKET, 8), 90_000),
    ((SOL_SOCKET, 9), 1),
    // `SO_OOBINLINE`, `SO_PRIORITY`, `SO_RCVLOWAT`, `SO_MARK`
    ((SOL_SOCKET, 10), 1),
    ((SOL_SOCKET, 12), 5),
    ((SOL_SOCKET, 18), 1),
    ((SOL_SOCKET, 36), 77),
    // `IP_TOS`, `IP_TTL`, `IP_MTU_DISCOVER`, `IP_FREEBIND`
    ((IP, 1), 0x20),
    ((IP, 2), 33),
    ((IP, 10), 0),
    ((IP, 15), 1),
    // `IPV6_UNICAST_HOPS`, `IPV6_TCLASS`, `IPV6_MTU_DISCOVER`
    ((IPV6, 16), 44),
    ((IPV6, 67), 0x40),
    ((IPV6, 23), 0),
    // `TCP_NODELAY`, `TCP_MAXSEG`, `TCP_KEEPIDLE`, `TCP_KEEPINTVL`,
    // `TCP_KEEPCNT`, `TCP_SYNCNT`, `TCP_LINGER2`, `TCP_DEFER_ACCEPT`
    ((TCP, 1), 1),
    (TCP_MAXSEG, 1000),
    ((TCP, 4), 100),
    ((TCP, 5), 11),
    ((TCP, 6), 4),
    ((TCP, 7), 3),
    ((TCP, 8), 21),
    ((TCP, 9), 0),
    // `TCP_WINDOW_CLAMP`, `TCP_USER_TIMEOUT`, `TCP_NOTSENT_LOWAT`
    ((TCP, 10), 40_000),
    ((TCP, 18), 60_000),
    ((TCP, 25), 9000),
    // `SO_TIMESTAMPING`: software times of what comes in
    ((SOL_SOCKET, 37), 0x18),
    // `UDP_CORK`, `UDP_SEGMENT`, `UDP_GRO`
    ((UDP, 1), 1),
    ((UDP, 103), 1000),
    ((UDP, 104), 1),
];

/// Sets those of `levels`, which `socket` has.
fn set_options(socket: &Socket, levels: &[u64]) {
    let own = OPTIONS.iter().filter(|(name, _)| levels.contains(&name.0));
    own.for_each(|(name, value)| socket.set(*name, value));
    // `SO_BINDTODEVICE`, `SO_SNDTIMEO`, `SO_LINGER`
    socket.set((SOL_SOCKET, 25), b"lo\0");
    socket.set((SOL_SOCKET, 21), &[7u64, 500_000]);
    socket.set((SOL_SOCKET, 13), &[1u32, 9]);
}

/// One with many options and an owner.
fn listener() -> Socket {
    let socket = Socket::new(LOCALHOST);
    set_options(&socket, &[SOL_SOCKET, IP, TCP]);
    let socket = socket.bound(LOCALHOST, 0).listening(7);
    must(call(Sys::fchown, [socket.number(), 12, 34]), "fchown");
    must(call(Sys::fchmod, [socket.number(), 0o640]), "fchmod");
    socket
}

/// Those that wait until somebody connects, at a listener of their own.
fn waiters() -> Vec<Waiter> {
    fn accept(socket: &Socket) -> Answer {
        socket.accept(0).map(|_| 0)
    }
    fn poll(socket: &Socket) -> Answer {
        let mut polled = [socket.number() as u32, POLLIN as u32];
        let count = call(Sys::ppoll, [out(&mut polled), 1, 0, 0, 0])?;
        expect(count, 1, "how many files are ready");
        // Nobody may close the listener with the connection in it, which resets
        // that before the client's `connect` returns.
        socket.accept(0)?;
        Ok(u64::from(polled[1]) >> 16)
    }
    fn accept_beside_another(socket: &Socket) -> Answer {
        let both = [socket, socket].map(|one| Socket(one.again()));
        let threads = both.map(|one| thread::spawn(move || accept(&one)));
        let answers = threads.map(|one| one.join().expect("it does not panic"));
        answers.into_iter().try_fold(0, |all, one| Ok(all + one?))
    }
    type Wait = fn(&Socket) -> Answer;
    let cases: [(&str, IpAddr, usize, u64, Wait); 4] = [
        ("accept", LOCALHOST, 1, 0, accept),
        ("accept of IPv6", LOCALHOST6, 1, 0, accept),
        ("poll of a listener", LOCALHOST, 1, POLLIN, poll),
        (
            "accept in two threads",
            LOCALHOST,
            2,
            0,
            accept_beside_another,
        ),
    ];
    let waiter = |(name, host, clients, wanted, wait): (_, _, _, _, Wait)| {
        let socket = Socket::new(host).bound(host, 0).listening(5);
        let to = socket.address();
        let connect_all = move |_| (0..clients).map(|_| connect(to)).collect::<Vec<_>>();
        Waiter::new(name, Ok(wanted), || wait(&socket), connect_all)
    };
    cases.into_iter().map(waiter).collect()
}

/// `accept` with a timeout, which runs out under the next kernel.
fn timed(words: &mut Words) -> Timed {
    let socket = Socket::new(LOCALHOST).bound(LOCALHOST, 0).listening(5);
    socket.set(SO_RCVTIMEO, &timeval(timeout()));
    let wait = || socket.accept(0).map(|_| 0);
    Timed::new("accept with a timeout", Err(EAGAIN), words, wait)
}

/// Sends back what comes until the end of a connection.
fn serve(listener: &Socket) -> ! {
    loop {
        let mut stream = must(listener.accept(CLOEXEC), "accept of the server");
        let mut bytes = Vec::new();
        must(stream.read_to_end(&mut bytes), "read of the server");
        must(stream.write_all(&bytes), "write of the server");
    }
}

/// Has the server send some bytes back, and rests for a moment.
fn send_around(to: SocketAddr, rng: &mut Rng) {
    let word = u32::from_ne_bytes(rng.bytes(4).try_into().unwrap());
    let bytes = rng.bytes(word as usize % 100_000);
    let mut stream = connect(to);
    must(stream.write_all(&bytes), "write of the client");
    must(stream.shutdown(Shutdown::Write), "shutdown of the client");
    let mut back = Vec::new();
    must(stream.read_to_end(&mut back), "read of the client");
    drop(stream);
    expect(back == bytes, true, "the bytes that came back");
    thread::sleep(Duration::from_micros(u64::from(word >> 20)));
}

/// Calls `reboot` until nothing stands in the way just then, such as a
/// connection that begins as its listener ends. Returns how often something
/// did.
fn start_next(wanted: Answer) -> u32 {
    let until = Instant::now() + Duration::from_secs(20);
    let mut busy = 0;
    loop {
        match next::reboot() {
            Err(EBUSY) if Instant::now() < until => busy += 1,
            answer => {
                expect(answer, wanted, "starting the next kernel");
                return busy;
            }
        }
        thread::sleep(Duration::from_micros(u64::from(busy) * 137 % 1000));
    }
}

/// With such sockets open they cannot go on, and all stays as it is.
fn refuse() {
    let listing = netlink_sockets::with_a_part();
    expect(next::reboot(), Err(EBUSY), "a part of a list");
    drop(listing);
    let _begun = datagrams::with_a_part();
    expect(next::reboot(), Err(EBUSY), "a part of a datagram");
}

fn go_on() -> ! {
    let next = Next::found();
    let mut words = Words::shared();
    let mut waiters = waiters();
    let listener = Socket::new(LOCALHOST).bound(LOCALHOST, 0).listening(5);
    let server: Pid = sys::spawn(|| serve(&listener));
    let (to, mut rng) = (listener.address(), Rng(5));
    let mut client = Worker::new("sends bytes around", &mut words, || {
        send_around(to, &mut rng)
    });
    let mut endless = Endless::new(&mut words);
    let mut asking = datagrams::Endless::new(&mut words);
    let mut tunnel = tunnels::Endless::new(&mut words);
    let mut closes = closes::Endless::new(&mut words);
    waiters.extend(streams::waiters());
    waiters.extend(datagrams::waiters());
    waiters.push(packet_sockets::waiter());
    waiters.push(netlink_sockets::waiter());
    waiters.push(with_proc(tunnels::waiter));
    with_proc(raw_sockets::allow_pings);
    let mut kept = Kept::new();
    let used = words.used();
    let mut moments_rng = Rng(6);
    let refused = refused();
    for number in 1..=KERNELS {
        match number {
            REFUSING => next.load_with(number, &format!("epitaph.handover=refuses:{refused}")),
            _ => next.load(number),
        }
        if number == 1 {
            // Alone, as each of the others may stand in the way as well.
            refuse();
        }
        kept.note();
        if number == REFUSING + 1 {
            let busy: u32 = (REFUSED_WITH_ALL..refused)
                .map(|_| start_next(Err(ECANCELED)))
                .sum();
            say(&format!("{refused} starts given up, {busy} more refused"));
            kept.look();
            client.look();
            endless.look();
            asking.look();
            tunnel.look();
            closes.look();
            kept.note();
        }
        // Their processes have none of the connections that come next.
        let mut timed = || [timed(&mut words), datagrams::timed(&mut words)];
        let (going_on, given_up) = (timed(), (number == REFUSING + 1).then(timed));
        let moments = with_proc(|| Moments::new(&mut moments_rng));
        let given_up = given_up.map(|all| {
            Timed::begin(&all);
            for _ in 0..REFUSED_WITH_ALL {
                start_next(Err(ECANCELED));
            }
            (all, now())
        });
        // They wait by the time that this returns.
        let short_address = netlink_sockets::with_a_short_address(number);
        with_proc(|| waiters.iter_mut().for_each(|it| it.looks[0].take_asleep()));
        // Last, as all that comes before takes long on a slow machine.
        Timed::begin(&going_on);
        let busy = start_next(Ok(0));
        let after = now();
        next::look_at_count(number);
        with_proc(|| waiters.iter_mut().for_each(|it| it.looks[1].take_asleep()));
        for waiter in &waiters {
            let [before, after] = &waiter.looks;
            before.compare(after);
        }
        with_proc(|| moments.look());
        short_address();
        kept.look();
        client.look();
        endless.look();
        asking.look();
        tunnel.look();
        closes.look();
        going_on.into_iter().for_each(|one| one.end(after));
        if let Some((all, at)) = given_up {
            for one in all {
                one.end_after(at);
            }
        }
        words.free(used);
        say(&format!(
            "sockets go on under kernel {number}, after {busy} times no"
        ));
    }
    Timed::all_went_on();
    waiters.into_iter().for_each(Waiter::end);
    client.end();
    endless.end();
    asking.end();
    tunnel.end();
    closes.end();
    must(call(Sys::kill, [server as u64, SIGKILL]), "kill");
    expect(sys::wait(server), SIGKILL as i32, "how the server ended");
    kept.end();
    say(&format!("sockets went on under {KERNELS} kernels"));
    loop {
        thread::park();
    }
}
