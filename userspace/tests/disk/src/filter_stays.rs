//! Has a packet filter go on under one kernel after another. Another machine,
//! at the far end of the cable of the first card, sends all the while what the
//! rules drop, and looks that nothing comes of it. This one looks that its
//! sockets have none of it, and that `nft`, `iptables-save`,
//! `iptables-legacy-save` and `ipset save` say of all rules and sets what they
//! said before. The rules let in what belongs to a connection and little else,
//! and connections with the other machine, which either has opened, go on
//! through all starts, with the numbers that they have. Some of them have an
//! end that a rule translates, or go through this machine from the other one
//! and back to it. The last start is one with many rules, a large set and many
//! connections.

use std::io::{ErrorKind, Write};
use std::net::{IpAddr, Ipv6Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::os::fd::{AsRawFd, OwnedFd};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread::sleep;
use std::time::{Duration, Instant};

use cases::fail;
use cases::identity::{expect, must};
use cases::net::get_opt;
use cases::netlink::{self, dump, Request, NLM_F_CREATE, NLM_F_DUMP};
use cases::networks::{eventually, nest, with, within, Machine};
use cases::nftables::{
    self, generation, packets_in, Batch, ACCEPT, INET, INPUT, NETLINK_NETFILTER, NEW_ELEMENT,
    NEW_RULE, NEW_TABLE, SUBSYSTEM,
};
use cases::sys::Pid;
use disk::ends;
use disk::next::{self, say, Next, INIT};
use disk::paths::settle;
use disk::stay::{make, mount, BIND};
use disk::together::{around, descriptor_of, Words, Worker, GOES_ON};
use disk::tracked::{self, Brief};

/// How many kernels it goes on under before the one with the large rules.
const KERNELS: u32 = 6;
const CARD: &str = "eth0";
/// What the machine was started from, which has the tools in its store.
const DISK: &str = "/dev/vda1";
const TOOLS: &str = "/nix/profile/filter";

/// What `crates/xtask/src/test/flood.rs` has of the ports: the other machine
/// sends to the first and to the closed ones, and may hear only what goes to the
/// last but one.
const OPEN: u16 = 7000;
const CLOSED: [u16; 4] = [7001, 7002, 7003, 7005];
const HEARD: u16 = 7006;
const UNHEARD: u16 = 7004;
const FAR: [&str; 2] = ["10.7.0.2", "[fd07::2]"];
/// What `far_end.rs` beside that has: the first sends back what comes, and so
/// does the second, which also has the other machine connect to the last.
const ECHO: u16 = 7;
const CALLS: u16 = 10;
const CALLED: u16 = 8000;
/// It has the other machine connect to the second, which a rule leads to
/// [`CALLED`].
const LED: u16 = 11;
const LEADS: u16 = 8001;
/// It has the other machine open a connection that this one passes on.
const PASSED: u16 = 13;
/// Nobody is there. Rules lead what goes to these ports to the other machine.
const NOWHERE: [&str; 2] = ["10.8.0.11", "[fd08::11]"];
const TALKS: u16 = 7007;
const BRIEFLY: u16 = 7008;

const RULES: &str = include_str!("filter/rules.nft");
const RULES_OF_IPTABLES: &str = include_str!("filter/rules.iptables");
/// The tables of `iptables-legacy`, which are there beside those.
const LEGACY_RULES: &str = include_str!("filter/rules.legacy");
const SETS: &str = include_str!("filter/sets.ipset");
/// The names that the tools look up.
const PROTOCOLS: &str = "icmp 1\ntcp 6\nudp 17\nipv6-icmp 58\n";
/// The tables of those rules that count what the other machine sends.
const COUNTING: [&str; 2] = ["table inet wire {", "table netdev card {"];
/// The tables that a program changes meanwhile, and that lose an element.
const CHANGING: [&str; 2] = ["table inet churn {", "table inet brief {"];

/// The connections that nobody uses, before the last start and at that one.
const CONNECTIONS: u32 = 30;
const MANY_CONNECTIONS: u32 = 10_000;
/// The number of one that is soon over.
const BRIEF_CONNECTION: u32 = 50_000;

const NETDEV: u8 = 5;
const EPERM: i32 = 1;

/// The network of this machine. No program may have its namespace open as a
/// kernel starts the next.
fn machine() -> Machine {
    Machine::of(1)
}

fn main() {
    match std::env::args().next().as_deref() {
        Some(INIT) => go_on(),
        _ => next::start_again(),
    }
}

/// Runs a tool with `input`, and returns what it prints.
fn run(tool: &str, arguments: &[&str], input: &str) -> String {
    let mut command = Command::new(format!("{TOOLS}/{tool}"));
    command.args(arguments).env_clear();
    command.stdin(Stdio::piped()).stdout(Stdio::piped());
    let mut child = must(command.spawn(), tool);
    let mut to = child.stdin.take().expect("it is piped");
    must(to.write_all(input.as_bytes()), tool);
    drop(to);
    let output = must(child.wait_with_output(), tool);
    if !output.status.success() {
        fail(format!("{tool} {arguments:?} ended with {}", output.status));
    }
    must(String::from_utf8(output.stdout), tool)
}

/// A line of what a tool said, without the numbers in it that change.
#[derive(Debug, PartialEq)]
struct Line {
    text: String,
    /// How many packets and bytes there were.
    counts: Vec<u64>,
    /// How much time is left, in milliseconds.
    left: Vec<u64>,
    /// Whether the other machine sends what is counted.
    is_counting: bool,
}

/// `1h59m3s7ms`, or seconds without a unit as `ipset` has them.
fn milliseconds(text: &str) -> Option<u64> {
    let (mut all, mut rest) = (0, text.trim_end_matches(','));
    if let Ok(seconds) = rest.parse::<u64>() {
        return Some(seconds * 1000);
    }
    while !rest.is_empty() {
        let digits = rest.find(|one: char| !one.is_ascii_digit())?;
        let (number, unit) = rest.split_at(digits);
        let end = unit.find(|one: char| one.is_ascii_digit());
        let (unit, more) = unit.split_at(end.unwrap_or(unit.len()));
        let unit = match unit {
            "d" => 86_400_000,
            "h" => 3_600_000,
            "m" => 60_000,
            "s" => 1000,
            "ms" => 1,
            _ => return None,
        };
        all += number.parse::<u64>().ok()? * unit;
        rest = more;
    }
    Some(all)
}

fn line(text: &str, is_ipset: bool, is_counting: bool) -> Line {
    let mut line = Line {
        text: String::new(),
        counts: Vec::new(),
        left: Vec::new(),
        is_counting: is_counting || text.starts_with(':'),
    };
    let mut last = "";
    for word in text.split(' ') {
        let is_time = last == "expires" || is_ipset && last == "timeout";
        let is_new = text.starts_with("create ");
        let time = milliseconds(word).filter(|&time| is_time && !is_new && time != 0);
        let count = word
            .parse()
            .ok()
            .filter(|_| last == "packets" || last == "bytes");
        let of_iptables = word
            .strip_prefix('[')
            .and_then(|word| word.strip_suffix(']'));
        let pair = of_iptables.and_then(|word| word.split_once(':'));
        let number = |text: &str| text.parse::<u64>().ok();
        let pair = pair.and_then(|(one, two)| Some([number(one)?, number(two)?]));
        match (time, count, pair) {
            (Some(time), ..) => line.left.push(time),
            (_, Some(count), _) => line.counts.push(count),
            (.., Some(pair)) => line.counts.extend(pair),
            _ => line.text += word,
        }
        line.text.push(' ');
        last = word.trim_start();
    }
    line
}

/// All that the tools say of the rules and the sets.
struct Listing {
    lines: Vec<Line>,
    /// What the kernel has of the addresses that a rule remembers.
    recent: String,
    generation: u32,
    /// When the first tool started, and when the last one had ended.
    taken: [Instant; 2],
}

impl Listing {
    fn take() -> Self {
        let from = Instant::now();
        let mut lines = Vec::new();
        let (mut is_counting, mut is_changing) = (false, false);
        for text in run("nft", &["-a", "list", "ruleset"], "").lines() {
            if text.starts_with("table ") {
                is_counting = COUNTING.iter().any(|name| text.starts_with(name));
                is_changing = CHANGING.iter().any(|name| text.starts_with(name));
            }
            if !is_changing {
                lines.push(line(text, false, is_counting));
            }
        }
        for tool in [
            "iptables-save",
            "ip6tables-save",
            "iptables-legacy-save",
            "ip6tables-legacy-save",
        ] {
            let said = run(tool, &["-c"], "");
            let said = said.lines().filter(|line| !line.starts_with('#'));
            lines.extend(said.map(|text| line(text, false, false)));
        }
        let sets = run("ipset", &["save"], "");
        lines.extend(sets.lines().map(|text| line(text, true, false)));
        let recent = "/proc/net/xt_recent/seen";
        Self {
            lines,
            recent: must(std::fs::read_to_string(recent), recent),
            generation: generation(&machine()),
            taken: [from, Instant::now()],
        }
    }

    /// Fails unless `after` says the same but for what the other machine sent
    /// and the time that went by.
    fn compare(&self, after: &Self, changes: u32) {
        let mut wrong = 0;
        let mut differs = |before: &dyn std::fmt::Debug, after: &dyn std::fmt::Debug| {
            wrong += 1;
            if wrong < 20 {
                say(&format!("there is {after:?} and not {before:?}"));
            }
        };
        let between = |from: Instant, to: Instant| to.duration_since(from).as_millis() as u64;
        let least = between(self.taken[1], after.taken[0]);
        let most = between(self.taken[0], after.taken[1]) + 1;
        let is_on_time = |unit: u64, before: u64, after: u64| {
            let gone = before.saturating_sub(after);
            before >= after && (least.saturating_sub(unit)..=most + unit).contains(&gone)
        };
        for at in 0..self.lines.len().max(after.lines.len()) {
            let (Some(one), Some(other)) = (self.lines.get(at), after.lines.get(at)) else {
                differs(&self.lines.get(at), &after.lines.get(at));
                continue;
            };
            let has_counts = match one.is_counting {
                true => one
                    .counts
                    .iter()
                    .zip(&other.counts)
                    .all(|(one, other)| one <= other),
                false => one.counts == other.counts,
            };
            // `ipset` has whole seconds.
            let is_whole = |time: &u64| time.is_multiple_of(1000);
            let unit = match one.left.iter().chain(&other.left).all(is_whole) {
                true => 1000,
                false => 10,
            };
            let times = one.left.iter().zip(&other.left);
            let has_time = times.into_iter().all(|(&a, &b)| is_on_time(unit, a, b));
            if one.text != other.text || !has_counts || !has_time {
                differs(one, other);
            }
        }
        if self.recent != after.recent {
            differs(&self.recent, &after.recent);
        }
        let generation = self.generation.wrapping_add(changes);
        if generation != after.generation {
            differs(&generation, &after.generation);
        }
        if wrong != 0 {
            fail(format!("{wrong} lines of the packet filter are others"));
        }
    }
}

/// The sockets that the other machine sends to.
struct Sockets {
    open: UdpSocket,
    closed: Vec<(u16, UdpSocket, TcpListener)>,
}

impl Sockets {
    fn new() -> Self {
        let bind = |port| {
            let socket = must(UdpSocket::bind((Ipv6Addr::UNSPECIFIED, port)), "bind");
            must(socket.set_nonblocking(true), "O_NONBLOCK");
            socket
        };
        let listen = |port| {
            let listener = must(TcpListener::bind((Ipv6Addr::UNSPECIFIED, port)), "listen");
            must(listener.set_nonblocking(true), "O_NONBLOCK");
            listener
        };
        let closed = CLOSED.map(|port| (port, bind(port), listen(port)));
        Self {
            open: bind(OPEN),
            closed: closed.into(),
        }
    }

    /// The other machine sends by both families, and only what it may.
    fn look(&self) {
        let mut byte = [0];
        let mut take = || match self.open.recv(&mut byte) {
            Ok(_) => Some(byte[0]),
            Err(err) if err.kind() == ErrorKind::WouldBlock => None,
            Err(err) => fail(format!("recv: {err}")),
        };
        // What has waited since before the start tells nothing.
        while take().is_some() {}
        for family in [0, 1] {
            eventually("a packet of the other machine", || take() == Some(family));
        }
        for (port, socket, listener) in &self.closed {
            let nothing = |what: &str, error: Option<ErrorKind>| {
                if error != Some(ErrorKind::WouldBlock) {
                    fail(format!("{what} came to the closed port {port}: {error:?}"));
                }
            };
            let got = socket.recv(&mut [0]).err();
            nothing("a datagram", got.map(|err| err.kind()));
            let got = listener.accept().err();
            nothing("a connection", got.map(|err| err.kind()));
        }
    }
}

/// How many packets of the other machine each rule dropped.
fn dropped() -> [u64; 4] {
    let machine = machine();
    let of_wire = |name| packets_in((INET, "wire"), &machine, name);
    let at_card = packets_in((NETDEV, "card"), &machine, "ingress");
    [
        of_wire("one_rule"),
        of_wire("ranges"),
        of_wire("refused"),
        at_card,
    ]
}

/// Sends by `lo` what the rules for it look at, and returns how much.
fn send_some() -> u64 {
    let mut sent = 0;
    let socket = must(UdpSocket::bind("127.0.0.1:0"), "bind");
    for round in 0..3 {
        for port in 6000..6012_u16 {
            let to = SocketAddr::from(([127, 0, 0, 1], port));
            // Some rules drop it, and nobody has these ports.
            let _ = socket.send_to(&vec![0; 100 * round], to);
            sent += 1;
        }
    }
    sent
}

/// Sends to the other machine what it may have and what it may not.
fn send_out(sockets: &[UdpSocket; 2]) {
    for (socket, far) in sockets.iter().zip(FAR) {
        let to = |port| format!("{far}:{port}");
        // It is told of what became of earlier ones.
        let _ = socket.send_to(b"heard", to(HEARD));
        let refused = socket.send_to(b"unheard", to(UNHEARD));
        let refused = refused.err().and_then(|err| err.raw_os_error());
        expect(refused, Some(EPERM), "sending what a rule drops");
    }
    sleep(Duration::from_millis(1));
}

/// Changes a table over and over but while somebody looks at the rules.
struct Changes {
    is_held: &'static AtomicU64,
    is_idle: &'static AtomicU64,
    count: &'static AtomicU64,
    worker: Worker,
}

impl Changes {
    fn new(words: &mut Words) -> Self {
        let [is_held, is_idle, count] = [words.take(), words.take(), words.take()];
        Batch::named(INET, "churn").table().load(&machine());
        let mut number = 0;
        let worker = Worker::new("changed the rules", words, move || {
            if is_held.load(Ordering::SeqCst) != 0 {
                is_idle.store(1, Ordering::SeqCst);
                sleep(Duration::from_millis(1));
                return;
            }
            is_idle.store(0, Ordering::SeqCst);
            if is_held.load(Ordering::SeqCst) != 0 {
                return;
            }
            number += 1;
            let batch = Batch::named(INET, "churn").forget().table();
            let batch = batch.set("numbers").numbers("numbers", number..number + 9);
            let batch = batch.base("in", ("filter", INPUT, 7), ACCEPT);
            let batch = batch.rule("in", &[nftables::marked(number)]);
            let errors = batch.send(&netlink::open_of(NETLINK_NETFILTER, 0));
            expect(errors.iter().all(|&error| error == 0), true, "a batch");
            count.fetch_add(1, Ordering::SeqCst);
        });
        Self {
            is_held,
            is_idle,
            count,
            worker,
        }
    }

    /// Runs `look` while nothing changes, with how many changes there were. `nft`
    /// begins anew whenever the rules change while it reads them, and a slow
    /// machine never gets to the end of that.
    fn held<T>(&self, look: impl FnOnce(u32) -> T) -> T {
        self.is_held.store(1, Ordering::SeqCst);
        let is_idle = || self.is_idle.load(Ordering::SeqCst) != 0;
        eventually("a pause of who changes the rules", is_idle);
        let seen = look(self.count.load(Ordering::SeqCst) as u32);
        self.is_held.store(0, Ordering::SeqCst);
        seen
    }
}

/// A table that goes with the socket that is returned.
fn owned() -> OwnedFd {
    const OWNER: u32 = 2;
    let socket = netlink::open_of(NETLINK_NETFILTER, 0);
    let attributes: [(u16, &[u8]); 2] = [(1, b"owned\0"), (2, &OWNER.to_be_bytes())];
    let batch = Batch::named(INET, "owned");
    let batch = batch.message(NEW_TABLE, NLM_F_CREATE, &attributes);
    let batch = batch.chain("its");
    expect(batch.send(&socket), vec![0, 0], "a table of a socket");
    socket
}

/// The table is still that of `socket`, and goes with it.
fn end_owned(socket: OwnedFd, changes: &Changes) {
    let tables = || changes.held(|_| run("nft", &["list", "tables"], ""));
    let is_there = || tables().contains("table inet owned\n");
    let add = |socket: &OwnedFd, name| Batch::named(INET, "owned").chain(name).send(socket);
    let another = netlink::open_of(NETLINK_NETFILTER, 0);
    expect(
        add(&another, "no"),
        vec![EPERM],
        "a chain of another socket",
    );
    expect(add(&socket, "yes"), vec![0], "a chain of the owner");
    expect(is_there(), true, "whether a table is there with its owner");
    drop(socket);
    eventually("the end of a table without its owner", || !is_there());
}

/// Where the other machine sent a connection, before a rule led it here.
fn original(stream: &TcpStream) -> SocketAddr {
    /// `SO_ORIGINAL_DST`, and `IP6T_SO_ORIGINAL_DST`.
    const ORIGINAL: i32 = 80;
    const LEVELS: [i32; 2] = [0, 41];
    let peer = must(stream.peer_addr(), "the peer").ip().to_canonical();
    let level = LEVELS[usize::from(peer.is_ipv6())];
    // `struct sockaddr_in` or `struct sockaddr_in6`.
    let bytes: [u8; 28] = must(get_opt(stream, level, ORIGINAL), "SO_ORIGINAL_DST");
    let address = match peer {
        IpAddr::V4(_) => {
            let four: [u8; 4] = bytes[4..8].try_into().expect("4 bytes");
            IpAddr::from(four)
        }
        IpAddr::V6(_) => {
            let all: [u8; 16] = bytes[8..24].try_into().expect("16 bytes");
            IpAddr::from(all)
        }
    };
    SocketAddr::new(address, u16::from_be_bytes([bytes[2], bytes[3]]))
}

fn open(far: &str, port: u16) -> TcpStream {
    must(TcpStream::connect(format!("{far}:{port}")), "connect")
}

/// The programs that send all the while.
struct Talks {
    workers: Vec<Worker>,
    /// What each says, which process it is, and its descriptor.
    streams: Vec<(&'static str, Pid, i32)>,
}

impl Talks {
    fn look(&mut self, before: &tracked::Listing) {
        for worker in &mut self.workers {
            worker.look_or(|| state(&self.streams, before));
        }
    }
}

/// What both machines and the packet filter know of `streams` and those that
/// this machine passes on, and once more after some time: whoever only waits for
/// the end of a long timeout goes on meanwhile.
fn state(streams: &[(&str, Pid, i32)], before: &tracked::Listing) -> String {
    const LATER: Duration = Duration::from_secs(15);
    let ends = streams
        .iter()
        .map(|&(name, pid, fd)| (name, descriptor_of(pid, fd).into()));
    let ends: Vec<(&str, TcpStream)> = ends.collect();
    let look = || {
        let rows = ends::FILES.map(|file| must(std::fs::read_to_string(file), file));
        connections().state(before) + &ends::state(&ends, &rows)
    };
    let first = look();
    sleep(LATER);
    format!("{first}\n{LATER:?} later:{}", look())
}

/// Connections with the other machine, over which programs send all the while.
/// By each family there are one that this machine opened, one that the other did,
/// and one of each kind that a rule leads elsewhere. The other machine has one
/// more to itself, which this one passes on with its own address. From then on
/// no rule lets in what opens one.
fn connect(words: &mut Words) -> Talks {
    let listener = must(TcpListener::bind((Ipv6Addr::UNSPECIFIED, CALLED)), "listen");
    let mut streams = Vec::new();
    for (far, nowhere) in FAR.into_iter().zip(NOWHERE) {
        streams.push(("sent over a connection", open(far, ECHO), None));
        let name = "sent over a connection to where nobody is";
        streams.push((name, open(nowhere, TALKS), None));
        let _asks = open(far, CALLS);
        let (stream, _) = must(listener.accept(), "accept");
        streams.push(("sent over a connection of the other machine", stream, None));
        let asks = open(far, LED);
        let (stream, _) = must(listener.accept(), "accept");
        let own = must(asks.local_addr(), "the own address").ip();
        let name = "sent over a connection to another port";
        streams.push((name, stream, Some(SocketAddr::new(own, LEADS))));
        let _asks = open(far, PASSED);
    }
    let count = streams.len() + PASSED_ON;
    eventually("a connection to pass on", || {
        connections().assured() == count
    });
    for chain in ["calls", "passes"] {
        run("nft", &["flush", "chain", "inet", "wire", chain], "");
    }
    let worker = |(name, stream, led): (&'static str, TcpStream, Option<SocketAddr>)| {
        let (fd, mut round) = (stream.as_raw_fd(), 0);
        let worker = Worker::new(name, words, move || {
            round += 1;
            let bytes: Vec<u8> = (0..5000).map(|at| (at + round) as u8).collect();
            around(&stream, &bytes, name);
            if let Some(led) = led {
                expect(original(&stream), led, "where a connection went at first");
            }
        });
        let of = (name, worker.pid, fd);
        (worker, of)
    };
    let (workers, streams) = streams.into_iter().map(worker).unzip();
    Talks { workers, streams }
}

/// The connections that this machine passes on, one by each family.
const PASSED_ON: usize = 2;

/// What the kernel says of those connections and of the ones that nobody uses.
fn connections() -> tracked::Listing {
    tracked::Listing::take(&[ECHO, CALLED, LEADS, TALKS])
}

/// The rules lead a new connection to where the others go.
fn open_briefly() {
    for nowhere in NOWHERE {
        let stream = open(nowhere, BRIEFLY);
        around(
            &stream,
            b"for a moment",
            "a new connection to where nobody is",
        );
    }
}

/// Has an element that is soon over.
fn add_brief(time: Duration) {
    let time = (time.as_millis() as u64).to_be_bytes();
    let key = nest(&[(1, &7_u16.to_be_bytes())]);
    let element = nest(&[(1, &key), (4, &time)]);
    let elements = nest(&[(1, &element)]);
    let attributes: [(u16, &[u8]); 3] = [(1, b"brief\0"), (2, b"soon\0"), (3, &elements)];
    let batch = Batch::named(INET, "brief");
    let batch = batch.message(NEW_ELEMENT, NLM_F_CREATE, &attributes);
    batch.load(&machine());
}

fn has_brief(changes: &Changes) -> bool {
    let list = || run("nft", &["list", "set", "inet", "brief", "soon"], "");
    changes.held(|_| list()).contains("elements")
}

fn set_up() {
    let machine = &machine();
    machine.set(&format!("ipv6/conf/{CARD}/accept_ra"), 0);
    machine.address(CARD, "10.7.0.1/24");
    machine.address(CARD, "fd07::1/64");
    machine.raise(CARD);
    settle(machine, CARD);
    machine.route("10.8.0.0/24", "10.7.0.2");
    machine.route("fd08::/64", "fd07::2");
    // A packet that has no route gets an answer before any rule drops it.
    machine.set("ipv4/ip_forward", 1);
    machine.set("ipv6/conf/all/forwarding", 1);
}

fn load_rules() {
    // A connection whose start the kernel has not seen is none, or the first
    // acknowledgment of the other machine would get in as one.
    machine().set("netfilter/nf_conntrack_tcp_loose", 0);
    machine().set("netfilter/nf_conntrack_acct", 1);
    must(
        std::fs::write("/etc/protocols", PROTOCOLS),
        "/etc/protocols",
    );
    run("ipset", &["restore"], SETS);
    run("nft", &["-f", "-"], RULES);
    run("iptables-restore", &["-c"], RULES_OF_IPTABLES);
    let of_ipv6 = "*filter\n-A INPUT -i lo -p udp -j ACCEPT\nCOMMIT\n";
    run("ip6tables-restore", &["-c"], of_ipv6);
    // Where they lock each other out.
    must(std::fs::create_dir_all("/run"), "/run");
    run("iptables-legacy-restore", &["-c"], LEGACY_RULES);
    run("ip6tables-legacy-restore", &["-c"], of_ipv6);
    let brief = "table inet brief { set soon { type inet_service; flags timeout; }; }";
    run("nft", &["-f", "-"], brief);
}

/// Many rules, and a set with many elements.
fn load_many() {
    let machine = &machine();
    const RULES: u32 = 10_000;
    const ELEMENTS: u32 = 100_000;
    /// The kernel answers each rule, and has room for so many answers.
    const RULES_AT_ONCE: usize = 100;
    const ELEMENTS_AT_ONCE: usize = 2000;
    let of = || Batch::named(INET, "large");
    let hook = ("filter", INPUT, 9);
    of().table().chain("many").set("large").load(machine);
    let rules: Vec<u32> = (0..RULES).collect();
    for some in rules.chunks(RULES_AT_ONCE) {
        let one = |batch: Batch, &number: &u32| {
            let rule = [nftables::marked(number), nftables::verdict(ACCEPT, "")];
            batch.rule("many", &rule)
        };
        some.iter().fold(of(), one).load(machine);
    }
    let elements: Vec<u32> = (0..ELEMENTS).collect();
    for some in elements.chunks(ELEMENTS_AT_ONCE) {
        of().numbers("large", some.iter().copied()).load(machine);
    }
    let rule = nftables::verdict(nftables::JUMP, "many");
    of().base("in", hook, ACCEPT)
        .rule("in", &[rule])
        .load(machine);
}

/// What the kernel says of those rules and of that set, byte for byte.
fn list_many() -> [Vec<Vec<u8>>; 2] {
    const GET_RULE: u16 = 7;
    const GET_ELEMENT: u16 = 13;
    let table: (u16, &[u8]) = (1, b"large\0");
    let ask = |get: u16, new: u16, attributes: &[(u16, &[u8])]| {
        let request = Request::new(SUBSYSTEM | get, NLM_F_DUMP, 1, &[INET, 0, 0, 0]);
        let socket = netlink::open_of(NETLINK_NETFILTER, 0);
        let found = dump(&socket, with(request, attributes), SUBSYSTEM | new, 1);
        // The header has the generation, which others change.
        let bodies = found.into_iter().map(|message| message.body[4..].to_vec());
        bodies.collect::<Vec<_>>()
    };
    [
        ask(GET_RULE, NEW_RULE, &[table, (2, b"many\0")]),
        ask(GET_ELEMENT, NEW_ELEMENT, &[table, (2, b"large\0")]),
    ]
}

fn go_on() -> ! {
    let next = Next::found();
    for directory in ["/proc", "/disk", "/nix", "/run", "/etc"] {
        make(directory);
    }
    mount("proc", "/proc", "proc", 0, "");
    mount(DISK, "/disk", "ext4", 0, "");
    mount("/disk/nix", "/nix", "", BIND, "");
    load_rules();
    let sockets = Sockets::new();
    set_up();
    send_some();
    let mut words = Words::shared();
    let mut talks = connect(&mut words);
    tracked::add(0..CONNECTIONS);
    let count = CONNECTIONS as usize + talks.workers.len() + PASSED_ON;
    expect(
        connections().count(),
        count,
        "how many connections there are",
    );
    let mut changes = Changes::new(&mut words);
    let out = ["0.0.0.0:0", "[::]:0"].map(|any| must(UdpSocket::bind(any), "bind"));
    let mut sender = Worker::new("sent what it may not", &mut words, move || send_out(&out));
    for number in 1..=KERNELS {
        next.load(number);
        sockets.look();
        let owner = owned();
        let (before, count) = changes.held(|count| (Listing::take(), count));
        let had = dropped();
        const BRIEF: Duration = Duration::from_millis(200);
        add_brief(BRIEF);
        let tracked = connections();
        let brief = Brief::new(BRIEF_CONNECTION);
        let start = Instant::now();
        expect(next::reboot(), Ok(0), "starting the next kernel");
        let took = start.elapsed();
        brief.end();
        let now = connections();
        tracked.compare(&now);
        let went_on = || connections().went_on_since(&now);
        within(GOES_ON, "packets over all connections", went_on, || {
            state(&talks.streams, &now)
        });
        talks.look(&now);
        if took > BRIEF {
            expect(
                has_brief(&changes),
                false,
                "whether an element outlives its time",
            );
        }
        let (after, changed) = changes.held(|now| (Listing::take(), now - count));
        // One more was the element.
        before.compare(&after, changed + 1);
        sockets.look();
        let has = dropped();
        if has.iter().zip(had).any(|(has, had)| *has <= had) {
            fail(format!("rules dropped {has:?} packets after {had:?}"));
        }
        changes.worker.look();
        sender.look();
        open_briefly();
        end_owned(owner, &changes);
        let counted = || packets_in((INET, "kinds"), &machine(), "whole");
        let before = counted();
        let sent = send_some();
        let more = counted() - before;
        if more < sent {
            fail(format!("a counter counted {more} packets of {sent}"));
        }
        next::look_at_count(number);
        say(&format!(
            "the packet filter goes on under kernel {number}, after {} ms",
            took.as_millis()
        ));
    }
    load_many();
    tracked::add(CONNECTIONS..MANY_CONNECTIONS);
    let tracked = connections();
    let before = list_many();
    let last = KERNELS + 1;
    next.load(last);
    expect(next::reboot(), Ok(0), "starting the last kernel");
    expect(list_many() == before, true, "whether many rules go on");
    tracked.compare(&connections());
    talks.look(&tracked);
    talks.workers.into_iter().for_each(Worker::end);
    sockets.look();
    next::look_at_count(last);
    changes.worker.end();
    sender.end();
    say(&format!("the packet filter went on under {last} kernels"));
    loop {
        std::thread::park();
    }
}
