//! Has tunnels of WireGuard go on under one kernel after another. Two machines
//! that are network namespaces have nothing but an interface each, whose
//! sockets are in the first namespace. So all that they send passes the `lo`
//! there, where the first process sees it. Two messages with one key and one
//! counter would give the key away, so it looks at every one while both send as
//! much as it can look at, until a kernel starts and from its start on.

use std::collections::{BTreeMap, HashSet};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream, UdpSocket};
use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use cases::fail;
use cases::identity::{expect, must};
use cases::namespaces::CLONE_NEWNET;
use cases::net::{get_opt, set_int};
use cases::networks::{eventually, eventually_or, Machine, IFLA_NET_NS_FD};
use cases::packet;
use cases::raw::{call, Sys, EBUSY, ECANCELED};
use cases::sys::Pid;
use cases::wireguard::{allow_all, device, endpoint, peer, Control, Key, Shown, PORT};
use disk::next::{self, say, Next};
use disk::stay::{self, mount, Child, NODEV, NOEXEC, NOSUID};

/// How many kernels they go on under.
const KERNELS: u32 = 6;
/// The kernel that gives up as many starts once it has written all down.
const REFUSING: u32 = 3;
const REFUSED: u32 = 20;
/// How old a key gets before its side asks for another one, with some time to
/// look in.
const YOUNG: Duration = Duration::from_secs(110);

/// The ports of the two in a tunnel, for datagrams and for connections.
const FLOOD: u16 = 4000;
const ECHO: u16 = 4001;
/// How many datagrams go at once.
const BURST: usize = 32;
/// No more go while so many bytes wait for the reader of `lo`, with what the
/// kernel counts for each packet. It has one thread, and on a slow machine the
/// two send more than it can look at.
const BEHIND: u32 = 256 << 10;
const MESSAGE: usize = 1000;
/// Nobody answers there.
const SILENT: u16 = 9;
/// Nor there, where the marks go that say how far the reader of `lo` is.
const MARKS: u16 = 10;
/// How many packets wait for that one as a kernel starts.
const WAITING: u64 = 3;

fn main() -> ! {
    let next = Next::on_disk();
    stay::begin();
    let bare = NOSUID | NODEV | NOEXEC;
    mount("devtmpfs", "/dev", "devtmpfs", NOSUID, "");
    mount("proc", "/proc", "proc", bare, "");
    let host = Machine::of(1);
    host.raise("lo");
    let guests = [Machine::new(), Machine::new()];
    let all = listen();
    let controls = join(&host, &guests);
    let rests = Control::new(&host);
    add_more(&host, &rests);
    // Before there are threads, of which a child would have none.
    let children = [
        Child::new("that answers in the tunnel", || talks(1, &guests[0], &all)),
        Child::new("that asks in the tunnel", || talks(2, &guests[1], &all)),
    ];
    let begun = Instant::now();
    let marks = Marks::new(&all);
    let seen = Seen::watch(all);
    let replayer = must(UdpSocket::bind("127.0.0.1:0"), "a socket");
    let wait = Some(Duration::from_millis(200));
    must(replayer.set_read_timeout(wait), "SO_RCVTIMEO");
    let waits = must(UdpSocket::bind("10.10.0.1:0"), "a socket");
    let shown = || {
        let of_guests = controls.iter().map(|control| control.get("wg0"));
        let of_host = ["rest0", "silent0"].map(|name| rests.get(name));
        of_guests.chain(of_host).collect::<Vec<_>>()
    };
    eventually("messages in both directions", || {
        let seen = must(seen.lock(), "what was seen");
        seen.last.len() == 2
    });
    for number in 1..=KERNELS {
        match number {
            REFUSING => next.load_with(number, &format!("epitaph.handover=refuses:{REFUSED}")),
            _ => next.load(number),
        }
        if number == 1 {
            refuse(&guests[0]);
        }
        if number == REFUSING + 1 {
            (0..REFUSED).for_each(|_| start(Err(ECANCELED)));
            children.iter().for_each(Child::look);
        }
        for _ in 0..WAITING {
            must(waits.send_to(b"it waits", ("10.10.0.2", 1)), "send");
        }
        eventually("a handshake that nobody answers", || {
            must(seen.lock(), "what was seen").starts(SILENT) != 0
        });
        // Those of UDP begin anew with each kernel.
        say_lost("before", number, &children);
        let old = marks.up_to_now(&seen);
        let before = shown();
        let left = wall();
        start(Ok(0));
        next::look_at_count(number);
        let is_young = begun.elapsed() < YOUNG;
        compare(&before, &shown(), is_young);
        // What waited for a key counts as dropped.
        expect(dropped("silent0"), WAITING * u64::from(number), "dropped");
        eventually("a new handshake for one that was under way", || {
            let seen = must(seen.lock(), "what was seen");
            seen.starts(SILENT) > old.starts(SILENT)
        });
        expect(
            old.last_start.is_empty(),
            false,
            "whether it saw none begin",
        );
        for (port, message) in old.last.iter().chain(&old.last_start) {
            let sent = replayer.send_to(message, ("127.0.0.1", *port));
            must(sent, "sending a message again");
        }
        let answer = replayer.recv(&mut [0; 200]);
        expect(answer.is_err(), true, "whether what is old has no answer");
        children.iter().for_each(Child::look);
        say_lost("under", number, &children);
        let now = marks.up_to_now(&seen);
        let handshakes =
            |seen: &Seen| [PORT, PORT + 1].map(|port| (seen.starts(port), seen.answers(port)));
        if is_young && handshakes(&now) != handshakes(&old) {
            for (at, to, kind) in &now.shaken[old.shaken.len()..] {
                let after = at.as_secs_f64() - left.as_secs_f64();
                say(&format!(
                    "kind {kind} went to {to} {after:.6} s after the start"
                ));
            }
            fail("handshakes though the keys are young");
        }
        let (kernel, all) = (now.messages - old.messages, now.messages);
        say(&format!(
            "tunnels are kept under kernel {number}, {kernel} messages of {all}"
        ));
    }
    children.into_iter().for_each(Child::end);
    say(&format!("tunnels went on under {KERNELS} kernels"));
    loop {
        thread::park();
    }
}

/// Starts the next kernel, or has it given up. Something may be in the way for
/// a moment.
fn start(wanted: Result<u64, i32>) {
    let mut busy = 0;
    loop {
        match next::reboot() {
            Err(EBUSY) if busy < 20 => {
                busy += 1;
                thread::sleep(Duration::from_millis(20));
            }
            result => {
                expect(result, wanted, "starting the next kernel");
                break;
            }
        }
    }
    if busy != 0 {
        say(&format!("{busy} starts were refused before one"));
    }
}

/// Has `from` make a WireGuard interface and give it to `to`.
fn give(from: &Machine, to: &Machine, name: &str) {
    expect(from.add("wireguard", name, &[], &[]), 0, "an interface");
    let there = to.fd().to_ne_bytes();
    let code = from.change(name, &[(IFLA_NET_NS_FD, &there)]);
    expect(code, 0, "the interface elsewhere");
}

/// Joins the two by a tunnel whose sockets `host` has.
fn join(host: &Machine, guests: &[Machine; 2]) -> [Control; 2] {
    const PRESHARED: Key = [9; 32];
    let begin = |at: usize| {
        let machine = &guests[at];
        give(host, machine, "wg0");
        let control = Control::new(machine);
        let port = (PORT + at as u16).to_ne_bytes();
        let settings = [
            (device::PRIVATE_KEY, &[1 + at as u8; 32][..]),
            (device::LISTEN_PORT, &port),
            (device::FWMARK, &[at as u8, 1, 0, 0]),
        ];
        control.set("wg0", &settings);
        let number = at + 1;
        machine.address("wg0", &format!("10.8.0.{number}/24"));
        machine.address("wg0", &format!("fd08::{number}/64"));
        machine.raise("wg0");
        control
    };
    let controls = [begin(0), begin(1)];
    let keys = [0, 1].map(|at: usize| controls[at].get("wg0").public.expect("a key"));
    for (at, control) in controls.iter().enumerate() {
        let other = 1 - at;
        let own = format!("10.8.0.{}/32", other + 1);
        let allowed = allow_all(&[&own, &format!("fd08::{}/128", other + 1), "10.99.0.0/16"]);
        let there = endpoint(&format!("127.0.0.1:{}", PORT + other as u16));
        let attributes = [
            (peer::PRESHARED_KEY, &PRESHARED[..]),
            (peer::ENDPOINT, &there),
            (peer::ALLOWED, &allowed),
        ];
        control.peer("wg0", &keys[other], &attributes);
    }
    // The first sign of life takes a handshake. If both ends began one, an
    // answer that nobody waits for could come at any time.
    for (at, control) in controls.iter().enumerate() {
        control.peer(
            "wg0",
            &keys[1 - at],
            &[(peer::KEEPALIVE_INTERVAL, &[25, 0])],
        );
        eventually("a key for both ends", || {
            let has_key = |control: &Control| control.get("wg0").peers[0].last_handshake != 0;
            controls.iter().all(has_key)
        });
    }
    controls
}

/// Adds one that is down, with more addresses than a part of a record has, and
/// one whose peer never answers.
fn add_more(host: &Machine, control: &Control) {
    expect(
        host.add("wireguard", "rest0", &[], &[]),
        0,
        "one that rests",
    );
    let port = 4500u16.to_ne_bytes();
    control.set(
        "rest0",
        &[
            (device::PRIVATE_KEY, &[5; 32]),
            (device::LISTEN_PORT, &port),
        ],
    );
    for number in 1..=40u8 {
        let own = [
            format!("10.{number}.0.0/16"),
            format!("fd09:{number}::/32"),
            format!("10.{number}.7.0/24"),
        ];
        let allowed = allow_all(&own.each_ref().map(String::as_str));
        let there = match number % 3 {
            0 => endpoint("[2001:db8::7]:1000"),
            1 => endpoint("192.0.2.9:2000"),
            _ => Vec::new(),
        };
        let mut attributes = vec![(peer::ALLOWED, &allowed[..])];
        if !there.is_empty() {
            attributes.push((peer::ENDPOINT, &there));
        }
        control.peer("rest0", &[0x40 + number; 32], &attributes);
    }
    for part in 0..20 {
        let many = (0..250).map(|at| format!("172.{part}.{at}.0/24"));
        let many: Vec<_> = many.collect();
        let many: Vec<_> = many.iter().map(String::as_str).collect();
        let attributes = [(peer::ALLOWED, &allow_all(&many)[..])];
        control.peer("rest0", &[0x41; 32], &attributes);
    }
    expect(
        host.add("wireguard", "silent0", &[], &[]),
        0,
        "a silent one",
    );
    control.set("silent0", &[(device::PRIVATE_KEY, &[6; 32])]);
    let allowed = allow_all(&["10.10.0.0/24"]);
    let there = endpoint(&format!("127.0.0.1:{SILENT}"));
    let attributes = [(peer::ALLOWED, &allowed[..]), (peer::ENDPOINT, &there)];
    control.peer("silent0", &[0x51; 32], &attributes);
    host.address("silent0", "10.10.0.1/24");
    host.raise("silent0");
}

/// Programs cannot go on with an interface whose sockets nobody can have.
fn refuse(guest: &Machine) {
    let from = Machine::new();
    give(&from, guest, "cut0");
    guest.raise("cut0");
    expect(guest.runs("cut0"), true, "whether it runs");
    drop(from);
    eventually("the end of its way out", || !guest.runs("cut0"));
    expect(next::reboot(), Err(EBUSY), "leaving with it");
    expect(guest.remove("cut0"), 0, "it goes");
}

/// Whether each interface is as it was, but for what went through it.
fn compare(before: &[Shown], after: &[Shown], is_young: bool) {
    expect(after.len(), before.len(), "the interfaces");
    let mut is_same = true;
    for (before, after) in before.iter().zip(after) {
        expect(after.peers.len(), before.peers.len(), "the peers");
        for (before, after) in before.peers.iter().zip(&after.peers) {
            if after.received < before.received || after.sent < before.sent {
                fail("a peer has fewer bytes than before");
            }
        }
        let still = |shown: &Shown| {
            let peers = shown.peers.iter().cloned().map(|mut peer| {
                (peer.received, peer.sent) = (0, 0);
                if !is_young {
                    peer.last_handshake = 0;
                }
                peer
            });
            let peers: Vec<_> = peers.collect();
            (shown.port, shown.mark, shown.private, shown.public, peers)
        };
        if still(before) != still(after) {
            say(&format!("{:?} and not {:?}", still(after), still(before)));
            is_same = false;
        }
    }
    if !is_same {
        fail("an interface is not as it was");
    }
}

/// How many packets the interface `name` did not send.
fn dropped(name: &str) -> u64 {
    let all = must(fs::read_to_string("/proc/net/dev"), "/proc/net/dev");
    let is_its = |line: &&str| line.trim_start().starts_with(&format!("{name}:"));
    let line = all.lines().find(is_its).expect("the interface");
    let (_, counts) = line.split_once(':').expect("counts");
    let count = counts.split_whitespace().nth(11).expect("the count");
    must(count.parse(), "a number")
}

/// Says what each machine lost and where, for whoever reads why datagrams of
/// the tunnel did not come: at a socket of UDP without room, at an interface or
/// a line of WireGuard, or before the network took it from its device.
fn say_lost(when: &str, kernel: u32, guests: &[Child]) {
    let guests = guests.iter().map(|guest| (guest.name, guest.pid));
    for (name, pid) in [("outside", 1)].into_iter().chain(guests) {
        let lost = lost(pid);
        if !lost.is_empty() {
            let lost = lost.join(", ");
            say(&format!(
                "lost {when} kernel {kernel}, the one {name}: {lost}"
            ));
        }
    }
}

/// The counts of losses that are not zero where the process `pid` is.
fn lost(pid: Pid) -> Vec<String> {
    let read = |name: &str| {
        let path = format!("/proc/{pid}/net/{name}");
        must(fs::read_to_string(&path), &path)
    };
    let mut all = Vec::new();
    let mut add = |what: String, count: u64| {
        if count != 0 {
            all.push(format!("{what} {count}"));
        }
    };
    let snmp = read("snmp");
    let mut udp = snmp.lines().filter_map(|line| line.strip_prefix("Udp: "));
    let (names, counts) = udp.next().zip(udp.next()).expect("the counts of UDP");
    for (name, count) in names.split(' ').zip(counts.split(' ')) {
        if name.ends_with("Errors") {
            add(format!("Udp {name}"), must(count.parse(), name));
        }
    }
    for line in read("dev").lines().skip(2) {
        let (name, counts) = line.split_once(':').expect("an interface");
        let counts: Vec<&str> = counts.split_whitespace().collect();
        for (what, at) in [
            ("receive errors", 2),
            ("receive drops", 3),
            ("send errors", 10),
            ("send drops", 11),
        ] {
            let count = must(counts[at].parse(), name);
            add(format!("{} {what}", name.trim()), count);
        }
    }
    let full = |line: &str| {
        let count = line.split(' ').nth(1).expect("the drops of a CPU");
        must(u64::from_str_radix(count, 16), "a number")
    };
    let backlog = read("softnet_stat").lines().map(full).sum();
    add("full backlogs".into(), backlog);
    all
}

/// What passed between the sockets of the interfaces.
#[derive(Default)]
struct Seen {
    /// The port, the index and the counter of each message with data.
    counters: HashSet<(u16, u32, u64)>,
    messages: usize,
    /// How many messages of each kind went to each port.
    kinds: BTreeMap<(u16, u8), u32>,
    /// The last message with data to each port, and the last initiations.
    last: BTreeMap<u16, Vec<u8>>,
    last_start: BTreeMap<u16, Vec<u8>>,
    /// When each message of a handshake came, its port and its kind.
    shaken: Vec<(Duration, u16, u8)>,
    /// The number of the last mark.
    mark: u64,
}

const INITIATION: u8 = 1;
const RESPONSE: u8 = 2;
const DATA: u8 = 4;

impl Seen {
    /// Looks at all that comes to `socket`, which [`listen`] made.
    fn watch(mut socket: File) -> Arc<Mutex<Seen>> {
        let seen = Arc::new(Mutex::new(Seen::default()));
        let all = seen.clone();
        thread::spawn(move || {
            let mut packet = vec![0; 70_000];
            loop {
                let length = must(socket.read(&mut packet), "a packet on lo");
                let at = must(came_at(&socket), "the time of a packet");
                must(all.lock(), "what was seen").add(&packet[..length], at);
            }
        });
        seen
    }

    /// Adds an IPv4 packet, which is one message of WireGuard at most and came
    /// `at` that time.
    fn add(&mut self, packet: &[u8], at: Duration) {
        const UDP: u8 = 17;
        let header = usize::from(packet[0] & 15) * 4;
        if packet[9] != UDP {
            return;
        }
        let port = |at: usize| u16::from_be_bytes([packet[header + at], packet[header + at + 1]]);
        let (from, to, message) = (port(0), port(2), &packet[header + 8..]);
        if to == MARKS {
            self.mark = u64::from_ne_bytes(message.try_into().expect("a mark"));
            return;
        }
        // The others were seen before.
        if ![PORT, PORT + 1].contains(&from) && to != SILENT {
            return;
        }
        expect(packet.len() <= 1500, true, "one message in a packet");
        let kind = message[0];
        *self.kinds.entry((to, kind)).or_default() += 1;
        if kind != DATA {
            self.shaken.push((at, to, kind));
        }
        match kind {
            DATA => {
                let index = u32::from_le_bytes(message[4..8].try_into().unwrap());
                let counter = u64::from_le_bytes(message[8..16].try_into().unwrap());
                if !self.counters.insert((to, index, counter)) {
                    fail(format!(
                        "counter {counter} went to {to} twice with key {index:#x}"
                    ));
                }
                self.messages += 1;
                self.last.insert(to, message.to_vec());
            }
            INITIATION if to != SILENT => {
                self.last_start.insert(to, message.to_vec());
            }
            _ => {}
        }
    }

    fn count(&self, to: u16, kind: u8) -> u32 {
        self.kinds.get(&(to, kind)).copied().unwrap_or(0)
    }

    fn starts(&self, to: u16) -> u32 {
        self.count(to, INITIATION)
    }

    fn answers(&self, to: u16) -> u32 {
        self.count(to, RESPONSE)
    }

    /// All but the counters.
    fn clone_short(&self) -> Seen {
        Seen {
            counters: HashSet::new(),
            messages: self.messages,
            kinds: self.kinds.clone(),
            last: self.last.clone(),
            last_start: self.last_start.clone(),
            shaken: self.shaken.clone(),
            mark: self.mark,
        }
    }
}

/// Tells how far the reader of `lo` is.
struct Marks {
    sends: UdpSocket,
    all: File,
}

impl Marks {
    /// For the reader of `all`.
    fn new(all: &File) -> Self {
        Self {
            sends: must(UdpSocket::bind("127.0.0.1:0"), "a socket"),
            all: must(all.try_clone(), "the socket at lo"),
        }
    }

    /// What was seen, with all that went through `lo` before the call. The
    /// reader may be some hundred messages behind, so it gets a mark after them.
    fn up_to_now(&self, seen: &Mutex<Seen>) -> Seen {
        let look = || must(seen.lock(), "what was seen");
        let mark = look().mark + 1;
        let sent = self
            .sends
            .send_to(&mark.to_ne_bytes(), ("127.0.0.1", MARKS));
        must(sent, "sending a mark");
        let state = || {
            let (bytes, lost) = waiting(&self.all);
            format!(", {bytes} bytes wait and {lost} packets are lost")
        };
        eventually_or("the mark", || look().mark == mark, state);
        expect(waiting(&self.all).1, 0, "packets that the reader never got");
        look().clone_short()
    }
}

/// How many bytes wait at `socket`, and how many packets it had no room for.
fn waiting(socket: &File) -> (u32, u32) {
    const SOL_SOCKET: i32 = 1;
    const SO_MEMINFO: i32 = 55;
    let memory: [u32; 9] = must(get_opt(socket, SOL_SOCKET, SO_MEMINFO), "SO_MEMINFO");
    (memory[0], memory[8])
}

/// Gets all that passes `lo` from here on.
fn listen() -> File {
    const SOCK_DGRAM: i32 = 2;
    const ETH_P_IP: u16 = 0x0800;
    const LO: i32 = 1;
    const PACKET_IGNORE_OUTGOING: i32 = 23;
    const SOL_SOCKET: i32 = 1;
    const SO_RCVBUFFORCE: i32 = 33;
    let socket = packet::bound(SOCK_DGRAM, ETH_P_IP, LO);
    let set = |level, option, value: i32| {
        must(set_int(&socket, level, option, value), "setsockopt");
    };
    set(packet::SOL_PACKET, PACKET_IGNORE_OUTGOING, 1);
    set(SOL_SOCKET, SO_RCVBUFFORCE, 16 << 20);
    let socket = File::from(socket);
    // From the first time that somebody asks, each packet has its time.
    let _ = came_at(&socket);
    socket
}

fn wall() -> Duration {
    must(SystemTime::now().duration_since(UNIX_EPOCH), "the time")
}

/// When the packet that was read last came.
fn came_at(socket: &File) -> Result<Duration, i32> {
    const SIOCGSTAMPNS: u64 = 0x8907;
    let mut at = [0u64; 2];
    let descriptor = socket.as_raw_fd() as u64;
    call(Sys::ioctl, [descriptor, SIOCGSTAMPNS, &raw mut at as u64])?;
    Ok(Duration::new(at[0], at[1] as u32))
}

/// One of the two in the tunnel, the `number`th, which sends datagrams without
/// an end and gets those of the other, but rests while the reader of `all` is
/// behind. The second one has a connection to the first, which sends back what
/// it gets.
fn talks(number: u8, machine: &Machine, all: &File) -> impl FnMut() {
    let all = must(all.try_clone(), "the socket at lo");
    let entered = call(Sys::setns, [machine.fd().into(), CLONE_NEWNET]);
    must(entered, "the network of a guest");
    let own = Ipv4Addr::new(10, 8, 0, number);
    let other = Ipv4Addr::new(10, 8, 0, 3 - number);
    let socket = Arc::new(must(UdpSocket::bind((own, FLOOD)), "a socket"));
    let came = Arc::new(Came::default());
    let (sender, receiver) = (socket.clone(), came.clone());
    thread::spawn(move || {
        let mut number = 0u64;
        loop {
            while waiting(&all).0 > BEHIND {
                thread::sleep(Duration::from_millis(1));
            }
            for _ in 0..BURST {
                number += 1;
                let sent = sender.send_to(&number.to_ne_bytes(), (other, FLOOD));
                must(sent, "send");
            }
            thread::sleep(Duration::from_millis(2));
        }
    });
    thread::spawn(move || receiver.take_all(&socket));
    if number == 1 {
        let listener = must(TcpListener::bind((own, ECHO)), "a listener");
        thread::spawn(move || loop {
            let (stream, _) = must(listener.accept(), "accept");
            thread::spawn(move || {
                let _ = std::io::copy(&mut &stream, &mut &stream);
            });
        });
    }
    let mut lasting = None;
    let mut looks = 0u32;
    move || {
        // The other one may not be there at the first look.
        if looks != 0 {
            came.go_on();
        }
        looks += 1;
        if number == 1 {
            return;
        }
        let message = [looks as u8; MESSAGE];
        let connect = || must(TcpStream::connect((other, ECHO)), "connect");
        let mut stream = connect();
        must(stream.write_all(&message), "write");
        comes_back(&stream, &message);
        let lasting = lasting.get_or_insert_with(connect);
        if looks != 1 {
            // Half of it went before this kernel started.
            let last = [looks as u8 - 1; MESSAGE];
            must(lasting.write_all(&last[MESSAGE / 2..]), "write");
            comes_back(lasting, &last);
        }
        must(lasting.write_all(&message[..MESSAGE / 2]), "write");
    }
}

fn comes_back(mut stream: &TcpStream, wanted: &[u8]) {
    let wait = Some(Duration::from_secs(20));
    must(stream.set_read_timeout(wait), "SO_RCVTIMEO");
    let mut came = vec![0; wanted.len()];
    must(stream.read_exact(&mut came), "read");
    expect(came == wanted, true, "what came back");
}

/// Which datagrams of the other one came.
#[derive(Default)]
struct Came {
    count: AtomicU64,
    lost: AtomicU64,
}

impl Came {
    /// Each has a higher number than those before: none comes twice, and none
    /// overtakes another.
    fn take_all(&self, socket: &UdpSocket) {
        let mut last = 0;
        loop {
            let mut told = [0; 8];
            must(socket.recv(&mut told), "receive");
            let number = u64::from_ne_bytes(told);
            if number <= last {
                fail(format!("datagram {number} came after {last}"));
            }
            if last != 0 {
                self.lost.fetch_add(number - last - 1, Ordering::Relaxed);
            }
            last = number;
            self.count.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Waits until some more came.
    fn go_on(&self) {
        let before = self.count.load(Ordering::Relaxed);
        eventually("more datagrams of the other one", || {
            self.count.load(Ordering::Relaxed) > before + 10 * BURST as u64
        });
        let lost = self.lost.load(Ordering::Relaxed);
        say(&format!("{before} datagrams came and {lost} were lost"));
    }
}
