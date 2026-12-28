//! Has programs go on in network namespaces of their own under one kernel after
//! another. Two of them have the same addresses and ports as each other, and
//! each looks itself whether it still gets through to its own sockets and to no
//! others. The first process keeps the namespace of a service with a listener
//! in it, one that nothing but a socket keeps, and one with cards, and looks
//! whether the kernel says the same of all of them before it starts the next
//! one. A container has a connection through two more.

mod masqueraded;

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{ErrorKind, Read, Write};
use std::net::{Ipv4Addr, Shutdown, TcpListener, TcpStream, UdpSocket};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::FileExt;
use std::thread;
use std::time::{Duration, Instant};

use cases::fail;
use cases::identity::{expect, must};
use cases::namespaces::{namespace, unshare, CLONE_NEWNET};
use cases::netlink::{self, Request, IFLA_IFNAME, IFLA_MTU};
use cases::networks::{eventually, with, Machine, IFLA_NET_NS_FD};
use cases::nftables::{to_port, verdict, Batch, ACCEPT, DROP, INPUT};
use cases::raw::{call, Sys, EBUSY};
use cases::tunnel::{carries, datagram, Tunnel, IFF_NO_PI, IFF_TUN};
use disk::next::{self, say, Next};
use disk::paths;
use disk::stay::{self, mount, Child, NODEV, NOEXEC, NOSUID};

use masqueraded::Masqueraded;

/// How many kernels they go on under.
const KERNELS: u32 = 6;
/// The kernel under which the service ends.
const ENDS: u32 = 3;
/// How many cards the machine has.
const CARDS: usize = 4;

/// Each of the two has it on its `lo`.
const HOST: Ipv4Addr = Ipv4Addr::new(10, 9, 0, 1);
const PORT: u16 = 4000;
/// One of the two drops what comes here.
const SHUT: u16 = 4001;
/// Behind the tunnel of each.
const FAR: Ipv4Addr = Ipv4Addr::new(10, 11, 0, 2);
const NEAR: Ipv4Addr = Ipv4Addr::new(10, 11, 0, 1);
const TUNNEL: &str = "same0";

const KEEPALIVE: &str = "ipv4/tcp_keepalive_time";
const PORTS: &str = "ipv4/ip_local_port_range";
const TTL: &str = "/proc/sys/net/ipv4/ip_default_ttl";

/// What a card gets for its queue as it comes up, which is not the one that a
/// kernel starts with.
const QUEUE: &str = "pfifo";
const QUEUES: &str = "core/default_qdisc";

const RTM_NEWNSID: u16 = 88;
const RTM_GETNSID: u16 = 90;
const NETNSA_NSID: u16 = 1;
const NETNSA_FD: u16 = 3;
/// `struct rtgenmsg`, with the padding before the attributes.
const ANY: [u8; 4] = [0; 4];
/// The number of one namespace in another.
const KNOWN: i32 = 41;

fn main() -> ! {
    let next = Next::on_disk();
    stay::begin();
    let bare = NOSUID | NODEV | NOEXEC;
    mount("devtmpfs", "/dev", "devtmpfs", NOSUID, "");
    mount("proc", "/proc", "proc", bare, "");
    let mut children = vec![
        Child::new("with a network of its own", || twin(1)),
        Child::new("with the same addresses in another", || twin(2)),
    ];
    let mut kept = Kept::new();
    let lone = Lone::new();
    let cards = with_cards();
    give(&cards, &kept.machine, KNOWN);
    let mut out = Masqueraded::new();
    let described = |kept: &Kept, out: &Masqueraded, children: &[Child]| {
        let mut all = BTreeMap::new();
        let machines = [
            ("cards", &cards),
            ("service", &kept.machine),
            ("host", &out.host),
            ("container", &out.container),
        ];
        for (name, machine) in machines {
            describe(name, machine, &mut all);
        }
        for child in children {
            describe(child.name, &Machine::of(child.pid), &mut all);
        }
        all
    };
    for number in 1..=KERNELS {
        next.load(number);
        if number == 1 {
            refuse(&cards);
        }
        let mtu = 1400 + number;
        let changed = cards.change("inside0", &[(IFLA_MTU, &mtu.to_ne_bytes())]);
        expect(changed, 0, "another MTU");
        cards.set(KEEPALIVE, 200 + number);
        let before = described(&kept, &out, &children);
        expect(next::reboot(), Ok(0), "starting the next kernel");
        next::look_at_count(number);
        compare(&before, &described(&kept, &out, &children));
        children.iter().for_each(Child::look);
        kept.look();
        out.look();
        lone.look();
        expect(number_of(&cards, &kept.machine), KNOWN, "a known number");
        if number == ENDS {
            kept.end_service();
        }
        say(&format!("networks are kept under kernel {number}"));
    }
    children.drain(..).for_each(Child::end);
    // Its cards go back to where they were found.
    drop(cards);
    let machine = Machine::of(1);
    eventually("the cards of a namespace that ended", || {
        machine.names().len() > CARDS
    });
    say(&format!(
        "programs kept their networks under {KERNELS} kernels"
    ));
    loop {
        thread::park();
    }
}

/// Both have the same addresses, ports, names and numbers. What is another in
/// each is `number`, by which it tells its own from those of the other.
fn twin(number: u8) -> impl FnMut() {
    const OTHER_TTL: u8 = 40;
    must(unshare(CLONE_NEWNET), "a network namespace");
    let own = namespace("self", "net");
    let machine = Machine::of(std::process::id() as i32);
    machine.raise("lo");
    machine.address("lo", &format!("{HOST}/24"));
    machine.set(KEEPALIVE, 100 + u32::from(number));
    let ports = format!("{0}000\t{0}999", 20 + number);
    machine.set(PORTS, &ports);
    must(fs::write(TTL, (OTHER_TTL + number).to_string()), TTL);
    let setting = must(File::open(TTL), TTL);
    let verdict = verdict(if number == 1 { ACCEPT } else { DROP }, "");
    const UDP: u8 = 17;
    let rules = Batch::new().table();
    let rules = rules.base("input", ("filter", INPUT, 0), ACCEPT);
    rules
        .rule("input", &[to_port(UDP, SHUT), verdict])
        .load(&machine);
    let tunnel = Tunnel::new(TUNNEL, IFF_TUN | IFF_NO_PI);
    machine.address(TUNNEL, &format!("{NEAR}/24"));
    machine.raise(TUNNEL);

    let listener = must(TcpListener::bind((HOST, PORT)), "a listener");
    must(listener.set_nonblocking(true), "O_NONBLOCK");
    let mut old = connected(&listener);
    let datagrams = must(UdpSocket::bind((HOST, PORT)), "a socket of UDP");
    let shut = must(UdpSocket::bind((HOST, SHUT)), "another one");
    let sender = must(UdpSocket::bind((NEAR, PORT)), "one by the tunnel");
    let text = [b'a' + number; 1000];
    // The peer reads it under the next kernel.
    must(old.0.write_all(&text), "write");
    let mut looks = 0u32;
    move || {
        expect(namespace("self", "net"), own.clone(), "the namespace");
        let mut came = [0; 1000];
        must(old.1.read_exact(&mut came), "read");
        expect(came == text, true, "what waited in a connection");
        must(old.0.write_all(&text), "write");
        // This side closes first, and so keeps the addresses for a while.
        let (mut client, mut server) = connected(&listener);
        must(client.write_all(&text), "write");
        must(client.shutdown(Shutdown::Write), "shutdown");
        let mut came = Vec::new();
        must(server.read_to_end(&mut came), "read");
        expect(came == text, true, "what came through a new connection");

        looks += 1;
        let told = [&[number][..], &looks.to_ne_bytes()].concat();
        gets(&datagrams, (HOST, PORT), &told, true);
        gets(&shut, (HOST, SHUT), &told, number == 1);
        must(sender.send_to(&told, (FAR, PORT)), "send into the tunnel");
        tunnel.read_until(|packet| carries(packet, &told));
        let back = datagram((FAR, PORT), (NEAR, PORT), &told);
        must(tunnel.write(&back), "a packet out of the tunnel");
        comes(&sender, &told, true);

        let mut ttl = [0; 8];
        let length = must(setting.read_at(&mut ttl, 0), TTL);
        let wanted = format!("{}\n", OTHER_TTL + number);
        expect(&ttl[..length], wanted.as_bytes(), "a setting that was open");
        expect(
            machine.get(KEEPALIVE),
            (100 + number).to_string(),
            KEEPALIVE,
        );
        expect(machine.get(PORTS), ports.clone(), PORTS);
    }
}

/// Both ends of a new connection to `listener`, which does not wait.
fn connected(listener: &TcpListener) -> (TcpStream, TcpStream) {
    let to = must(listener.local_addr(), "getsockname");
    let client = must(TcpStream::connect(to), "connect");
    let until = Instant::now() + Duration::from_secs(5);
    let (server, peer) = loop {
        match listener.accept() {
            Err(why) if why.kind() == ErrorKind::WouldBlock && Instant::now() < until => {
                thread::sleep(Duration::from_millis(1));
            }
            accepted => break must(accepted, "a connection that somebody else has"),
        }
    };
    expect(
        peer,
        must(client.local_addr(), "getsockname"),
        "who connected",
    );
    must(server.set_nonblocking(false), "O_NONBLOCK");
    (client, server)
}

/// Sends `told` to `to`, at which `socket` is, and it does or does not come.
fn gets(socket: &UdpSocket, to: (Ipv4Addr, u16), told: &[u8], comes_there: bool) {
    let sender = must(UdpSocket::bind((HOST, 0)), "a sender");
    must(sender.send_to(told, to), "send");
    comes(socket, told, comes_there);
}

fn comes(socket: &UdpSocket, told: &[u8], is_sent: bool) {
    let wait = Duration::from_millis(if is_sent { 5000 } else { 100 });
    must(socket.set_read_timeout(Some(wait)), "SO_RCVTIMEO");
    let mut came = [0; 64];
    match socket.recv(&mut came) {
        Ok(length) => expect(
            (is_sent, &came[..length]),
            (true, told),
            "a datagram for this one",
        ),
        Err(why) if why.kind() == ErrorKind::WouldBlock => {
            expect(is_sent, false, "whether a datagram is lost")
        }
        Err(why) => fail(format!("receiving: {why}")),
    }
}

/// The network of a service, as a service manager has it that made it a private
/// one and a listener in that, which outlast the service.
struct Kept {
    machine: Machine,
    listener: TcpListener,
    service: Option<(Child, TcpStream)>,
}

impl Kept {
    const PLACE: (Ipv4Addr, u16) = (Ipv4Addr::LOCALHOST, PORT);

    fn new() -> Self {
        let machine = Machine::new();
        let listener = machine.on(|| TcpListener::bind(Self::PLACE));
        let listener = must(listener, "a listener of a service");
        must(listener.set_nonblocking(true), "O_NONBLOCK");
        let begin = || {
            let entered = call(Sys::setns, [machine.fd().into(), CLONE_NEWNET]);
            must(entered, "the network of the service");
            let stream = must(TcpStream::connect(Self::PLACE), "connect");
            move || must((&stream).write_all(b"alive"), "write of the service")
        };
        let child = Child::new("that is a service", begin);
        let (stream, _) = must(listener.accept(), "accept");
        must(stream.set_nonblocking(false), "O_NONBLOCK");
        let mut kept = Self {
            machine,
            listener,
            service: Some((child, stream)),
        };
        kept.hear();
        kept
    }

    fn hear(&mut self) {
        if let Some((_, stream)) = &mut self.service {
            let mut came = [0; 5];
            must(stream.read_exact(&mut came), "read of a service");
            expect(&came, b"alive", "what a service says");
        }
    }

    fn look(&mut self) {
        if let Some((child, _)) = &self.service {
            child.look();
        }
        self.hear();
        // Whoever is not in the namespace does not get through to it.
        let there = self.machine.on(|| connected(&self.listener));
        drop(there);
        expect(
            TcpStream::connect(Self::PLACE).is_err(),
            true,
            "whether the first namespace leads there",
        );
    }

    /// Its connection ends with it, and the namespace stays.
    fn end_service(&mut self) {
        let (child, mut stream) = self.service.take().expect("it ends once");
        child.end();
        expect(must(stream.read(&mut [0]), "read"), 0, "the end of it");
    }
}

/// A listener in a namespace that nothing else keeps.
struct Lone(TcpListener);

impl Lone {
    fn new() -> Self {
        let listener = Machine::new().on(|| TcpListener::bind((Ipv4Addr::LOCALHOST, PORT)));
        let listener = must(listener, "a listener that is alone");
        must(listener.set_nonblocking(true), "O_NONBLOCK");
        Self(listener)
    }

    fn look(&self) {
        /// The namespace of a socket.
        const SIOCGSKNS: u64 = 0x894c;
        let own = call(Sys::ioctl, [self.0.as_raw_fd() as u64, SIOCGSKNS, 0]);
        // SAFETY: the call made it for the caller alone.
        let own = unsafe { OwnedFd::from_raw_fd(must(own, "SIOCGSKNS") as i32) };
        let before = must(File::open("/proc/self/ns/net"), "the own namespace");
        let go = |to: u64| must(call(Sys::setns, [to, CLONE_NEWNET]), "setns");
        go(own.as_raw_fd() as u64);
        let ends = connected(&self.0);
        go(before.as_raw_fd() as u64);
        drop(ends);
    }
}

/// A namespace with cards of the machine, whose addresses, routes, rules,
/// nexthops and neighbors are of every sort.
fn with_cards() -> Machine {
    let first = Machine::of(1);
    let mut found = Vec::new();
    // One at the USB takes a moment to show up.
    eventually("the cards", || {
        found = first.names();
        found.retain(|name| name != "lo");
        found.len() >= CARDS
    });
    first.set(QUEUES, QUEUE);
    let machine = Machine::new();
    let fd = machine.fd().to_ne_bytes();
    let there = ["inside0", "inside1"];
    // The first one stays, as the machine has it.
    for (name, inside) in found[1..].iter().zip(there) {
        let attributes = [(IFLA_NET_NS_FD, &fd[..]), (IFLA_IFNAME, inside.as_bytes())];
        expect(first.change(name, &attributes), 0, "a card goes elsewhere");
        machine.set(&format!("ipv6/conf/{inside}/accept_ra"), 0);
        machine.raise(inside);
    }
    // No nexthop leads by one before.
    eventually("the links of the cards", || {
        there.iter().all(|name| machine.runs(name))
    });
    for name in there {
        // One with several rings has a queue for each, below `mq`.
        let mut queues = machine.kinds_of_queues(name);
        queues.retain(|kind| kind != "mq");
        let is_set = !queues.is_empty() && queues.iter().all(|kind| kind == QUEUE);
        expect(is_set, true, "cards with the queues of the setting");
    }
    paths::set_up(&machine, there[0], there[1]);
    machine
}

/// With an interface there that has no place in the record they cannot go on.
fn refuse(machine: &Machine) {
    expect(machine.add("wireguard", "wg0", &[], &[]), 0, "WireGuard");
    expect(next::reboot(), Err(EBUSY), "leaving with WireGuard");
    expect(machine.remove("wg0"), 0, "WireGuard goes");
}

/// Has `machine` know `other` by `number`.
fn give(machine: &Machine, other: &Machine, number: i32) {
    let (number, fd) = (number.to_ne_bytes(), other.fd().to_ne_bytes());
    let attributes = [(NETNSA_NSID, &number[..]), (NETNSA_FD, &fd)];
    let given = machine.ask(RTM_NEWNSID, 0, &ANY, &attributes);
    expect(given, 0, "a number for a namespace");
}

/// By what number `machine` knows `other`.
fn number_of(machine: &Machine, other: &Machine) -> i32 {
    let fd = other.fd().to_ne_bytes();
    let request = Request::new(RTM_GETNSID, 0, 3, &ANY);
    with(request, &[(NETNSA_FD, &fd)]).send(&machine.netlink);
    let answers = netlink::receive(&machine.netlink);
    let number = answers
        .first()
        .and_then(|it| it.attr(ANY.len(), NETNSA_NSID));
    i32::from_ne_bytes(number.expect("a number").try_into().unwrap())
}

/// Adds to `all` what the kernel says of `machine`, which is that of `whose`.
fn describe(whose: &str, machine: &Machine, all: &mut BTreeMap<String, String>) {
    let said = paths::look(machine).same.into_iter();
    all.extend(said.map(|(name, value)| (format!("{whose}: {name}"), value)));
    for name in machine.names() {
        let number = machine.index(&name);
        let mtu = machine.on(|| {
            let path = format!("/proc/sys/net/ipv6/conf/{name}/mtu");
            must(fs::read_to_string(&path), &path)
        });
        let queues = machine.kinds_of_queues(&name);
        let link = format!("number {number}, MTU {}, queues {queues:?}", mtu.trim());
        all.insert(format!("{whose}: {name}"), link);
    }
    for name in [KEEPALIVE, PORTS, "core/optmem_max", "ipv4/ip_forward"] {
        all.insert(format!("{whose}: {name}"), machine.get(name));
    }
}

/// Names all that differs before it fails, as each try takes long.
fn compare(before: &BTreeMap<String, String>, after: &BTreeMap<String, String>) {
    let mut is_same = true;
    for name in before.keys().chain(after.keys()) {
        let (before, after) = (before.get(name), after.get(name));
        if before != after {
            say(&format!("{name} is {after:?} and not {before:?}"));
            is_same = false;
        }
    }
    if !is_same {
        fail("a network is not as it was");
    }
}
