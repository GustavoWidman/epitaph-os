//! A rule leaves packets to a program, which says over netlink what becomes of
//! each: it goes on behind the rule, with another mark, other bytes or to
//! another queue, or it ends. A queue has room for so many, belongs to one
//! socket on one machine, and what waits in it ends with the socket, the
//! chains or the interface it needs.

use std::io::ErrorKind;
use std::net::UdpSocket;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use cases::cpu::{pin, usable};
use cases::fail;
use cases::identity::expect;
use cases::namespaces::{map_to_root, must, unshare, CLONE_NEWNET, CLONE_NEWUSER};
use cases::net::AF_INET;
use cases::netlink::IFLA_ADDRESS;
use cases::networks::*;
use cases::nftables::*;
use cases::packet_queues::{self as queues, Queue, Waiting, ACCEPTS, DROPS, REPEATS};
use cases::raw::{EBUSY, EINVAL, ENOENT, EPERM};
use cases::tunnel::checksum;

const TCP: u8 = 6;
const UDP: u8 = 17;
const PORT: u16 = 4000;
/// `NF_STOP`
const STOPS: u32 = 5;
/// `NF_VERDICT_FLAG_QUEUE_BYPASS`
const OR_GOES_ON: u32 = 0x8000;
const PATIENCE: Duration = Duration::from_secs(3);

fn main() {
    at_once(&[
        ("verdicts", verdicts),
        ("contents", contents),
        ("batches", batches),
        ("nobody", nobody),
        ("full", full),
        ("several", several),
        ("owners", owners),
        ("ends", ends),
        ("forwarded", forwarded),
        ("sent", sent),
        ("streams", streams),
        ("bridged", bridged),
        ("owned", owned),
        ("target", target),
    ]);
}

/// A socket at `address` of `machine`.
fn socket(machine: &Machine, address: &str) -> UdpSocket {
    let socket = must(machine.on(|| UdpSocket::bind(address)), "a datagram socket");
    must(socket.set_read_timeout(Some(PATIENCE)), "a timeout");
    socket
}

/// The next datagram of `socket`.
fn text(socket: &UdpSocket) -> String {
    let mut bytes = [0; 2048];
    let length = must(socket.recv(&mut bytes), "a datagram");
    String::from_utf8_lossy(&bytes[..length]).into()
}

/// Checks that nothing came to `socket`.
fn silent(socket: &UdpSocket) {
    must(socket.set_nonblocking(true), "O_NONBLOCK");
    let got = socket.recv(&mut [0; 64]).map_err(|error| error.kind());
    expect(got, Err(ErrorKind::WouldBlock), "what comes to a socket");
    must(socket.set_nonblocking(false), "O_NONBLOCK");
}

/// A machine that sends datagrams to itself.
struct Here {
    machine: Machine,
    to: UdpSocket,
    from: UdpSocket,
}

impl Here {
    fn new(rules: Batch) -> Here {
        let machine = Machine::new();
        rules.load(&machine);
        Here {
            to: socket(&machine, &format!("127.0.0.1:{PORT}")),
            from: socket(&machine, "127.0.0.1:0"),
            machine,
        }
    }

    fn send(&self, text: &str) {
        self.send_to(PORT, text);
    }

    fn send_to(&self, port: u16, text: &str) {
        let sent = self.from.send_to(text.as_bytes(), ("127.0.0.1", port));
        expect(must(sent, "a datagram"), text.len(), "bytes sent");
    }

    fn counts<const N: usize>(&self, names: [&str; N]) -> [u64; N] {
        names.map(|name| packets(&self.machine, name))
    }

    /// How many packets wait in `queue`, and how many it and its socket had no
    /// room for.
    fn state(&self, queue: &Queue) -> [u32; 3] {
        let shown = queue.shown(&self.machine).expect("a line of the queue");
        [shown[2], shown[5], shown[6]]
    }
}

/// Rules that leave datagrams to [`PORT`] to queue 5 when they come in.
fn asking(flags: u16) -> Batch {
    let first = ("filter", INPUT, 0);
    let rule = [to_port(UDP, PORT), queue(5, 1, flags)];
    Batch::new()
        .table()
        .base("first", first, ACCEPT)
        .rule("first", &rule)
}

/// `packet` of UDP over IPv4 with `text`.
fn with_text(packet: &[u8], text: &str) -> Vec<u8> {
    let mut packet = [&packet[..28], text.as_bytes()].concat();
    let length = packet.len() as u16;
    packet[2..4].copy_from_slice(&length.to_be_bytes());
    packet[24..26].copy_from_slice(&(length - 20).to_be_bytes());
    // No sum of the datagram.
    packet[26..28].fill(0);
    with_sum(packet)
}

/// `packet` with the sum of its header of IPv4.
fn with_sum(mut packet: Vec<u8>) -> Vec<u8> {
    packet[10..12].fill(0);
    let sum = checksum(&packet[..20]);
    packet[10..12].copy_from_slice(&sum.to_be_bytes());
    packet
}

/// Checks that `packet` ends with `text`.
fn says(packet: &Waiting, text: &str) {
    let payload = packet.payload();
    let end = &payload[payload.len().saturating_sub(text.len())..];
    expect(String::from_utf8_lossy(end), text.into(), "a packet");
}

/// Each verdict has a packet go on where it says.
fn verdicts() {
    let to_it = || to_port(UDP, PORT);
    let rules = ["seven", "asked", "behind", "nine", "later"]
        .into_iter()
        .fold(Batch::new().table(), Batch::counter)
        .base("first", ("filter", INPUT, 0), ACCEPT)
        .base("later", ("filter", INPUT, 10), ACCEPT)
        .rule("first", &[marked(7), count("seven"), verdict(ACCEPT, "")])
        .rule("first", &[to_it(), count("asked"), queue(5, 1, 0)])
        .rule("first", &[to_it(), count("behind")])
        .rule("later", &[marked(9), count("nine")])
        .rule("later", &[to_it(), count("later")]);
    let here = Here::new(rules);
    let five = Queue::bind(&here.machine, 5);
    let six = Queue::bind(&here.machine, 6);

    here.send("one");
    let one = five.next();
    says(&one, "one");
    expect(one.payload().len(), 31, "the length of a packet");
    expect(one.hook(), INPUT, "the hook");
    let device = Some(here.machine.index("lo") as u32);
    expect(one.number(queues::INPUT_DEVICE), device, "where it came in");
    expect(one.number(queues::OUTPUT_DEVICE), None, "where it goes out");
    expect(one.number(queues::MARK), None, "the mark");
    silent(&here.to);
    expect(here.counts(["asked", "later"]), [1, 0], "a packet waits");
    five.say(&one, ACCEPTS);
    expect(text(&here.to), "one".into(), "an accepted packet");
    let counts = here.counts(["asked", "behind", "later"]);
    expect(
        counts,
        [1, 0, 1],
        "an accepted packet goes on with the chain",
    );
    let again = five.try_say(one.id(), ACCEPTS, &[]);
    expect(again, ENOENT, "a packet that waits no more");

    here.send("two");
    let two = five.next();
    five.say_with(&two, ACCEPTS, &[(queues::MARK, &9u32.to_be_bytes())]);
    expect(text(&here.to), "two".into(), "a marked packet");
    expect(here.counts(["nine", "later"]), [1, 2], "a marked packet");

    here.send("three");
    let three = five.next();
    five.say_with(&three, REPEATS, &[(queues::MARK, &7u32.to_be_bytes())]);
    expect(text(&here.to), "three".into(), "a packet once more");
    let counts = here.counts(["seven", "asked", "later"]);
    expect(counts, [1, 3, 3], "the same chain once more");

    here.send("four");
    let four = five.next();
    for verdict in [2, 6, 0xff] {
        let refused = five.try_say(four.id(), verdict, &[]);
        expect(refused, EINVAL, "what is no verdict");
    }
    five.say(&four, DROPS);
    silent(&here.to);

    here.send("five");
    let last = five.next();
    five.say(&last, STOPS);
    expect(text(&here.to), "five".into(), "a packet that is through");
    expect(here.counts(["asked", "later"]), [5, 3], "no other chain");

    here.send("six");
    let packet = five.next();
    five.say(&packet, queues::to_queue(6));
    let packet = six.next();
    says(&packet, "six");
    silent(&here.to);
    six.say(&packet, ACCEPTS);
    expect(text(&here.to), "six".into(), "a packet of another queue");

    for (more, comes) in [(0, false), (OR_GOES_ON, true)] {
        here.send("seven");
        let packet = five.next();
        five.say(&packet, queues::to_queue(7) | more);
        match comes {
            true => expect(text(&here.to), "seven".into(), "a queue passed by"),
            false => silent(&here.to),
        }
    }

    here.send("eight");
    let packet = five.next();
    let other = with_text(&packet.payload(), "another text");
    five.say_with(&packet, ACCEPTS, &[(queues::PAYLOAD, &other)]);
    expect(text(&here.to), "another text".into(), "a changed packet");
    here.send("nine and more");
    let packet = five.next();
    let other = with_text(&packet.payload(), "less");
    five.say_with(&packet, ACCEPTS, &[(queues::PAYLOAD, &other)]);
    expect(text(&here.to), "less".into(), "a shorter packet");
    here.send("ten");
    let packet = five.next();
    let longer = [with_text(&packet.payload(), "text"), vec![0; 8]].concat();
    five.say_with(&packet, ACCEPTS, &[(queues::PAYLOAD, &longer)]);
    silent(&here.to);
    expect(here.state(&five), [0, 0, 0], "a queue at the end");
}

/// A program hears as much of a packet as it asks for.
fn contents() {
    // Connections are followed where a rule asks for them.
    let own = [
        to_port(UDP, PORT + 1),
        in_state(1 << 3),
        queue(6, 1, BYPASS),
    ];
    let rules = asking(0)
        .base("out", ("filter", OUTPUT, 0), ACCEPT)
        .rule("out", &own);
    let here = Here::new(rules);
    let queue = Queue::bind(&here.machine, 5);
    queue.copies(20);
    here.send("one");
    let packet = queue.next();
    expect(packet.payload().len(), 20, "a piece of a packet");
    let whole = packet.number(queues::WHOLE_LENGTH);
    expect(whole, Some(31), "the length of all of it");
    expect(packet.attribute(queues::USER), None, "a user");
    let shown = queue.shown(&here.machine).unwrap();
    expect(shown.len(), 9, "the columns of a queue");
    expect(&shown[2..], &[1, 2, 20, 0, 0, 1, 1], "a queue");
    queue.say(&packet, ACCEPTS);
    expect(text(&here.to), "one".into(), "a packet seen in part");

    const ONLY_ATTRIBUTES: [u8; 5] = [0, 0, 0, 0, 1];
    let code = queue.configure(&[(2, &ONLY_ATTRIBUTES)]);
    expect(code, 0, "a copy mode");
    here.send("two");
    let packet = queue.next();
    expect(packet.attribute(queues::PAYLOAD), None, "a payload");
    queue.say(&packet, ACCEPTS);
    expect(text(&here.to), "two".into(), "a packet not seen");

    let to = socket(&here.machine, &format!("127.0.0.1:{}", PORT + 1));
    let own = Queue::bind(&here.machine, 6);
    own.flags(queues::UID_GID | queues::CONNTRACK);
    here.send_to(PORT + 1, "three");
    let packet = own.next();
    expect(packet.hook(), OUTPUT, "the hook");
    expect(packet.number(queues::USER), Some(0), "whose it is");
    const NEW: u32 = 2;
    let state = packet.number(queues::CONNECTION_STATE);
    expect(state, Some(NEW), "the state of its connection");
    let connection = packet.attribute(queues::CONNECTION);
    expect(connection.is_some(), true, "its connection");
    own.say(&packet, ACCEPTS);
    expect(text(&to), "three".into(), "an own packet");

    expect(own.configure(&[(5, &[0; 4])]), EINVAL, "flags of no mask");
    expect(own.configure(&[]), 0, "nothing");
}

/// One verdict is for all packets up to one.
fn batches() {
    let here = Here::new(asking(0));
    let queue = Queue::bind(&here.machine, 5);
    for text in ["one", "two", "three"] {
        here.send(text);
    }
    let [_, two, three] = [(); 3].map(|()| queue.next());
    expect(here.state(&queue), [3, 0, 0], "a queue of three");
    queue.say_all(&two, ACCEPTS, &[]);
    expect(text(&here.to), "one".into(), "the first of a batch");
    expect(text(&here.to), "two".into(), "the last of a batch");
    silent(&here.to);
    expect(here.state(&queue), [1, 0, 0], "what is behind a batch");
    queue.say_all(&three, DROPS, &[]);
    silent(&here.to);
    expect(here.state(&queue), [0, 0, 0], "a queue at the end");
}

/// A packet for a queue without a program ends, or goes on if the rule says
/// so.
fn nobody() {
    let strict = [to_port(UDP, PORT + 1), queue(5, 1, 0)];
    let here = Here::new(asking(BYPASS).rule("first", &strict));
    let to = socket(&here.machine, &format!("127.0.0.1:{}", PORT + 1));
    let both = |text: &str| {
        here.send_to(PORT + 1, text);
        here.send(text);
    };
    both("one");
    expect(text(&here.to), "one".into(), "a queue passed by");
    silent(&to);
    let queue = Queue::bind(&here.machine, 5);
    both("two");
    for _ in 0..2 {
        let packet = queue.next();
        silent(&here.to);
        queue.say(&packet, ACCEPTS);
    }
    expect(text(&here.to), "two".into(), "a queue somebody reads");
    expect(text(&to), "two".into(), "a queue somebody reads");
    expect(queue.command(queues::UNBIND), 0, "the end of a queue");
    expect(queue.shown(&here.machine).is_none(), true, "no queue");
    both("three");
    expect(text(&here.to), "three".into(), "a queue passed by");
    silent(&to);
}

/// What a queue has no room for ends, or goes on if the program says so.
fn full() {
    let here = Here::new(asking(0));
    let queue = Queue::bind(&here.machine, 5);
    queue.holds(2);
    for text in ["one", "two", "three", "four"] {
        here.send(text);
    }
    let waiting = [(); 2].map(|()| queue.next());
    expect(queue.now().is_none(), true, "no room for a third");
    expect(here.state(&queue), [2, 2, 0], "a full queue");
    silent(&here.to);
    queue.flags(queues::FAIL_OPEN);
    here.send("five");
    expect(text(&here.to), "five".into(), "past a full queue");
    expect(here.state(&queue), [2, 2, 0], "a full queue");
    for packet in &waiting {
        queue.say(packet, ACCEPTS);
    }
    expect(text(&here.to), "one".into(), "what waited");
    expect(text(&here.to), "two".into(), "what waited");
    here.send("six");
    let packet = queue.next();
    says(&packet, "six");
    queue.say(&packet, ACCEPTS);
    expect(text(&here.to), "six".into(), "room again");
}

/// Packets are spread over queues, those of two addresses to the same one or
/// those of a CPU.
fn several() {
    let by_cpu = [to_port(UDP, PORT + 1), queue(7, 2, FANOUT)];
    let rules = Batch::new()
        .table()
        .base("out", ("filter", OUTPUT, 0), ACCEPT)
        .rule("out", &[to_port(UDP, PORT), queue(5, 2, 0)])
        .rule("out", &by_cpu);
    let here = Here::new(rules);
    let queues = [5, 6, 7, 8].map(|number| Queue::bind(&here.machine, number));
    let which = || {
        let came: Vec<_> = queues
            .iter()
            .filter_map(|queue| {
                let packet = queue.now()?;
                queue.say(&packet, ACCEPTS);
                Some(queue.number())
            })
            .collect();
        expect(came.len(), 1, "queues with the packet");
        came[0]
    };
    let mut seen = [0; 2];
    for host in 1..=32 {
        let from = socket(&here.machine, &format!("127.0.1.{host}:0"));
        let send = || {
            let sent = from.send_to(b"text", ("127.0.0.1", PORT));
            must(sent, "a datagram");
            which()
        };
        let first = send();
        expect(send(), first, "the queue of two addresses");
        seen[usize::from(first) - 5] += 1;
    }
    if seen.contains(&0) {
        fail(format!("the addresses are spread like {seen:?}"));
    }
    for cpu in usable() {
        pin(cpu);
        here.send_to(PORT + 1, "text");
        let expected = 7 + cpu as u16 % 2;
        expect(which(), expected, "the queue of a CPU");
    }
}

/// A queue has one owner, and one of the same number on another machine has
/// nothing to do with it.
fn owners() {
    let [here, there] = [(); 2].map(|()| Here::new(asking(0)));
    let queue = Queue::bind(&here.machine, 5);
    expect(queue.command(queues::BIND), EBUSY, "binding it again");
    let another = Queue::try_bind(&here.machine, 5).err();
    expect(another, Some(EPERM), "binding what another has");
    here.send("here");
    there.send("lost");
    let packet = queue.next();
    let other = Queue::bind(&there.machine, 5);
    expect(
        other.now().is_none(),
        true,
        "nothing from the other machine",
    );
    let refused = other.try_say(packet.id(), ACCEPTS, &[]);
    expect(refused, ENOENT, "a packet of the other machine");
    there.send("there");
    let second = other.next();
    says(&second, "there");
    other.say(&second, ACCEPTS);
    queue.say(&packet, ACCEPTS);
    expect(text(&here.to), "here".into(), "a packet here");
    expect(text(&there.to), "there".into(), "a packet there");
}

/// A packet waits as long as its program, the chains and their machine are
/// there.
fn ends() {
    let here = Here::new(asking(0));
    let queue = Queue::bind(&here.machine, 5);
    here.send("one");
    queue.next();
    drop(queue);
    silent(&here.to);

    // Other rules in the same chains leave alone what waits.
    let queue = Queue::bind(&here.machine, 5);
    here.send("two");
    let packet = queue.next();
    let port = [to_port(UDP, PORT), verdict(DROP, "")];
    let other = Batch::new().flush("first").rule("first", &port);
    other.load(&here.machine);
    expect(here.state(&queue), [1, 0, 0], "a queue beside new rules");
    queue.say(&packet, ACCEPTS);
    expect(
        text(&here.to),
        "two".into(),
        "a packet that outlived a rule",
    );

    let rule = [to_port(UDP, PORT), cases::nftables::queue(5, 1, 0)];
    let same = Batch::new().flush("first").rule("first", &rule);
    same.load(&here.machine);
    here.send("three");
    let packet = queue.next();
    Batch::new().forget().load(&here.machine);
    expect(here.state(&queue), [0, 0, 0], "a queue without chains");
    let refused = queue.try_say(packet.id(), ACCEPTS, &[]);
    expect(refused, ENOENT, "a packet of a chain that is gone");
    silent(&here.to);
}

/// Machines `left` and `right` with `router` between them.
struct Routed {
    left: Machine,
    router: Machine,
    right: Machine,
}

impl Routed {
    fn new() -> Routed {
        let [left, router, right] = [(); 3].map(|()| Machine::new());
        left.join("up", &router, "left");
        right.join("up", &router, "right");
        for (machine, name, address) in [
            (&left, "up", "10.1.0.2/24"),
            (&router, "left", "10.1.0.1/24"),
            (&router, "right", "10.2.0.1/24"),
            (&right, "up", "10.2.0.2/24"),
            (&left, "up", "fd01::2/64"),
            (&router, "left", "fd01::1/64"),
            (&router, "right", "fd02::1/64"),
            (&right, "up", "fd02::2/64"),
        ] {
            machine.address(name, address);
        }
        router.set("ipv4/ip_forward", 1);
        router.set("ipv6/conf/all/forwarding", 1);
        for (machine, network) in [(&left, 1), (&right, 2)] {
            machine.route("default", &format!("10.{network}.0.1"));
            machine.route("default6", &format!("fd0{network}::1"));
        }
        Routed {
            left,
            router,
            right,
        }
    }
}

/// A packet on its way through a router keeps its devices, its connection and
/// its way.
fn forwarded() {
    let net = Routed::new();
    Batch::new()
        .table()
        .base("through", ("filter", FORWARD, 0), ACCEPT)
        .rule("through", &[to_port(UDP, PORT), queue(5, 1, 0)])
        .base("out", ("nat", POSTROUTING, SOURCE), ACCEPT)
        .rule("out", &[out_by("right"), masquerade()])
        .load(&net.router);
    let queue = Queue::bind(&net.router, 5);
    queue.flags(queues::CONNTRACK);
    let devices = ["left", "right"].map(|name| Some(net.router.index(name) as u32));
    for (any, to, router) in [
        ("0.0.0.0:0", "10.2.0.2", "10.2.0.1"),
        ("[::]:0", "fd02::2", "fd02::1"),
    ] {
        let from = socket(&net.left, any);
        let there = net.right.on(|| UdpSocket::bind((to, PORT)));
        let there = must(there, "a datagram socket");
        must(there.set_read_timeout(Some(PATIENCE)), "a timeout");
        must(from.send_to(b"one", (to, PORT)), "a datagram");
        let packet = queue.next();
        expect(packet.hook(), FORWARD, "the hook");
        let seen = [queues::INPUT_DEVICE, queues::OUTPUT_DEVICE].map(|kind| packet.number(kind));
        expect(seen, devices, "its devices");
        let connection = packet.attribute(queues::CONNECTION);
        expect(connection.is_some(), true, "its connection");
        silent(&there);
        queue.say(&packet, ACCEPTS);
        let mut bytes = [0; 64];
        let (length, sender) = must(there.recv_from(&mut bytes), "a datagram");
        expect(&bytes[..length], b"one", "what came through");
        expect(sender.ip().to_string(), router.into(), "who sent it");
        must(there.send_to(b"back", sender), "an answer");
        expect(text(&from), "back".into(), "an answer");
    }

    let from = socket(&net.left, "0.0.0.0:0");
    must(from.send_to(b"one", ("10.2.0.2", PORT)), "a datagram");
    let packet = queue.next();
    net.router.lower("right");
    let waiting = || queue.shown(&net.router).expect("a queue")[2];
    eventually("a queue without the interface", || waiting() == 0);
    let refused = queue.try_say(packet.id(), ACCEPTS, &[]);
    expect(refused, ENOENT, "a packet of an interface that is down");
}

/// An own packet that a program sends elsewhere leaves by the interface that
/// leads there.
fn sent() {
    let [left, here, right] = [(); 3].map(|()| Machine::new());
    left.join("up", &here, "left");
    right.join("up", &here, "right");
    for (machine, name, address) in [
        (&left, "up", "10.1.0.2/24"),
        (&here, "left", "10.1.0.1/24"),
        (&here, "right", "10.2.0.1/24"),
        (&right, "up", "10.2.0.2/24"),
    ] {
        machine.address(name, address);
    }
    Batch::new()
        .table()
        .base("out", ("filter", OUTPUT, 0), ACCEPT)
        .rule("out", &[to_port(UDP, PORT), queue(5, 1, 0)])
        .load(&here);
    let queue = Queue::bind(&here, 5);
    let to = [
        socket(&left, &format!("10.1.0.2:{PORT}")),
        socket(&right, &format!("10.2.0.2:{PORT}")),
    ];
    let from = socket(&here, "0.0.0.0:0");
    must(from.send_to(b"one", ("10.1.0.2", PORT)), "a datagram");
    let packet = queue.next();
    queue.say(&packet, ACCEPTS);
    expect(text(&to[0]), "one".into(), "an own packet");
    must(from.send_to(b"two", ("10.1.0.2", PORT)), "a datagram");
    let packet = queue.next();
    let mut other = with_text(&packet.payload(), "two");
    other[12..20].copy_from_slice(&[10, 2, 0, 1, 10, 2, 0, 2]);
    let other = with_sum(other);
    queue.say_with(&packet, ACCEPTS, &[(queues::PAYLOAD, &other)]);
    expect(text(&to[1]), "two".into(), "a packet sent elsewhere");
    silent(&to[0]);
}

/// Accepts all packets until `done`, and returns the length of the longest.
fn accept_all(queue: Queue, done: Arc<AtomicBool>) -> usize {
    let mut longest = 0;
    while !done.load(Ordering::Relaxed) {
        if let Some(packet) = queue.within(10) {
            longest = longest.max(packet.payload().len());
            queue.say_quickly(&packet, ACCEPTS);
        }
    }
    longest
}

/// Streams come through a queue as they were sent, in segments as the link
/// takes them or in the large ones they were sent as.
fn streams() {
    const MTU: usize = 1500;
    let net = Routed::new();
    Batch::new()
        .table()
        .base("through", ("filter", FORWARD, 0), ACCEPT)
        .rule("through", &[protocol(TCP), queue(5, 1, 0)])
        .load(&net.router);
    for whole in [false, true] {
        for address in ["10.2.0.2", "fd02::2"] {
            let queue = Queue::bind(&net.router, 5);
            if whole {
                queue.flags(queues::GSO);
            }
            let done = Arc::new(AtomicBool::new(false));
            let decider = std::thread::spawn({
                let done = done.clone();
                move || accept_all(queue, done)
            });
            net.left.streams(&net.right, address, 4 << 20);
            done.store(true, Ordering::Relaxed);
            let longest = decider.join().unwrap();
            expect(longest > MTU, whole, "a packet longer than the link takes");
        }
    }
}

/// A frame that a bridge passes on waits with its header.
fn bridged() {
    let [left, middle, right] = [(); 3].map(|()| Machine::new());
    expect(middle.add("bridge", "br", &[], &[]), 0, "a bridge");
    middle.raise("br");
    for (machine, port, address) in [
        (&left, "left", "10.1.0.1/24"),
        (&right, "right", "10.1.0.2/24"),
    ] {
        middle.join(port, machine, "up");
        expect(middle.enslave(port, "br"), 0, "a port");
        machine.address("up", address);
    }
    expect(
        left.reaches(&right, "10.1.0.2", PATIENCE),
        true,
        "a way over the bridge",
    );
    Batch::of_family(BRIDGE)
        .table()
        .counter("later")
        .base("through", ("filter", FORWARD, 0), ACCEPT)
        .rule("through", &[to_port(UDP, PORT), queue(5, 1, 0)])
        .base("later", ("filter", FORWARD, 10), ACCEPT)
        .rule("later", &[to_port(UDP, PORT), count("later")])
        .load(&middle);
    let queue = Queue::bind(&middle, 5);
    let to = socket(&right, &format!("10.1.0.2:{PORT}"));
    let from = socket(&left, "0.0.0.0:0");
    let send = |text: &str| {
        let sent = from.send_to(text.as_bytes(), ("10.1.0.2", PORT));
        must(sent, "a datagram");
        let packet = queue.next();
        says(&packet, text);
        packet
    };
    let packet = send("one");
    expect(packet.hook(), FORWARD, "the hook");
    for (kind, port) in [(queues::INPUT_PORT, "left"), (queues::OUTPUT_PORT, "right")] {
        let index = Some(middle.index(port) as u32);
        expect(packet.number(kind), index, "a port of the bridge");
    }
    let header = packet.attribute(queues::LINK_HEADER);
    let header = header.expect("the header of a frame");
    let macs = [&right, &left].map(|machine| machine.link("up").attr(16, IFLA_ADDRESS).unwrap());
    let expected = [&macs.concat()[..], &[8, 0]].concat();
    expect(&header, &expected, "the header of a frame");
    silent(&to);
    queue.say(&packet, ACCEPTS);
    expect(text(&to), "one".into(), "a frame");
    expect(
        packets_of_family(BRIDGE, &middle, "later"),
        1,
        "later rules",
    );
    let packet = send("two");
    queue.say(&packet, DROPS);
    // Its header may change, and nothing of what is in it.
    let packet = send("three");
    let other = with_text(&packet.payload(), "another text");
    queue.say_with(&packet, ACCEPTS, &[(queues::PAYLOAD, &other)]);
    let packet = send("four");
    let elsewhere = [&[2; 6], &header[6..]].concat();
    queue.say_with(&packet, ACCEPTS, &[(queues::LINK_HEADER, &elsewhere)]);
    let packet = send("five");
    queue.say(&packet, ACCEPTS);
    expect(text(&to), "five".into(), "the next frame for this machine");
    let count = packets_of_family(BRIDGE, &middle, "later");
    expect(count, 3, "frames that went on");
}

/// In a network of a user's own, a program decides about packets and leaves
/// their bytes alone.
fn owned() {
    must(unshare(CLONE_NEWUSER | CLONE_NEWNET), "unshare");
    map_to_root(0, 0);
    let here = Here::new(asking(0));
    let queue = Queue::bind(&here.machine, 5);
    here.send("one");
    let packet = queue.next();
    queue.say_with(&packet, ACCEPTS, &[(queues::MARK, &[0, 0, 0, 1])]);
    expect(text(&here.to), "one".into(), "an accepted packet");
    here.send("two");
    let packet = queue.next();
    let other = with_text(&packet.payload(), "another text");
    queue.say_with(&packet, ACCEPTS, &[(queues::PAYLOAD, &other)]);
    silent(&here.to);
}

/// The target of iptables does what the expression does.
fn target() {
    const IPV4: u8 = AF_INET as u8;
    /// `struct xt_NFQ_info_v3`
    fn asks(first: u16, count: u16, flags: u16) -> Vec<Vec<u8>> {
        let info = [first, count, flags].map(u16::to_ne_bytes).concat();
        // iptables sends as many bytes as a struct with padding has.
        extension("target", "NFQUEUE", 3, &[&info[..], &[0, 0]].concat())
    }
    let rules = Batch::named(IPV4, "filter")
        .table()
        .base("OUTPUT", ("filter", OUTPUT, 0), ACCEPT)
        .rule("OUTPUT", &[to_port(UDP, PORT), asks(5, 1, 0)])
        .rule("OUTPUT", &[to_port(UDP, PORT + 1), asks(7, 1, 1)])
        .rule("OUTPUT", &[to_port(UDP, PORT + 2), asks(5, 2, 2)]);
    let here = Here::new(rules);
    let queues = [5, 6].map(|number| Queue::bind(&here.machine, number));
    here.send("one");
    let packet = queues[0].next();
    silent(&here.to);
    queues[0].say(&packet, ACCEPTS);
    expect(text(&here.to), "one".into(), "an accepted packet");
    let to = socket(&here.machine, &format!("127.0.0.1:{}", PORT + 1));
    here.send_to(PORT + 1, "two");
    expect(text(&to), "two".into(), "a queue passed by");
    let to = socket(&here.machine, &format!("127.0.0.1:{}", PORT + 2));
    for cpu in usable() {
        pin(cpu);
        here.send_to(PORT + 2, "three");
        let queue = &queues[cpu % 2];
        let packet = queue.next();
        queue.say(&packet, ACCEPTS);
        expect(text(&to), "three".into(), "the queue of a CPU");
    }
}
