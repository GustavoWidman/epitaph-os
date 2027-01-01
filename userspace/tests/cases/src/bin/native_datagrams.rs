// standalone: Carries an Epitaph ELF note.
//! Sockets of datagrams that a queue serves: runs that arrive, are sent and are
//! sent on, what gets lost or does not get there, and a socket that goes from
//! one process to another.

use std::{
    collections::{HashMap, VecDeque},
    io::ErrorKind,
    net::{SocketAddr, TcpListener, UdpSocket},
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    thread,
    time::Duration,
};

use cases::{
    fail,
    identity::{expect, isolated, must},
    landlock::{limited, Rules},
    net::{set_int, IPPROTO_IP, IP_TOS, SOL_SOCKET, SO_RCVBUF, SO_SNDBUF},
    networks::{read_message, Machine},
    sys,
    turns::{noise, Turns},
};
use epitaph::*;

epitaph::native!();

const IPPROTO_UDP: i32 = 17;
const UDP_SEGMENT: i32 = 103;
const IP_MTU_DISCOVER: i32 = 10;
const PMTUDISC_DONT: i32 = 0;
const PMTUDISC_DO: i32 = 2;
const IP_RECVTOS: i32 = 13;

const EACCES: u32 = 13;
const EBUSY: i32 = 16;
const EINVAL: u32 = 22;
const ENOTSOCK: i32 = 88;
const EDESTADDRREQ: u32 = 89;
const EMSGSIZE: u32 = 90;
const EAFNOSUPPORT: u32 = 97;
const ENETUNREACH: u32 = 101;
const ENOBUFS: u32 = 105;
const ECONNREFUSED: u32 = 111;

fn main() {
    drop(Turns::new(1 << 20));
    for (own, near) in [
        ("127.0.0.1:0", "127.0.0.1"),
        ("[::1]:0", "::1"),
        ("[::]:0", "127.0.0.1"),
    ] {
        answers_whoever_sent(own, near);
    }
    forwards_for_many();
    has_runs_whole();
    has_empty_and_long_ones();
    keeps_the_marks_of_a_network();
    says_what_was_lost();
    waits_for_credit();
    says_that_nobody_is_there();
    refuses();
    goes_to_another_process();
    leaves_each_datagram_to_others();
    limited("in a domain", sends_where_it_may);
    isolated(answers_what_all_got);
    isolated(minds_the_path);
    isolated(waits_for_a_slow_link);
}

fn bind(address: &str) -> UdpSocket {
    let socket = must(UdpSocket::bind(address), "bind");
    let timeout = Some(Duration::from_secs(5));
    must(socket.set_read_timeout(timeout), "a timeout");
    socket
}

fn address(socket: &UdpSocket) -> SocketAddr {
    must(socket.local_addr(), "an address")
}

/// A socket that sends to `peer` alone.
fn connected(own: &str, peer: SocketAddr) -> UdpSocket {
    let socket = bind(own);
    must(socket.connect(peer), "connect");
    socket
}

fn receive(socket: &UdpSocket) -> Vec<u8> {
    let mut room = vec![0; 1 << 16];
    let length = must(socket.recv(&mut room), "a datagram");
    room.truncate(length);
    room
}

/// Has each send of `socket` be datagrams of `each` bytes.
fn cut(socket: &UdpSocket, each: usize) {
    let set = set_int(socket, IPPROTO_UDP, UDP_SEGMENT, each as i32);
    must(set, "UDP_SEGMENT");
}

/// The next run of `turns`, whatever its datagrams.
fn run(turns: &mut Turns) -> (Event, Label) {
    let event = turns.expect(RUN, "datagrams");
    let label = turns.label(&event);
    (event, label)
}

/// Which op was refused, and how many datagrams it had.
fn refused(event: &Event) -> (u32, u32) {
    (event.at as u32, (event.at >> 32) as u32)
}

fn answers_whoever_sent(own: &str, near: &str) {
    let server = bind(own);
    let port = address(&server).port();
    let mut turns = Turns::new(1 << 20);
    let handle = turns.attach_datagrams(&server);
    let there = SocketAddr::new(near.parse().unwrap(), port);
    let any_port = SocketAddr::new(there.ip(), 0).to_string();
    let clients = [0; 3].map(|_| connected(&any_port, there));
    for (client, name) in clients.iter().zip([b"one", b"two", b"six"]) {
        must(client.send(name), "send");
        let (event, label) = run(&mut turns);
        expect((event.handle, event.len, event.value), (handle, 3, 1), "it");
        expect((label.each, label.ecn), (0, 0), "a single one");
        let ends = label.names.ends();
        expect(ends, Some((address(client), there)), "its two ends");
        expect(turns.lent(&event), name, "what is in it");
        expect(event.at % 64, 0, "where the label is");
        // With the label as it came, from where it was sent to.
        turns.give_run(handle, &label, &event);
        turns.send_run(handle, &label.answer(), b"another");
        turns.send_run(handle, &Label::to(address(client)), b"a third");
        turns.flush();
        for answer in [&name[..], b"another", b"a third"] {
            expect(receive(client), answer.to_vec(), "an answer");
        }
    }
    turns.expect_silence("after the answers");
}

/// Every client talks to an origin through a socket of its own, as in a proxy.
fn forwards_for_many() {
    const CLIENTS: usize = 64;
    const ROUNDS: usize = 20;
    let origin = bind("127.0.0.1:0");
    let origin_address = address(&origin);
    let server = bind("127.0.0.1:0");
    let there = address(&server);
    thread::spawn(move || {
        let mut room = [0; 2000];
        while let Ok((length, from)) = origin.recv_from(&mut room) {
            room[..length].reverse();
            must(origin.send_to(&room[..length], from), "the origin");
        }
    });
    let ask = move |number: usize| {
        let client = connected("127.0.0.1:0", there);
        for round in 0..ROUNDS {
            let data = noise(
                1 + (number * 37 + round * 101) % 1400,
                (number * 100 + round) as u64,
            );
            must(client.send(data), "send");
            let mut answer = receive(&client);
            answer.reverse();
            expect(answer == data, true, "an answer");
        }
    };
    let clients: Vec<_> = (0..CLIENTS)
        .map(|at| thread::spawn(move || ask(at)))
        .collect();
    let mut turns = Turns::new(4 << 20);
    let front = turns.attach_datagrams(&server);
    let mut to_origin: HashMap<SocketAddr, u32> = HashMap::new();
    let mut to_client: HashMap<u32, Label> = HashMap::new();
    let mut passed = 0;
    while passed < 2 * CLIENTS * ROUNDS {
        let (event, label) = run(&mut turns);
        passed += event.value as usize;
        let (to, label) = if event.handle == front {
            let (peer, _) = label.names.ends().expect("who sent it");
            let to = *to_origin.entry(peer).or_insert_with(|| {
                turns.attach_datagrams(&connected("127.0.0.1:0", origin_address))
            });
            to_client.insert(to, label.answer());
            // A connected socket knows where to.
            let names = Names::default();
            (to, Label { names, ..label })
        } else {
            let names = to_client[&event.handle].names;
            (front, Label { names, ..label })
        };
        turns.give_run(to, &label, &event);
    }
    turns.flush();
    for client in clients {
        client.join().expect("a client");
    }
    expect(to_origin.len(), CLIENTS, "the sockets to the origin");
}

/// Datagrams of one length are one run, whether they were sent as one or not,
/// and are datagrams again where they are sent on to.
fn has_runs_whole() {
    const EACH: usize = 1400;
    let (server, last) = (bind("127.0.0.1:0"), bind("127.0.0.1:0"));
    let client = connected("127.0.0.1:0", address(&server));
    let data = noise(45 * EACH, 3);
    let mut turns = Turns::new(1 << 20);
    let handle = turns.attach_datagrams(&server);
    let to = turns.attach_datagrams(&connected("127.0.0.1:0", address(&last)));
    let send = |lengths: &[usize]| {
        let mut left = data;
        for &length in lengths {
            must(client.send(&left[..length]), "send");
            left = &left[length..];
        }
    };
    cut(&client, EACH);
    // As one, as several that are, and as one after the other.
    for lengths in [
        &[45 * EACH][..],
        &[20 * EACH, 24 * EACH, EACH],
        &[EACH; 45],
        &[EACH, 10 * EACH + 5],
    ] {
        let whole: usize = lengths.iter().sum();
        send(lengths);
        let (event, label) = run(&mut turns);
        let count = whole.div_ceil(EACH);
        expect(
            (event.handle, event.len as usize, event.value as usize),
            (handle, whole, count),
            "a run",
        );
        expect(label.each as usize, EACH, "each of them");
        expect(turns.lent(&event) == &data[..whole], true, "their bytes");
        let on = Label {
            names: Names::default(),
            ..label
        };
        turns.give_run(to, &on, &event);
        turns.flush();
        for part in data[..whole].chunks(EACH) {
            expect(receive(&last) == part, true, "a datagram of it");
        }
    }
    // A shorter one ends a run, and a longer one begins another.
    cut(&client, 0);
    send(&[100, 100, 60, 60, 61, 61]);
    for (len, each, count) in [(260, 100, 3), (60, 0, 1), (122, 61, 2)] {
        let (event, label) = run(&mut turns);
        expect(
            (event.len, label.each, event.value),
            (len, each, count),
            "a run",
        );
        turns.release(&event);
    }
    // Two clients that take turns.
    let other = connected("127.0.0.1:0", address(&server));
    for _ in 0..2 {
        must(client.send(b"mine"), "send");
        must(other.send(b"hers"), "send");
    }
    for whose in [b"mine", b"hers", b"mine", b"hers"] {
        let (event, _) = run(&mut turns);
        expect((event.value, turns.lent(&event)), (1, &whose[..]), "whose");
        turns.release(&event);
    }
    // More of them than one packet takes, from memory of the program.
    let small = Label {
        each: 100,
        ..Label::default()
    };
    turns.send_run(to, &small, &data[..30_050]);
    turns.flush();
    for part in data[..30_050].chunks(100) {
        expect(receive(&last) == part, true, "one of 301");
    }
    turns.expect_silence("after all of them");
}

fn has_empty_and_long_ones() {
    let server = bind("127.0.0.1:0");
    let client = connected("127.0.0.1:0", address(&server));
    let mut turns = Turns::new(1 << 20);
    let handle = turns.attach_datagrams(&server);
    let data = noise(65_507, 9);
    for length in [0, 0, LONGEST_RUN, 1] {
        must(client.send(&data[..length]), "send");
        let (event, label) = run(&mut turns);
        expect((event.len as usize, event.value), (length, 1), "a datagram");
        expect(turns.lent(&event) == &data[..length], true, "its bytes");
        turns.send_run(handle, &label, &data[..length]);
        turns.release(&event);
        turns.flush();
        expect(receive(&client) == data[..length], true, "it, back again");
    }
    // One that does not fit in a block with its label.
    must(client.send(data), "send");
    must(client.send(b"next"), "send");
    let lost = turns.expect(LOST, "one that is too long");
    expect((lost.handle, lost.value), (handle, 1), "how many");
    let (event, label) = run(&mut turns);
    expect(turns.lent(&event), b"next", "the next");
    turns.release(&event);
    turns.send_run(handle, &label.answer(), data);
    turns.flush();
    expect(receive(&client) == data, true, "it can be sent");
}

/// The bits of ECN go both ways.
fn keeps_the_marks_of_a_network() {
    let server = bind("127.0.0.1:0");
    let client = connected("127.0.0.1:0", address(&server));
    must(set_int(&client, IPPROTO_IP, IP_RECVTOS, 1), "IP_RECVTOS");
    must(set_int(&server, IPPROTO_IP, IP_TOS, 0x28), "IP_TOS");
    let mut turns = Turns::new(1 << 20);
    let handle = turns.attach_datagrams(&server);
    for tos in [2, 3, 0x51] {
        must(set_int(&client, IPPROTO_IP, IP_TOS, tos), "IP_TOS");
        must(client.send(b"marked"), "send");
    }
    for ecn in [2, 3, 1] {
        let (event, label) = run(&mut turns);
        expect((label.ecn, event.value), (ecn, 1), "the mark");
        turns.give_run(handle, &label, &event);
        turns.flush();
        let mut room = [0; 10];
        let got = must(read_message(&client, &mut room, 0), "an answer");
        let tos = got.told(IPPROTO_IP, IP_TOS).expect("a mark");
        expect(tos, &[0x28 | ecn][..], "the mark of the answer");
    }
}

/// A socket that is full drops what comes, and the program hears how many.
fn says_what_was_lost() {
    let server = bind("127.0.0.1:0");
    must(set_int(&server, SOL_SOCKET, SO_RCVBUF, 10_000), "SO_RCVBUF");
    let client = connected("127.0.0.1:0", address(&server));
    let mut turns = Turns::new(1 << 20);
    turns.attach_datagrams(&server);
    // Each is a run, as no two that follow each other are of one length or
    // shorter ones.
    const SENT: usize = 100;
    let data = noise(1000 + SENT, 5);
    let fill = || {
        for at in 0..SENT {
            must(client.send(&data[..1000 + at]), "send");
        }
    };
    fill();
    let take = |turns: &mut Turns| {
        let (mut came, mut lost) = (Vec::new(), 0);
        while let Some(event) = turns.next_within(Duration::from_millis(50)) {
            match event.kind {
                LOST => {
                    expect(came.is_empty(), true, "before what came next");
                    lost += event.value as usize;
                }
                RUN => {
                    came.push(event.len as usize);
                    turns.release(&event);
                }
                _ => fail(format!("{event:?}")),
            }
        }
        (came, lost)
    };
    let (came, lost) = take(&mut turns);
    expect(came.len() < SENT && !came.is_empty(), true, "some of them");
    let first: Vec<usize> = (1000..1000 + came.len()).collect();
    expect((&came, lost), (&first, 0), "nothing after them says so yet");
    must(client.send(b"next"), "send");
    expect(
        take(&mut turns),
        (vec![4], SENT - came.len()),
        "with the next",
    );
    must(client.send(b"next"), "send");
    expect(take(&mut turns), (vec![4], 0), "once");
    // Those that were sent as one count one by one.
    cut(&client, 100);
    for _ in 0..40 {
        must(client.send(&data[..1000]), "send");
    }
    let mut came = 0;
    while let Some(event) = turns.next_within(Duration::from_millis(50)) {
        came += event.value as usize;
        turns.release(&event);
    }
    must(client.send(&data[..99]), "send");
    let (_, lost) = take(&mut turns);
    expect(came + lost, 400, "what came and what was lost");
}

/// A handle has so much lent at a time, and the rest waits in the socket.
fn waits_for_credit() {
    const EACH: usize = 1000;
    const COUNT: usize = 60;
    let server = bind("127.0.0.1:0");
    must(
        set_int(&server, SOL_SOCKET, SO_RCVBUF, 2_000_000),
        "SO_RCVBUF",
    );
    let client = connected("127.0.0.1:0", address(&server));
    cut(&client, EACH);
    let mut turns = Turns::new(4 << 20);
    turns.attach_datagrams(&server);
    let mut held: VecDeque<Event> = VecDeque::new();
    let mut sent = 0;
    while let Some(event) = {
        if sent < 14 {
            must(client.send(noise(EACH * COUNT, 1)), "send");
            sent += 1;
        }
        turns.next_within(Duration::from_millis(50))
    } {
        held.push_back(event);
    }
    let lent: usize = held.iter().map(|event| event.credit() as usize).sum();
    let most = 512 << 10;
    expect(
        (most..most + BLOCK).contains(&lent),
        true,
        "how much is lent",
    );
    let mut came = held.len();
    while let Some(event) = held.pop_front() {
        turns.release(&event);
        if let Some(event) = turns.next_within(Duration::from_millis(20)) {
            held.push_back(event);
            came += 1;
        }
    }
    expect(came, sent, "all of them");
}

/// Nobody has the port that a connected socket sends to. What the program
/// sends next still goes out.
fn says_that_nobody_is_there() {
    let gone = bind("127.0.0.1:0");
    let there = address(&gone);
    let socket = connected("127.0.0.1:0", there);
    let mut turns = Turns::new(1 << 20);
    let handle = turns.attach_datagrams(&socket);
    must(gone.send_to(b"the last", address(&socket)), "send");
    drop(gone);
    turns.send(handle, b"nobody hears this");
    let (event, _) = run(&mut turns);
    expect(turns.lent(&event), b"the last", "what came before");
    turns.release(&event);
    let trouble = turns.expect(TROUBLE, "nobody is there");
    expect(
        (trouble.handle, trouble.value),
        (handle, ECONNREFUSED),
        "why",
    );
    turns.send(handle, b"nor this");
    turns.flush();
    let back = must(UdpSocket::bind(there), "the port again");
    must(
        back.set_read_timeout(Some(Duration::from_secs(5))),
        "a timeout",
    );
    turns.send(handle, b"but this");
    turns.flush();
    expect(receive(&back), b"but this".to_vec(), "what goes out");
    let trouble = turns.expect(TROUBLE, "of the second");
    expect(trouble.value, ECONNREFUSED, "why");
    turns.expect_silence("the handle goes on");
}

fn refuses() {
    let mut turns = Turns::new(1 << 20);
    let listener = must(TcpListener::bind("127.0.0.1:0"), "listen");
    let attached = turns.queue.attach_datagrams(listener.as_raw_fd());
    expect(attached, Err(Error(ENOTSOCK)), "a listener");
    let (own, other) = (bind("127.0.0.1:0"), bind("127.0.0.1:0"));
    let handle = turns.attach_datagrams(&own);
    let twice = turns.queue.attach_datagrams(own.as_raw_fd());
    expect(twice, Err(Error(EBUSY)), "one that is served");
    let to = Label::to(address(&other));
    let from = |source: &str| Label {
        names: Names::new(address(&other), source.parse().unwrap()),
        ..to
    };
    let each = |each, label| Label { each, ..label };
    for (label, data, count, why) in [
        (Label::default(), 10, 1, EDESTADDRREQ),
        (Label { ecn: 4, ..to }, 10, 1, EINVAL),
        (each(1, to), MOST_RUN as usize + 1, MOST_RUN + 1, EINVAL),
        (to, 65_508, 1, EMSGSIZE),
        (to, 70_000, 1, EMSGSIZE),
        (each(1400, to), 70_000, 50, EMSGSIZE),
        (Label::to("[::1]:9".parse().unwrap()), 10, 1, EAFNOSUPPORT),
        (Label::to("127.0.0.1:0".parse().unwrap()), 10, 1, EINVAL),
        (each(4, from("192.0.2.1:0")), 10, 3, ENETUNREACH),
    ] {
        turns.send_run(handle, &label, &noise(70_000, 2)[..data]);
        let event = turns.expect(REFUSED, "a send");
        expect(
            (event.handle, refused(&event), event.value),
            (handle, (0, count), why),
            "why",
        );
    }
    // Without a label there is nowhere to send to, and half a label is none.
    turns.send(handle, b"where to?");
    turns.ops.push(Op {
        code: SEND | LABELED,
        ..*turns.ops.last().expect("the last")
    });
    for (which, why) in [((0, 1), EDESTADDRREQ), ((1, 0), EINVAL)] {
        let event = turns.expect(REFUSED, "a send");
        expect((refused(&event), event.value), (which, why), "why");
    }
    // What is around them goes out.
    turns.send_run(handle, &to, b"first");
    turns.send_run(handle, &Label::default(), b"refused");
    turns.send_run(handle, &from("127.0.0.1:9"), b"last");
    let event = turns.expect(REFUSED, "a send");
    expect(refused(&event), (1, 1), "which");
    expect(receive(&other), b"first".to_vec(), "before");
    expect(receive(&other), b"last".to_vec(), "behind");
    turns.expect_silence("no more");
}

/// The old process lets go of a socket and still answers through it, while the
/// queue of the new one serves it. Nothing that arrives is lost.
fn goes_to_another_process() {
    let server = bind("127.0.0.1:0");
    let client = connected("127.0.0.1:0", address(&server));
    let mut turns = Turns::new(1 << 20);
    let handle = turns.attach_datagrams(&server);
    drop(server);
    must(client.send(b"to the old one"), "send");
    let (late, label) = run(&mut turns);
    let kept = must(turns.queue.descriptor(handle), "a descriptor");
    // SAFETY: the queue made it for this.
    let kept = UdpSocket::from(unsafe { OwnedFd::from_raw_fd(kept) });
    // The queue has not looked at this when it lets go.
    must(client.send(b"for whoever is there"), "send");
    turns.tell(CLOSE, handle);
    turns.flush();
    let heir = sys::spawn(|| {
        let mut turns = Turns::new(1 << 20);
        let handle = turns.attach_datagrams(&kept);
        for _ in 0..3 {
            let (event, label) = run(&mut turns);
            turns.give_run(handle, &label, &event);
            turns.flush();
        }
        0
    });
    let expected = [&b"for whoever is there"[..], b"second", b"third"];
    expect(receive(&client), expected[0].to_vec(), "from the new one");
    let (peer, _) = label.names.ends().expect("who sent it");
    must(kept.send_to(turns.lent(&late), peer), "a late answer");
    expect(
        receive(&client),
        b"to the old one".to_vec(),
        "a late answer",
    );
    for data in &expected[1..] {
        must(client.send(data), "send");
        expect(receive(&client), data.to_vec(), "from the new one");
    }
    expect(sys::wait(heir), 0, "the new process");
    turns.expect_silence("nothing for the old one");
}

/// What came as one while a queue served the socket is datagrams for whoever
/// reads them by other calls.
fn leaves_each_datagram_to_others() {
    let server = bind("127.0.0.1:0");
    let client = connected("127.0.0.1:0", address(&server));
    let mut turns = Turns::new(1 << 20);
    let handle = turns.attach_datagrams(&server);
    cut(&client, 100);
    must(client.send(noise(350, 4)), "send");
    let mut room = [0; 1000];
    expect(must(server.peek(&mut room), "a look"), 100, "the first");
    turns.tell(CLOSE, handle);
    turns.flush();
    for part in noise(350, 4).chunks(100) {
        expect(receive(&server) == part, true, "one of them");
    }
    must(server.set_nonblocking(true), "nonblocking");
    let more = server.recv(&mut room).map_err(|error| error.kind());
    expect(more, Err(ErrorKind::WouldBlock), "no more");
}

/// A Landlock domain has a say in where a queue sends to.
fn sends_where_it_may() {
    const CONNECT_SEND_UDP: u64 = 1 << 3;
    let (own, other, barred) = (
        bind("127.0.0.1:0"),
        bind("127.0.0.1:0"),
        bind("127.0.0.1:0"),
    );
    let mut turns = Turns::new(1 << 20);
    let handle = turns.attach_datagrams(&own);
    let rules = Rules::new(0, CONNECT_SEND_UDP, 0);
    rules
        .port(address(&other).port(), CONNECT_SEND_UDP)
        .enforce();
    turns.send_run(handle, &Label::to(address(&barred)), b"no");
    turns.send_run(handle, &Label::to(address(&other)), b"yes");
    let event = turns.expect(REFUSED, "a send");
    expect((refused(&event), event.value), ((0, 1), EACCES), "why");
    expect(receive(&other), b"yes".to_vec(), "what it may");
}

/// Nothing can be sent from an address that many have, and the label of what
/// was sent to one goes back as it came.
fn answers_what_all_got() {
    let (near, far) = (Machine::new(), Machine::new());
    near.join("up", &far, "up");
    near.address("up", "10.1.0.1/24");
    far.address("up", "10.1.0.2/24");
    near.route("default", "10.1.0.2");
    let server = far.on(|| bind("0.0.0.0:0"));
    let port = address(&server).port();
    let client = near.on(|| bind("10.1.0.1:0"));
    must(client.set_broadcast(true), "SO_BROADCAST");
    let mut turns = Turns::new(1 << 20);
    let handle = turns.attach_datagrams(&server);
    let own = SocketAddr::new("10.1.0.2".parse().unwrap(), port);
    let nobody = SocketAddr::new("0.0.0.0".parse().unwrap(), port);
    for (to, local) in [
        ("10.1.0.255", nobody),
        ("255.255.255.255", nobody),
        ("224.0.0.1", nobody),
        ("10.1.0.2", own),
    ] {
        must(client.send_to(b"who is there?", (to, port)), "send");
        let (event, label) = run(&mut turns);
        expect(label.names.ends(), Some((address(&client), local)), to);
        turns.give_run(handle, &label, &event);
        turns.flush();
        let mut room = [0; 100];
        let (length, from) = must(client.recv_from(&mut room), "an answer");
        expect((&room[..length], from), (b"who is there?", own), to);
    }
    turns.expect_silence("no more");
}

/// A client and a server with a router between them, whose link to the server
/// takes shorter packets.
fn minds_the_path() {
    let [client, router, server] = [Machine::new(), Machine::new(), Machine::new()];
    client.join("up", &router, "near");
    router.join("far", &server, "up");
    client.address("up", "10.1.0.2/24");
    router.address("near", "10.1.0.1/24");
    router.address("far", "10.2.0.1/24");
    server.address("up", "10.2.0.2/24");
    client.route("default", "10.1.0.1");
    server.route("default", "10.2.0.1");
    router.set("ipv4/ip_forward", 1);
    router.set("ipv4/icmp_ratelimit", 0);
    router.mtu("far", 1000);
    server.mtu("up", 1000);
    let there = server.on(|| bind("10.2.0.2:0"));
    let to = address(&there);
    let mut turns = Turns::new(1 << 20);

    let socket = client.on(|| connected("0.0.0.0:0", to));
    must(
        set_int(&socket, IPPROTO_IP, IP_MTU_DISCOVER, PMTUDISC_DO),
        "do",
    );
    let handle = turns.attach_datagrams(&socket);
    let run_of = |each| Label {
        each,
        ..Label::default()
    };
    let data = noise(10_000, 6);
    // The router says what it takes, and what goes next is refused with that.
    turns.send_run(handle, &run_of(1200), &data[..4800]);
    let trouble = turns.expect(TROUBLE, "a router");
    expect(
        (trouble.value, trouble.at),
        (EMSGSIZE, 1000),
        "what it says",
    );
    while let Some(event) = turns.next_within(Duration::from_millis(30)) {
        expect((event.kind, event.at), (TROUBLE, 1000), "for each");
    }
    turns.send_run(handle, &run_of(973), &data[..4000]);
    let event = turns.expect(REFUSED, "a run that is too long");
    expect((event.value, event.len), (EMSGSIZE, 1000), "with the MTU");
    expect(refused(&event), (0, 5), "how many");
    let send = |turns: &mut Turns, handle, label: Label, length: usize| {
        turns.send_run(handle, &label, &data[..length]);
        turns.flush();
        let each = label.each as usize;
        for part in data[..length].chunks(each) {
            expect(receive(&there) == part, true, "a datagram");
        }
    };
    send(&mut turns, handle, run_of(972), 9000);

    // One that has many peers hears of the MTU as well.
    let socket = client.on(|| bind("0.0.0.0:0"));
    must(
        set_int(&socket, IPPROTO_IP, IP_MTU_DISCOVER, PMTUDISC_DO),
        "do",
    );
    let handle = turns.attach_datagrams(&socket);
    let to_there = |each| Label {
        each,
        ..Label::to(to)
    };
    turns.send_run(handle, &to_there(1200), &data[..4800]);
    let event = turns.expect(REFUSED, "a run that is too long");
    expect((event.value, event.len), (EMSGSIZE, 1000), "with the MTU");
    expect(refused(&event), (0, 4), "how many");

    // Whoever lets others cut has each of a run cut by itself.
    must(
        set_int(&socket, IPPROTO_IP, IP_MTU_DISCOVER, PMTUDISC_DONT),
        "do not",
    );
    send(&mut turns, handle, to_there(1200), 9000);
    send(&mut turns, handle, to_there(2500), 9000);
    turns.expect_silence("no more");
}

/// What waits for a slow link fills the send buffer.
fn waits_for_a_slow_link() {
    let (near, far) = (Machine::new(), Machine::new());
    near.join("up", &far, "up");
    near.address("up", "10.1.0.1/24");
    far.address("up", "10.1.0.2/24");
    near.slow_down("up", 200_000, 1_000_000);
    let there = far.on(|| bind("10.1.0.2:0"));
    let socket = near.on(|| connected("0.0.0.0:0", address(&there)));
    must(set_int(&socket, SOL_SOCKET, SO_SNDBUF, 20_000), "SO_SNDBUF");
    let mut turns = Turns::new(1 << 20);
    let handle = turns.attach_datagrams(&socket);
    let data = noise(9000, 7);
    let label = Label {
        each: 1000,
        ..Label::default()
    };
    let mut sent = 0;
    // It has room for 40,000 bytes with what packets take beside theirs.
    let event = loop {
        turns.send_run(handle, &label, data);
        sent += 1;
        if let Some(event) = turns.next_within(Duration::ZERO) {
            break event;
        }
        expect(sent < 10, true, "somebody who is behind");
    };
    expect((event.kind, event.handle), (BEHIND, handle), "too much");
    let event = loop {
        turns.send_run(handle, &label, data);
        sent += 1;
        if let Some(event) = turns.next_within(Duration::ZERO) {
            break event;
        }
        expect(sent < 20, true, "far too much");
    };
    expect((event.kind, event.value), (REFUSED, ENOBUFS), "then");
    expect(refused(&event), (0, 9), "how many");
    sent -= 1;
    expect(turns.expect(ROOM, "later").handle, handle, "whose");
    for part in (0..sent).flat_map(|_| data.chunks(1000)) {
        expect(receive(&there) == part, true, "what it took");
    }
    turns.expect_silence("no more");
}
