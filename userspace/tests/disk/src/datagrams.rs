//! Sockets of UDP of `network`: one in each state that it can be in as a
//! kernel starts the next, some at which a program waits, and two that send
//! each other datagrams all the while.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::os::fd::AsRawFd;
use std::thread;
use std::time::Duration;

use cases::ev::{EPOLLET, EPOLLIN};
use cases::identity::{expect, must};
use cases::net::{set_int, set_opt, shutdown, MSG_DONTWAIT, MSG_PEEK, SHUT_RD, SHUT_WR};
use cases::networks::{read_message, Got};
use cases::packet::{attach, insn, JEQ_K, LD_B_ABS, RET_K, SO_DETACH_FILTER, SO_LOCK_FILTER};
use cases::raw::{call, Sys, EAGAIN, EPERM, EPIPE};
use cases::sys::{self, Pid};
use disk::objects::{self, epoll, watch, ERR, IN};
use disk::together::{at, out, send, timeout, Answer, Timed, Waiter, Words, Worker};
use disk::written::Rng;

use super::streams::{told, Look, SOON};
use super::{LOCALHOST, LOCALHOST6, OTHER_HOST, SIGKILL};

const IP: i32 = 0;
const SOCKET: i32 = 1;
const UDP: i32 = 17;
const IPV6: i32 = 41;
const SO_RCVBUF: i32 = 8;
const SO_TIMESTAMPING: i32 = 37;
const SO_RXQ_OVFL: i32 = 40;
const IP_RECVERR: i32 = 11;
const IP_MULTICAST_IF: i32 = 32;
const IP_ADD_SOURCE_MEMBERSHIP: i32 = 39;
const IP_MULTICAST_ALL: i32 = 49;
const UDP_SEGMENT: i32 = 103;
const UDP_GRO: i32 = 104;
const MSG_ERRQUEUE: i32 = 0x2000;
const ECONNREFUSED: i32 = 111;

/// One in each state.
pub const CASES: [fn(&mut Rng) -> Look; 15] = [
    |rng| waiting(LOCALHOST, rng),
    |rng| waiting(LOCALHOST6, rng),
    |_| with_all_told(LOCALHOST),
    |_| with_all_told(LOCALHOST6),
    without_room,
    in_one_piece,
    in_groups,
    refused,
    sent,
    at_one_port,
    at_port_of_connected,
    connected,
    shut,
    watched,
    filtered,
];

fn bound(host: IpAddr) -> UdpSocket {
    must(UdpSocket::bind((host, 0)), "bind of a socket of UDP")
}

pub fn address(socket: &UdpSocket) -> SocketAddr {
    must(socket.local_addr(), "getsockname")
}

pub fn send_to(socket: &UdpSocket, data: &[u8], to: SocketAddr) {
    let sent = must(socket.send_to(data, to), "send of a datagram");
    expect(sent, data.len(), "how much of a datagram was sent");
}

fn set(socket: &UdpSocket, level: i32, name: i32, value: i32) {
    let what = format!("{level}:{name}");
    must(set_int(socket, level, name, value), &what);
}

/// The next message that `socket` has, and what is told of it.
pub fn take(socket: &UdpSocket, flags: i32) -> (Vec<u8>, Got) {
    let mut data = vec![0; 1 << 16];
    let got = must(read_message(socket, &mut data, flags), "recvmsg");
    data.truncate(got.length);
    (data, got)
}

/// The next datagram that comes to `socket` is `data`, sent by `from`.
fn receive(socket: &UdpSocket, data: &[u8], from: SocketAddr, what: &str) {
    expect(objects::poll(socket, IN), Ok(IN), what);
    let (came, got) = take(socket, MSG_DONTWAIT);
    expect((came.len(), got.from), (data.len(), Some(from)), what);
    expect(came == data, true, what);
}

pub fn has_nothing(socket: &UdpSocket, what: &str) {
    let got = read_message(socket, &mut [0; 9], MSG_DONTWAIT);
    let error = got.err().and_then(|error| error.raw_os_error());
    expect(error, Some(EAGAIN), what);
}

/// Drops all that waits at `socket`.
pub fn forget_all(socket: &UdpSocket) {
    while read_message(socket, &mut [0; 9], MSG_DONTWAIT).is_ok() {}
}

/// Both send each other something.
fn exchange(one: &UdpSocket, other: &UdpSocket) {
    for (from, to) in [(one, other), (other, one)] {
        send_to(from, b"something else", address(to));
        receive(to, b"something else", address(from), "a new datagram");
    }
}

/// `socket` has a datagram that no program has read. It is told of in the same
/// way, with control messages of these levels and types.
fn as_before(socket: UdpSocket, peer: UdpSocket, kinds: &[(i32, i32)]) -> Look {
    let (data, before) = take(&socket, MSG_PEEK);
    let has = |kind: &(i32, i32)| before.told(kind.0, kind.1).is_some();
    let missing: Vec<_> = kinds.iter().filter(|kind| !has(kind)).collect();
    expect(missing, Vec::new(), "what is not told of a datagram");
    Box::new(move || {
        let (came, after) = take(&socket, MSG_DONTWAIT);
        expect(after, before, "what is told of a datagram that waited");
        expect(came == data, true, "a datagram that waited");
        has_nothing(&socket, "a socket whose datagram was read");
        send_to(&peer, b"next", address(&socket));
        expect(take(&socket, 0).0, b"next".to_vec(), "the one after that");
    })
}

/// Datagrams of two senders, of all lengths.
fn waiting(host: IpAddr, rng: &mut Rng) -> Look {
    let (socket, senders) = (bound(host), [bound(host), bound(host)]);
    let lengths = [0, 1, 1400, 40_000, 3, 8, 9_000];
    let datagrams = lengths.map(|length| rng.bytes(length));
    for (data, sender) in datagrams.iter().zip(senders.iter().cycle()) {
        send_to(sender, data, address(&socket));
    }
    Box::new(move || {
        for (data, sender) in datagrams.iter().zip(senders.iter().cycle()) {
            receive(&socket, data, address(sender), "a datagram that waited");
        }
        has_nothing(&socket, "a socket whose datagrams were read");
        exchange(&senders[0], &socket);
    })
}

/// A socket that asked for all that can be told of a datagram.
fn with_all_told(host: IpAddr) -> Look {
    // `SO_TIMESTAMPNS`, `SO_RCVMARK`, `SO_RCVPRIORITY`, with what tells of each
    let mut asked = vec![
        (SOCKET, 35, (SOCKET, 35)),
        (SOCKET, 75, (SOCKET, 36)),
        (SOCKET, 82, (SOCKET, 12)),
    ];
    // `SO_PRIORITY`, `SO_MARK`
    let mut given = vec![(SOCKET, 12, 5), (SOCKET, 36, 42)];
    match host {
        // `IP_PKTINFO`, `IP_RECVTTL`, `IP_RECVTOS`, `IP_RECVORIGDSTADDR`
        IpAddr::V4(_) => {
            let own = [(8, 8), (12, 2), (13, 1), (20, 20)];
            asked.extend(own.map(|(name, told)| (IP, name, (IP, told))));
            // `IP_TOS`, `IP_TTL`
            given.extend([(IP, 1, 0x28), (IP, 2, 33)]);
        }
        // The same of IPv6
        IpAddr::V6(_) => {
            let own = [(49, 50), (51, 52), (66, 67), (74, 74)];
            asked.extend(own.map(|(name, told)| (IPV6, name, (IPV6, told))));
            given.extend([(IPV6, 67, 0x28), (IPV6, 16, 33)]);
        }
    }
    let (socket, sender) = (bound(host), bound(host));
    for &(level, name, _) in &asked {
        set(&socket, level, name, 1);
    }
    for (level, name, value) in given {
        set(&sender, level, name, value);
    }
    send_to(&sender, b"with a lot to tell", address(&socket));
    let kinds: Vec<_> = asked.into_iter().map(|(.., told)| told).collect();
    as_before(socket, sender, &kinds)
}

/// One lost some for want of room, and tells of it with the one after them.
fn without_room(rng: &mut Rng) -> Look {
    const SENT: usize = 100;
    let (socket, sender) = (bound(LOCALHOST), bound(LOCALHOST));
    set(&socket, SOCKET, SO_RCVBUF, 5000);
    set(&socket, SOCKET, SO_RXQ_OVFL, 1);
    let data = rng.bytes(1000);
    for _ in 0..SENT {
        send_to(&sender, &data, address(&socket));
    }
    let mut came = 0;
    while read_message(&socket, &mut [0; 9], MSG_DONTWAIT).is_ok() {
        came += 1;
    }
    expect((1..SENT).contains(&came), true, "a socket without room");
    send_to(&sender, b"with room", address(&socket));
    as_before(socket, sender, &[(SOCKET, SO_RXQ_OVFL)])
}

/// Two let through datagrams that begin with a `k`, and four bytes of each. One
/// of them does so for good.
fn filtered(_: &mut Rng) -> Look {
    let [locked, open, sender] = [(); 3].map(|()| bound(LOCALHOST));
    let program = [
        // Behind the header.
        insn(LD_B_ABS, 0, 0, 8),
        insn(JEQ_K, 0, 1, b'k'.into()),
        insn(RET_K, 0, 0, 8 + 4),
        insn(RET_K, 0, 0, 0),
    ];
    let send_both = |sender: &UdpSocket, socket: &UdpSocket| {
        for data in [b"no".as_slice(), b"kept in part"] {
            send_to(sender, data, address(socket));
        }
    };
    for socket in [&locked, &open] {
        must(attach(socket, &program), "SO_ATTACH_FILTER");
        send_both(&sender, socket);
    }
    set(&locked, SOCKET, SO_LOCK_FILTER, 1);
    Box::new(move || {
        let from = address(&sender);
        for socket in [&locked, &open] {
            send_both(&sender, socket);
            for what in ["what a filter left", "what a filter leaves"] {
                receive(socket, b"kept", from, what);
            }
            has_nothing(socket, "a socket with a filter");
        }
        let detach = |socket| set_int(socket, SOCKET, SO_DETACH_FILTER, 0);
        let error = detach(&locked).err().and_then(|error| error.raw_os_error());
        expect(error, Some(EPERM), "to detach a locked filter");
        must(detach(&open), "SO_DETACH_FILTER");
        exchange(&open, &sender);
    })
}

/// Several datagrams came as one, for a program that asked for it.
fn in_one_piece(rng: &mut Rng) -> Look {
    let (socket, sender) = (bound(LOCALHOST), bound(LOCALHOST));
    set(&socket, UDP, UDP_GRO, 1);
    set(&sender, UDP, UDP_SEGMENT, 500);
    send_to(&sender, &rng.bytes(1700), address(&socket));
    as_before(socket, sender, &[(UDP, UDP_GRO)])
}

/// One is in some multicast groups and not in others, and takes what is sent
/// to one of them from a single source.
fn in_groups(_: &mut Rng) -> Look {
    let [group, of_source, other] = [7, 8, 9].map(|last| Ipv4Addr::new(239, 7, 7, last));
    let group6 = Ipv6Addr::new(0xff12, 0, 0, 0, 0, 0, 0, 7);
    let socket = bound(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    set(&socket, IP, IP_MULTICAST_ALL, 0);
    let here = Ipv4Addr::LOCALHOST;
    must(socket.join_multicast_v4(&group, &here), "join");
    let of_one = [of_source, here, here].map(|address| address.octets());
    let done = set_opt(&socket, IP, IP_ADD_SOURCE_MEMBERSHIP, &of_one);
    must(done, "join with a source");
    let socket6 = bound(LOCALHOST6);
    must(socket6.join_multicast_v6(&group6, 1), "join over IPv6");

    let senders = [LOCALHOST, OTHER_HOST].map(|host| {
        let sender = bound(host);
        let done = set_opt(&sender, IP, IP_MULTICAST_IF, &here.octets());
        must(done, "an interface for groups");
        sender
    });
    let port = address(&socket).port();
    let look = move |socket: &UdpSocket| {
        let send = |sender: &UdpSocket, group: Ipv4Addr| {
            send_to(sender, &group.octets(), (group, port).into());
        };
        let wanted = |sender: &UdpSocket, group: Ipv4Addr| {
            receive(socket, &group.octets(), address(sender), "one to a group");
        };
        let [own, not_own] = &senders;
        send(own, other);
        send(not_own, of_source);
        send(not_own, group);
        send(own, of_source);
        wanted(not_own, group);
        wanted(own, of_source);
        has_nothing(socket, "a member of groups");
    };
    look(&socket);
    Box::new(move || {
        look(&socket);
        must(socket.leave_multicast_v4(&group, &here), "leave");
        must(socket6.leave_multicast_v6(&group6, 1), "leave over IPv6");
        let again = socket6.leave_multicast_v6(&group6, 1);
        expect(again.is_err(), true, "whether it left a group");
    })
}

/// Waits until `socket` has an error to tell.
fn wait_for_error(socket: &UdpSocket) {
    let events = must(objects::poll(socket, 0), "poll of an error");
    expect(events & ERR, ERR, "an error of a socket");
}

/// Nobody has the port that one sends to, which it was told twice.
fn refused(_: &mut Rng) -> Look {
    let socket = bound(LOCALHOST);
    set(&socket, IP, IP_RECVERR, 1);
    let nobody = bound(LOCALHOST);
    let to = address(&nobody);
    drop(nobody);
    must(socket.connect(to), "connect");
    let error = |socket: &UdpSocket| {
        let error = must(socket.take_error(), "SO_ERROR");
        error.and_then(|error| error.raw_os_error())
    };
    must(socket.send(b"in vain"), "send to nobody");
    wait_for_error(&socket);
    expect(error(&socket), Some(ECONNREFUSED), "a refusal");
    let (data, before) = take(&socket, MSG_ERRQUEUE);
    expect(&data[..], b"in vain", "what was refused");
    must(socket.send(b"in vain"), "send to nobody");
    wait_for_error(&socket);
    Box::new(move || {
        expect(error(&socket), Some(ECONNREFUSED), "a refusal");
        let (data, after) = take(&socket, MSG_ERRQUEUE);
        expect(&data[..], b"in vain", "what was refused");
        expect(after, before, "what is told of a refusal");
        expect(error(&socket), None, "an error after it was told");
    })
}

/// One is told when each of its datagrams left, and counts them.
fn sent(_: &mut Rng) -> Look {
    // `SOF_TIMESTAMPING_TX_SOFTWARE`, `SOFTWARE`, `OPT_ID`
    const ASKED: i32 = 2 | 16 | 128;
    let (socket, peer) = (bound(LOCALHOST), bound(LOCALHOST));
    set(&socket, SOCKET, SO_TIMESTAMPING, ASKED);
    let send = |socket: &UdpSocket, peer: &UdpSocket| {
        send_to(socket, b"when", address(peer));
        wait_for_error(socket);
    };
    /// The number of the next that left, by `struct sock_extended_err`.
    fn number(socket: &UdpSocket) -> u32 {
        let (_, got) = take(socket, MSG_ERRQUEUE);
        let is_there = got.told(SOCKET, SO_TIMESTAMPING).is_some();
        expect(is_there, true, "when a datagram left");
        let told = got.told(IP, IP_RECVERR).expect("which one left");
        u32::from_ne_bytes(told[12..16].try_into().unwrap())
    }
    send(&socket, &peer);
    send(&socket, &peer);
    expect(number(&socket), 0, "the first datagram");
    Box::new(move || {
        expect(number(&socket), 1, "the second datagram");
        send(&socket, &peer);
        expect(number(&socket), 2, "the third datagram");
    })
}

/// Five sockets at `port`, which they share.
fn members(port: u16) -> Vec<UdpSocket> {
    let member = |_| {
        let socket = super::Socket::datagrams(LOCALHOST);
        socket.set(super::SO_REUSEPORT, &1);
        UdpSocket::from(socket.bound(LOCALHOST, port).0)
    };
    (0..5).map(member).collect()
}

/// Which of the `members` of a port gets what each of `peers` sends there.
fn who_gets(members: &[UdpSocket], peers: &[UdpSocket]) -> Vec<usize> {
    let to = address(&members[0]);
    let of_one = |peer: &UdpSocket| {
        send_to(peer, b"who gets this", to);
        let mut polled: Vec<_> = members
            .iter()
            .flat_map(|member| [member.as_raw_fd() as u32, IN as u32])
            .collect();
        let args = [out(&mut polled[..]), members.len() as u64, 0, 0, 0];
        expect(call(Sys::ppoll, args), Ok(1), "how many members have it");
        let events = polled.iter().skip(1).step_by(2);
        let mut ready = events.map(|&events| events >> 16 != 0);
        let which = ready.position(|is_ready| is_ready).expect("one has it");
        let from = address(peer);
        receive(&members[which], b"who gets this", from, "one of a peer");
        which
    };
    peers.iter().map(of_one).collect()
}

/// Several share a port and take turns by who sends. Each goes on with its own
/// peers.
fn at_one_port(_: &mut Rng) -> Look {
    let members = members(4004);
    let peers: Vec<_> = (0..60).map(|_| bound(LOCALHOST)).collect();
    let who = who_gets(&members, &peers);
    let each_has = (0..members.len()).all(|member| who.contains(&member));
    expect(each_has, true, "each has some");
    Box::new(move || {
        let after = who_gets(&members, &peers);
        expect(after, who, "who gets what each peer sends");
    })
}

/// One of several at a port has a peer. Then they take no turns: the last that
/// came gets what everybody else sends.
fn at_port_of_connected(_: &mut Rng) -> Look {
    let members = members(4005);
    let peers: Vec<_> = (0..9).map(|_| bound(LOCALHOST)).collect();
    must(members[3].connect(address(&peers[0])), "connect");
    let mut wanted = vec![4; peers.len()];
    wanted[0] = 3;
    let look = move || {
        let who = who_gets(&members, &peers);
        expect(&who, &wanted, "who gets what is sent to a port");
    };
    look();
    Box::new(look)
}

/// Two have each other as peers, and hear nobody else.
fn connected(_: &mut Rng) -> Look {
    let [one, other, third] = [LOCALHOST; 3].map(bound);
    must(one.connect(address(&other)), "connect");
    must(other.connect(address(&one)), "connect");
    Box::new(move || {
        for (from, to) in [(&one, &other), (&other, &one)] {
            let no_peer = third.send_to(b"from another", address(to));
            // It may hear that nobody takes it.
            let _ = (no_peer, third.take_error());
            must(from.send(b"from a peer"), "send to a peer");
            receive(to, b"from a peer", address(from), "what a peer sent");
            has_nothing(to, "one that has a peer");
        }
    })
}

/// One neither sends nor receives any more.
fn shut(_: &mut Rng) -> Look {
    let (socket, peer) = (bound(LOCALHOST), bound(LOCALHOST));
    must(socket.connect(address(&peer)), "connect");
    for how in [SHUT_RD, SHUT_WR] {
        must(shutdown(&socket, how), "shutdown");
    }
    let look = |socket: &UdpSocket| {
        expect(must(socket.recv(&mut [0; 9]), "recv"), 0, "its end");
        let sent = socket.send(b"after the end");
        let error = sent.err().and_then(|error| error.raw_os_error());
        expect(error, Some(EPIPE), "a send after the end");
    };
    look(&socket);
    Box::new(move || {
        let _peer = peer;
        look(&socket);
    })
}

/// An epoll tells of datagrams that wait, and of new ones.
fn watched(_: &mut Rng) -> Look {
    let (socket, peer) = (bound(LOCALHOST), bound(LOCALHOST));
    let (by_level, by_edge) = (epoll(), epoll());
    watch(&by_level, &socket, EPOLLIN, 0);
    watch(&by_edge, &socket, EPOLLIN | EPOLLET, 0);
    send_to(&peer, b"before", address(&socket));
    for epoll in [&by_level, &by_edge] {
        expect(told(epoll, SOON), Some(EPOLLIN), "a datagram that waits");
    }
    Box::new(move || {
        expect(told(&by_level, 0), Some(EPOLLIN), "one that nobody read");
        expect(told(&by_edge, 0), Some(EPOLLIN), "an edge once more");
        expect(told(&by_edge, 0), None, "an edge after that");
        receive(&socket, b"before", address(&peer), "one that was told of");
        expect(told(&by_level, 0), None, "a socket with nothing");
        send_to(&peer, b"after", address(&socket));
        for epoll in [&by_level, &by_edge] {
            expect(told(epoll, SOON), Some(EPOLLIN), "a new datagram");
        }
    })
}

fn receive_one(socket: &UdpSocket) -> Answer {
    let mut bytes = [0u8; 9];
    let args = [socket.as_raw_fd() as u64, out(&mut bytes), 9, 0, 0, 0];
    call(Sys::recvfrom, args)
}

/// Those that wait for a datagram for as long as the test runs.
pub fn waiters() -> Vec<Waiter> {
    type Wait = fn(&UdpSocket) -> Answer;
    let cases: [(&str, IpAddr, u64, Wait); 4] = [
        ("recv of a datagram", LOCALHOST, 5, receive_one),
        ("recv of one over IPv6", LOCALHOST6, 5, receive_one),
        ("poll of a socket of UDP", LOCALHOST, IN, |socket| {
            objects::poll(socket, IN)
        }),
        (
            "epoll_wait at a socket of UDP",
            LOCALHOST,
            EPOLLIN.into(),
            |socket| {
                let epoll = epoll();
                watch(&epoll, socket, EPOLLIN, 0);
                Ok(told(&epoll, -1).unwrap_or(0).into())
            },
        ),
    ];
    let waiter = |(name, host, wanted, wait): (_, _, _, Wait)| {
        let socket = bound(host);
        let to = address(&socket);
        let give = move |_: Pid| send_to(&bound(host), b"later", to);
        Waiter::new(name, Ok(wanted), || wait(&socket), give)
    };
    cases.into_iter().map(waiter).collect()
}

/// `recv` with a timeout, which runs out under the next kernel.
pub fn timed(words: &mut Words) -> Timed {
    let socket = bound(LOCALHOST);
    must(socket.set_read_timeout(Some(timeout())), "SO_RCVTIMEO");
    let wait = || receive_one(&socket);
    Timed::new("recv with a timeout", Err(EAGAIN), words, wait)
}

/// Two that ask and answer without an end. As no datagram gets lost within the
/// machine, one that does not come stops them.
pub struct Endless {
    asks: Worker,
    answers: Pid,
}

impl Endless {
    pub fn new(words: &mut Words) -> Self {
        let (here, there) = (bound(LOCALHOST), bound(LOCALHOST));
        must(here.connect(address(&there)), "connect");
        let answers = sys::spawn(|| loop {
            let mut asked = [0; 4];
            let (count, from) = must(there.recv_from(&mut asked), "recv of a question");
            send_to(&there, &asked[..count], from);
        });
        let mut count = 0u32;
        let asks = Worker::new("asks by datagrams", words, || {
            count = count.wrapping_add(1);
            must(here.send(&count.to_le_bytes()), "send of a question");
            let mut answer = [0; 4];
            must(here.recv(&mut answer), "recv of an answer");
            expect(u32::from_le_bytes(answer), count, "an answer");
            thread::sleep(Duration::from_micros(200));
        });
        Self { asks, answers }
    }

    pub fn look(&mut self) {
        self.asks.look();
    }

    pub fn end(self) {
        self.asks.end();
        send(self.answers, SIGKILL);
        expect(sys::wait(self.answers), SIGKILL as i32, "how it ended");
    }
}

/// One with a datagram whose rest has yet to come.
pub fn with_a_part() -> UdpSocket {
    const MSG_MORE: u64 = 0x8000;
    let socket = bound(LOCALHOST);
    must(socket.connect(address(&socket)), "connect");
    let data = b"the first part";
    let args = [socket.as_raw_fd() as u64, at(data), data.len() as u64];
    must(
        call(Sys::sendto, [args[0], args[1], args[2], MSG_MORE, 0, 0]),
        "send of a part",
    );
    socket
}
