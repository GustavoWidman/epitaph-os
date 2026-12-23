//! `NETLINK_SOCK_DIAG` lists sockets by family, state, port and a program,
//! with what `ss` shows of them, and finds one by its addresses. The
//! controller of `NETLINK_GENERIC` gives the number of a family that there
//! is and says that another is not.

use std::fs::{self, File};
use std::io::Write;
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd};
use std::os::linux::net::SocketAddrExt;
use std::os::unix::net::{UnixDatagram, UnixListener, UnixStream};
use std::os::unix::{fs::MetadataExt, net};

use cases::identity::expect;
use cases::net::*;
use cases::netlink::*;
use cases::networks::*;

const NETLINK_SOCK_DIAG: i32 = 4;
const NETLINK_GENERIC: i32 = 16;
const BY_FAMILY: u16 = 20;

const ENOENT: i32 = 2;
const EINVAL: i32 = 22;
const EOPNOTSUPP: i32 = 95;
const ESTALE: i32 = 116;

const IPPROTO_RAW: i32 = 255;
const ESTABLISHED: u8 = 1;
const CLOSE: u8 = 7;
const LISTEN: u8 = 10;
const EVERY: u32 = u32::MAX;

fn main() {
    let machine = Machine::new();
    machine.on(|| {
        let diag = open_of(NETLINK_SOCK_DIAG, 0);
        streams(&diag);
        bound(&diag);
        datagrams(&diag);
        refusals(&diag);
        unix(&diag);
        many(&diag);
        links(&diag);
        families();
    });
}

/// The inode number of a socket, as `fstat` and `/proc/<pid>/fd` have it.
fn inode(socket: &(impl AsRawFd + AsFd)) -> u32 {
    let path = format!("/proc/self/fd/{}", socket.as_raw_fd());
    let file = File::from(must(socket.as_fd().try_clone_to_owned(), "dup"));
    let inode = must(file.metadata(), "fstat").ino();
    let link = must(fs::read_link(&path), &path);
    expect(
        link.to_str(),
        Some(&format!("socket:[{inode}]")[..]),
        "the name of a socket",
    );
    inode as u32
}

/// A `struct inet_diag_req_v2`.
fn wanted(protocol: i32, states: u32, ends: Option<(SocketAddr, SocketAddr)>, v6: bool) -> Vec<u8> {
    let family = if v6 { AF_INET6 } else { AF_INET };
    // Everything but the last bit, the shutdown that is always there.
    let mut body = vec![family as u8, protocol as u8, 0x7f, 0];
    body.extend(states.to_ne_bytes());
    let (local, remote) = ends.unwrap_or_else(|| {
        let any: SocketAddr = "0.0.0.0:0".parse().unwrap();
        (any, any)
    });
    body.extend(local.port().to_be_bytes());
    body.extend(remote.port().to_be_bytes());
    for end in [local, remote] {
        let mut octets = octets(end.ip()).1;
        octets.resize(16, 0);
        body.extend(octets);
    }
    body.extend(0u32.to_ne_bytes());
    // A cookie that fits any socket.
    body.extend([0xff; 8]);
    body
}

struct Found {
    state: u8,
    local: u16,
    remote: u16,
    receive_queue: u32,
    send_queue: u32,
    inode: u32,
    message: Message,
}

impl Found {
    fn of(message: Message) -> Found {
        let body = &message.body;
        let word = |at: usize| u32::from_ne_bytes(body[at..at + 4].try_into().unwrap());
        Found {
            state: body[1],
            local: u16::from_be_bytes([body[4], body[5]]),
            remote: u16::from_be_bytes([body[6], body[7]]),
            receive_queue: word(56),
            send_queue: word(60),
            inode: word(68),
            message,
        }
    }

    fn attribute(&self, kind: u16) -> Option<Vec<u8>> {
        self.message.attr(72, kind)
    }
}

/// The internet sockets that `body` asks for and `program` chooses.
fn list(diag: &OwnedFd, body: &[u8], program: Option<&[u8]>) -> Vec<Found> {
    const BYTECODE: u16 = 1;
    let mut request = Request::new(BY_FAMILY, NLM_F_DUMP, 5, body);
    if let Some(program) = program {
        request = request.attr(BYTECODE, program);
    }
    let found = dump(diag, request, BY_FAMILY, 5);
    found.into_iter().map(Found::of).collect()
}

/// The error that a request gets. A list may end with it or be refused.
fn refused(diag: &OwnedFd, flags: u16, body: &[u8], attributes: &[(u16, &[u8])]) -> i32 {
    let request = Request::new(BY_FAMILY, flags | NLM_F_ACK, 6, body);
    with(request, attributes).send(diag);
    let answer = receive(diag).pop().expect("an answer");
    let last = [NLMSG_DONE, NLMSG_ERROR].contains(&answer.kind);
    assert!(last, "an answer of type {}", answer.kind);
    i32::from_ne_bytes(answer.body[..4].try_into().unwrap())
}

fn streams(diag: &OwnedFd) {
    const INFO: u16 = 2;
    const CONGESTION: u16 = 4;
    const SOCKET_MEMORY: u16 = 7;
    const SHUTDOWN: u16 = 8;
    let listener = must(TcpListener::bind("127.0.0.1:0"), "listen");
    let address = must(listener.local_addr(), "its address");
    let mut client = must(TcpStream::connect(address), "connect");
    let (server, client_address) = must(listener.accept(), "accept");
    let _waits = must(TcpStream::connect(address), "another");
    must(client.write_all(&[7; 100]), "write");
    let other = must(TcpListener::bind("127.0.0.1:0"), "another listener");

    let all = list(diag, &wanted(6, EVERY, None, false), None);
    let by_inode = |wanted: u32| {
        let mut found = all.iter().filter(|socket| socket.inode == wanted);
        let one = found.next().expect("a socket of that inode");
        assert!(found.next().is_none(), "one socket of an inode");
        one
    };
    let listening = by_inode(inode(&listener));
    expect(listening.state, LISTEN, "a listener's state");
    expect(listening.local, address.port(), "its port");
    expect(listening.receive_queue, 1, "connections that wait");
    assert!(listening.send_queue >= 1, "the backlog");
    let connected = by_inode(inode(&server));
    expect(connected.state, ESTABLISHED, "a connection's state");
    expect(connected.remote, client_address.port(), "its peer");
    expect(connected.receive_queue, 100, "bytes to read");
    let info = connected.attribute(INFO).expect("what TCP knows");
    expect(info[0], ESTABLISHED, "the state in it");
    assert!(connected.attribute(CONGESTION).is_some());
    let memory = connected.attribute(SOCKET_MEMORY).expect("its memory");
    assert!(memory.len() >= 36, "every number of it");
    expect(connected.attribute(SHUTDOWN), Some(vec![0]), "both ways");
    must(client.shutdown(std::net::Shutdown::Write), "shutdown");

    let listeners = list(diag, &wanted(6, 1 << LISTEN, None, false), None);
    assert!(listeners.iter().all(|socket| socket.state == LISTEN));
    expect(listeners.len(), 2, "the listeners");
    let source = SocketAddr::new(address.ip(), address.port());
    let any: SocketAddr = "0.0.0.0:0".parse().unwrap();
    let by_port = wanted(6, 1 << LISTEN, Some((source, any)), false);
    expect(list(diag, &by_port, None).len(), 1, "by its port");
    // `sport = <port>`, as `ss` writes it: what fails goes past the end.
    const SOURCE_PORT: u8 = 11;
    let port = must(other.local_addr(), "its address").port();
    let mut program = vec![SOURCE_PORT, 8, 12, 0, 0, 0];
    program.extend(port.to_ne_bytes());
    let chosen = list(diag, &wanted(6, EVERY, None, false), Some(&program));
    expect(chosen.len(), 1, "by a program");
    expect(chosen[0].inode, inode(&other), "the one it chooses");
    let v6 = list(diag, &wanted(6, EVERY, None, true), None);
    expect(v6.len(), 0, "sockets of IPv6");

    let ends = Some((address, client_address));
    let exact = wanted(6, EVERY, ends, false);
    Request::new(BY_FAMILY, 0, 8, &exact).send(diag);
    let [one] = &receive(diag)[..] else {
        panic!("one answer");
    };
    expect(one.kind, BY_FAMILY, "its type");
    expect(
        Found::of(one.clone()).inode,
        inode(&server),
        "by its addresses",
    );
    let mut cookie = exact.clone();
    cookie[48..].fill(9);
    expect(refused(diag, 0, &cookie, &[]), -ENOENT, "another cookie");
    let nobody: SocketAddr = "127.0.0.1:1".parse().unwrap();
    let none = wanted(6, EVERY, Some((nobody, client_address)), false);
    expect(refused(diag, 0, &none, &[]), -ENOENT, "no such socket");
}

/// A socket of TCP that has a port and does not listen is in the list only
/// for who asks for the state `BOUND_INACTIVE`, and says there that it is
/// closed.
fn bound(diag: &OwnedFd) {
    const BOUND_INACTIVE: u8 = 13;
    const INFO: u16 = 2;
    const CONGESTION: u16 = 4;
    const SHUTDOWN: u16 = 8;
    let any: SocketAddr = "0.0.0.0:0".parse().unwrap();
    for v6 in [false, true] {
        let host = if v6 { "[::]:0" } else { "127.0.0.1:0" };
        let host: SocketAddr = host.parse().unwrap();
        let family = if v6 { AF_INET6 } else { AF_INET };
        let bound = must(socket(family, SOCK_STREAM), "a socket");
        let _portless = must(socket(family, SOCK_STREAM), "one without a port");
        must(bind(&bound, host), "bind");
        let port = must(local_addr(&bound), "its address").port();
        let seen = |states: u32| list(diag, &wanted(6, states, None, v6), None);
        let mine = |found: &Found| found.inode == inode(&bound);
        for states in [EVERY, 1 << BOUND_INACTIVE] {
            let found = seen(states);
            let one = found.iter().find(|found| mine(found));
            let one = one.expect("a socket that only has a port");
            expect(one.state, CLOSE, "its state");
            expect((one.local, one.remote), (port, 0), "its ports");
            expect((one.receive_queue, one.send_queue), (0, 0), "its queues");
            expect(one.attribute(SHUTDOWN), Some(vec![0]), "both ways");
            expect(one.attribute(INFO), None, "what TCP knows of it");
            expect(one.attribute(CONGESTION), None, "how it paces");
        }
        expect(seen(1 << BOUND_INACTIVE).len(), 1, "those with only a port");
        for states in [1 << CLOSE, 1 << LISTEN, !(1 << BOUND_INACTIVE)] {
            assert!(!seen(states).iter().any(mine), "in states {states:#x}");
        }
        let ends = Some((SocketAddr::new(host.ip(), port), any));
        let exact = wanted(6, EVERY, ends, v6);
        expect(refused(diag, 0, &exact, &[]), -ENOENT, "by its address");
        let table = if v6 {
            "/proc/net/tcp6"
        } else {
            "/proc/net/tcp"
        };
        let table = must(fs::read_to_string(table), table);
        assert!(!table.contains(&format!(":{port:04X} ")), "{table}");
        must(listen(&bound, 1), "listen");
        expect(seen(1 << BOUND_INACTIVE).len(), 0, "one that listens");
        assert!(seen(1 << LISTEN).iter().any(mine), "among those that do");
    }
}

fn datagrams(diag: &OwnedFd) {
    let socket = must(UdpSocket::bind("127.0.0.1:0"), "bind");
    let address = must(socket.local_addr(), "its address");
    let sender = must(UdpSocket::bind("127.0.0.1:0"), "bind");
    must(sender.connect(address), "connect");
    must(sender.send(&[1; 50]), "send");
    let found = list(diag, &wanted(17, EVERY, None, false), None);
    expect(found.len(), 2, "datagram sockets");
    for socket in &found {
        let connected = socket.remote != 0;
        let state = if connected { ESTABLISHED } else { CLOSE };
        expect(socket.state, state, "its state");
        assert!(connected || socket.receive_queue >= 50, "bytes to read");
    }
    assert!(found.iter().any(|s| s.inode == inode(&socket)));
    // Asked for one, UDP has the far end first.
    let ends = Some((must(sender.local_addr(), "its address"), address));
    let exact = wanted(17, EVERY, ends, false);
    Request::new(BY_FAMILY, 0, 8, &exact).send(diag);
    let one = receive(diag).pop().expect("an answer");
    expect(Found::of(one).inode, inode(&socket), "by its addresses");
    let mut cookie = exact.clone();
    cookie[48..].fill(9);
    expect(refused(diag, 0, &cookie, &[]), -ESTALE, "another cookie");
    let sixth = must(UdpSocket::bind("[::1]:0"), "bind");
    let found = list(diag, &wanted(17, EVERY, None, true), None);
    expect(found.len(), 1, "datagram sockets of IPv6");
    expect(found[0].inode, inode(&sixth), "that one");
    expect(
        &found[0].message.body[8..24],
        &octets(parse6()).1[..],
        "::1",
    );

    let raw = must(socket_of(AF_INET, SOCK_RAW, 1), "a raw socket");
    let found = list(diag, &wanted(IPPROTO_RAW, EVERY, None, false), None);
    expect(found.len(), 1, "raw sockets");
    expect(found[0].inode, inode(&raw), "that one");
    expect(found[0].local, 1, "its protocol for a port");
}

fn parse6() -> std::net::IpAddr {
    "::1".parse().unwrap()
}

fn refusals(diag: &OwnedFd) {
    let tcp = wanted(6, EVERY, None, false);
    let mut unknown = tcp.clone();
    unknown[1] = 99;
    expect(
        refused(diag, NLM_F_DUMP, &unknown, &[]),
        -ENOENT,
        "a protocol",
    );
    let mut family = tcp.clone();
    family[0] = 9;
    expect(refused(diag, NLM_F_DUMP, &family, &[]), -ENOENT, "a family");
    family[0] = 200;
    expect(
        refused(diag, NLM_F_DUMP, &family, &[]),
        -EINVAL,
        "no family",
    );
    expect(
        refused(diag, NLM_F_DUMP, &tcp[..20], &[]),
        -EINVAL,
        "cut short",
    );
    let stuck: &[u8] = &[0, 0, 0, 0];
    let broken = refused(diag, NLM_F_DUMP, &tcp, &[(1, stuck)]);
    expect(broken, -EINVAL, "a program that does not go on");
}

struct Local {
    state: u8,
    inode: u32,
    message: Message,
}

/// The unix sockets in `states`.
fn unix_list(diag: &OwnedFd, states: u32) -> Vec<Local> {
    let mut body = vec![1u8, 0, 0, 0];
    body.extend(states.to_ne_bytes());
    body.extend(0u32.to_ne_bytes());
    body.extend(0x7fu32.to_ne_bytes());
    body.extend([0xff; 8]);
    let request = Request::new(BY_FAMILY, NLM_F_DUMP, 7, &body);
    let one = |message: Message| Local {
        state: message.body[2],
        inode: u32::from_ne_bytes(message.body[4..8].try_into().unwrap()),
        message,
    };
    let found = dump(diag, request, BY_FAMILY, 7);
    found.into_iter().map(one).collect()
}

fn unix(diag: &OwnedFd) {
    const NAME: u16 = 0;
    const VFS: u16 = 1;
    const PEER: u16 = 2;
    const PENDING: u16 = 3;
    const QUEUES: u16 = 4;
    const SHUTDOWN: u16 = 6;
    const UID: u16 = 7;
    let name = format!("diag-{}", std::process::id());
    let address = must(net::SocketAddr::from_abstract_name(&name), "a name");
    let listener = must(UnixListener::bind_addr(&address), "listen");
    let client = must(UnixStream::connect_addr(&address), "connect");
    let (mut one, other) = must(UnixStream::pair(), "a pair");
    must(one.write_all(&[5; 30]), "write");
    let path = format!("/tmp/{name}");
    let bound = must(UnixDatagram::bind(&path), "bind");

    let all = unix_list(diag, EVERY);
    let find = |fd: OwnedFd| {
        let wanted = inode(&fd);
        all.iter().find(|s| s.inode == wanted).expect("a socket")
    };
    let copy = |fd: &dyn AsRawFd| {
        // SAFETY: plain call; the descriptor is new.
        unsafe { OwnedFd::from_raw_fd(dup(fd.as_raw_fd())) }
    };
    let words = |bytes: Vec<u8>| -> Vec<u32> {
        bytes
            .chunks(4)
            .map(|word| u32::from_ne_bytes(word.try_into().unwrap()))
            .collect()
    };
    let attribute = |socket: &Local, kind| socket.message.attr(16, kind);

    let listening = find(copy(&listener));
    expect(listening.state, LISTEN, "a listener's state");
    let abstract_name = [&[0], name.as_bytes()].concat();
    expect(attribute(listening, NAME), Some(abstract_name), "its name");
    let pending = attribute(listening, PENDING).expect("who waits");
    expect(words(pending), vec![inode(&client)], "who waits");
    let queues = words(attribute(listening, QUEUES).expect("its queues"));
    expect(queues[0], 1, "how many wait");

    let reader = find(copy(&other));
    expect(reader.state, ESTABLISHED, "a pair's state");
    let peer = attribute(reader, PEER).expect("its peer");
    expect(words(peer), vec![inode(&one)], "its peer");
    let queues = words(attribute(reader, QUEUES).expect("its queues"));
    expect(queues[0], 30, "bytes to read");
    expect(attribute(reader, SHUTDOWN), Some(vec![0]), "both ways");
    expect(
        words(attribute(reader, UID).expect("its user")),
        vec![0],
        "root",
    );

    let datagram = find(copy(&bound));
    expect(datagram.state, CLOSE, "a datagram socket's state");
    let path_name = attribute(datagram, NAME).expect("its name");
    let name_of = path_name.split(|&byte| byte == 0).next();
    expect(name_of, Some(path.as_bytes()), "its path");
    let file = words(attribute(datagram, VFS).expect("its file"));
    expect(
        file[0],
        must(fs::metadata(&path), &path).ino() as u32,
        "inode",
    );

    let listening = unix_list(diag, 1 << LISTEN);
    assert!(listening.iter().all(|socket| socket.state == LISTEN));
    let text = must(fs::read_to_string("/proc/net/unix"), "/proc/net/unix");
    let line = |end: String| text.lines().any(|line| line.ends_with(&end));
    assert!(line(format!(" {} @{name}", inode(&listener))), "{text}");
    assert!(line(format!(" {} {path}", inode(&bound))), "{text}");
    must(fs::remove_file(&path), "unlink");
}

/// A list that takes many reads has each socket once.
fn many(diag: &OwnedFd) {
    const PAIRS: usize = 200;
    let pairs: Vec<_> = (0..PAIRS)
        .map(|_| must(UnixStream::pair(), "a pair"))
        .collect();
    let bind = |_| must(UdpSocket::bind("127.0.0.1:0"), "bind");
    let bound: Vec<UdpSocket> = (0..PAIRS).map(bind).collect();
    let all = unix_list(diag, 1 << ESTABLISHED);
    for (one, other) in &pairs {
        for end in [one, other] {
            let wanted = inode(end);
            let found = all.iter().filter(|socket| socket.inode == wanted);
            expect(found.count(), 1, "times that a list has a socket");
        }
    }
    let all = list(diag, &wanted(17, EVERY, None, false), None);
    for socket in &bound {
        let wanted = inode(socket);
        let found = all.iter().filter(|socket| socket.inode == wanted);
        expect(found.count(), 1, "times that a list has a socket");
    }
}

extern "C" {
    fn dup(fd: i32) -> i32;
}

/// Netlink sockets and packet sockets.
fn links(diag: &OwnedFd) {
    let ask = |family: i32, protocol: u8, show: u32| {
        let mut body = vec![family as u8, protocol, 0, 0];
        body.extend(0u32.to_ne_bytes());
        body.extend(show.to_ne_bytes());
        body.extend([0xff; 8]);
        let request = Request::new(BY_FAMILY, NLM_F_DUMP, 9, &body);
        dump(diag, request, BY_FAMILY, 9)
    };
    const ALL: u8 = 255;
    let word = |message: &Message, at: usize| {
        u32::from_ne_bytes(message.body[at..at + 4].try_into().unwrap())
    };
    let routes = open(RTMGRP_LINK);
    for protocol in [ALL, NETLINK_ROUTE as u8] {
        let found = ask(AF_NETLINK, protocol, 3);
        let own = found.iter().find(|m| word(m, 16) == inode(&routes));
        let own = own.expect("the socket of routes");
        expect(own.body[2], NETLINK_ROUTE as u8, "its protocol");
        assert!(word(own, 4) != 0, "its port");
        let groups = own.attr(28, 1).expect("its groups");
        expect(groups[0], RTMGRP_LINK as u8, "its groups");
        let itself = found.iter().any(|m| word(m, 16) == inode(diag));
        expect(itself, protocol == ALL, "the one that asks");
    }
    let packet = must(
        socket_of(AF_PACKET, SOCK_DGRAM, i32::from(0x0806u16.to_be())),
        "a packet socket",
    );
    let found = ask(AF_PACKET, 0, 1);
    let own = found.iter().find(|m| word(m, 4) == inode(&packet));
    let own = own.expect("the packet socket");
    expect(own.body[1], SOCK_DGRAM as u8, "its type");
    expect(
        &own.body[2..4],
        &0x0806u16.to_ne_bytes()[..],
        "its protocol",
    );
    assert!(own.attr(16, 0).is_some(), "where it is bound");
}

fn families() {
    const CONTROLLER: u16 = 16;
    const GET_FAMILY: u8 = 3;
    const ID: u16 = 1;
    const NAME: u16 = 2;
    const OPERATIONS: u16 = 6;
    let generic = open_of(NETLINK_GENERIC, 0);
    let body = [GET_FAMILY, 1, 0, 0];
    Request::new(CONTROLLER, 0, 3, &body)
        .attr(NAME, b"nlctrl\0")
        .send(&generic);
    let [family] = &receive(&generic)[..] else {
        panic!("one answer");
    };
    expect(family.kind, CONTROLLER, "the controller's answer");
    expect(family.body[0], 1, "a family");
    expect(
        family.attr(4, ID),
        Some(CONTROLLER.to_ne_bytes().to_vec()),
        "its number",
    );
    assert!(family.attr(4, OPERATIONS).is_some());
    let dumped = dump(
        &generic,
        Request::new(CONTROLLER, NLM_F_DUMP, 4, &body),
        CONTROLLER,
        4,
    );
    let controller = |m: &Message| m.attr(4, NAME) == Some(b"nlctrl\0".to_vec());
    assert!(dumped.iter().any(controller), "among all");

    let refused = |kind: u16, body: &[u8], attributes: &[(u16, &[u8])]| {
        let request = Request::new(kind, NLM_F_ACK, 5, body);
        ask(&generic, with(request, attributes), kind, 5)
    };
    let unknown = refused(CONTROLLER, &body, &[(NAME, b"no-such-family\0")]);
    expect(unknown, -ENOENT, "a family there is not");
    expect(refused(CONTROLLER, &body, &[]), -EINVAL, "no family named");
    expect(refused(99, &body, &[]), -ENOENT, "a number there is not");
    let command = refused(CONTROLLER, &[77, 1, 0, 0], &[]);
    expect(command, -EOPNOTSUPP, "a command there is not");
}
