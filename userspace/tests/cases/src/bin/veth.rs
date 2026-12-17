//! Pairs of `veth` interfaces: what is sent into one end comes out of the
//! other, which may be in another network namespace. Either end may be
//! moved, renamed and deleted, and takes the other with it when it goes.

use std::fs::File;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::os::fd::{AsRawFd, OwnedFd};
use std::time::{Duration, Instant};

use cases::identity::{become_user, expect, isolated};
use cases::namespaces::*;
use cases::net::{AF_INET, AF_UNSPEC};
use cases::netlink::{self, *};
use cases::raw::{call, Sys, EEXIST, EINVAL, EOPNOTSUPP, EPERM, ESRCH};

const RTM_DELLINK: u16 = 17;
const IFLA_LINK: u16 = 5;
const IFLA_LINKINFO: u16 = 18;
const IFLA_NET_NS_PID: u16 = 19;
const IFLA_NET_NS_FD: u16 = 28;
const IFLA_LINK_NETNSID: u16 = 37;
const IFLA_INFO_KIND: u16 = 1;
const IFLA_INFO_DATA: u16 = 2;
const VETH_INFO_PEER: u16 = 1;

const IFF_UP: u32 = 0x1;
const IFF_RUNNING: u32 = 0x40;
const IFF_LOWER_UP: u32 = 0x10000;
const CREATE: u16 = NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL;

const NEAR: [u8; 4] = [10, 7, 0, 1];
const FAR: [u8; 4] = [10, 7, 0, 2];

/// Attributes one after another, as a nested one holds them.
fn nest(attributes: &[(u16, &[u8])]) -> Vec<u8> {
    let request = Request::new(0, 0, 0, &[]);
    let all = attributes
        .iter()
        .fold(request, |request, (kind, value)| request.attr(*kind, value));
    all.0[16..].to_vec()
}

/// What makes a veth whose other end has `peer`.
fn veth(peer: &[(u16, &[u8])]) -> Vec<u8> {
    let end = [&ifinfomsg(0)[..], &nest(peer)].concat();
    let data = nest(&[(VETH_INFO_PEER, &end)]);
    nest(&[(IFLA_INFO_KIND, b"veth"), (IFLA_INFO_DATA, &data)])
}

/// `struct ifinfomsg` of interface `index`, 0 for none, with `flags`
/// changed to `to`.
fn about(index: i32, flags: u32, to: u32) -> [u8; 16] {
    let mut fixed = ifinfomsg(AF_UNSPEC as u8);
    fixed[4..8].copy_from_slice(&index.to_ne_bytes());
    fixed[8..12].copy_from_slice(&to.to_ne_bytes());
    fixed[12..].copy_from_slice(&flags.to_ne_bytes());
    fixed
}

fn new_link(fd: &OwnedFd, flags: u16, fixed: [u8; 16], attributes: &[(u16, &[u8])]) -> i32 {
    let request = Request::new(RTM_NEWLINK, flags, 5, &fixed);
    let request = attributes
        .iter()
        .fold(request, |request, (kind, value)| request.attr(*kind, value));
    ask(fd, request, RTM_NEWLINK, 5)
}

fn add(fd: &OwnedFd, name: &[u8], peer: &[(u16, &[u8])]) -> i32 {
    let attributes = [(IFLA_IFNAME, name), (IFLA_LINKINFO, &veth(peer)[..])];
    new_link(fd, CREATE, about(0, 0, 0), &attributes)
}

fn change(fd: &OwnedFd, index: i32, attributes: &[(u16, &[u8])]) -> i32 {
    new_link(fd, NLM_F_ACK, about(index, 0, 0), attributes)
}

fn raise(fd: &OwnedFd, index: i32) {
    let code = new_link(fd, NLM_F_ACK, about(index, IFF_UP, IFF_UP), &[]);
    expect(code, 0, "an interface up");
}

fn delete(fd: &OwnedFd, index: i32) -> i32 {
    let request = Request::new(RTM_DELLINK, NLM_F_ACK, 6, &about(index, 0, 0));
    ask(fd, request, RTM_DELLINK, 6)
}

fn address(fd: &OwnedFd, index: i32, address: [u8; 4]) {
    let fixed = ifaddrmsg(AF_INET as u8, 24, 0, index);
    let request = Request::new(RTM_NEWADDR, NLM_F_ACK | NLM_F_CREATE, 7, &fixed);
    let request = request.attr(IFA_LOCAL, &address);
    expect(ask(fd, request, RTM_NEWADDR, 7), 0, "an address");
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Link {
    name: String,
    index: i32,
    flags: u32,
    mac: Vec<u8>,
    mtu: u32,
    /// The index of the other end, and the number of its namespace if that
    /// is another.
    peer: Option<u32>,
    away: Option<u32>,
    kind: Option<String>,
}

fn word(bytes: &[u8]) -> u32 {
    u32::from_ne_bytes(bytes[..4].try_into().unwrap())
}

fn text(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|&byte| byte == 0);
    String::from_utf8_lossy(&bytes[..end.unwrap_or(bytes.len())]).into_owned()
}

fn link(message: &Message) -> Link {
    let attr = |kind| message.attr(16, kind);
    let info = attr(IFLA_LINKINFO).map(|info| parse_nested(&info));
    let kind = info.and_then(|info| {
        let mut all = info.into_iter();
        all.find(|(kind, _)| *kind == IFLA_INFO_KIND)
    });
    Link {
        name: text(&attr(IFLA_IFNAME).unwrap_or_default()),
        index: word(&message.body[4..]) as i32,
        flags: word(&message.body[8..]),
        mac: attr(IFLA_ADDRESS).unwrap_or_default(),
        mtu: word(&attr(IFLA_MTU).unwrap_or(vec![0; 4])),
        peer: attr(IFLA_LINK).map(|value| word(&value)),
        away: attr(IFLA_LINK_NETNSID).map(|value| word(&value)),
        kind: kind.map(|(_, kind)| text(&kind)),
    }
}

fn parse_nested(bytes: &[u8]) -> Vec<(u16, Vec<u8>)> {
    let whole = Message {
        kind: 0,
        flags: 0,
        seq: 0,
        body: bytes.to_vec(),
    };
    whole.attrs(0)
}

/// Every interface but `lo`.
fn links(fd: &OwnedFd) -> Vec<Link> {
    let request = Request::new(RTM_GETLINK, NLM_F_DUMP, 8, &ifinfomsg(0));
    let all = dump(fd, request, RTM_NEWLINK, 8);
    let links = all.iter().map(link);
    links.filter(|link| link.name != "lo").collect()
}

fn names(fd: &OwnedFd) -> Vec<String> {
    links(fd).into_iter().map(|link| link.name).collect()
}

fn named(fd: &OwnedFd, name: &str) -> Link {
    let found = links(fd).into_iter().find(|link| link.name == name);
    must(found.ok_or("no such interface"), name)
}

/// Waits for `what` to be, as Linux does some of it in its own time.
fn soon(what: &str, mut is: impl FnMut() -> bool) {
    let until = Instant::now() + Duration::from_secs(5);
    while !is() {
        expect(Instant::now() < until, true, what);
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// A pair in one namespace.
fn pair() {
    isolated(|| {
        must(unshare(CLONE_NEWNET), "unshare");
        let fd = netlink::open(0);
        expect(add(&fd, b"one\0", &[(IFLA_IFNAME, b"two\0")]), 0, "a pair");
        expect(names(&fd), vec!["two".into(), "one".into()], "its names");
        let (one, two) = (named(&fd, "one"), named(&fd, "two"));
        expect((two.index, one.index), (2, 3), "their indices");
        expect((one.peer, one.away), (Some(2), None), "the peer of one");
        expect((two.peer, two.away), (Some(3), None), "the peer of two");
        expect(one.kind.as_deref(), Some("veth"), "the kind");
        expect(one.mtu, 1500, "the MTU");
        expect(one.flags & (IFF_UP | IFF_RUNNING), 0, "its flags");
        expect(one.mac != two.mac, true, "their own addresses");
        expect(one.mac[0] & 3, 2, "a local address of one station");

        // It carries frames once both ends are up. Linux finds out that it
        // carries none a little after the call.
        raise(&fd, one.index);
        let up = || named(&fd, "one").flags & (IFF_UP | IFF_RUNNING) == IFF_UP;
        soon("one end up", up);
        raise(&fd, two.index);
        for name in ["one", "two"] {
            let carries = IFF_UP | IFF_RUNNING | IFF_LOWER_UP;
            let has = || named(&fd, name).flags & carries == carries;
            soon("both ends up", has);
        }

        let taken = add(&fd, b"one\0", &[]);
        expect(taken, -EEXIST, "a name there is");
        let taken = add(&fd, b"three\0", &[(IFLA_IFNAME, b"two\0")]);
        expect(taken, -EEXIST, "a name there is for the peer");
        expect(names(&fd).len(), 2, "what that left");
        expect(add(&fd, b"a/b\0", &[]), -EINVAL, "a name that is none");
        let unnamed = [(IFLA_LINKINFO, &veth(&[])[..])];
        expect(
            new_link(&fd, CREATE, about(0, 0, 0), &unnamed),
            0,
            "unnamed",
        );
        let mut found = names(&fd);
        found.sort();
        expect(
            found,
            ["one", "two", "veth0", "veth1"].map(String::from).to_vec(),
            "all",
        );

        expect(
            change(&fd, one.index, &[(IFLA_IFNAME, b"two\0")]),
            -EEXIST,
            "a taken name",
        );
        expect(
            change(&fd, one.index, &[(IFLA_IFNAME, b"uno\0")]),
            0,
            "a new name",
        );
        let mac = [2, 1, 2, 3, 4, 5];
        expect(
            change(&fd, one.index, &[(IFLA_ADDRESS, &mac)]),
            0,
            "an address",
        );
        let group = [3, 1, 2, 3, 4, 5];
        let refused = change(&fd, one.index, &[(IFLA_ADDRESS, &group)]);
        expect(
            refused,
            -cases::raw::EADDRNOTAVAIL,
            "the address of a group",
        );
        expect(
            change(&fd, one.index, &[(IFLA_MTU, &9000u32.to_ne_bytes())]),
            0,
            "an MTU",
        );
        let now = named(&fd, "uno");
        expect(
            (now.index, now.mtu),
            (one.index, 9000),
            "what stays and changed",
        );
        expect(now.mac, mac.to_vec(), "the address");

        let odd = nest(&[(IFLA_INFO_KIND, b"no-such-kind")]);
        let refused = new_link(&fd, CREATE, about(0, 0, 0), &[(IFLA_LINKINFO, &odd)]);
        expect(refused, -EOPNOTSUPP, "a kind there is not");
        expect(delete(&fd, 1), -EOPNOTSUPP, "lo deleted");
        expect(delete(&fd, 77), -ENODEV, "none deleted");
        expect(delete(&fd, two.index), 0, "one end deleted");
        let mut found = names(&fd);
        found.sort();
        expect(found, vec!["veth0".into(), "veth1".into()], "what is left");
    });
}

/// Sends `bytes` there and back over TCP.
fn exchange(mut stream: TcpStream, bytes: &[u8]) {
    let mut back = vec![0; bytes.len()];
    std::thread::scope(|scope| {
        let mut sender = must(stream.try_clone(), "a clone");
        scope.spawn(move || {
            must(sender.write_all(bytes), "a write");
        });
        must(stream.read_exact(&mut back), "a read");
    });
    expect(back == bytes, true, "what came back");
}

/// Ends in two namespaces, with traffic between them.
fn apart() {
    isolated(|| {
        must(unshare(CLONE_NEWNET), "unshare");
        let (child, parent) = turns();
        let other = cases::sys::spawn(|| {
            must(unshare(CLONE_NEWNET), "unshare");
            child.pass();
            let fd = netlink::open(0);
            let link = named(&fd, "far");
            expect(link.flags & IFF_UP, 0, "down after the move");
            expect(link.away, Some(0), "the other end is elsewhere");
            address(&fd, link.index, FAR);
            raise(&fd, link.index);
            let listener = must(TcpListener::bind("10.7.0.2:80"), "a listener");
            let datagrams = must(UdpSocket::bind("10.7.0.2:80"), "a socket");
            child.give();
            let (mut stream, from) = must(listener.accept(), "accept");
            expect(from.ip(), Ipv4Addr::from(NEAR).into(), "who connected");
            let mut room = vec![0; 65536];
            loop {
                match must(stream.read(&mut room), "a read") {
                    0 => break,
                    n => must(stream.write_all(&room[..n]), "a write"),
                }
            }
            let (n, from) = must(datagrams.recv_from(&mut room), "a datagram");
            must(datagrams.send_to(&room[..n], from), "its echo");
            child.pass();
            0
        });
        parent.take();
        let fd = netlink::open(0);
        let heard = netlink::open(RTMGRP_LINK);
        expect(add(&fd, b"near\0", &[(IFLA_IFNAME, b"far\0")]), 0, "a pair");
        let far = named(&fd, "far");
        raise(&fd, far.index);
        address(&fd, far.index, [10, 8, 0, 1]);
        let pid = (other as u32).to_ne_bytes();
        expect(
            change(&fd, far.index, &[(IFLA_NET_NS_PID, &pid)]),
            0,
            "the move",
        );
        expect(names(&fd), vec!["near".into()], "what stays");
        let gone = loop {
            let messages = receive(&heard);
            if let Some(gone) = messages.iter().find(|m| m.kind == RTM_DELLINK) {
                break link(gone);
            }
        };
        expect(gone.name, "far".into(), "what went is announced");
        let near = named(&fd, "near");
        expect(near.peer, Some(far.index as u32), "its peer");
        expect(near.away, Some(0), "which is elsewhere");
        address(&fd, near.index, NEAR);
        raise(&fd, near.index);
        parent.give();
        parent.take();
        let to: SocketAddr = (Ipv4Addr::from(FAR), 80).into();
        let stream = must(TcpStream::connect(to), "connect");
        let bytes: Vec<u8> = (0..2_000_000u32).map(|n| ((n * 31) >> 3) as u8).collect();
        exchange(stream, &bytes);
        // The socket keeps its cgroup when the sender moves back. Neither
        // the network namespace nor the veth peer changes the attribution.
        use cases::{groups::Group, ip_bpf as bpf, supervise::close};
        let group = Group::new("veth-ip", "");
        let dir = group.open();
        let counts = [bpf::IN, bpf::OUT].map(|hook| {
            let map = bpf::map(bpf::ARRAY, 4, 2).unwrap();
            let fd = bpf::load(&bpf::firewall(hook == bpf::IN, None, map)).unwrap();
            bpf::change(8, &dir, fd, hook, bpf::MULTI).unwrap();
            close(fd);
            map
        });
        group.set("cgroup.procs", 0);
        let socket = must(UdpSocket::bind("10.7.0.1:0"), "a socket");
        Group::root().set("cgroup.procs", 0);
        let deny = bpf::load(&[bpf::instruction(0xb7, 0, 0, 0, 0), bpf::EXIT]).unwrap();
        bpf::change(8, &dir, deny, bpf::OUT, bpf::MULTI).unwrap();
        assert_eq!(
            socket.send_to(b"blocked", to).unwrap_err().raw_os_error(),
            Some(EPERM)
        );
        bpf::change(9, &dir, deny, bpf::OUT, 0).unwrap();
        close(deny);
        must(
            socket.set_read_timeout(Some(Duration::from_secs(2))),
            "a timeout",
        );
        must(socket.send_to(&bytes[..1400], to), "a datagram");
        let mut room = [0; 8000];
        let (n, _) = must(socket.recv_from(&mut room), "its echo");
        expect(room[..n] == bytes[..1400], true, "the echo");
        assert_eq!(bpf::counters(counts[0]), [1, 1428]);
        assert_eq!(bpf::counters(counts[1]), [2, 1463]);
        for map in counts {
            close(map);
        }
        parent.give();
        expect(cases::sys::wait(other), 0, "the other");
        // The other namespace ended, and its end of the pair with it.
        soon("the pair went", || names(&fd).is_empty());
    });
}

/// Who may put an interface where.
fn capabilities() {
    isolated(|| {
        become_user(1000, 100, &[]);
        must(call(Sys::prctl, [4, 1]), "dumpable");
        let open = must(File::open("/proc/self/ns/net"), "the namespace");
        let host_file = (open.as_raw_fd() as u32).to_ne_bytes();
        let outside = netlink::open(0);
        expect(add(&outside, b"mine\0", &[]), -EPERM, "one by a user");
        must(unshare(CLONE_NEWUSER), "a user namespace");
        expect(add(&outside, b"mine\0", &[]), -EPERM, "one outside");
        must(unshare(CLONE_NEWNET), "its own network");
        let fd = netlink::open(0);
        let there = [(IFLA_IFNAME, &b"mine\0"[..]), (IFLA_NET_NS_FD, &host_file)];
        expect(add(&fd, b"own\0", &there), -EPERM, "a peer outside");
        expect(add(&fd, b"own\0", &[]), 0, "a pair of its own");
        let own = named(&fd, "own");
        let out = change(&fd, own.index, &[(IFLA_NET_NS_FD, &host_file)]);
        expect(out, -EPERM, "one moved out");
        let nowhere = change(
            &fd,
            own.index,
            &[(IFLA_NET_NS_PID, &[0xff, 0xff, 0xff, 0x7f])],
        );
        expect(nowhere, -ESRCH, "to nobody");
        expect(add(&outside, b"mine\0", &[]), -EPERM, "one outside, still");
    });
}

/// Both ends made where they go, and an index that is taken there.
fn placed() {
    isolated(|| {
        let (first, second) = (
            || must(unshare(CLONE_NEWNET), "unshare"),
            || must(File::open("/proc/self/ns/net"), "the namespace"),
        );
        first();
        let target = second();
        let there = netlink::open(0);
        expect(
            add(&there, b"a\0", &[(IFLA_IFNAME, b"b\0")]),
            0,
            "a pair there",
        );
        first();
        let fd = netlink::open(0);
        let target = (target.as_raw_fd() as u32).to_ne_bytes();
        let peer = [(IFLA_IFNAME, &b"peer\0"[..]), (IFLA_NET_NS_FD, &target)];
        expect(add(&fd, b"here\0", &peer), 0, "a pair across");
        expect(names(&fd), vec!["here".into()], "here");
        let far = named(&there, "peer");
        expect(far.index, 4, "the next index there");
        let here = named(&fd, "here");
        expect(here.peer, Some(4), "the peer's index");
        expect(here.index, 2, "the own one");
        let moved = change(&fd, here.index, &[(IFLA_NET_NS_FD, &target)]);
        expect(moved, 0, "a move");
        expect(named(&there, "here").index, 5, "its index there");
        expect(add(&fd, b"a\0", &[]), 0, "a name that is taken there");
        let clash = change(&fd, named(&fd, "a").index, &[(IFLA_NET_NS_FD, &target)]);
        expect(clash, -EEXIST, "a move onto that");
        expect(names(&fd).len(), 2, "what stays");
        expect(delete(&there, far.index), 0, "deleted there");
        expect(names(&there).len(), 2, "both ends went");
    });
}

fn main() {
    pair();
    apart();
    capabilities();
    placed();
}
