//! What `NETLINK_ROUTE` sockets change on `lo` and hear of. `RTM_NEWLINK`
//! sets its MTU and takes it down and up, and sockets in the link group
//! hear of it, as of the MTU an ioctl sets. Deleting an address deletes the
//! ones that came after it in its subnet, and one with a lifetime ends by
//! itself. `RTM_GETROUTE` says how packets to one address leave. A listing
//! longer than a receive comes in several, whole; a socket that falls
//! behind what it listens to gets `ENOBUFS` and then hears again. Requests
//! no program should send get an error or nothing, and leave the socket
//! working.

use std::ffi::c_int;
use std::net::{Ipv4Addr, UdpSocket};
use std::os::fd::OwnedFd;
use std::time::Duration;

use cases::ev::{EAGAIN, EINVAL};
use cases::fail;
use cases::net::*;
use cases::netlink::*;

const SOL_NETLINK: c_int = 270;
const NETLINK_ADD_MEMBERSHIP: c_int = 1;
const RTNLGRP_LINK: c_int = 1;

const EOPNOTSUPP: i32 = 95;
const EPROTONOSUPPORT: i32 = 93;
const ENETUNREACH: i32 = 101;
const ENOBUFS: i32 = 105;

/// An MTU `lo` does not have otherwise, large enough for IPv6.
const MTU: i32 = 1400;
/// Two addresses of one subnet.
const FIRST: Ipv4Addr = Ipv4Addr::new(10, 9, 1, 1);
const SECOND: Ipv4Addr = Ipv4Addr::new(10, 9, 1, 2);
/// An address that lasts a second.
const SHORT: Ipv4Addr = Ipv4Addr::new(10, 9, 2, 1);
/// How many routes make a listing long, how many one send adds, and the
/// room to receive them in.
const ROUTES: usize = 400;
const BATCH: usize = 100;
const ROOM: usize = 8192;
/// An address nothing routes to.
const NOWHERE: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
/// An interface there is none of.
const MISSING: c_int = 9999;
/// How many random requests to survive.
const ROUNDS: u64 = 1000;

fn main() {
    let lo = if_index("lo");
    let fd = open(0);
    alternate_name(&fd, lo);
    mtu(&fd, lo);
    down_and_up(&fd, lo);
    secondaries(&fd, lo);
    lifetime(&fd, lo);
    lookups(&fd, lo);
    long_dump(&fd, lo);
    malformed(&fd, lo);
    random_requests(&fd, lo);
    must_fail(
        socket_of(AF_NETLINK, SOCK_RAW, 99),
        EPROTONOSUPPORT,
        "a netlink socket of protocol 99",
    );
}

/// A lookup by alternate name can also find the primary name. A name
/// that does not exist is distinct from a request with no name or index.
fn alternate_name(fd: &OwnedFd, lo: c_int) {
    const IFLA_ALT_IFNAME: u16 = 53;
    let fixed = ifinfomsg(AF_UNSPEC as u8);
    Request::new(RTM_GETLINK, 0, 1, &fixed)
        .attr(IFLA_ALT_IFNAME, b"lo\0")
        .send(fd);
    let links = receive(fd);
    let [link] = &links[..] else {
        fail("expected one link by alternate name");
    };
    if link.kind != RTM_NEWLINK || link.body[4..8] != lo.to_ne_bytes() {
        fail("alternate name did not find lo");
    }
    let missing = Request::new(RTM_GETLINK, NLM_F_ACK, 2, &fixed)
        .attr(IFLA_ALT_IFNAME, b"missing-interface\0");
    let code = ask(fd, missing, RTM_GETLINK, 2);
    if code != -ENODEV {
        fail(format!(
            "missing alternate name gave {code}, expected -ENODEV"
        ));
    }
}

/// `request` done, or the test failed.
fn done(fd: &OwnedFd, request: Request, kind: u16, seq: u32, what: &str) {
    let code = ask(fd, request, kind, seq);
    if code != 0 {
        fail(format!("{what} failed with {code}"));
    }
}

/// `struct ifinfomsg` that sets the `change` bits of the flags of link
/// `index` to `flags`.
fn set_flags(index: c_int, flags: u32, change: u32) -> [u8; 16] {
    let mut fixed = ifinfomsg(AF_UNSPEC as u8);
    fixed[4..8].copy_from_slice(&index.to_ne_bytes());
    fixed[8..12].copy_from_slice(&flags.to_ne_bytes());
    fixed[12..].copy_from_slice(&change.to_ne_bytes());
    fixed
}

fn link_flags(link: &Message) -> u32 {
    u32::from_ne_bytes(link.body[8..12].try_into().unwrap())
}

/// Receives on `listener` until a message `wanted` picks, or the test
/// fails.
fn hear(listener: &OwnedFd, wanted: impl Fn(&Message) -> bool) {
    while !receive(listener).iter().any(&wanted) {}
}

/// A socket that listens to links, joined as iproute2 does.
fn link_listener() -> OwnedFd {
    let listener = open(0);
    must(
        set_int(&listener, SOL_NETLINK, NETLINK_ADD_MEMBERSHIP, RTNLGRP_LINK),
        "NETLINK_ADD_MEMBERSHIP",
    );
    listener
}

fn mtu(fd: &OwnedFd, lo: c_int) {
    let listener = link_listener();
    let shows = |mtu: i32| {
        move |link: &Message| {
            link.kind == RTM_NEWLINK
                && link.body[4..8] == lo.to_ne_bytes()
                && link.attr(16, IFLA_MTU).as_deref() == Some(&mtu.to_ne_bytes()[..])
        }
    };
    let request = Request::new(RTM_NEWLINK, NLM_F_ACK, 10, &set_flags(lo, 0, 0))
        .attr(IFLA_MTU, &MTU.to_ne_bytes());
    done(fd, request, RTM_NEWLINK, 10, "RTM_NEWLINK of an MTU");
    hear(&listener, shows(MTU));
    let mut ifreq = IfReq::named("lo");
    must(ioctl_ifreq(fd, SIOCGIFMTU, &mut ifreq), "SIOCGIFMTU");
    if ifreq.int() != MTU {
        fail(format!(
            "SIOCGIFMTU gives {} after RTM_NEWLINK set {MTU}",
            ifreq.int()
        ));
    }
    // A change through an ioctl is announced as well.
    ifreq.set_int(LOOPBACK_MTU);
    must(ioctl_ifreq(fd, SIOCSIFMTU, &mut ifreq), "SIOCSIFMTU");
    hear(&listener, shows(LOOPBACK_MTU));
    let request = Request::new(RTM_NEWLINK, NLM_F_ACK, 11, &set_flags(MISSING, 0, 0))
        .attr(IFLA_MTU, &MTU.to_ne_bytes());
    let code = ask(fd, request, RTM_NEWLINK, 11);
    if code != -ENODEV {
        fail(format!(
            "RTM_NEWLINK of interface {MISSING} gave {code}, expected -ENODEV"
        ));
    }
}

/// The addresses of `lo`, as the bytes of `IFA_ADDRESS` and the flags.
fn addresses(fd: &OwnedFd, lo: c_int, seq: u32) -> Vec<(Vec<u8>, u8)> {
    let request = Request::new(
        RTM_GETADDR,
        NLM_F_DUMP,
        seq,
        &ifaddrmsg(AF_UNSPEC as u8, 0, 0, 0),
    );
    dump(fd, request, RTM_NEWADDR, seq)
        .iter()
        .filter(|m| m.body[4..8] == lo.to_ne_bytes())
        .filter_map(|m| Some((m.attr(8, IFA_ADDRESS)?, m.body[2])))
        .collect()
}

fn down_and_up(fd: &OwnedFd, lo: c_int) {
    let listener = link_listener();
    let is_up = |up: bool| {
        move |link: &Message| {
            link.kind == RTM_NEWLINK
                && link.body[4..8] == lo.to_ne_bytes()
                && (link_flags(link) & IFF_UP != 0) == up
        }
    };
    let before = addresses(fd, lo, 20);
    let request = Request::new(RTM_NEWLINK, NLM_F_ACK, 21, &set_flags(lo, 0, IFF_UP));
    done(fd, request, RTM_NEWLINK, 21, "taking lo down");
    hear(&listener, is_up(false));
    if link_flags(&link_of(fd, lo, 22)) & IFF_UP != 0 {
        fail("lo is up after RTM_NEWLINK took it down");
    }
    // An interface that is down keeps its IPv4 addresses and loses the
    // IPv6 ones.
    let down = addresses(fd, lo, 23);
    if down.iter().any(|(address, _)| address.len() != 4) || down.is_empty() {
        fail(format!("lo has addresses {down:?} while down"));
    }
    let request = Request::new(RTM_NEWLINK, NLM_F_ACK, 24, &set_flags(lo, IFF_UP, IFF_UP));
    done(fd, request, RTM_NEWLINK, 24, "bringing lo up");
    hear(&listener, is_up(true));
    let after = addresses(fd, lo, 25);
    if after != before {
        fail(format!(
            "lo has addresses {after:?} after going down and up, and had {before:?}"
        ));
    }
    let receiver = must(
        UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)),
        "bind a UDP socket",
    );
    must(
        receiver.set_read_timeout(Some(Duration::from_secs(2))),
        "SO_RCVTIMEO",
    );
    let to = must(receiver.local_addr(), "getsockname");
    must(receiver.send_to(b"up", to), "sendto over lo, up again");
    must(receiver.recv(&mut [0; 2]), "recv over lo, up again");
}

/// A request of `kind` about `address`/24 on `lo`.
fn address_request(kind: u16, seq: u32, address: Ipv4Addr, lo: c_int) -> Request {
    let flags = if kind == RTM_NEWADDR {
        NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL
    } else {
        NLM_F_ACK
    };
    Request::new(kind, flags, seq, &ifaddrmsg(AF_INET as u8, 24, 0, lo))
        .attr(IFA_LOCAL, &address.octets())
        .attr(IFA_ADDRESS, &address.octets())
}

fn secondaries(fd: &OwnedFd, lo: c_int) {
    for (seq, address) in [(30, FIRST), (31, SECOND)] {
        let request = address_request(RTM_NEWADDR, seq, address, lo);
        done(fd, request, RTM_NEWADDR, seq, "adding an address");
    }
    let flags_of = |seq: u32, address: Ipv4Addr| {
        addresses(fd, lo, seq)
            .into_iter()
            .find(|(bytes, _)| bytes[..] == address.octets())
            .map(|(_, flags)| flags & IFA_F_SECONDARY)
    };
    let flags = [flags_of(32, FIRST), flags_of(33, SECOND)];
    if flags != [Some(0), Some(IFA_F_SECONDARY)] {
        fail(format!(
            "two addresses of one subnet have IFA_F_SECONDARY {flags:?}, expected on the second"
        ));
    }
    let request = address_request(RTM_DELADDR, 34, FIRST, lo);
    done(fd, request, RTM_DELADDR, 34, "deleting an address");
    let flags = [flags_of(35, FIRST), flags_of(36, SECOND)];
    if flags != [None, None] {
        fail("deleting the first address of a subnet left one of its two");
    }
}

fn lifetime(fd: &OwnedFd, lo: c_int) {
    let listener = open(RTMGRP_IPV4_IFADDR);
    must(
        set_opt(
            &listener,
            SOL_SOCKET,
            SO_RCVTIMEO,
            &Timeval::of(Duration::from_secs(8)),
        ),
        "SO_RCVTIMEO",
    );
    // `struct ifa_cacheinfo`: preferred and valid for a second.
    let mut info = [0; 16];
    info[..4].copy_from_slice(&1u32.to_ne_bytes());
    info[4..8].copy_from_slice(&1u32.to_ne_bytes());
    let request = address_request(RTM_NEWADDR, 40, SHORT, lo).attr(IFA_CACHEINFO, &info);
    done(
        fd,
        request,
        RTM_NEWADDR,
        40,
        "adding an address for a second",
    );
    for kind in [RTM_NEWADDR, RTM_DELADDR] {
        hear(&listener, |m| {
            m.kind == kind && m.attr(8, IFA_LOCAL).as_deref() == Some(&SHORT.octets()[..])
        });
    }
}

/// `struct rtmsg` that asks how packets to one IPv4 address leave.
fn lookup_request(seq: u32, address: Ipv4Addr) -> Request {
    let mut fixed = [0; 12];
    fixed[0] = AF_INET as u8;
    fixed[1] = 32;
    Request::new(RTM_GETROUTE, 0, seq, &fixed).attr(RTA_DST, &address.octets())
}

fn lookups(fd: &OwnedFd, lo: c_int) {
    lookup_request(50, Ipv4Addr::LOCALHOST).send(fd);
    let replies = receive(fd);
    let [route] = &replies[..] else {
        fail(format!("RTM_GETROUTE gave {} messages", replies.len()));
    };
    let octets = Ipv4Addr::LOCALHOST.octets();
    if (route.kind, route.seq) != (RTM_NEWROUTE, 50)
        || route.body[7] != RTN_LOCAL
        || route.attr(12, RTA_DST).as_deref() != Some(&octets[..])
        || route.attr(12, RTA_PREFSRC).as_deref() != Some(&octets[..])
        || route.attr(12, RTA_OIF).as_deref() != Some(&lo.to_ne_bytes()[..])
    {
        fail(format!(
            "RTM_GETROUTE of 127.0.0.1 gave type {} and {:?}",
            route.kind, route.body
        ));
    }
    let code = ask(fd, lookup_request(51, NOWHERE), RTM_GETROUTE, 51);
    if code != -ENETUNREACH {
        fail(format!(
            "RTM_GETROUTE of {NOWHERE} gave {code}, expected -ENETUNREACH"
        ));
    }
}

/// Destination `n` of the routes of a long listing.
fn destination(n: usize) -> Ipv4Addr {
    Ipv4Addr::new(10, 77, (n >> 8) as u8, n as u8)
}

/// Adds or deletes every route of the long listing, many in one send, of
/// which only the last asks for an answer.
fn change_routes(fd: &OwnedFd, kind: u16, seq: u32, lo: c_int) {
    for batch in 0..ROUTES / BATCH {
        let mut requests = Vec::new();
        for n in 0..BATCH {
            let ack = if n == BATCH - 1 { NLM_F_ACK } else { 0 };
            let flags = if kind == RTM_NEWROUTE {
                NLM_F_CREATE | NLM_F_EXCL | ack
            } else {
                ack
            };
            let mut request = Request::new(kind, flags, seq, &rtmsg(AF_INET as u8, 32))
                .attr(RTA_DST, &destination(batch * BATCH + n).octets())
                .attr(RTA_OIF, &lo.to_ne_bytes())
                .0;
            let len = request.len() as u32;
            request[..4].copy_from_slice(&len.to_ne_bytes());
            requests.extend(request);
        }
        must(send(fd, &requests, 0), "send of many requests");
        let answers = receive(fd);
        if answers.len() != 1 || answers[0].kind != NLMSG_ERROR || answers[0].error().0 != 0 {
            fail(format!(
                "{BATCH} changes of routes, of which one asks for an answer, got {}, the first {:?}",
                answers.len(),
                answers[0].error()
            ));
        }
    }
}

/// The routes of the long listing that a dump has, and how many receives
/// it took.
fn dump_routes(fd: &OwnedFd, seq: u32) -> (Vec<Ipv4Addr>, usize) {
    Request::new(RTM_GETROUTE, NLM_F_DUMP, seq, &route_dump()).send(fd);
    let mut found = Vec::new();
    let mut buf = vec![0; ROOM];
    for receives in 1.. {
        let n = must(recv(fd, &mut buf, MSG_TRUNC), "recv of a part of a dump");
        if n > buf.len() {
            fail(format!("a part of a dump takes {n} bytes, past {ROOM}"));
        }
        for message in parse(&buf[..n]) {
            match message.kind {
                NLMSG_DONE => return (found, receives),
                RTM_NEWROUTE if message.seq == seq => {
                    let dst = message.attr(12, RTA_DST).unwrap_or_default();
                    if let [10, 77, c, d] = dst[..] {
                        found.push(Ipv4Addr::new(10, 77, c, d));
                    }
                }
                kind => fail(format!("a dump of routes has a message of type {kind}")),
            }
        }
    }
    unreachable!("a dump without end")
}

fn long_dump(fd: &OwnedFd, lo: c_int) {
    let slow = open(RTMGRP_IPV4_ROUTE);
    must(set_int(&slow, SOL_SOCKET, SO_RCVBUF, 1), "SO_RCVBUF");
    change_routes(fd, RTM_NEWROUTE, 60, lo);
    // `slow` had room for few of the announcements.
    must_fail(
        recv(&slow, &mut [0; 1024], MSG_DONTWAIT),
        ENOBUFS,
        "recv on a socket that fell behind",
    );
    let mut heard = 0;
    while recv(&slow, &mut [0; 1024], MSG_DONTWAIT).is_ok() {
        heard += 1;
    }
    if heard == 0 || heard >= ROUTES {
        fail(format!(
            "a socket that fell behind kept {heard} of {ROUTES} announcements"
        ));
    }

    let want: Vec<Ipv4Addr> = (0..ROUTES).map(destination).collect();
    // A part is as long as the largest receive so far had room for.
    let (plain, small) = (open(0), open(0));
    must(set_int(&small, SOL_SOCKET, SO_RCVBUF, 1), "SO_RCVBUF");
    for (socket, what) in [
        (&plain, "a socket"),
        (&small, "one with the least SO_RCVBUF"),
    ] {
        let (mut found, receives) = dump_routes(socket, 61);
        found.sort();
        if found != want || receives < 3 {
            fail(format!(
                "a dump to {what} listed {} of {ROUTES} routes in {receives} receives",
                found.len()
            ));
        }
    }
    change_routes(fd, RTM_DELROUTE, 62, lo);
    let (left, _) = dump_routes(&plain, 63);
    if !left.is_empty() {
        fail(format!("{} deleted routes are still there", left.len()));
    }
    // A socket that has read what it had hears again.
    while !matches!(recv(&slow, &mut [0; 1024], MSG_DONTWAIT),
        Err(error) if error.raw_os_error() == Some(EAGAIN))
    {}
    let request = || {
        Request::new(
            RTM_NEWROUTE,
            NLM_F_ACK | NLM_F_CREATE,
            64,
            &rtmsg(AF_INET as u8, 32),
        )
        .attr(RTA_DST, &destination(0).octets())
        .attr(RTA_OIF, &lo.to_ne_bytes())
    };
    done(fd, request(), RTM_NEWROUTE, 64, "adding a route");
    hear(&slow, |m| m.kind == RTM_NEWROUTE);
    let request = Request::new(RTM_DELROUTE, NLM_F_ACK, 65, &rtmsg(AF_INET as u8, 32))
        .attr(RTA_DST, &destination(0).octets());
    done(fd, request, RTM_DELROUTE, 65, "deleting a route");
}

fn malformed(fd: &OwnedFd, lo: c_int) {
    let body = ifaddrmsg(AF_INET as u8, 24, 0, lo);
    let overlong = {
        let mut request = Request::new(RTM_NEWADDR, NLM_F_ACK, 80, &body);
        request.0.extend([100, 0, IFA_LOCAL as u8, 0, 10, 9, 1, 1]);
        request
    };
    let cases = [
        (
            Request::new(200, NLM_F_ACK, 80, &body),
            200,
            -EOPNOTSUPP,
            "a type past all",
        ),
        (
            Request::new(RTM_NEWADDR, NLM_F_ACK, 80, &body[..4]),
            RTM_NEWADDR,
            -EINVAL,
            "half of a struct ifaddrmsg",
        ),
        (
            Request::new(RTM_NEWADDR, NLM_F_ACK, 80, &body),
            RTM_NEWADDR,
            -EINVAL,
            "an address without IFA_LOCAL",
        ),
        (
            overlong,
            RTM_NEWADDR,
            -EINVAL,
            "an attribute longer than its request",
        ),
        (
            Request::new(RTM_NEWADDR, NLM_F_ACK, 80, &body).attr(IFA_LOCAL, &[10, 9]),
            RTM_NEWADDR,
            -ERANGE,
            "half an address",
        ),
        (
            Request::new(
                RTM_NEWADDR,
                NLM_F_ACK,
                80,
                &ifaddrmsg(AF_INET as u8, 33, 0, lo),
            )
            .attr(IFA_LOCAL, &FIRST.octets()),
            RTM_NEWADDR,
            -EINVAL,
            "a prefix of 33 bits",
        ),
    ];
    for (request, kind, want, what) in cases {
        let code = ask(fd, request, kind, 80);
        if code != want {
            fail(format!("{what} gave {code}, expected {want}"));
        }
    }
    // A length that no message can have ends the datagram unanswered.
    for len in [0u32, 8, 15, 33, u32::MAX] {
        let mut request = Request::new(RTM_GETLINK, NLM_F_ACK, 81, &set_flags(lo, 0, 0)).0;
        request[..4].copy_from_slice(&len.to_ne_bytes());
        must(send(fd, &request, 0), "send of a message of a wrong length");
        must_fail(
            recv(fd, &mut [0; 64], MSG_DONTWAIT),
            EAGAIN,
            "recv after a message of a wrong length",
        );
    }
}

/// Random links, addresses, routes and neighbors, whole and cut short. The
/// ones that would change something name an interface or a table that is
/// not there.
fn random_requests(fd: &OwnedFd, lo: c_int) {
    let mut buf = vec![0; 65536];
    let mut drain = || while recv(fd, &mut buf, MSG_DONTWAIT).is_ok() {};
    for round in 0..ROUNDS {
        let noise = pattern(round, 128);
        let kind = RTM_NEWLINK + u16::from(noise[0] % 16);
        let flags = u16::from_ne_bytes([noise[1], noise[2]]) & !NLM_F_CREATE;
        let mut body = noise[8..8 + usize::from(noise[3] % 24)].to_vec();
        if let Some(family) = body.first_mut().filter(|_| !noise[4].is_multiple_of(4)) {
            *family = [AF_INET as u8, AF_INET6 as u8][usize::from(noise[4] % 2)];
        }
        if (RTM_NEWROUTE..=RTM_GETROUTE).contains(&kind) {
            if let Some(table) = body.get_mut(4) {
                *table = 123;
            }
        } else if let Some(index) = body.get_mut(4..8) {
            index.copy_from_slice(&MISSING.to_ne_bytes());
        }
        let mut request = Request::new(kind, flags, round as u32, &body);
        for at in 0..usize::from(noise[5] % 6) {
            let value = &noise[40 + at * 12..][..usize::from(noise[32 + at] % 20)];
            let attribute = u16::from(noise[33 + at] % 24);
            if attribute != RTA_TABLE {
                request = request.attr(attribute, value);
            }
        }
        // A quarter lose their end, which the header does not tell.
        let mut whole = request.0;
        let len = whole.len() as u32;
        whole[..4].copy_from_slice(&len.to_ne_bytes());
        if noise[6].is_multiple_of(4) {
            whole.truncate(16 + usize::from(noise[7]) % (whole.len() - 15));
            if noise[6].is_multiple_of(8) {
                let len = whole.len() as u32;
                whole[..4].copy_from_slice(&len.to_ne_bytes());
            }
        }
        must(send(fd, &whole, 0), "send of a random request");
        drain();
    }
    link_of(fd, lo, 90);
}
