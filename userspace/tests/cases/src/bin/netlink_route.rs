//! `NETLINK_ROUTE`, as busybox ip and musl's `getifaddrs` speak it: a bound
//! socket gets a port id; dumps of links, addresses, routes and neighbors
//! come as multipart messages that end in `NLMSG_DONE` and list `lo` with
//! its name, MTU, hardware address, flags and its addresses 127.0.0.1/8 and
//! ::1/128, and any neighbor of `lo` needs no ARP; an address and a route
//! added to `lo` are acknowledged, show in dumps and, for the address,
//! reach a socket that listens to `RTMGRP_IPV4_IFADDR`, until they are
//! deleted; and a request that cannot be done gets an error with its errno
//! and the request's header.

use std::ffi::{c_char, c_int, c_uint, c_void, CStr};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::os::fd::OwnedFd;
use std::time::Duration;

use cases::fail;
use cases::net::*;

const NETLINK_ROUTE: c_int = 0;

const NLM_F_REQUEST: u16 = 0x1;
const NLM_F_MULTI: u16 = 0x2;
const NLM_F_ACK: u16 = 0x4;
const NLM_F_DUMP: u16 = 0x300;
const NLM_F_EXCL: u16 = 0x200;
const NLM_F_CREATE: u16 = 0x400;

const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
const RTM_NEWLINK: u16 = 16;
const RTM_GETLINK: u16 = 18;
const RTM_NEWADDR: u16 = 20;
const RTM_DELADDR: u16 = 21;
const RTM_GETADDR: u16 = 22;
const RTM_NEWROUTE: u16 = 24;
const RTM_DELROUTE: u16 = 25;
const RTM_GETROUTE: u16 = 26;
const RTM_NEWNEIGH: u16 = 28;
const RTM_GETNEIGH: u16 = 30;

const IFLA_ADDRESS: u16 = 1;
const IFLA_IFNAME: u16 = 3;
const IFLA_MTU: u16 = 4;
const IFA_ADDRESS: u16 = 1;
const IFA_LOCAL: u16 = 2;
const RTA_DST: u16 = 1;
const RTA_OIF: u16 = 4;

const RTMGRP_IPV4_IFADDR: u32 = 0x10;
const RT_TABLE_MAIN: u8 = 254;
const RTPROT_STATIC: u8 = 4;
const RT_SCOPE_LINK: u8 = 253;
const RT_SCOPE_HOST: u8 = 254;
const RTN_UNICAST: u8 = 1;

const NUD_NOARP: u16 = 0x40;

const ENODEV: i32 = 19;
const EADDRNOTAVAIL: i32 = 99;

/// The address and the route the test adds to `lo`.
const ADDED: Ipv4Addr = Ipv4Addr::new(10, 9, 9, 9);
const ROUTE: Ipv4Addr = Ipv4Addr::new(10, 10, 0, 0);
const ROUTE_LEN: u8 = 16;

/// `struct sockaddr_nl`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
struct SockaddrNl {
    family: u16,
    pad: u16,
    pid: u32,
    groups: u32,
}

/// One message of a reply: its type, flags, sequence number, and what
/// follows its header.
struct Message {
    kind: u16,
    flags: u16,
    seq: u32,
    body: Vec<u8>,
}

impl Message {
    /// The `NLMSG_ERROR` code, negative errno or 0 for an ack, and the
    /// type of the request it answers.
    fn error(&self) -> (i32, u16) {
        let code = i32::from_ne_bytes(self.body[..4].try_into().unwrap());
        (
            code,
            u16::from_ne_bytes(self.body[8..10].try_into().unwrap()),
        )
    }

    /// The attributes after a fixed header of `fixed` bytes, as
    /// `(type, payload)`.
    fn attrs(&self, fixed: usize) -> Vec<(u16, Vec<u8>)> {
        let mut attrs = Vec::new();
        let mut at = fixed;
        while at + 4 <= self.body.len() {
            let len = usize::from(u16::from_ne_bytes([self.body[at], self.body[at + 1]]));
            let kind = u16::from_ne_bytes([self.body[at + 2], self.body[at + 3]]) & 0x3fff;
            if len < 4 || at + len > self.body.len() {
                fail(format!("an attribute of type {kind} has length {len}"));
            }
            attrs.push((kind, self.body[at + 4..at + len].to_vec()));
            at += len.next_multiple_of(4);
        }
        attrs
    }

    fn attr(&self, fixed: usize, kind: u16) -> Option<Vec<u8>> {
        self.attrs(fixed)
            .into_iter()
            .find(|(k, _)| *k == kind)
            .map(|(_, value)| value)
    }
}

/// A request: a header, a fixed part and attributes.
struct Request(Vec<u8>);

impl Request {
    fn new(kind: u16, flags: u16, seq: u32, fixed: &[u8]) -> Self {
        let mut bytes = vec![0; 16];
        bytes[4..6].copy_from_slice(&kind.to_ne_bytes());
        bytes[6..8].copy_from_slice(&(NLM_F_REQUEST | flags).to_ne_bytes());
        bytes[8..12].copy_from_slice(&seq.to_ne_bytes());
        bytes.extend_from_slice(fixed);
        Self(bytes)
    }

    fn attr(mut self, kind: u16, value: &[u8]) -> Self {
        self.0
            .extend_from_slice(&(4 + value.len() as u16).to_ne_bytes());
        self.0.extend_from_slice(&kind.to_ne_bytes());
        self.0.extend_from_slice(value);
        self.0.resize(self.0.len().next_multiple_of(4), 0);
        self
    }

    fn send(mut self, fd: &OwnedFd) {
        let len = self.0.len() as u32;
        self.0[..4].copy_from_slice(&len.to_ne_bytes());
        let to = SockaddrNl {
            family: AF_NETLINK as u16,
            ..Default::default()
        };
        must(send_to_raw(fd, &self.0, &to), "sendto of a netlink request");
    }
}

/// `struct ifinfomsg` for `family`.
fn ifinfomsg(family: u8) -> [u8; 16] {
    let mut fixed = [0; 16];
    fixed[0] = family;
    fixed
}

/// `struct ifaddrmsg`.
fn ifaddrmsg(family: u8, prefix: u8, scope: u8, index: c_int) -> [u8; 8] {
    let mut fixed = [family, prefix, 0, scope, 0, 0, 0, 0];
    fixed[4..].copy_from_slice(&index.to_ne_bytes());
    fixed
}

/// `struct rtmsg` of a unicast route in the main table.
fn rtmsg(family: u8, dst_len: u8) -> [u8; 12] {
    [
        family,
        dst_len,
        0,
        0,
        RT_TABLE_MAIN,
        RTPROT_STATIC,
        RT_SCOPE_LINK,
        RTN_UNICAST,
        0,
        0,
        0,
        0,
    ]
}

/// `struct rtmsg` that asks for every IPv4 route.
fn route_dump() -> [u8; 12] {
    let mut fixed = [0; 12];
    fixed[0] = AF_INET as u8;
    fixed
}

/// A netlink socket, bound to `groups`.
fn open(groups: u32) -> OwnedFd {
    let fd = must(
        socket_of(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE),
        "socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE)",
    );
    let addr = SockaddrNl {
        family: AF_NETLINK as u16,
        groups,
        ..Default::default()
    };
    must(bind_raw(&fd, &addr), "bind of a netlink socket");
    must(
        set_opt(
            &fd,
            SOL_SOCKET,
            SO_RCVTIMEO,
            &Timeval::of(Duration::from_secs(2)),
        ),
        "SO_RCVTIMEO",
    );
    fd
}

/// The messages of the next datagram `fd` receives.
fn receive(fd: &OwnedFd) -> Vec<Message> {
    let mut buf = vec![0; 65536];
    let n = must(recv(fd, &mut buf, 0), "recv of a netlink reply");
    let mut messages = Vec::new();
    let mut at = 0;
    while at + 16 <= n {
        let field = |offset: usize| {
            u32::from_ne_bytes(buf[at + offset..at + offset + 4].try_into().unwrap())
        };
        let len = field(0) as usize;
        if len < 16 || at + len > n {
            fail(format!(
                "a netlink message of {n} bytes holds one of length {len}"
            ));
        }
        messages.push(Message {
            kind: u16::from_ne_bytes([buf[at + 4], buf[at + 5]]),
            flags: u16::from_ne_bytes([buf[at + 6], buf[at + 7]]),
            seq: field(8),
            body: buf[at + 16..at + len].to_vec(),
        });
        at += len.next_multiple_of(4);
    }
    messages
}

/// The messages of the dump that answers `seq`, each of type `kind` and
/// marked multipart, up to its `NLMSG_DONE`.
fn dump(fd: &OwnedFd, request: Request, kind: u16, seq: u32) -> Vec<Message> {
    request.send(fd);
    let mut found = Vec::new();
    loop {
        for message in receive(fd) {
            if message.seq != seq {
                fail(format!(
                    "a dump reply has sequence {}, expected {seq}",
                    message.seq
                ));
            }
            if message.flags & NLM_F_MULTI == 0 {
                fail(format!(
                    "a dump reply of type {} is not multipart",
                    message.kind
                ));
            }
            match message.kind {
                NLMSG_DONE => return found,
                NLMSG_ERROR => fail(format!("a dump failed with {}", message.error().0)),
                k if k == kind => found.push(message),
                k => fail(format!(
                    "a dump sent a message of type {k}, expected {kind}"
                )),
            }
        }
    }
}

/// Sends `request`, which asks for an ack, and returns the error code of
/// the answer, 0 for an ack, after checking it answers `kind` and `seq`.
fn ask(fd: &OwnedFd, request: Request, kind: u16, seq: u32) -> i32 {
    request.send(fd);
    let messages = receive(fd);
    let [answer] = &messages[..] else {
        fail(format!(
            "a request was answered by {} messages",
            messages.len()
        ));
    };
    let (code, answered) = answer.error();
    if answer.kind != NLMSG_ERROR || answer.seq != seq || answered != kind {
        fail(format!(
            "a request of type {kind} was answered by type {} sequence {}, for type {answered}",
            answer.kind, answer.seq
        ));
    }
    code
}

fn main() {
    let lo = if_index("lo");
    let fd = open(0);
    let local: SockaddrNl = must(local_raw(&fd), "getsockname of a netlink socket");
    if local.family != AF_NETLINK as u16 || local.pid == 0 {
        fail(format!(
            "getsockname of a bound netlink socket gave {local:?}"
        ));
    }

    links(&fd, lo);
    addresses(&fd, lo);
    add_address(&fd, lo);
    add_route(&fd, lo);
    errors(&fd);
    let neighbors = dump(
        &fd,
        Request::new(RTM_GETNEIGH, NLM_F_DUMP, 60, &[AF_UNSPEC as u8; 12]),
        RTM_NEWNEIGH,
        60,
    );
    // `lo` resolves nothing: any neighbor it has needs no ARP.
    if let Some(on_lo) = neighbors
        .iter()
        .find(|m| m.body[4..8] == lo.to_ne_bytes() && m.body[8..10] != NUD_NOARP.to_ne_bytes())
    {
        fail(format!(
            "lo has a neighbor that is not NUD_NOARP: {:?}",
            on_lo.body
        ));
    }
    ifaddrs();
}

fn links(fd: &OwnedFd, lo: c_int) {
    let links = dump(
        fd,
        Request::new(RTM_GETLINK, NLM_F_DUMP, 10, &ifinfomsg(AF_UNSPEC as u8)),
        RTM_NEWLINK,
        10,
    );
    let Some(link) = links.iter().find(|m| m.body[4..8] == lo.to_ne_bytes()) else {
        fail(format!("a dump of {} links has no index {lo}", links.len()));
    };
    let kind = u16::from_ne_bytes([link.body[2], link.body[3]]);
    let flags = u32::from_ne_bytes(link.body[8..12].try_into().unwrap());
    let want = IFF_UP | IFF_LOOPBACK | IFF_RUNNING;
    if kind != ARPHRD_LOOPBACK || flags & want != want {
        fail(format!("lo's link has type {kind} and flags {flags:#x}"));
    }
    let name = link.attr(16, IFLA_IFNAME);
    let mtu = link.attr(16, IFLA_MTU);
    let address = link.attr(16, IFLA_ADDRESS);
    if name.as_deref() != Some(b"lo\0")
        || mtu.as_deref() != Some(&LOOPBACK_MTU.to_ne_bytes()[..])
        || address.as_deref() != Some(&[0; 6][..])
    {
        fail(format!(
            "lo's link has name {name:?}, MTU {mtu:?} and address {address:?}"
        ));
    }
}

/// The addresses a dump lists on `lo`, as `(address, prefix length)`.
fn addresses_of(fd: &OwnedFd, lo: c_int, seq: u32) -> Vec<(String, u8)> {
    dump(
        fd,
        Request::new(
            RTM_GETADDR,
            NLM_F_DUMP,
            seq,
            &ifaddrmsg(AF_UNSPEC as u8, 0, 0, 0),
        ),
        RTM_NEWADDR,
        seq,
    )
    .iter()
    .filter(|m| m.body[4..8] == lo.to_ne_bytes())
    .filter_map(|m| {
        let address = m.attr(8, IFA_ADDRESS)?;
        let shown = match address.len() {
            4 => Ipv4Addr::from(<[u8; 4]>::try_from(address).unwrap()).to_string(),
            16 => Ipv6Addr::from(<[u8; 16]>::try_from(address).unwrap()).to_string(),
            _ => return None,
        };
        Some((shown, m.body[1]))
    })
    .collect()
}

fn addresses(fd: &OwnedFd, lo: c_int) {
    let found = addresses_of(fd, lo, 20);
    for want in [("127.0.0.1".to_string(), 8), ("::1".to_string(), 128)] {
        if !found.contains(&want) {
            fail(format!(
                "a dump of lo's addresses lists {found:?}, without {want:?}"
            ));
        }
    }
}

/// The IPv4 routes of the main table on `lo`, as `(destination, length)`.
fn routes_of(fd: &OwnedFd, lo: c_int, seq: u32) -> Vec<(Ipv4Addr, u8)> {
    dump(
        fd,
        Request::new(RTM_GETROUTE, NLM_F_DUMP, seq, &route_dump()),
        RTM_NEWROUTE,
        seq,
    )
    .iter()
    .filter(|m| m.body[4] == RT_TABLE_MAIN)
    .filter(|m| m.attr(12, RTA_OIF).as_deref() == Some(&lo.to_ne_bytes()[..]))
    .map(|m| {
        let dst = m.attr(12, RTA_DST).unwrap_or_else(|| vec![0; 4]);
        (Ipv4Addr::from(<[u8; 4]>::try_from(dst).unwrap()), m.body[1])
    })
    .collect()
}

/// An address added to `lo` is acknowledged, announced to a listener, and
/// dumped, until it is deleted.
fn add_address(fd: &OwnedFd, lo: c_int) {
    let listener = open(RTMGRP_IPV4_IFADDR);
    let change = |kind: u16, seq: u32| {
        let flags = if kind == RTM_NEWADDR {
            NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL
        } else {
            NLM_F_ACK
        };
        let request = Request::new(
            kind,
            flags,
            seq,
            &ifaddrmsg(AF_INET as u8, 32, RT_SCOPE_HOST, lo),
        )
        .attr(IFA_LOCAL, &ADDED.octets())
        .attr(IFA_ADDRESS, &ADDED.octets());
        let code = ask(fd, request, kind, seq);
        if code != 0 {
            fail(format!(
                "a change of {ADDED} on lo of type {kind} failed with {code}"
            ));
        }
        // The listener hears of it.
        loop {
            let messages = receive(&listener);
            if messages.iter().any(|m| {
                m.kind == kind && m.attr(8, IFA_LOCAL).as_deref() == Some(&ADDED.octets()[..])
            }) {
                break;
            }
        }
    };
    change(RTM_NEWADDR, 30);
    let shown = (ADDED.to_string(), 32);
    if !addresses_of(fd, lo, 31).contains(&shown) {
        fail(format!("{ADDED}/32 added to lo is not in a dump"));
    }
    change(RTM_DELADDR, 32);
    if addresses_of(fd, lo, 33).contains(&shown) {
        fail(format!("{ADDED}/32 deleted from lo is still in a dump"));
    }
}

/// A route added through `lo` is acknowledged and dumped, until it is
/// deleted.
fn add_route(fd: &OwnedFd, lo: c_int) {
    let change = |kind: u16, seq: u32| {
        let flags = if kind == RTM_NEWROUTE {
            NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL
        } else {
            NLM_F_ACK
        };
        let request = Request::new(kind, flags, seq, &rtmsg(AF_INET as u8, ROUTE_LEN))
            .attr(RTA_DST, &ROUTE.octets())
            .attr(RTA_OIF, &lo.to_ne_bytes());
        let code = ask(fd, request, kind, seq);
        if code != 0 {
            fail(format!(
                "a change of the route {ROUTE}/{ROUTE_LEN} of type {kind} failed with {code}"
            ));
        }
    };
    let shown = (ROUTE, ROUTE_LEN);
    change(RTM_NEWROUTE, 40);
    if !routes_of(fd, lo, 41).contains(&shown) {
        fail(format!(
            "the route {ROUTE}/{ROUTE_LEN} added through lo is not in a dump"
        ));
    }
    change(RTM_DELROUTE, 42);
    if routes_of(fd, lo, 43).contains(&shown) {
        fail(format!(
            "the route {ROUTE}/{ROUTE_LEN} deleted from lo is still in a dump"
        ));
    }
}

/// Requests that cannot be done get the errno Linux gives.
fn errors(fd: &OwnedFd) {
    let missing = 9999;
    let request = Request::new(
        RTM_NEWADDR,
        NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL,
        50,
        &ifaddrmsg(AF_INET as u8, 32, 0, missing),
    )
    .attr(IFA_LOCAL, &ADDED.octets());
    let code = ask(fd, request, RTM_NEWADDR, 50);
    if code != -ENODEV {
        fail(format!(
            "an address for interface {missing} failed with {code}, expected -ENODEV"
        ));
    }
    let request = Request::new(
        RTM_DELADDR,
        NLM_F_ACK,
        51,
        &ifaddrmsg(AF_INET as u8, 32, 0, if_index("lo")),
    )
    .attr(IFA_LOCAL, &ADDED.octets());
    let code = ask(fd, request, RTM_DELADDR, 51);
    if code != -EADDRNOTAVAIL {
        fail(format!(
            "deleting {ADDED}, which lo does not have, failed with {code}, expected -EADDRNOTAVAIL"
        ));
    }
}

/// `struct ifaddrs`.
#[repr(C)]
struct IfAddrs {
    next: *mut IfAddrs,
    name: *const c_char,
    flags: c_uint,
    addr: *const SockaddrHead,
    netmask: *const SockaddrHead,
    broadaddr: *const SockaddrHead,
    data: *mut c_void,
}

/// The start of a `struct sockaddr_in` or `sockaddr_in6`, up to the IPv6
/// address.
#[repr(C)]
struct SockaddrHead {
    family: u16,
    port: u16,
    data: [u8; 20],
}

extern "C" {
    fn getifaddrs(list: *mut *mut IfAddrs) -> c_int;
    fn freeifaddrs(list: *mut IfAddrs);
}

/// musl's `getifaddrs`, which asks netlink, lists `lo` once for its link
/// and once for each address.
fn ifaddrs() {
    let mut list = std::ptr::null_mut();
    // SAFETY: `list` receives a list that `freeifaddrs` frees below.
    if unsafe { getifaddrs(&mut list) } != 0 {
        fail(format!(
            "getifaddrs failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    let mut found = Vec::new();
    let mut entry = list;
    while !entry.is_null() {
        // SAFETY: `entry` is a node of the list `getifaddrs` gave, whose
        // name and addresses are valid until it is freed.
        unsafe {
            let node = &*entry;
            if CStr::from_ptr(node.name).to_bytes() == b"lo" && !node.addr.is_null() {
                let addr = &*node.addr;
                let shown = match c_int::from(addr.family) {
                    AF_INET => {
                        Ipv4Addr::from(<[u8; 4]>::try_from(&addr.data[..4]).unwrap()).to_string()
                    }
                    AF_INET6 => {
                        Ipv6Addr::from(<[u8; 16]>::try_from(&addr.data[4..20]).unwrap()).to_string()
                    }
                    family => format!("family {family}"),
                };
                found.push(shown);
            }
            entry = node.next;
        }
    }
    // SAFETY: `list` came from `getifaddrs`.
    unsafe { freeifaddrs(list) };
    for want in ["127.0.0.1", "::1", &format!("family {AF_PACKET}")] {
        if !found.iter().any(|shown| shown == want) {
            fail(format!(
                "getifaddrs lists lo with {found:?}, without {want}"
            ));
        }
    }
}
