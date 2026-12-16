//! `NETLINK_ROUTE`, as busybox ip and musl's `getifaddrs` speak it: a bound
//! socket gets a port id; dumps of links, addresses, routes and neighbors
//! come as multipart messages that end in `NLMSG_DONE` and list `lo` with
//! its name, MTU, hardware address, flags and its addresses 127.0.0.1/8 and
//! ::1/128, and any neighbor of `lo` needs no ARP; the `NLMSG_DONE` of the
//! links, the IPv4 addresses and the IPv4 routes is a datagram of its own, for
//! a program that skips the rest of one; an address and a route
//! added to `lo` are acknowledged, show in dumps and, for the address,
//! reach a socket that listens to `RTMGRP_IPV4_IFADDR`, until they are
//! deleted; and a request that cannot be done gets an error with its errno
//! and the request's header.

use std::ffi::{c_char, c_int, c_uint, c_void, CStr};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::os::fd::OwnedFd;

use cases::fail;
use cases::net::*;
use cases::netlink::*;

/// The address and the route the test adds to `lo`.
const ADDED: Ipv4Addr = Ipv4Addr::new(10, 9, 9, 9);
const ROUTE: Ipv4Addr = Ipv4Addr::new(10, 10, 0, 0);
const ROUTE_LEN: u8 = 16;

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
    let names = Request::new(RTM_GETLINK, NLM_F_DUMP, 11, &ifinfomsg(AF_UNSPEC as u8))
        .attr(29, &256u32.to_ne_bytes());
    let replies = dump(&fd, names, RTM_NEWLINK, 11);
    let link = replies
        .iter()
        .find(|m| m.body[4..8] == lo.to_ne_bytes())
        .unwrap();
    assert_eq!(link.attr(16, IFLA_IFNAME).unwrap(), b"lo\0");
    assert_eq!(link.attr(16, IFLA_MTU), None);
    assert_eq!(link.attr(16, IFLA_ADDRESS), None);
    addresses(&fd, lo);
    ends(&fd);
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

fn ends(fd: &OwnedFd) {
    let address = ifaddrmsg(AF_INET as u8, 0, 0, 0);
    let dumps: [(&str, u16, &[u8]); 3] = [
        ("links", RTM_GETLINK, &ifinfomsg(AF_UNSPEC as u8)),
        ("addresses", RTM_GETADDR, &address),
        ("routes", RTM_GETROUTE, &route_dump()),
    ];
    for (seq, (what, kind, body)) in (15..).zip(dumps) {
        Request::new(kind, NLM_F_DUMP, seq, body).send(fd);
        loop {
            let messages = receive(fd);
            if messages.iter().all(|m| m.kind != NLMSG_DONE) {
                continue;
            }
            if messages.len() != 1 {
                fail(format!(
                    "the end of a dump of {what} came with {} other messages",
                    messages.len() - 1
                ));
            }
            break;
        }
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
