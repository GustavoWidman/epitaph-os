//! Which capability each privileged use of the network takes: packet and
//! raw sockets `CAP_NET_RAW`, changes to interfaces, addresses and routes
//! `CAP_NET_ADMIN`, through ioctls and netlink both, and ports below 1024
//! `CAP_NET_BIND_SERVICE`. A netlink request that names no address also
//! needs the privilege of whoever opened the socket, so that a privileged
//! program writing to a descriptor it was handed changes nothing.

use std::ffi::c_int;
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::os::fd::OwnedFd;

use cases::identity::*;
use cases::net::{
    bind, if_index, ioctl_ifreq, send, send_to_raw, set_int, set_opt, socket, socket_of, IfReq,
    AF_INET, AF_INET6, AF_NETLINK, AF_PACKET, ECONNREFUSED, LOOPBACK_MTU, SIOCGIFFLAGS, SIOCSIFMTU,
    SOCK_DGRAM, SOCK_RAW, SOCK_STREAM, SOL_SOCKET,
};
use cases::netlink::*;
use cases::raw::{EACCES, EPERM};

const IPPROTO_ICMPV6: c_int = 58;
const SIOCSIFFLAGS: c_int = 0x8914;
const SO_PRIORITY: c_int = 12;
const SO_BINDTODEVICE: c_int = 25;
const SO_SNDBUFFORCE: c_int = 32;
const SO_RCVBUFFORCE: c_int = 33;

const RAW: &[u32] = &[CAP_NET_RAW];
const ADMIN: &[u32] = &[CAP_NET_ADMIN];
/// An address nothing else has.
const ADDRESS: Ipv4Addr = Ipv4Addr::new(10, 77, 0, 1);
/// A netlink port nothing is bound to.
const NOBODY: u32 = 0x7fff_fff0;

fn main() {
    let lo = if_index("lo");
    sockets();
    ioctls();
    netlink(lo);
    opener(lo);
}

fn done<T>(result: io::Result<T>) -> Done {
    match result {
        Ok(_) => Ok(0),
        Err(error) => Err(error.raw_os_error().unwrap_or(0)),
    }
}

fn udp() -> Result<OwnedFd, i32> {
    socket(AF_INET, SOCK_DGRAM).map_err(|error| error.raw_os_error().unwrap_or(0))
}

fn all(cases: &[Privileged]) {
    for &case in cases {
        takes_capability(case, || {});
    }
}

fn sockets() {
    let port = |kind, address: &str| {
        let address: SocketAddr = address.parse().expect("an address");
        let family = if address.is_ipv6() { AF_INET6 } else { AF_INET };
        done(socket(family, kind).and_then(|fd| bind(&fd, address)))
    };
    let option = |family, name, value| {
        done(socket(family, SOCK_DGRAM).and_then(|fd| set_int(&fd, SOL_SOCKET, name, value)))
    };
    all(&[
        ("a packet socket with link headers", RAW, EPERM, &|| {
            done(socket_of(AF_PACKET, SOCK_RAW, 0))
        }),
        ("a packet socket without", RAW, EPERM, &|| {
            done(socket_of(AF_PACKET, SOCK_DGRAM, 0))
        }),
        ("a raw ICMPv6 socket", RAW, EPERM, &|| {
            done(socket_of(AF_INET6, SOCK_RAW, IPPROTO_ICMPV6))
        }),
        ("taking a socket off its interface", RAW, EPERM, &|| {
            let fd = udp()?;
            // Anyone may tie a socket to an interface once.
            done(set_opt(&fd, SOL_SOCKET, SO_BINDTODEVICE, b"lo\0"))?;
            done(set_opt(&fd, SOL_SOCKET, SO_BINDTODEVICE, b"\0"))
        }),
        (
            "a priority above interactive traffic",
            &[CAP_NET_RAW, CAP_NET_ADMIN],
            EPERM,
            &|| option(AF_INET, SO_PRIORITY, 7),
        ),
        (
            "a netlink socket's priority",
            &[CAP_NET_RAW, CAP_NET_ADMIN],
            EPERM,
            &|| option(AF_NETLINK, SO_PRIORITY, 7),
        ),
        ("forcing a send buffer", ADMIN, EPERM, &|| {
            option(AF_NETLINK, SO_SNDBUFFORCE, 1 << 20)
        }),
        ("forcing a receive buffer", ADMIN, EPERM, &|| {
            option(AF_NETLINK, SO_RCVBUFFORCE, 1 << 20)
        }),
        (
            "a TCP port of the system",
            &[CAP_NET_BIND_SERVICE],
            EACCES,
            &|| port(SOCK_STREAM, "127.0.0.1:1023"),
        ),
        (
            "a UDP port of the system over IPv6",
            &[CAP_NET_BIND_SERVICE],
            EACCES,
            &|| port(SOCK_DGRAM, "[::1]:68"),
        ),
    ]);
    isolated(|| {
        become_user(USER, GROUP, &[GROUP]);
        must(option(AF_INET, SO_PRIORITY, 6), "a priority anyone may set");
        must(port(SOCK_STREAM, "127.0.0.1:1024"), "a port for anyone");
    });
}

fn ioctls() {
    all(&[
        ("setting an interface's flags", ADMIN, EPERM, &|| {
            let fd = udp()?;
            let mut ifreq = IfReq::named("lo");
            done(ioctl_ifreq(&fd, SIOCGIFFLAGS, &mut ifreq))?;
            done(ioctl_ifreq(&fd, SIOCSIFFLAGS, &mut ifreq))
        }),
        ("setting an interface's MTU", ADMIN, EPERM, &|| {
            let fd = udp()?;
            let mut ifreq = IfReq::named("lo");
            ifreq.set_int(LOOPBACK_MTU);
            done(ioctl_ifreq(&fd, SIOCSIFMTU, &mut ifreq))
        }),
    ]);
}

/// The answer to a request that asks for an ack.
fn answer(fd: &OwnedFd, request: Request, kind: u16) -> Done {
    match ask(fd, request, kind, 1) {
        0 => Ok(0),
        code => Err(-code),
    }
}

/// Adds or deletes [`ADDRESS`] on `lo`.
fn address(kind: u16, lo: c_int) -> Request {
    let flags = NLM_F_ACK | if kind == RTM_NEWADDR { NLM_F_CREATE } else { 0 };
    Request::new(kind, flags, 1, &ifaddrmsg(AF_INET as u8, 32, 0, lo))
        .attr(IFA_LOCAL, &ADDRESS.octets())
}

fn netlink(lo: c_int) {
    let elsewhere = SockaddrNl {
        family: AF_NETLINK as u16,
        pid: NOBODY,
        ..Default::default()
    };
    all(&[
        ("an address through netlink", ADMIN, EPERM, &|| {
            let fd = open(0);
            answer(&fd, address(RTM_NEWADDR, lo), RTM_NEWADDR)?;
            answer(&fd, address(RTM_DELADDR, lo), RTM_DELADDR)
        }),
        ("a link through netlink", ADMIN, EPERM, &|| {
            let mut body = ifinfomsg(0);
            body[4..8].copy_from_slice(&lo.to_ne_bytes());
            let request = Request::new(RTM_NEWLINK, NLM_F_ACK, 1, &body);
            answer(&open(0), request, RTM_NEWLINK)
        }),
        ("a route through netlink", ADMIN, EPERM, &|| {
            let fd = open(0);
            for (kind, flags) in [(RTM_NEWROUTE, NLM_F_CREATE), (RTM_DELROUTE, 0)] {
                let mut body = rtmsg(AF_INET as u8, 32);
                if kind == RTM_DELROUTE {
                    // Any scope.
                    body[6] = 255;
                }
                let request = Request::new(kind, NLM_F_ACK | flags, 1, &body)
                    .attr(RTA_DST, &ADDRESS.octets())
                    .attr(RTA_OIF, &lo.to_ne_bytes());
                answer(&fd, request, kind)?;
            }
            Ok(0)
        }),
        (
            "a netlink message to another program",
            ADMIN,
            EPERM,
            &|| match done(send_to_raw(&open(0), &[0; 16], &elsewhere)) {
                // It is let through, to nobody.
                Err(ECONNREFUSED) => Ok(0),
                result => result,
            },
        ),
    ]);
    // Anyone may read, and listen to what changes.
    isolated(|| {
        become_user(USER, GROUP, &[GROUP]);
        link_of(&open(RTMGRP_LINK), lo, 1);
    });
}

/// Whose privilege a request needs: its sender's, and without an address
/// the opener's too.
fn opener(lo: c_int) {
    let admin = cap(CAP_NET_ADMIN);
    let unnamed = |fd: &OwnedFd, kind| {
        let request = address(kind, lo).0;
        let mut bytes = request.clone();
        bytes[..4].copy_from_slice(&(request.len() as u32).to_ne_bytes());
        done(send(fd, &bytes, 0))?;
        match receive(fd)[..] {
            [ref message] => match message.error().0 {
                0 => Ok(0),
                code => Err(-code),
            },
            _ => Err(0),
        }
    };
    let effective = |set| must(capset(set, admin, 0), "capset");
    isolated(|| {
        become_user_with(USER, GROUP, &[GROUP], admin);
        let privileged = open(0);
        effective(0);
        let plain = open(0);
        expect(
            unnamed(&privileged, RTM_NEWADDR),
            Err(EPERM),
            "an unprivileged request on a privileged socket",
        );
        effective(admin);
        expect(
            unnamed(&plain, RTM_NEWADDR),
            Err(EPERM),
            "a privileged request without an address on an unprivileged socket",
        );
        must(
            answer(&plain, address(RTM_NEWADDR, lo), RTM_NEWADDR),
            "a privileged request with an address on an unprivileged socket",
        );
        must(
            unnamed(&privileged, RTM_DELADDR),
            "a privileged request without an address on a privileged socket",
        );
    });
}
