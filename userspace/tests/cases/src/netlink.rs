//! Netlink: requests of `NETLINK_ROUTE` and their replies, and datagrams of
//! any protocol.

use std::ffi::c_int;
use std::os::fd::{AsRawFd, OwnedFd};
use std::time::Duration;

use crate::net::raw::{recvmsg, sendmsg};
use crate::net::*;
use crate::ucred::Ucred;
use crate::{fail, sys};

pub const NETLINK_ROUTE: c_int = 0;
pub const NETLINK_USERSOCK: c_int = 2;
pub const NETLINK_KOBJECT_UEVENT: c_int = 15;

const SO_PASSCRED: c_int = 16;
const SCM_CREDENTIALS: u32 = 2;

pub const NLM_F_REQUEST: u16 = 0x1;
pub const NLM_F_MULTI: u16 = 0x2;
/// What the dump lists changed since its last message.
pub const NLM_F_DUMP_INTR: u16 = 0x10;
pub const NLM_F_ACK: u16 = 0x4;
pub const NLM_F_DUMP: u16 = 0x300;
pub const NLM_F_REPLACE: u16 = 0x100;
pub const NLM_F_EXCL: u16 = 0x200;
pub const NLM_F_CREATE: u16 = 0x400;

pub const NLMSG_ERROR: u16 = 2;
pub const NLMSG_DONE: u16 = 3;
pub const RTM_NEWLINK: u16 = 16;
pub const RTM_GETLINK: u16 = 18;
pub const RTM_NEWADDR: u16 = 20;
pub const RTM_DELADDR: u16 = 21;
pub const RTM_GETADDR: u16 = 22;
pub const RTM_NEWROUTE: u16 = 24;
pub const RTM_DELROUTE: u16 = 25;
pub const RTM_GETROUTE: u16 = 26;
pub const RTM_NEWNEIGH: u16 = 28;
pub const RTM_GETNEIGH: u16 = 30;

pub const IFLA_ADDRESS: u16 = 1;
pub const IFLA_IFNAME: u16 = 3;
pub const IFLA_MTU: u16 = 4;
pub const IFLA_PROMISCUITY: u16 = 30;
pub const IFLA_CARRIER_CHANGES: u16 = 35;
pub const IFLA_CARRIER_UP_COUNT: u16 = 47;
pub const IFLA_CARRIER_DOWN_COUNT: u16 = 48;
pub const IFA_ADDRESS: u16 = 1;
pub const IFA_LOCAL: u16 = 2;
pub const IFA_CACHEINFO: u16 = 6;
pub const RTA_DST: u16 = 1;
pub const RTA_OIF: u16 = 4;
pub const RTA_PREFSRC: u16 = 7;
pub const RTA_TABLE: u16 = 15;

pub const RTMGRP_LINK: u32 = 0x1;
pub const RTMGRP_IPV4_IFADDR: u32 = 0x10;
pub const RTMGRP_IPV4_ROUTE: u32 = 0x40;
pub const RTMGRP_IPV6_IFADDR: u32 = 0x100;
pub const RT_TABLE_MAIN: u8 = 254;
pub const RTPROT_STATIC: u8 = 4;
pub const RT_SCOPE_LINK: u8 = 253;
pub const RT_SCOPE_HOST: u8 = 254;
pub const RTN_UNICAST: u8 = 1;
pub const RTN_LOCAL: u8 = 2;
pub const IFA_F_SECONDARY: u8 = 0x1;

pub const NUD_NOARP: u16 = 0x40;

pub const ENODEV: i32 = 19;
pub const EADDRNOTAVAIL: i32 = 99;
pub const ERANGE: i32 = 34;

/// `struct sockaddr_nl`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct SockaddrNl {
    pub family: u16,
    pub pad: u16,
    pub pid: u32,
    pub groups: u32,
}

/// One message of a reply: its type, flags, sequence number, and what
/// follows its header.
#[derive(Clone)]
pub struct Message {
    pub kind: u16,
    pub flags: u16,
    pub seq: u32,
    pub body: Vec<u8>,
}

impl Message {
    /// The `NLMSG_ERROR` code, negative errno or 0 for an ack, and the
    /// type of the request it answers.
    pub fn error(&self) -> (i32, u16) {
        let code = i32::from_ne_bytes(self.body[..4].try_into().unwrap());
        (
            code,
            u16::from_ne_bytes(self.body[8..10].try_into().unwrap()),
        )
    }

    /// The attributes after a fixed header of `fixed` bytes, as
    /// `(type, payload)`.
    pub fn attrs(&self, fixed: usize) -> Vec<(u16, Vec<u8>)> {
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

    pub fn attr(&self, fixed: usize, kind: u16) -> Option<Vec<u8>> {
        self.attrs(fixed)
            .into_iter()
            .find(|(k, _)| *k == kind)
            .map(|(_, value)| value)
    }
}

/// A request: a header, a fixed part and attributes.
pub struct Request(pub Vec<u8>);

impl Request {
    pub fn new(kind: u16, flags: u16, seq: u32, fixed: &[u8]) -> Self {
        let mut bytes = vec![0; 16];
        bytes[4..6].copy_from_slice(&kind.to_ne_bytes());
        bytes[6..8].copy_from_slice(&(NLM_F_REQUEST | flags).to_ne_bytes());
        bytes[8..12].copy_from_slice(&seq.to_ne_bytes());
        bytes.extend_from_slice(fixed);
        Self(bytes)
    }

    pub fn attr(mut self, kind: u16, value: &[u8]) -> Self {
        self.0
            .extend_from_slice(&(4 + value.len() as u16).to_ne_bytes());
        self.0.extend_from_slice(&kind.to_ne_bytes());
        self.0.extend_from_slice(value);
        self.0.resize(self.0.len().next_multiple_of(4), 0);
        self
    }

    pub fn send(mut self, fd: &OwnedFd) {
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
pub fn ifinfomsg(family: u8) -> [u8; 16] {
    let mut fixed = [0; 16];
    fixed[0] = family;
    fixed
}

/// `struct ifaddrmsg`.
pub fn ifaddrmsg(family: u8, prefix: u8, scope: u8, index: c_int) -> [u8; 8] {
    let mut fixed = [family, prefix, 0, scope, 0, 0, 0, 0];
    fixed[4..].copy_from_slice(&index.to_ne_bytes());
    fixed
}

/// `struct rtmsg` of a unicast route in the main table.
pub fn rtmsg(family: u8, dst_len: u8) -> [u8; 12] {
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
pub fn route_dump() -> [u8; 12] {
    let mut fixed = [0; 12];
    fixed[0] = AF_INET as u8;
    fixed
}

/// A netlink socket of `NETLINK_ROUTE`, bound to `groups`.
pub fn open(groups: u32) -> OwnedFd {
    open_of(NETLINK_ROUTE, groups)
}

/// A netlink socket of `protocol`, bound to `groups`.
pub fn open_of(protocol: c_int, groups: u32) -> OwnedFd {
    let fd = must(
        socket_of(AF_NETLINK, SOCK_RAW, protocol),
        "socket(AF_NETLINK, SOCK_RAW)",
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

/// Has receives on `fd` tell who sent each datagram.
pub fn ask_for_senders(fd: &OwnedFd) {
    must(set_int(fd, SOL_SOCKET, SO_PASSCRED, 1), "SO_PASSCRED");
}

/// A datagram with who sent it: the address it came from and, where the
/// socket asks for them, the credentials.
#[derive(Debug)]
pub struct Told {
    pub from: SockaddrNl,
    pub sender: Option<Ucred>,
    pub data: Vec<u8>,
}

/// Receives the next datagram of `fd`, with the flags `flags`.
pub fn hear(fd: &OwnedFd, flags: c_int) -> Result<Told, i32> {
    let mut data = vec![0; 65536];
    let mut vector = Iovec {
        base: data.as_mut_ptr().cast(),
        len: data.len(),
    };
    let mut from = SockaddrNl::default();
    let mut control = [0u32; 16];
    let mut header = MsgHdr::new(&mut vector, None);
    header.name = (&raw mut from).cast();
    header.namelen = size_of::<SockaddrNl>() as u32;
    header.control = control.as_mut_ptr().cast();
    header.controllen = size_of_val(&control) as u32;
    // SAFETY: the header names buffers of the lengths it gives.
    let got = unsafe { recvmsg(fd.as_raw_fd(), &mut header, flags) };
    data.truncate(usize::try_from(got).map_err(|_| sys::errno())?);
    let sender = (header.controllen != 0 && control[2..4] == [SOL_SOCKET as u32, SCM_CREDENTIALS])
        .then(|| Ucred {
            pid: control[4] as i32,
            uid: control[5],
            gid: control[6],
        });
    Ok(Told { from, sender, data })
}

/// Sends `data` to the socket with `port` and to the groups `groups`, or
/// where it is connected without either, with the flags `flags`.
pub fn tell(fd: &OwnedFd, to: Option<(u32, u32)>, data: &[u8], flags: c_int) -> Result<(), i32> {
    let mut vector = Iovec {
        base: data.as_ptr().cast_mut().cast(),
        len: data.len(),
    };
    let mut header = MsgHdr::new(&mut vector, None);
    let (pid, groups) = to.unwrap_or_default();
    let mut to_address = SockaddrNl {
        family: AF_NETLINK as u16,
        pid,
        groups,
        ..Default::default()
    };
    if to.is_some() {
        header.name = (&raw mut to_address).cast();
        header.namelen = size_of::<SockaddrNl>() as u32;
    }
    // SAFETY: the header names buffers of the lengths it gives.
    match unsafe { sendmsg(fd.as_raw_fd(), &header, flags) } {
        sent if sent < 0 => Err(sys::errno()),
        sent if sent as usize == data.len() => Ok(()),
        sent => fail(format!("{sent} of {} bytes sent", data.len())),
    }
}

/// The messages of the next datagram `fd` receives.
pub fn receive(fd: &OwnedFd) -> Vec<Message> {
    let mut buf = vec![0; 65536];
    let n = must(recv(fd, &mut buf, 0), "recv of a netlink reply");
    parse(&buf[..n])
}

/// The messages of one datagram.
pub fn parse(buf: &[u8]) -> Vec<Message> {
    let n = buf.len();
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
pub fn dump(fd: &OwnedFd, request: Request, kind: u16, seq: u32) -> Vec<Message> {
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

/// How the dump that answers `request` is refused: the errno and the words
/// at its `NLMSG_DONE`, which is all of it.
pub fn refused_dump(fd: &OwnedFd, request: Request) -> (i32, String) {
    const NLMSGERR_ATTR_MSG: u16 = 1;
    request.send(fd);
    let messages = receive(fd);
    let [end] = &messages[..] else {
        fail(format!("a refused dump has {} messages", messages.len()))
    };
    if end.kind != NLMSG_DONE || end.flags & NLM_F_MULTI == 0 {
        fail(format!(
            "a refused dump is a message of type {} with flags {:#x}",
            end.kind, end.flags
        ));
    }
    let errno = -i32::from_ne_bytes(end.body[..4].try_into().unwrap());
    let why = end.attr(4, NLMSGERR_ATTR_MSG).unwrap_or_default();
    let why = String::from_utf8_lossy(&why);
    (errno, why.trim_end_matches('\0').to_string())
}

/// Sends `request`, which asks for an ack, and returns the error code of
/// the answer, 0 for an ack, after checking it answers `kind` and `seq`.
pub fn ask(fd: &OwnedFd, request: Request, kind: u16, seq: u32) -> i32 {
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

/// The link of interface `index`, which a request for that one returns.
pub fn link_of(fd: &OwnedFd, index: c_int, seq: u32) -> Message {
    let mut fixed = ifinfomsg(AF_UNSPEC as u8);
    fixed[4..8].copy_from_slice(&index.to_ne_bytes());
    Request::new(RTM_GETLINK, 0, seq, &fixed).send(fd);
    let mut messages = receive(fd);
    match messages.pop() {
        Some(link) if link.kind == RTM_NEWLINK && link.seq == seq && messages.is_empty() => link,
        _ => fail(format!("RTM_GETLINK of index {index} gave no link")),
    }
}
