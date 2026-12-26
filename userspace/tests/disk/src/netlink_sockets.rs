//! Sockets of netlink of `network`, in the states that they can be in as a
//! kernel starts the next.

use std::ffi::c_int;
use std::net::{Ipv6Addr, UdpSocket};
use std::os::fd::{AsRawFd, OwnedFd};
use std::thread;
use std::time::Duration;

use cases::fail;
use cases::identity::{expect, must};
use cases::net::{
    if_index, set_int, set_opt, Timeval, AF_INET, AF_INET6, AF_NETLINK, MSG_DONTWAIT, MSG_PEEK,
    SOL_SOCKET, SO_RCVTIMEO,
};
use cases::netlink::{
    ask, ask_for_senders, hear, ifaddrmsg, open, open_of, parse, tell, Message, Request,
    SockaddrNl, Told, IFA_ADDRESS, IFA_CACHEINFO, IFA_LOCAL, NETLINK_KOBJECT_UEVENT,
    NETLINK_USERSOCK, NLMSG_DONE, NLM_F_ACK, NLM_F_CREATE, NLM_F_DUMP, NLM_F_EXCL,
    RTMGRP_IPV4_IFADDR, RTMGRP_IPV6_IFADDR, RTM_DELADDR, RTM_NEWADDR, RT_SCOPE_HOST,
};
use cases::packet::{attach, insn, JGE_K, LD_LEN, RET_K};
use cases::raw::EAGAIN;
use cases::sys::{self, Pid};
use disk::objects::{self, ERR, IN};
use disk::together::Waiter;
use disk::written::Rng;

use super::streams::Look;
use super::LOCALHOST;

const SO_RCVBUF: c_int = 8;
const ENOBUFS: i32 = 105;
const ECONNREFUSED: i32 = 111;
/// A group of `NETLINK_USERSOCK` for each case, by its bit.
const FROM_PROGRAMS: u32 = 1 << 4;
const FILTERED: u32 = 1 << 5;
const CROWDED: u32 = 1 << 6;

pub const CASES: [fn(&mut Rng) -> Look; 6] = [
    of_addresses,
    of_programs,
    connected,
    filtered,
    crowded,
    of_devices,
];

fn has_nothing(socket: &OwnedFd, what: &str) {
    let got = hear(socket, MSG_DONTWAIT).map(|told| told.data);
    expect(got, Err(EAGAIN), what);
}

/// The next message, which is there or comes soon.
fn next(socket: &OwnedFd, what: &str) -> Told {
    expect(objects::poll(socket, IN), Ok(IN), what);
    must(hear(socket, MSG_DONTWAIT), what)
}

/// Has `lo` have an address, or no longer.
fn change_address(is_new: bool) {
    let (kind, flags) = match is_new {
        true => (RTM_NEWADDR, NLM_F_CREATE | NLM_F_EXCL),
        false => (RTM_DELADDR, 0),
    };
    let fixed = ifaddrmsg(AF_INET as u8, 32, RT_SCOPE_HOST, if_index("lo"));
    let request = Request::new(kind, NLM_F_ACK | flags, 1, &fixed);
    let request = request.attr(IFA_LOCAL, &[127, 9, 9, 9]);
    expect(ask(&open(0), request, kind, 1), 0, "an address of lo");
}

/// One hears of addresses. That the next kernel gives the interfaces those that
/// they had is no news.
fn of_addresses(_: &mut Rng) -> Look {
    let socket = open(RTMGRP_IPV4_IFADDR);
    change_address(true);
    let hears = |socket: &OwnedFd, wanted, what: &str| {
        let told = next(socket, what);
        expect(
            (told.from.pid, told.from.groups),
            (0, RTMGRP_IPV4_IFADDR),
            what,
        );
        let kinds = parse(&told.data).into_iter().map(|message| message.kind);
        expect(kinds.collect(), vec![wanted], what);
    };
    Box::new(move || {
        hears(&socket, RTM_NEWADDR, "the news that waited");
        has_nothing(&socket, "one who has read all news");
        change_address(false);
        hears(&socket, RTM_DELADDR, "other news");
        has_nothing(&socket, "one who has read all news");
    })
}

/// One has messages of a program that is gone, and says who that was.
fn of_programs(rng: &mut Rng) -> Look {
    let socket = open_of(NETLINK_USERSOCK, FROM_PROGRAMS);
    ask_for_senders(&socket);
    let messages = [1, 3000, 40].map(|length| rng.bytes(length));
    let send = |messages: &[Vec<u8>]| {
        let sender = open_of(NETLINK_USERSOCK, 0);
        for message in messages {
            let sent = tell(&sender, Some((0, FROM_PROGRAMS)), message, 0);
            must(sent.or_else(no_port), "a message to a group");
        }
    };
    let child = sys::spawn(|| {
        send(&messages);
        0
    });
    expect(sys::wait(child), 0, "how the sender ended");
    let before = must(hear(&socket, MSG_PEEK), "a message that waits");
    let who = |told: &Told| (told.from.pid, told.from.groups, told.sender);
    let first = who(&before);
    expect(first.2.is_some(), true, "who sent a message");
    Box::new(move || {
        for message in &messages {
            let told = next(&socket, "a message that waited");
            expect(who(&told), first, "who sent a message that waited");
            expect(told.data == *message, true, "a message that waited");
        }
        has_nothing(&socket, "a socket whose messages were read");
        send(&messages);
        for message in &messages {
            let told = next(&socket, "a new message");
            expect(told.data == *message, true, "a new message");
        }
    })
}

/// Who sends to a group sends to the port 0 as well, which nobody has here.
fn no_port(error: i32) -> Result<(), i32> {
    match error {
        ECONNREFUSED => Ok(()),
        error => Err(error),
    }
}

/// Two have ports of their own, and one of them the other as its peer.
fn connected(_: &mut Rng) -> Look {
    let (one, other) = (open_of(NETLINK_USERSOCK, 0), open_of(NETLINK_USERSOCK, 0));
    let port = |socket: &OwnedFd| address_of(socket).0;
    let (own, peer) = (port(&one), port(&other));
    connect(&one, peer);
    let send = |from: &OwnedFd| must(tell(from, None, b"to a peer", 0), "a message to a peer");
    send(&one);
    Box::new(move || {
        expect([port(&one), port(&other)], [own, peer], "the ports");
        for what in ["a message that waited", "a new message"] {
            let told = next(&other, what);
            expect((told.from.pid, told.from.groups), (own, 0), what);
            expect(told.data, b"to a peer".to_vec(), what);
            send(&one);
        }
        let another = open_of(NETLINK_USERSOCK, 0);
        expect(
            port(&another) != own && port(&another) != peer,
            true,
            "a new port",
        );
        // One with a peer hears of nobody else.
        let refused = tell(&another, Some((own, 0)), b"no", 0);
        expect(refused, Err(ECONNREFUSED), "a message of somebody else");
    })
}

/// The port and the groups of a socket.
fn address_of(socket: &OwnedFd) -> (u32, u32) {
    let address = cases::net::local_raw::<SockaddrNl>(socket);
    let address = must(address, "getsockname");
    (address.pid, address.groups)
}

fn connect(socket: &OwnedFd, port: u32) {
    let address = SockaddrNl {
        family: AF_NETLINK as u16,
        pid: port,
        ..Default::default()
    };
    // SAFETY: the address has the length that is given.
    let done = unsafe {
        cases::net::raw::connect(
            socket.as_raw_fd(),
            (&raw const address).cast(),
            size_of_val(&address) as u32,
        )
    };
    expect(done, 0, "connect of a socket of netlink");
}

/// One has a filter that lets long messages through, and four bytes of each.
fn filtered(_: &mut Rng) -> Look {
    let socket = open_of(NETLINK_USERSOCK, FILTERED);
    let program = [
        insn(LD_LEN, 0, 0, 0),
        insn(JGE_K, 0, 1, 8),
        insn(RET_K, 0, 0, 4),
        insn(RET_K, 0, 0, 0),
    ];
    must(attach(&socket, &program), "SO_ATTACH_FILTER");
    let sender = open_of(NETLINK_USERSOCK, 0);
    let send_both = move || {
        for message in [b"short".as_slice(), b"kept in part"] {
            let sent = tell(&sender, Some((0, FILTERED)), message, 0);
            must(sent.or_else(no_port), "a message to a group");
        }
    };
    send_both();
    Box::new(move || {
        for what in ["what a filter left", "what a filter leaves"] {
            expect(next(&socket, what).data, b"kept".to_vec(), what);
            has_nothing(&socket, "a socket with a filter");
            send_both();
        }
    })
}

/// One had no room for some messages. It says so first, then has those that came
/// before, and only then takes new ones.
fn crowded(rng: &mut Rng) -> Look {
    const SENT: usize = 100;
    let socket = open_of(NETLINK_USERSOCK, CROWDED);
    must(set_int(&socket, SOL_SOCKET, SO_RCVBUF, 5000), "SO_RCVBUF");
    let messages: Vec<_> = (0..SENT).map(|_| rng.bytes(500)).collect();
    let sender = open_of(NETLINK_USERSOCK, 0);
    let send = move |message: &[u8]| {
        let sent = tell(&sender, Some((0, CROWDED)), message, 0);
        must(sent.or_else(no_port), "a message to a group");
    };
    messages.iter().for_each(|message| send(message));
    Box::new(move || {
        let events = objects::poll(&socket, IN);
        expect(events, Ok(IN | ERR), "a socket that lost messages");
        send(b"one that is lost as well");
        let lost = hear(&socket, MSG_DONTWAIT).map(|told| told.data);
        expect(lost, Err(ENOBUFS), "a socket that lost messages");
        let mut came = 0;
        while let Ok(told) = hear(&socket, MSG_DONTWAIT) {
            expect(told.data == messages[came], true, "one that had room");
            came += 1;
        }
        expect((1..SENT).contains(&came), true, "how many had room");
        send(b"with room");
        let told = next(&socket, "a message that has room again");
        expect(told.data, b"with room".to_vec(), "one that has room again");
    })
}

/// One hears of devices, by events with numbers that rise.
fn of_devices(_: &mut Rng) -> Look {
    const KERNEL: u32 = 1;
    const EVENT: &str = "change@/devices/none\0ACTION=change\0DEVPATH=/devices/none\0";
    let socket = open_of(NETLINK_KOBJECT_UEVENT, KERNEL);
    let have_told = || {
        let asks = open_of(NETLINK_KOBJECT_UEVENT, 0);
        let event = Request::new(0x10, NLM_F_ACK, 7, EVENT.as_bytes());
        expect(ask(&asks, event, 0x10, 7), 0, "an event");
    };
    // Those of devices that come meanwhile are none of its business.
    let number = |socket: &OwnedFd, what: &str| loop {
        let text = String::from_utf8(next(socket, what).data).expect("text");
        if let Some(rest) = text.strip_prefix(EVENT) {
            let number = rest.trim_end_matches('\0').strip_prefix("SEQNUM=");
            let number = number.and_then(|number| number.parse::<u64>().ok());
            break number.unwrap_or_else(|| fail(format!("{what}: {text:?}")));
        }
    };
    have_told();
    Box::new(move || {
        let first = number(&socket, "an event that waited");
        have_told();
        let later = number(&socket, "a new event");
        expect(later > first, true, "a later number");
    })
}

/// One whose program has read a part of a list, which has to be read to its end
/// before another kernel can start, and what that lists.
pub fn with_a_part() -> (OwnedFd, Vec<UdpSocket>) {
    const NETLINK_SOCK_DIAG: c_int = 4;
    const SOCK_DIAG_BY_FAMILY: u16 = 20;
    const UDP: u8 = 17;
    let bind = || must(UdpSocket::bind((LOCALHOST, 0)), "bind");
    let listed: Vec<_> = (0..200).map(|_| bind()).collect();
    let socket = open_of(NETLINK_SOCK_DIAG, 0);
    // `struct inet_diag_req_v2` for all states.
    let mut asked = [0; 56];
    (asked[0], asked[1]) = (AF_INET as u8, UDP);
    asked[4..8].fill(0xff);
    Request::new(SOCK_DIAG_BY_FAMILY, NLM_F_DUMP, 1, &asked).send(&socket);
    let part = parse(&must(hear(&socket, 0), "a part of a list").data);
    let is_over = part.iter().any(|message| message.kind == NLMSG_DONE);
    expect(
        is_over,
        false,
        "whether a list is over after its first part",
    );
    (socket, listed)
}

/// One hears of an address that runs out while kernels change. This returns
/// shortly before that, by some time that `number` says.
pub fn with_a_short_address(number: u32) -> impl FnOnce() {
    const SECOND: Duration = Duration::from_secs(1);
    let socket = open(RTMGRP_IPV6_IFADDR);
    let host = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, number as u16);
    let fixed = ifaddrmsg(AF_INET6 as u8, 128, RT_SCOPE_HOST, if_index("lo"));
    // `struct ifa_cacheinfo`: preferred and valid for a second.
    let mut info = [0; 16];
    info[..4].copy_from_slice(&1u32.to_ne_bytes());
    info[4..8].copy_from_slice(&1u32.to_ne_bytes());
    let flags = NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL;
    let request = Request::new(RTM_NEWADDR, flags, 1, &fixed);
    let request = request.attr(IFA_LOCAL, &host.octets());
    let request = request.attr(IFA_CACHEINFO, &info);
    expect(ask(&open(0), request, RTM_NEWADDR, 1), 0, "a short address");
    thread::sleep(SECOND - Duration::from_millis(20) * number);
    move || loop {
        let told = next(&socket, "the end of an address");
        let is_end = |message: &Message| {
            let whose = message.attr(8, IFA_ADDRESS);
            message.kind == RTM_DELADDR && whose.as_deref() == Some(&host.octets()[..])
        };
        if parse(&told.data).iter().any(is_end) {
            break;
        }
    }
}

/// One that waits for a message for as long as the test runs.
pub fn waiter() -> Waiter {
    let socket = open_of(NETLINK_USERSOCK, 0);
    let forever = Timeval::of(Duration::ZERO);
    let set = set_opt(&socket, SOL_SOCKET, SO_RCVTIMEO, &forever);
    must(set, "SO_RCVTIMEO");
    let (port, _) = address_of(&socket);
    let wait = || hear(&socket, 0).map(|told| told.data.len() as u64);
    let give = move |_: Pid| {
        let sender = open_of(NETLINK_USERSOCK, 0);
        must(tell(&sender, Some((port, 0)), b"later", 0), "a message");
    };
    Waiter::new("recv at a socket of netlink", Ok(5), wait, give)
}
