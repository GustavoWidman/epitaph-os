//! The options of `SOL_SOCKET` that a packet socket takes as every other one
//! does: which values they have, who may set them, and what the mark, the
//! priority, the rate and the time of a frame do on its way. Most of them are
//! the same on a netlink socket, which only keeps them. Packets of IP have their
//! mark and their priority at the link layer too.

use std::ffi::{c_int, c_void};
use std::io::{Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, TcpStream, UdpSocket};
use std::os::fd::{AsRawFd, OwnedFd};
use std::time::{Duration, Instant};

use cases::{
    ev::EINVAL,
    identity::{expect, isolated, must, takes_capability, Done, CAP_NET_ADMIN, CAP_NET_RAW},
    namespaces::{unshare, CLONE_NEWUSER},
    net::*,
    networks::{at_once, eventually, read_message, send_asking, Got, Machine},
    nftables::{
        self, count, marked, prior, to_port, Batch, ACCEPT, BRIDGE, DROP, EGRESS, FORWARD, INET,
        INGRESS, NETDEV, OUTPUT, POSTROUTING, PREROUTING,
    },
    packet::*,
    raw::{call, Sys, EACCES, EPERM},
    tunnel::{checksum, datagram, segment, ACK},
};

const SO_DEBUG: c_int = 1;
const SO_PRIORITY: c_int = 12;
const SO_PEERNAME: c_int = 28;
const SO_MARK: c_int = 36;
const SO_RXQ_OVFL: c_int = 40;
const SO_WIFI_STATUS: c_int = 41;
const SO_NOFCS: c_int = 43;
const SO_SELECT_ERR_QUEUE: c_int = 45;
const SO_BUSY_POLL: c_int = 46;
const SO_MAX_PACING_RATE: c_int = 47;
const SO_BPF_EXTENSIONS: c_int = 48;
const SO_INCOMING_CPU: c_int = 49;
const SO_CNX_ADVICE: c_int = 53;
const SO_MEMINFO: c_int = 55;
const SO_ZEROCOPY: c_int = 60;
const SO_TXTIME: c_int = 61;
const SO_PREFER_BUSY_POLL: c_int = 69;
const SO_BUSY_POLL_BUDGET: c_int = 70;
const SO_BUF_LOCK: c_int = 72;
const SO_RCVMARK: c_int = 75;
const SO_RCVPRIORITY: c_int = 82;
const PACKET_STATISTICS: c_int = 6;
const PACKET_VNET_HDR: c_int = 15;

const ENOPROTOOPT: i32 = 92;
const EPROTONOSUPPORT: i32 = 93;
const EOPNOTSUPP: i32 = 95;
const ENETDOWN: i32 = 100;

const HERE: Ipv4Addr = Ipv4Addr::LOCALHOST;
/// The address of a machine and the one of a stranger to it. Only what a
/// machine routes to itself may have one of `127.0.0.0/8`.
const HOST: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
const STRANGER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 9);

fn main() {
    at_once(&[
        ("values", values),
        ("rights", rights),
        ("marks", marks),
        ("told", told),
        ("losses", losses),
        ("wires", wires),
        ("datagrams", datagrams),
        ("connections", connections),
        ("ruled", ruled),
        ("around", around),
        ("paced", paced),
        ("errors", errors),
        ("cut", cut),
    ]);
}

fn code<T>(result: std::io::Result<T>) -> i32 {
    result.map_or_else(|error| error.raw_os_error().unwrap(), |_| 0)
}

fn set(fd: &impl AsRawFd, name: c_int, value: i32) {
    must(set_int(fd, SOL_SOCKET, name, value), "an option");
}

/// Reads an option into `value`: the length that is told.
fn read(fd: &impl AsRawFd, name: c_int, value: &mut [u8], room: u32) -> Result<u32, i32> {
    let mut length = room;
    let at = value.as_mut_ptr().cast::<c_void>();
    // SAFETY: no option here writes more than `value` has.
    let done = unsafe { raw::getsockopt(fd.as_raw_fd(), SOL_SOCKET, name, at, &mut length) };
    match done {
        0 => Ok(length),
        _ => Err(std::io::Error::last_os_error().raw_os_error().unwrap()),
    }
}

/// Each row is a value to set, the error of that, and what is there then.
fn check(fd: &impl AsRawFd, name: c_int, initial: i32, rows: &[(i32, i32, i32)]) {
    let value = || get_int(fd, SOL_SOCKET, name).map_err(|error| error.raw_os_error().unwrap());
    expect(value(), Ok(initial), &format!("option {name} at first"));
    for &(new, error, then) in rows {
        let got = (code(set_int(fd, SOL_SOCKET, name, new)), value());
        expect(
            got,
            (error, Ok(then)),
            &format!("option {name} set to {new}"),
        );
    }
}

fn values() {
    let all = [
        (AF_PACKET, SOCK_RAW),
        (AF_PACKET, SOCK_DGRAM),
        (AF_NETLINK, SOCK_RAW),
    ];
    for (family, kind) in all {
        let fd = must(socket(family, kind), "a socket");
        check(&fd, SO_DEBUG, 0, &[(7, 0, 1), (0, 0, 0)]);
        check(&fd, SO_MARK, 0, &[(7, 0, 7), (-2, 0, -2), (0, 0, 0)]);
        for name in [
            SO_RXQ_OVFL,
            SO_WIFI_STATUS,
            SO_NOFCS,
            SO_SELECT_ERR_QUEUE,
            SO_PREFER_BUSY_POLL,
            SO_RCVMARK,
            SO_RCVPRIORITY,
        ] {
            check(&fd, name, 0, &[(1, 0, 1), (7, 0, 1), (0, 0, 0)]);
        }
        check(&fd, SO_INCOMING_CPU, -1, &[(1, 0, 1), (-1, 0, -1)]);
        let rows = [(50, 0, 50), (-1, EINVAL, 50), (0, 0, 0)];
        check(&fd, SO_BUSY_POLL, 0, &rows);
        let rows = [(1, EOPNOTSUPP, 0), (0, EOPNOTSUPP, 0)];
        check(&fd, SO_ZEROCOPY, 0, &rows);
        check(&fd, SO_BPF_EXTENSIONS, 64, &[(1, ENOPROTOOPT, 64)]);

        // These have nothing to read.
        for (name, rows) in [
            (SO_CNX_ADVICE, &[(1, 0), (2, 0)][..]),
            (
                SO_BUSY_POLL_BUDGET,
                &[(8, 0), (65_535, 0), (65_536, EINVAL), (-1, EINVAL)],
            ),
        ] {
            for &(value, error) in rows {
                let got = code(set_int(&fd, SOL_SOCKET, name, value));
                expect(got, error, &format!("option {name} set to {value}"));
            }
            let got = code(get_int(&fd, SOL_SOCKET, name));
            expect(got, ENOPROTOOPT, &format!("option {name}"));
        }

        // A buffer that gets a size is locked, and so is one by itself.
        let rows = [(3, 0, 3), (4, EINVAL, 3), (0, 0, 0)];
        check(&fd, SO_BUF_LOCK, 0, &rows);
        for (name, locked) in [(SO_RCVBUF, 2), (SO_SNDBUF, 3)] {
            set(&fd, name, 30_000);
            let got = must(get_int(&fd, SOL_SOCKET, SO_BUF_LOCK), "SO_BUF_LOCK");
            expect(got, locked, "the locks");
        }

        let mut memory = [0; 36];
        let length = read(&fd, SO_MEMINFO, &mut memory, 36);
        expect(length, Ok(36), "the length of SO_MEMINFO");
        let word = |at: usize| u32::from_ne_bytes(memory[at * 4..][..4].try_into().unwrap());
        let words = [word(0), word(1), word(2), word(3), word(8)];
        expect(words, [0, 60_000, 0, 60_000, 0], "SO_MEMINFO");

        rates(&fd);
        times(&fd);
        let mut peer = [0; 12];
        let want = match family {
            AF_PACKET => Err(ENOTCONN),
            _ => Ok(12),
        };
        expect(read(&fd, SO_PEERNAME, &mut peer, 12), want, "SO_PEERNAME");
    }
}

/// The rate has 32 or 64 bits, to write and to read.
fn rates(fd: &OwnedFd) {
    let read = || {
        let long = must(get_opt::<u64>(fd, SOL_SOCKET, SO_MAX_PACING_RATE), "a rate");
        let short = must(get_int(fd, SOL_SOCKET, SO_MAX_PACING_RATE), "a rate");
        (long, short as u32)
    };
    expect(read(), (u64::MAX, u32::MAX), "the rate at first");
    set(fd, SO_MAX_PACING_RATE, 5000);
    expect(read(), (5000, 5000), "a short rate");
    let long = 7u64 << 32;
    let done = set_opt(fd, SOL_SOCKET, SO_MAX_PACING_RATE, &long);
    must(done, "a long rate");
    expect(read(), (long, u32::MAX), "a long rate");
    set(fd, SO_MAX_PACING_RATE, -1);
    expect(read(), (u64::MAX, u32::MAX), "no rate");
}

fn times(fd: &OwnedFd) {
    const MONOTONIC: u32 = 1;
    let set = |value: &[u32]| {
        let bytes: Vec<u8> = value.iter().flat_map(|word| word.to_ne_bytes()).collect();
        code(set_opt(fd, SOL_SOCKET, SO_TXTIME, &bytes[..]))
    };
    expect(set(&[MONOTONIC]), EINVAL, "half of SO_TXTIME");
    expect(set(&[MONOTONIC, 4]), EINVAL, "an unknown flag of SO_TXTIME");
    expect(set(&[MONOTONIC, 3]), 0, "SO_TXTIME");
    let got = must(get_opt::<[u32; 2]>(fd, SOL_SOCKET, SO_TXTIME), "SO_TXTIME");
    expect(got, [MONOTONIC, 3], "SO_TXTIME");
}

/// Who may set what on a socket that somebody else opened.
fn rights() {
    let packet = bound(SOCK_RAW, ETH_P_IP, if_index("lo"));
    let netlink = must(socket(AF_NETLINK, SOCK_RAW), "a netlink socket");
    let done = |result: std::io::Result<()>| -> Done {
        match code(result) {
            0 => Ok(0),
            error => Err(error),
        }
    };
    let option = |fd, name, value| done(set_int(fd, SOL_SOCKET, name, value));
    let frame = frame(ETH_P_IP, &datagram((HERE, 9), (HERE, 9), b""));
    let message = |kind, value: i32| {
        let asked = value.to_ne_bytes();
        done(send_asking(
            &packet,
            None,
            (SOL_SOCKET, kind),
            &asked,
            &frame,
        ))
    };
    let both = &[CAP_NET_RAW, CAP_NET_ADMIN][..];
    let admin = &[CAP_NET_ADMIN][..];
    for case in [
        ("a mark", both, EPERM, &|| option(&packet, SO_MARK, 7)),
        ("no mark", both, EPERM, &|| option(&packet, SO_MARK, 0)),
        ("a mark of a netlink socket", both, EPERM, &|| {
            option(&netlink, SO_MARK, 7)
        }),
        ("the mark of a frame", both, EPERM, &|| message(SO_MARK, 7)),
        ("a high priority of a frame", both, EPERM, &|| {
            message(SO_PRIORITY, 7)
        }),
        ("SO_DEBUG", admin, EACCES, &|| option(&packet, SO_DEBUG, 1)),
        ("SO_PREFER_BUSY_POLL", admin, EPERM, &|| {
            option(&packet, SO_PREFER_BUSY_POLL, 1)
        }),
        ("SO_BUSY_POLL_BUDGET", admin, EPERM, &|| {
            option(&packet, SO_BUSY_POLL_BUDGET, 1)
        }),
    ] as [(_, _, _, &dyn Fn() -> Done); 8]
    {
        takes_capability(case, || {});
    }
    // Whoever is root of a user namespace is nobody to a network outside.
    isolated(|| {
        must(unshare(CLONE_NEWUSER), "unshare");
        expect(
            option(&packet, SO_MARK, 7),
            Err(EPERM),
            "a mark from inside",
        );
        expect(
            message(SO_MARK, 7),
            Err(EPERM),
            "a frame's mark from inside",
        );
        expect(option(&packet, SO_DEBUG, 0), Ok(0), "no SO_DEBUG");
        expect(option(&packet, SO_BUSY_POLL, 9), Ok(0), "SO_BUSY_POLL");
        expect(message(SO_PRIORITY, 6), Ok(0), "a low priority");
    });
}

/// The number in the control message `kind` of `SOL_SOCKET`.
fn number(got: &Got, kind: c_int) -> Option<i32> {
    let data = got.told(SOL_SOCKET, kind)?;
    Some(i32::from_ne_bytes(data.try_into().expect("an int")))
}

/// The mark and the priority of what `fd` receives next.
fn labels(fd: &impl AsRawFd) -> (Option<i32>, Option<i32>) {
    labels_of(fd, |_| true)
}

/// Those of the next that `ours` picks. A socket for every protocol hears what
/// the machines themselves tell their neighbors as well.
fn labels_of(fd: &impl AsRawFd, ours: impl Fn(&[u8]) -> bool) -> (Option<i32>, Option<i32>) {
    let mut data = [0; 2000];
    loop {
        let ready = must(poll_one(fd, POLLIN, WAIT_MS), "poll");
        expect(ready, POLLIN, "something to receive");
        let got = must(read_message(fd, &mut data, MSG_DONTWAIT), "recvmsg");
        if ours(&data[..got.length]) {
            return (number(&got, SO_MARK), number(&got, SO_PRIORITY));
        }
    }
}

/// Whether a frame is one of `protocol`.
fn of(protocol: u16) -> impl Fn(&[u8]) -> bool {
    move |frame| frame[12..ETH_HEADER] == protocol.to_be_bytes()
}

fn tells_labels(fd: &impl AsRawFd) {
    set(fd, SO_RCVMARK, 1);
    set(fd, SO_RCVPRIORITY, 1);
}

/// What a frame has of its socket and of its control messages, as the socket
/// that it is for hears.
fn marks() {
    let machine = Machine::new();
    machine.address("lo", "192.0.2.1/32");
    machine.on(|| {
        let receiver = must(UdpSocket::bind((HOST, 0)), "a socket");
        tells_labels(&receiver);
        let to = must(receiver.local_addr(), "an address");
        let packet = datagram((STRANGER, 9), (HOST, to.port()), b"hello");
        let lo = if_index("lo");
        for kind in [SOCK_RAW, SOCK_DGRAM] {
            let sender = bound(kind, ETH_P_IP, lo);
            let address = SockaddrLl {
                family: AF_PACKET as u16,
                protocol: ETH_P_IP.to_be(),
                ifindex: lo,
                halen: 6,
                ..Default::default()
            };
            let sent = match kind {
                SOCK_RAW => frame(ETH_P_IP, &packet),
                _ => packet.clone(),
            };
            let plain = || must(send_to_raw(&sender, &sent, &address), "a frame");
            plain();
            expect(labels(&receiver), (Some(0), Some(0)), "no mark");
            set(&sender, SO_MARK, 7);
            set(&sender, SO_PRIORITY, 5);
            plain();
            expect(labels(&receiver), (Some(7), Some(5)), "the socket's");
            if kind == SOCK_DGRAM {
                continue;
            }
            for (name, value, want) in [
                (SO_MARK, 9, (9, 5)),
                (SO_MARK, 0, (0, 5)),
                (SO_PRIORITY, 3, (7, 3)),
            ] {
                let asked = i32::to_ne_bytes(value);
                let done = send_asking(&sender, None, (SOL_SOCKET, name), &asked, &sent);
                must(done, "a frame with a wish");
                let want = (Some(want.0), Some(want.1));
                expect(labels(&receiver), want, "what the frame asked for");
            }
            plain();
            expect(labels(&receiver), (Some(7), Some(5)), "the socket's again");
            refusals(&sender, &sent);
            expect(labels(&receiver), (Some(7), Some(5)), "with another level");
        }
    });
}

/// Control messages that no frame leaves with, and one that is for others.
fn refusals(sender: &OwnedFd, frame: &[u8]) {
    let ask = |which, asked: &[u8]| code(send_asking(sender, None, which, asked, frame));
    for (kind, length) in [
        (SO_MARK, 2),
        (SO_MARK, 8),
        (SO_PRIORITY, 8),
        // Without SO_TXTIME.
        (SO_TXTIME, 8),
        (SO_DEBUG + 1000, 4),
    ] {
        let what = format!("{length} bytes of the control message {kind}");
        expect(ask((SOL_SOCKET, kind), &[0; 8][..length]), EINVAL, &what);
    }
    expect(ask((IPPROTO_IP, IP_TTL), &[0; 4]), 0, "one of IP");
}

/// A packet socket hears the mark and the priority of what passes `lo`, both
/// ways.
fn told() {
    let machine = Machine::new();
    machine.on(|| {
        let lo = if_index("lo");
        let watcher = bound(SOCK_RAW, ETH_P_ALL, lo);
        let sender = bound(SOCK_RAW, ETH_P_TEST, lo);
        set(&sender, SO_MARK, 7);
        set(&sender, SO_PRIORITY, 5);
        let hears = |protocol| labels_of(&watcher, of(protocol));
        let sent = frame(ETH_P_TEST, b"hello");
        let send = || must(send(&sender, &sent, 0), "a frame");
        send();
        for _ in 0..2 {
            expect(hears(ETH_P_TEST), (None, None), "without the options");
        }
        tells_labels(&watcher);
        send();
        for _ in 0..2 {
            expect(hears(ETH_P_TEST), (Some(7), Some(5)), "of a frame");
        }

        let receiver = must(UdpSocket::bind((HERE, 0)), "a socket");
        let udp = must(UdpSocket::bind((HERE, 0)), "a socket");
        set(&udp, SO_MARK, 11);
        set(&udp, SO_PRIORITY, 2);
        let to = must(receiver.local_addr(), "an address");
        must(udp.send_to(b"hello", to), "a datagram");
        for _ in 0..2 {
            expect(hears(ETH_P_IP), (Some(11), Some(2)), "of a datagram");
        }
    });
}

/// How many frames a socket had no room for.
fn losses() {
    let machine = Machine::new();
    machine.on(|| {
        let lo = if_index("lo");
        let bound_to_test = || bound(SOCK_RAW, ETH_P_TEST, lo);
        // The sockets get a frame one after the other. The first and the last
        // have room for all, and so tell when the one between them had its turn.
        let (first, watcher, last) = (bound_to_test(), bound_to_test(), bound_to_test());
        let sender = bound(SOCK_RAW, 0, lo);
        set(&watcher, SO_RXQ_OVFL, 1);
        set(&watcher, SO_RCVBUF, 1);
        let sent = frame(ETH_P_TEST, &[1; 1000]);
        let send = || {
            must(send(&sender, &sent, 0), "a frame");
            for roomy in [&first, &last] {
                let came = receive(roomy, WAIT_MS, |_| true).is_some();
                expect(came, true, "a frame");
            }
        };
        (0..50).for_each(|_| send());
        let next = || {
            let got = read_message(&watcher, &mut [0; 2000], MSG_DONTWAIT);
            got.map(|got| number(&got, SO_RXQ_OVFL))
        };
        let mut came = 0;
        while let Ok(lost) = next() {
            expect(lost, None, "before anything was lost");
            came += 1;
        }
        let lost = 50 - came;
        if came == 0 || lost == 0 {
            cases::fail(format!("{came} of 50 frames came"));
        }
        let memory = || {
            let words = must(
                get_opt::<[i32; 9]>(&watcher, SOL_SOCKET, SO_MEMINFO),
                "SO_MEMINFO",
            );
            words[8]
        };
        expect(memory(), lost, "the losses of SO_MEMINFO");
        let statistics = || {
            let read = get_opt::<[i32; 2]>(&watcher, SOL_PACKET, PACKET_STATISTICS);
            must(read, "PACKET_STATISTICS")
        };
        expect(statistics(), [50, lost], "the statistics");
        expect(statistics(), [0, 0], "the statistics once more");
        // The statistics begin again, and the count of the socket does not.
        expect(memory(), lost, "the losses of SO_MEMINFO");
        send();
        expect(next().ok(), Some(Some(lost)), "the losses before a frame");
        set(&watcher, SO_RXQ_OVFL, 0);
        send();
        expect(next().ok(), Some(None), "without the option");
    });
}

/// Hears what passes interface `name`, with its mark and its priority.
fn watch(machine: &Machine, name: &str, protocol: u16) -> OwnedFd {
    machine.on(|| {
        let watcher = bound(SOCK_RAW, protocol, if_index(name));
        tells_labels(&watcher);
        watcher
    })
}

/// Rules of the link layer know a frame by its mark on both ends of a wire. The
/// priority stays behind, and another machine sees neither.
fn wires() {
    let (machine, other) = (Machine::new(), Machine::new());
    machine.join("one", &machine, "two");
    machine.join("near", &other, "far");
    Batch::of_family(NETDEV)
        .table()
        .counter("left")
        .counter("came")
        .base_on("out", EGRESS, "one")
        .rule("out", &[marked(7), count("left")])
        .rule("out", &[marked(8), nftables::mark(21)])
        .base_on("in", INGRESS, "two")
        .rule("in", &[marked(7), count("came")])
        .load(&machine);
    let two = watch(&machine, "two", ETH_P_TEST);
    let far = watch(&other, "far", ETH_P_TEST);
    let mut sent = frame(ETH_P_TEST, &[1; 100]);
    sent[..6].fill(0xff);
    let from = |name: &str| {
        let sender = machine.on(|| bound(SOCK_RAW, 0, if_index(name)));
        set(&sender, SO_MARK, 7);
        set(&sender, SO_PRIORITY, 5);
        sender
    };
    let (one, near) = (from("one"), from("near"));
    must(send(&one, &sent, 0), "a frame");
    expect(labels(&two), (Some(7), Some(0)), "over a wire");
    let packets = |name| nftables::packets_of_family(NETDEV, &machine, name);
    eventually("a rule at each end", || {
        [packets("left"), packets("came")] == [1, 1]
    });
    must(send(&near, &sent, 0), "a frame");
    expect(labels(&far), (Some(0), Some(0)), "to another machine");

    // The socket hears of the mark that a rule gave the frame.
    let out = watch(&machine, "one", ETH_P_ALL);
    set(&one, SO_MARK, 8);
    must(send(&one, &sent, 0), "a frame");
    expect(labels(&two), (Some(21), Some(0)), "with a rule's mark");
    let left = labels_of(&out, of(ETH_P_TEST));
    expect(left, (Some(21), Some(5)), "with it as it leaves");
}

/// Two machines with a wire from `near` to `far`.
fn joined() -> (Machine, Machine) {
    let (machine, other) = (Machine::new(), Machine::new());
    machine.join("near", &other, "far");
    for (end, name, last) in [(&machine, "near", 1), (&other, "far", 2)] {
        end.address(name, &format!("192.0.2.{last}/24"));
        end.address(name, &format!("2001:db8::{last}/64"));
    }
    (machine, other)
}

/// A datagram leaves with the mark and the priority of its socket, also after
/// it waited for the address of a neighbor, and so does each fragment of one.
fn datagrams() {
    let (machine, other) = joined();
    Batch::of_family(NETDEV)
        .table()
        .counter("marked")
        .counter("prior")
        .base_on("out", EGRESS, "near")
        .rule("out", &[marked(7), count("marked")])
        .rule("out", &[prior(5), count("prior")])
        .load(&machine);
    let packets = |name| nftables::packets_of_family(NETDEV, &machine, name);
    let near = watch(&machine, "near", ETH_P_ALL);
    let far = watch(&other, "far", ETH_P_ALL);
    let (mut with_mark, mut all) = (0, 0);
    for (any, to, protocol) in [
        ("0.0.0.0:0", "192.0.2.2:9", ETH_P_IP),
        ("[::]:0", "[2001:db8::2]:9", ETH_P_IPV6),
    ] {
        // Who has the port tells nobody that it is closed.
        let _receiver = must(other.on(|| UdpSocket::bind(to)), "a socket");
        let sender = must(machine.on(|| UdpSocket::bind(any)), "a socket");
        set(&sender, SO_PRIORITY, 5);
        // The first asks for the neighbor, and the last is cut in three.
        for (data, mark, frames) in [
            (&b"first"[..], 7, 1),
            (b"second", 7, 1),
            (b"plain", 0, 1),
            (&[1; 4000], 7, 3),
        ] {
            set(&sender, SO_MARK, mark);
            must(sender.send_to(data, to), "a datagram");
            let ours = |frame: &[u8]| match frames {
                1 => frame.ends_with(data),
                _ => of(protocol)(frame) && frame.len() > 1000,
            };
            for _ in 0..frames {
                let what = format!("a datagram of {} bytes to {to}", data.len());
                expect(labels_of(&near, ours), (Some(mark), Some(5)), &what);
                expect(labels_of(&far, ours), (Some(0), Some(0)), &what);
            }
            all += frames;
            with_mark += if mark == 7 { frames } else { 0 };
        }
    }
    let counted = [packets("marked"), packets("prior")];
    expect(counted, [with_mark, all], "what the rules counted");
}

/// No segment of a connection leaves without the mark of its socket, whichever
/// end began it.
fn connections() {
    const LENGTH: usize = 300_000;
    const TCP: u8 = 6;
    let (machine, other) = joined();
    Batch::of_family(NETDEV)
        .table()
        .counter("marked")
        .counter("bare")
        .base_on("out", EGRESS, "near")
        .rule(
            "out",
            &[nftables::protocol(TCP), marked(7), count("marked")],
        )
        .rule("out", &[nftables::protocol(TCP), marked(0), count("bare")])
        .load(&machine);
    let packets = |name| nftables::packets_of_family(NETDEV, &machine, name);
    let mut before = 0;
    for (called, listens) in [
        ("192.0.2.2:80", false),
        ("192.0.2.1:80", true),
        ("[2001:db8::2]:80", false),
        ("[2001:db8::1]:80", true),
    ] {
        let to: SocketAddr = must(called.parse(), "an address");
        let family = if to.is_ipv4() { AF_INET } else { AF_INET6 };
        let end = |machine: &Machine, mark, listens| {
            machine.on(|| {
                let end = must(socket(family, SOCK_STREAM), "a socket");
                set(&end, SO_MARK, mark);
                if listens {
                    must(bind(&end, to), "bind");
                    must(listen(&end, 1), "listen");
                }
                end
            })
        };
        let (ours, theirs) = (end(&machine, 7, listens), end(&other, 0, !listens));
        let swap = |(one, two)| if listens { (two, one) } else { (one, two) };
        let (caller, listener) = swap((ours, theirs));
        must(connect(&caller, to), "connect");
        let accepted = must(accept(&listener, 0), "accept").0;
        let (ours, theirs) = swap((caller, accepted));
        let (mut ours, mut theirs) = (TcpStream::from(ours), TcpStream::from(theirs));
        let echo = std::thread::spawn(move || {
            let mut data = Vec::new();
            must(theirs.read_to_end(&mut data), "what comes");
            must(theirs.write_all(&data), "the same again");
        });
        must(ours.write_all(&[1; LENGTH]), "a stream");
        must(ours.shutdown(Shutdown::Write), "its end");
        let mut data = Vec::new();
        must(ours.read_to_end(&mut data), "what comes back");
        echo.join().unwrap();
        expect(data.len(), LENGTH, "what came back");
        expect(packets("bare"), 0, called);
        let after = packets("marked");
        expect(after > before, true, "segments with a mark");
        before = after;
    }
}

/// The mark that a rule of IP gives a packet is the one that the link layer
/// has, for what the machine sends itself and for what it sends on.
fn ruled() {
    const UDP: u8 = 17;
    let (machine, other) = joined();
    let behind = Machine::new();
    behind.join("behind", &machine, "side");
    behind.address("behind", "198.51.100.2/24");
    machine.address("side", "198.51.100.1/24");
    machine.set("ipv4/ip_forward", 1);
    behind.route("192.0.2.0/24", "198.51.100.1");
    other.route("198.51.100.0/24", "192.0.2.1");
    Batch::new()
        .table()
        .base("out", ("filter", OUTPUT, 0), ACCEPT)
        .rule("out", &[to_port(UDP, 1000), nftables::mark(9)])
        .base("last", ("filter", POSTROUTING, 0), ACCEPT)
        .rule("last", &[to_port(UDP, 1001), nftables::mark(11)])
        .base("on", ("filter", FORWARD, 0), ACCEPT)
        .rule("on", &[to_port(UDP, 1002), nftables::mark(13)])
        .load(&machine);
    Batch::of_family(NETDEV)
        .table()
        .base_on("out", EGRESS, "near")
        .rule("out", &[marked(9), nftables::mark(21)])
        .load(&machine);
    let near = watch(&machine, "near", ETH_P_ALL);
    for (from, port, mark) in [
        (&machine, 1000, 21),
        (&machine, 1001, 11),
        (&behind, 1002, 13),
        (&behind, 1003, 0),
    ] {
        let to = ("192.0.2.2", port);
        let _receiver = must(other.on(|| UdpSocket::bind(to)), "a socket");
        let sender = must(from.on(|| UdpSocket::bind("0.0.0.0:0")), "a socket");
        let data = format!("to {port}");
        must(sender.send_to(data.as_bytes(), to), "a datagram");
        let told = labels_of(&near, |frame| frame.ends_with(data.as_bytes()));
        expect(told, (Some(mark), Some(0)), &data);
    }
}

/// Where both ends of a wire are of one machine, a packet arrives with its mark.
fn around() {
    const GROUP: &str = "224.0.0.77:9";
    let machine = Machine::new();
    machine.join("one", &machine, "two");
    machine.address("one", "192.0.2.1/24");
    Batch::of_family(NETDEV)
        .table()
        .counter("came")
        .base_on("in", INGRESS, "two")
        .rule("in", &[marked(7), count("came")])
        .load(&machine);
    Batch::new()
        .table()
        .counter("came")
        .base("in", ("filter", PREROUTING, 0), ACCEPT)
        .rule("in", &[marked(7), count("came")])
        .load(&machine);
    let two = watch(&machine, "two", ETH_P_IP);
    let sender = must(machine.on(|| UdpSocket::bind((HOST, 0))), "a socket");
    set(&sender, SO_MARK, 7);
    set(&sender, SO_PRIORITY, 5);
    // Only what comes over the wire is to be counted.
    must(sender.set_multicast_loop_v4(false), "no copy for itself");
    must(sender.send_to(b"hello", GROUP), "a datagram");
    let told = labels_of(&two, |frame| frame.ends_with(b"hello"));
    expect(told, (Some(7), Some(0)), "at the far end");
    eventually("the rules of the link layer and of IP", || {
        let came = |family| nftables::packets_of_family(family, &machine, "came");
        [came(NETDEV), came(INET)] == [1, 1]
    });
}

fn monotonic() -> u64 {
    let mut now = [0u64; 2];
    let done = call(Sys::clock_gettime, [1, now.as_mut_ptr() as u64]);
    must(done, "clock_gettime");
    now[0] * 1_000_000_000 + now[1]
}

/// `fq` holds a frame until its time, and has those of a socket with a rate
/// keep to that.
fn paced() {
    const RATE: u64 = 50_000;
    const LENGTH: usize = 1000;
    let machine = Machine::new();
    machine.queue("lo", "fq");
    machine.on(|| {
        let lo = if_index("lo");
        let watcher = bound(SOCK_RAW, ETH_P_TEST, lo);
        let sender = bound(SOCK_RAW, 0, lo);
        let sent = frame(ETH_P_TEST, &[1; LENGTH - ETH_HEADER]);
        let comes = || {
            let came = receive(&watcher, WAIT_MS, |got| got == sent);
            came.unwrap_or_else(|| cases::fail("a frame did not come"));
        };
        let done = set_opt(&sender, SOL_SOCKET, SO_TXTIME, &[1u32, 0]);
        must(done, "SO_TXTIME");
        let at = monotonic() + 50_000_000;
        let which = (SOL_SOCKET, SO_TXTIME);
        let done = send_asking(&sender, None, which, &at.to_ne_bytes(), &sent);
        must(done, "a frame for later");
        comes();
        if monotonic() < at {
            cases::fail("a frame came before its time");
        }

        let done = set_opt(&sender, SOL_SOCKET, SO_MAX_PACING_RATE, &RATE);
        must(done, "a rate");
        let start = Instant::now();
        for _ in 0..21 {
            must(send(&sender, &sent, 0), "a frame");
        }
        (0..21).for_each(|_| comes());
        let took = start.elapsed();
        // Twenty of them wait for the one before.
        if took < Duration::from_millis(390) {
            cases::fail(format!("21 frames took {took:?}"));
        }
    });
}

fn errors() {
    let (machine, other) = (Machine::new(), Machine::new());
    machine.join("near", &other, "far");
    let socket = machine.on(|| bound(SOCK_RAW, ETH_P_TEST, if_index("near")));
    let mut sent = frame(ETH_P_TEST, &[1; 100]);
    sent[..6].fill(0xff);
    set(&socket, SO_NOFCS, 1);
    let got = code(send(&socket, &sent, 0));
    expect(got, EPROTONOSUPPORT, "a frame with a checksum of its own");
    set(&socket, SO_NOFCS, 0);
    must(send(&socket, &sent, 0), "a frame");

    for (option, want) in [(0, POLLERR), (1, POLLERR | POLLPRI)] {
        set(&socket, SO_SELECT_ERR_QUEUE, option);
        let quiet = must(poll_one(&socket, POLLPRI, 0), "poll");
        expect(quiet, 0, "poll without an error");
        machine.lower("near");
        let told = must(poll_one(&socket, POLLPRI, WAIT_MS), "poll");
        expect(told, want, "poll with an error");
        let error = must(get_int(&socket, SOL_SOCKET, SO_ERROR), "SO_ERROR");
        expect(error, ENETDOWN, "the error");
        machine.raise("near");
    }
}

/// What a discipline has cut out of a long segment is as marked as that was,
/// and no less for the rules of a bridge.
fn cut() {
    const EACH: usize = 1000;
    const COUNT: usize = 5;
    let (machine, other) = (Machine::new(), Machine::new());
    machine.join("one", &machine, "two");
    expect(machine.add("bridge", "bridge", &[], &[]), 0, "a bridge");
    machine.join("port", &other, "far");
    expect(machine.enslave("port", "bridge"), 0, "a port");
    machine.raise("bridge");
    eventually("a bridge", || machine.runs("bridge"));
    for name in ["one", "bridge"] {
        machine.queue(name, "pfifo");
    }

    let long = segment_of(EACH, COUNT);
    let sends = |name: &str| {
        let sender = machine.on(|| bound(SOCK_RAW, 0, if_index(name)));
        must(set_int(&sender, SOL_PACKET, PACKET_VNET_HDR, 1), "a header");
        set(&sender, SO_MARK, 7);
        must(send(&sender, &long, 0), "a long segment");
    };
    let watch = |machine: &Machine, name: &str| {
        let watcher = machine.on(|| bound(SOCK_DGRAM, ETH_P_IP, if_index(name)));
        tells_labels(&watcher);
        watcher
    };
    // A bridge tells the network of its groups, in packets of IGMP.
    const TCP: u8 = 6;
    let ours = |packet: &[u8]| packet[9] == TCP;
    // The bytes of the segment that come, and the marks they have.
    let comes = |watcher: &OwnedFd| {
        let (mut bytes, mut marks) = (0, Vec::new());
        let mut data = [0; 10_000];
        while bytes < EACH * COUNT && must(poll_one(watcher, POLLIN, WAIT_MS), "poll") != 0 {
            let got = must(read_message(watcher, &mut data, MSG_DONTWAIT), "recvmsg");
            if ours(&data[..got.length]) {
                bytes += got.length - 40;
                marks.push(number(&got, SO_MARK));
            }
        }
        marks.dedup();
        (bytes, marks)
    };
    let two = watch(&machine, "two");
    sends("one");
    expect(comes(&two), (EACH * COUNT, vec![Some(7)]), "over a wire");

    let far = watch(&other, "far");
    sends("bridge");
    expect(comes(&far), (EACH * COUNT, vec![Some(0)]), "over a bridge");
    Batch::of_family(BRIDGE)
        .table()
        .base("out", ("filter", OUTPUT, 0), DROP)
        .load(&machine);
    sends("bridge");
    let came = receive(&far, QUIET_MS, ours).is_some();
    expect(came, false, "what a rule of the bridge drops");
}

/// A `struct virtio_net_hdr` and a frame to everybody with a segment of TCP
/// that is `count` times as long as each that it is to be cut into.
fn segment_of(each: usize, count: usize) -> Vec<u8> {
    const NEEDS_CHECKSUM: u8 = 1;
    const TCPV4: u8 = 1;
    let (from, to) = (HOST, STRANGER);
    let data = vec![1; each * count];
    let mut packet = segment((from, 9), (to, 9), (0, 0), ACK, &data);
    // Whoever cuts it goes on with the checksum from the sum of these.
    let length = (packet.len() - 20) as u16;
    let start = [&packet[12..20], &[0, 6], &length.to_be_bytes()].concat();
    packet[36..38].copy_from_slice(&(!checksum(&start)).to_be_bytes());

    let mut whole = vec![NEEDS_CHECKSUM, TCPV4];
    for value in [ETH_HEADER + 40, each, ETH_HEADER + 20, 16] {
        whole.extend((value as u16).to_ne_bytes());
    }
    let mut frame = frame(ETH_P_IP, &packet);
    frame[..6].fill(0xff);
    whole.extend(frame);
    whole
}
