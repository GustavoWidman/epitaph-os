//! Packet sockets of `network` at `lo`, in the states that they can be in as a
//! kernel starts the next. Each case has a protocol of its own, so nobody else's
//! frames get to it.

use std::ffi::c_int;
use std::os::fd::OwnedFd;

use cases::identity::expect;
use cases::net::{
    get_int, get_opt, if_index, must, send, set_int, set_opt, MSG_DONTWAIT, MSG_PEEK, SOCK_DGRAM,
    SOCK_RAW,
};
use cases::netlink::{self, IFLA_PROMISCUITY};
use cases::networks::{eventually, read_message, Got};
use cases::packet::{
    attach, bind_to, bound, frame, insn, SockaddrLl, ETH_P_ALL, JEQ_K, LD_H_ABS, PACKET_HOST,
    PACKET_OUTGOING, RET_K, SOL_PACKET, SO_DETACH_FILTER, SO_LOCK_FILTER,
};
use cases::raw::{EAGAIN, EPERM};
use cases::sys::Pid;
use disk::objects::{self, IN};
use disk::together::Waiter;
use disk::written::Rng;

use super::streams::Look;

const SOCKET: c_int = 1;
const SO_RCVBUF: c_int = 8;
const SO_PRIORITY: c_int = 12;
const SO_TIMESTAMPNS: c_int = 35;
const SO_MARK: c_int = 36;
const SO_RXQ_OVFL: c_int = 40;
const SO_MAX_PACING_RATE: c_int = 47;
const SO_MEMINFO: c_int = 55;
const SO_TXTIME: c_int = 61;
const SO_BUSY_POLL_BUDGET: c_int = 70;
const SO_RCVMARK: c_int = 75;
const SO_RCVPRIORITY: c_int = 82;
/// The rest of those that sockets of all families take.
const OTHERS: [(c_int, c_int); 8] = [
    // `SO_DEBUG`, `SO_WIFI_STATUS`, `SO_NOFCS`, `SO_SELECT_ERR_QUEUE`,
    // `SO_BUSY_POLL`, `SO_INCOMING_CPU`, `SO_PREFER_BUSY_POLL`, `SO_BUF_LOCK`
    (1, 1),
    (41, 1),
    (43, 1),
    (45, 1),
    (46, 50),
    (49, 1),
    (69, 1),
    (72, 1),
];
const PACKET_ADD_MEMBERSHIP: c_int = 1;
const PACKET_DROP_MEMBERSHIP: c_int = 2;
const PACKET_STATISTICS: c_int = 6;
const PACKET_AUXDATA: c_int = 8;
const PACKET_VNET_HDR: c_int = 15;
const PACKET_IGNORE_OUTGOING: c_int = 23;
const PACKET_MR_PROMISC: c_int = 1;
/// The link header of a frame at `lo`.
const HEADER: usize = 14;
const EVERY_LINK: c_int = 0;

pub const CASES: [fn(&mut Rng) -> Look; 7] = [
    waiting,
    with_all_told,
    filtered,
    without_room,
    of_both_ways,
    promiscuous,
    marked,
];

/// Sends a frame of `protocol` through `lo`.
pub fn send_frame(protocol: u16, payload: &[u8]) {
    let sender = bound(SOCK_RAW, 0, if_index("lo"));
    must(send(&sender, &frame(protocol, payload), 0), "send");
}

fn set(socket: &OwnedFd, level: c_int, name: c_int, value: c_int) {
    let what = format!("option {level}:{name}");
    must(set_int(socket, level, name, value), &what);
}

/// The next frame of `socket` and who sent it, where one waits or comes soon.
fn take(socket: &OwnedFd, what: &str) -> (Vec<u8>, SockaddrLl) {
    expect(objects::poll(socket, IN), Ok(IN), what);
    let mut data = vec![0; 70_000];
    let got = cases::net::recv_from_raw(socket, &mut data, MSG_DONTWAIT);
    let (length, from) = must(got, what);
    data.truncate(length);
    (data, from)
}

fn has_nothing(socket: &OwnedFd, what: &str) {
    let got = cases::net::recv(socket, &mut [0; 9], MSG_DONTWAIT);
    let error = got.err().and_then(|error| error.raw_os_error());
    expect(error, Some(EAGAIN), what);
}

/// Frames of all lengths, in a socket that gets their links' headers and in one
/// at all interfaces that does not.
fn waiting(rng: &mut Rng) -> Look {
    const PROTOCOL: u16 = 0x9201;
    let whole = bound(SOCK_RAW, PROTOCOL, if_index("lo"));
    let packets = bound(SOCK_DGRAM, PROTOCOL, EVERY_LINK);
    let payloads = [1, 60, 1500, 40_000, 9].map(|length| rng.bytes(length));
    let send_all = |payloads: &[Vec<u8>]| {
        for payload in payloads {
            send_frame(PROTOCOL, payload);
        }
    };
    send_all(&payloads);
    Box::new(move || {
        for what in ["a frame that waited", "a new frame"] {
            for payload in &payloads {
                let (came, from) = take(&whole, what);
                expect(came == frame(PROTOCOL, payload), true, what);
                let (packet, of_packet) = take(&packets, what);
                expect(packet == *payload, true, what);
                let wanted = (PROTOCOL.to_be(), if_index("lo"), PACKET_HOST);
                expect((from.protocol, from.ifindex, from.pkttype), wanted, what);
                expect(of_packet, from, "who sent a frame");
            }
            for socket in [&whole, &packets] {
                has_nothing(socket, "a socket whose frames were read");
            }
            send_all(&payloads);
        }
    })
}

/// One tells when a frame came, how long it was, and what a card has left to do
/// with it.
fn with_all_told(rng: &mut Rng) -> Look {
    const PROTOCOL: u16 = 0x9202;
    /// `struct virtio_net_hdr`
    const VIRTIO: usize = 10;
    let socket = bound(SOCK_RAW, PROTOCOL, if_index("lo"));
    set(&socket, SOCKET, SO_TIMESTAMPNS, 1);
    set(&socket, SOL_PACKET, PACKET_AUXDATA, 1);
    set(&socket, SOL_PACKET, PACKET_VNET_HDR, 1);
    let payload = rng.bytes(700);
    let read = |socket: &OwnedFd, flags| -> (Vec<u8>, Got) {
        let mut data = vec![0; 2000];
        let got = must(read_message(socket, &mut data, flags), "recvmsg");
        data.truncate(got.length);
        (data, got)
    };
    send_frame(PROTOCOL, &payload);
    let (data, before) = read(&socket, MSG_PEEK);
    expect(data.len(), VIRTIO + HEADER + payload.len(), "a long frame");
    for (level, kind) in [(SOCKET, SO_TIMESTAMPNS), (SOL_PACKET, PACKET_AUXDATA)] {
        expect(before.told(level, kind).is_some(), true, "what is told");
    }
    Box::new(move || {
        let (came, after) = read(&socket, MSG_DONTWAIT);
        expect(&after, &before, "what is told of a frame that waited");
        expect(came == data, true, "a frame that waited");
        send_frame(PROTOCOL, &payload);
        let (came, after) = read(&socket, 0);
        expect(came == data, true, "a new frame");
        let more = |got: &Got| got.told(SOL_PACKET, PACKET_AUXDATA).map(<[u8]>::to_vec);
        expect(more(&after), more(&before), "what is told of a new frame");
    })
}

/// A socket for all frames that lets through those of `protocol`, and `most`
/// bytes of each. It has its filter before a frame can get to it.
fn with_filter(protocol: u16, most: u32, ignores: c_int) -> OwnedFd {
    let program = [
        insn(LD_H_ABS, 0, 0, 12),
        insn(JEQ_K, 0, 1, protocol.into()),
        insn(RET_K, 0, 0, most),
        insn(RET_K, 0, 0, 0),
    ];
    let lo = if_index("lo");
    let socket = bound(SOCK_RAW, 0, lo);
    set(&socket, SOL_PACKET, PACKET_IGNORE_OUTGOING, ignores);
    must(attach(&socket, &program), "SO_ATTACH_FILTER");
    bind_to(&socket, ETH_P_ALL, lo);
    socket
}

/// One has a filter for good, and another can lose it.
fn filtered(_: &mut Rng) -> Look {
    const PROTOCOL: u16 = 0x9203;
    const OTHER: u16 = 0x9204;
    let [locked, open] = [(); 2].map(|()| with_filter(PROTOCOL, HEADER as u32 + 4, 1));
    set(&locked, SOCKET, SO_LOCK_FILTER, 1);
    let send_both = || {
        send_frame(OTHER, b"no");
        send_frame(PROTOCOL, b"kept in part");
    };
    send_both();
    Box::new(move || {
        for socket in [&locked, &open] {
            let (came, _) = take(socket, "what a filter left");
            expect(came, frame(PROTOCOL, b"kept"), "what a filter left");
            has_nothing(socket, "a socket with a filter");
        }
        send_both();
        for socket in [&locked, &open] {
            let (came, _) = take(socket, "what a filter leaves");
            expect(came, frame(PROTOCOL, b"kept"), "what a filter leaves");
            has_nothing(socket, "a socket with a filter");
        }
        let detach = |socket| set_int(socket, SOCKET, SO_DETACH_FILTER, 0);
        let error = detach(&locked).err().and_then(|error| error.raw_os_error());
        expect(error, Some(EPERM), "to detach a locked filter");
        must(detach(&open), "SO_DETACH_FILTER");
        // Everything on `lo` comes to it by then, which may leave no room for
        // one frame.
        let whole = frame(OTHER, b"whole");
        let is_next = || {
            let mut data = vec![0; whole.len() + 1];
            let got = cases::net::recv(&open, &mut data, MSG_DONTWAIT);
            got.is_ok_and(|length| data[..length] == whole)
        };
        eventually("a frame without a filter", || {
            send_frame(OTHER, b"whole");
            (0..1000).any(|_| is_next())
        });
        has_nothing(&locked, "a socket with a locked filter");
    })
}

/// How many frames came and how many had no room, since the last time.
fn statistics(socket: &OwnedFd) -> [u32; 2] {
    let read = get_opt(socket, SOL_PACKET, PACKET_STATISTICS);
    must(read, "PACKET_STATISTICS")
}

/// One lost some frames for want of room, and tells of it.
fn without_room(rng: &mut Rng) -> Look {
    const PROTOCOL: u16 = 0x9205;
    const SENT: u32 = 100;
    let socket = bound(SOCK_RAW, PROTOCOL, if_index("lo"));
    set(&socket, SOCKET, SO_RCVBUF, 5000);
    let payload = rng.bytes(1000);
    for _ in 0..SENT {
        send_frame(PROTOCOL, &payload);
    }
    Box::new(move || {
        let [seen, dropped] = statistics(&socket);
        expect(seen, SENT, "how many frames came");
        expect((1..SENT).contains(&dropped), true, "a socket without room");
        for _ in dropped..SENT {
            let (came, _) = take(&socket, "a frame that had room");
            expect(came == frame(PROTOCOL, &payload), true, "one that had room");
        }
        has_nothing(&socket, "a socket whose frames were read");
        send_frame(PROTOCOL, &payload);
        take(&socket, "a frame that has room again");
        expect(statistics(&socket), [1, 0], "how many came since then");
    })
}

/// One sees what leaves as well as what comes, and one asked not to.
fn of_both_ways(_: &mut Rng) -> Look {
    const PROTOCOL: u16 = 0x9206;
    let [both, incoming] = [0, 1].map(|ignores| with_filter(PROTOCOL, u32::MAX, ignores));
    send_frame(PROTOCOL, b"there");
    Box::new(move || {
        for what in ["a frame that waited", "a new frame"] {
            let kind = |socket| take(socket, what).1.pkttype;
            expect(kind(&both), PACKET_OUTGOING, what);
            expect(kind(&both), PACKET_HOST, what);
            expect(kind(&incoming), PACKET_HOST, what);
            for socket in [&both, &incoming] {
                has_nothing(socket, "a socket that saw a frame");
            }
            send_frame(PROTOCOL, b"there");
        }
        let ignores = get_int(&incoming, SOL_PACKET, PACKET_IGNORE_OUTGOING);
        expect(must(ignores, "getsockopt"), 1, "PACKET_IGNORE_OUTGOING");
    })
}

/// One tells the mark and the priority of each frame, and how many it had no
/// room for before, of which its statistics have told already. Those of the
/// frames are those of the socket that sends them. Another one and a socket of
/// netlink have all the other options.
fn marked(rng: &mut Rng) -> Look {
    const PROTOCOL: u16 = 0x9209;
    const SENT: u32 = 100;
    const RATE: u64 = 7 << 32;
    const TIMES: [u32; 2] = [1, 3];
    let lo = if_index("lo");
    let receiver = bound(SOCK_RAW, PROTOCOL, lo);
    let sender = bound(SOCK_RAW, 0, lo);
    let others = [bound(SOCK_RAW, 0, lo), netlink::open(0)];
    set(&receiver, SOCKET, SO_RCVBUF, 5000);
    for option in [SO_RXQ_OVFL, SO_RCVMARK, SO_RCVPRIORITY] {
        set(&receiver, SOCKET, option, 1);
    }
    let sent = frame(PROTOCOL, &rng.bytes(1000));
    let same = sent.clone();
    let send_one = move |sender: &OwnedFd| must(send(sender, &same, 0), "send");
    for _ in 0..SENT {
        send_one(&sender);
    }
    let [_, lost] = statistics(&receiver);
    expect((1..SENT).contains(&lost), true, "a socket without room");
    set(&sender, SOCKET, SO_MARK, 7);
    set(&sender, SOCKET, SO_PRIORITY, 5);
    for socket in &others {
        // Nobody can read this one.
        set(socket, SOCKET, SO_BUSY_POLL_BUDGET, 9);
        for (option, value) in OTHERS {
            set(socket, SOCKET, option, value);
        }
        must(set_opt(socket, SOCKET, SO_MAX_PACING_RATE, &RATE), "a rate");
        must(set_opt(socket, SOCKET, SO_TXTIME, &TIMES), "SO_TXTIME");
    }
    // The first one that has room again.
    take(&receiver, "a frame that had room");
    send_one(&sender);
    let waiting = SENT - lost;

    Box::new(move || {
        let told = |what: &str| {
            let mut data = vec![0; 2000];
            let got = must(read_message(&receiver, &mut data, MSG_DONTWAIT), what);
            expect(data[..got.length] == sent, true, what);
            [SO_MARK, SO_PRIORITY, SO_RXQ_OVFL].map(|kind| {
                let data = got.told(SOCKET, kind)?;
                Some(u32::from_ne_bytes(data.try_into().expect("4 bytes")))
            })
        };
        let losses = || {
            let read = get_opt::<[u32; 9]>(&receiver, SOCKET, SO_MEMINFO);
            must(read, "SO_MEMINFO")[8]
        };
        expect(
            statistics(&receiver),
            [1, 0],
            "what came since the last time",
        );
        expect(losses(), lost, "how many were lost");
        let first = told("the first frame that waited");
        expect(first, [Some(0), Some(0), None], "of the first");
        for _ in 2..waiting {
            told("another frame that waited");
        }
        let wanted = [Some(7), Some(5), Some(lost)];
        expect(told("the last that waited"), wanted, "of the last");
        has_nothing(&receiver, "a socket whose frames were read");
        send_one(&sender);
        expect(told("a new frame"), wanted, "of a new one");
        for _ in 0..SENT {
            send_one(&sender);
        }
        let [_, more] = statistics(&receiver);
        expect(losses(), lost + more, "how many are lost by now");
        for socket in &others {
            for (option, value) in OTHERS {
                let what = format!("option {option}");
                expect(must(get_int(socket, SOCKET, option), &what), value, &what);
            }
            let rate = get_opt::<u64>(socket, SOCKET, SO_MAX_PACING_RATE);
            expect(must(rate, "a rate"), RATE, "SO_MAX_PACING_RATE");
            let times = get_opt::<[u32; 2]>(socket, SOCKET, SO_TXTIME);
            expect(must(times, "SO_TXTIME"), TIMES, "SO_TXTIME");
        }
    })
}

/// How many ask `lo` for all frames, as netlink tells it.
fn promiscuity() -> u32 {
    let link = netlink::link_of(&netlink::open(0), if_index("lo"), 1);
    let count = link.attr(16, IFLA_PROMISCUITY).expect("it has one");
    u32::from_ne_bytes(count.try_into().expect("4 bytes"))
}

/// Two ask an interface for all frames, and one of them does so twice.
fn promiscuous(_: &mut Rng) -> Look {
    let lo = if_index("lo");
    let change = move |socket: &OwnedFd, option| {
        // `struct packet_mreq`, whose address has no length.
        let asked = [lo, PACKET_MR_PROMISC, 0, 0];
        must(set_opt(socket, SOL_PACKET, option, &asked), "a membership");
    };
    let before = promiscuity();
    let [twice, once] = [(); 2].map(|()| bound(SOCK_RAW, 0, lo));
    for socket in [&twice, &twice, &once] {
        change(socket, PACKET_ADD_MEMBERSHIP);
    }
    expect(promiscuity(), before + 2, "how many ask for all frames");
    Box::new(move || {
        expect(promiscuity(), before + 2, "how many still ask for them");
        drop(once);
        expect(promiscuity(), before + 1, "how many ask after one closed");
        change(&twice, PACKET_DROP_MEMBERSHIP);
        expect(
            promiscuity(),
            before + 1,
            "how many ask as one has to twice",
        );
        change(&twice, PACKET_DROP_MEMBERSHIP);
        expect(promiscuity(), before, "how many ask in the end");
    })
}

/// One that waits for a frame for as long as the test runs.
pub fn waiter() -> Waiter {
    const PROTOCOL: u16 = 0x9207;
    let socket = bound(SOCK_DGRAM, PROTOCOL, if_index("lo"));
    let wait = || {
        let got = cases::net::recv(&socket, &mut [0; 9], 0);
        got.map(|count| count as u64)
            .map_err(|error| error.raw_os_error().unwrap_or(0))
    };
    let give = |_: Pid| send_frame(PROTOCOL, b"later");
    Waiter::new("recv of a frame", Ok(5), wait, give)
}
