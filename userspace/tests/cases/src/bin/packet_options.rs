//! The options of packet sockets on `lo`: `PACKET_ADD_MEMBERSHIP` turns the
//! interface promiscuous as often as sockets ask, until each drops it or
//! closes; a socket whose frames fill `SO_RCVBUF` drops the ones after, and
//! `PACKET_STATISTICS` counts both since it was last read; `MSG_PEEK` leaves
//! a frame in place and `MSG_TRUNC` gives its whole length; and
//! `SO_LOCK_FILTER` keeps the filter a socket has.

use std::ffi::c_int;
use std::os::fd::OwnedFd;

use cases::ev::{EAGAIN, EINVAL, EPERM};
use cases::fail;
use cases::net::*;
use cases::netlink::{self, ENODEV, IFLA_PROMISCUITY};
use cases::packet::*;

const PACKET_ADD_MEMBERSHIP: c_int = 1;
const PACKET_DROP_MEMBERSHIP: c_int = 2;
const PACKET_STATISTICS: c_int = 6;
const PACKET_MR_PROMISC: u16 = 1;
const SO_DETACH_FILTER: c_int = 27;
const SO_LOCK_FILTER: c_int = 44;

/// Frames sent to a socket with no room for a quarter of them.
const FLOOD: u32 = 200;

/// `struct packet_mreq`.
#[repr(C)]
#[derive(Clone, Copy)]
struct PacketMreq {
    ifindex: c_int,
    kind: u16,
    alen: u16,
    address: [u8; 8],
}

/// `struct tpacket_stats`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq)]
struct TpacketStats {
    packets: u32,
    drops: u32,
}

fn main() {
    let lo = if_index("lo");
    memberships(lo);
    statistics(lo);
    peek_and_truncate(lo);
    locked_filter(lo);
}

/// How many ask `lo` to be promiscuous, as netlink shows it.
fn promiscuity(lo: c_int) -> u32 {
    let fd = netlink::open(0);
    let Some(count) = netlink::link_of(&fd, lo, 1).attr(16, IFLA_PROMISCUITY) else {
        fail("lo's link has no IFLA_PROMISCUITY");
    };
    u32::from_ne_bytes(count.try_into().unwrap())
}

fn memberships(lo: c_int) {
    let expect = |want: u32, when: &str| {
        let count = promiscuity(lo);
        if count != want {
            fail(format!(
                "lo's promiscuity is {count} {when}, expected {want}"
            ));
        }
    };
    let promiscuous = |ifindex| PacketMreq {
        ifindex,
        kind: PACKET_MR_PROMISC,
        alen: 0,
        address: [0; 8],
    };
    let change =
        |fd: &OwnedFd, option, ifindex| set_opt(fd, SOL_PACKET, option, &promiscuous(ifindex));
    expect(0, "before any socket asked");
    let one = bound(SOCK_RAW, ETH_P_TEST, lo);
    let other = bound(SOCK_RAW, ETH_P_TEST, lo);
    // A socket that asks twice counts once, and has to drop it twice.
    for _ in 0..2 {
        must(
            change(&one, PACKET_ADD_MEMBERSHIP, lo),
            "PACKET_ADD_MEMBERSHIP",
        );
    }
    expect(1, "after one socket asked twice");
    must(
        change(&other, PACKET_ADD_MEMBERSHIP, lo),
        "PACKET_ADD_MEMBERSHIP",
    );
    expect(2, "after another socket asked");
    must(
        change(&one, PACKET_DROP_MEMBERSHIP, lo),
        "PACKET_DROP_MEMBERSHIP",
    );
    expect(2, "after the first dropped it once");
    must(
        change(&one, PACKET_DROP_MEMBERSHIP, lo),
        "PACKET_DROP_MEMBERSHIP",
    );
    expect(1, "after the first dropped it twice");
    // Dropping what the socket does not have changes nothing.
    must(
        change(&one, PACKET_DROP_MEMBERSHIP, lo),
        "PACKET_DROP_MEMBERSHIP of no membership",
    );
    expect(1, "after the first dropped it once more");
    must_fail(
        change(&one, PACKET_ADD_MEMBERSHIP, 9999),
        ENODEV,
        "PACKET_ADD_MEMBERSHIP on no interface",
    );
    must_fail(
        set_opt(&one, SOL_PACKET, PACKET_ADD_MEMBERSHIP, &[lo, 1]),
        EINVAL,
        "PACKET_ADD_MEMBERSHIP of half a request",
    );
    drop(other);
    expect(0, "after the other closed");
}

fn statistics(lo: c_int) {
    let read = |fd: &OwnedFd| {
        must(
            get_opt::<TpacketStats>(fd, SOL_PACKET, PACKET_STATISTICS),
            "PACKET_STATISTICS",
        )
    };
    let receiver = bound(SOCK_RAW, ETH_P_TEST, lo);
    let sender = bound(SOCK_RAW, 0, lo);
    must(set_int(&receiver, SOL_SOCKET, SO_RCVBUF, 1), "SO_RCVBUF");
    let sent = frame(ETH_P_TEST, &pattern(6, 1000));
    for _ in 0..FLOOD {
        must(send(&sender, &sent, 0), "send of a frame to lo");
    }
    let stats = read(&receiver);
    let mut received = 0;
    while receive(&receiver, 0, |got| got == sent).is_some() {
        received += 1;
    }
    let want = TpacketStats {
        packets: FLOOD,
        drops: FLOOD - received,
    };
    if received == 0 || received > FLOOD / 4 || stats != want {
        fail(format!(
            "a socket with the least SO_RCVBUF got {received} of {FLOOD} frames and {stats:?}, \
             expected {want:?}"
        ));
    }
    let again = read(&receiver);
    if again != TpacketStats::default() {
        fail(format!("PACKET_STATISTICS read twice gave {again:?}"));
    }
    // With room again, frames come again.
    must(send(&sender, &sent, 0), "send of a frame to lo");
    if receive(&receiver, WAIT_MS, |got| got == sent).is_none() {
        fail("a drained packet socket receives nothing");
    }
    let one = TpacketStats {
        packets: 1,
        drops: 0,
    };
    let after = read(&receiver);
    if after != one {
        fail(format!("PACKET_STATISTICS after one frame gave {after:?}"));
    }
}

fn peek_and_truncate(lo: c_int) {
    let receiver = bound(SOCK_RAW, ETH_P_TEST, lo);
    let sender = bound(SOCK_RAW, 0, lo);
    let mut buf = [0; 64];
    must_fail(
        recv(&receiver, &mut buf, MSG_DONTWAIT),
        EAGAIN,
        "recv of no frame",
    );
    let sent = frame(ETH_P_TEST, &pattern(7, 300));
    must(send(&sender, &sent, 0), "send of a frame to lo");
    for (flags, want) in [
        (MSG_PEEK | MSG_TRUNC, sent.len()),
        (MSG_PEEK, buf.len()),
        (MSG_TRUNC, sent.len()),
    ] {
        buf.fill(0);
        let n = must(recv(&receiver, &mut buf, flags), "recv of a frame");
        if n != want || buf != sent[..buf.len()] {
            fail(format!(
                "recv of a {}-byte frame with flags {flags:#x} gave {n}, expected {want}",
                sent.len()
            ));
        }
    }
    must_fail(
        recv(&receiver, &mut buf, MSG_DONTWAIT),
        EAGAIN,
        "recv of a frame received before",
    );
}

fn locked_filter(lo: c_int) {
    let fd = bound(SOCK_RAW, ETH_P_TEST, lo);
    let sender = bound(SOCK_RAW, 0, lo);
    // Keeps the first 20 bytes.
    must(attach(&fd, &[insn(RET_K, 0, 0, 20)]), "SO_ATTACH_FILTER");
    must(
        set_int(&fd, SOL_SOCKET, SO_LOCK_FILTER, 1),
        "SO_LOCK_FILTER",
    );
    must_fail(
        attach(&fd, &[insn(RET_K, 0, 0, 0x40000)]),
        EPERM,
        "SO_ATTACH_FILTER on a locked socket",
    );
    must_fail(
        set_int(&fd, SOL_SOCKET, SO_DETACH_FILTER, 0),
        EPERM,
        "SO_DETACH_FILTER on a locked socket",
    );
    must_fail(
        set_int(&fd, SOL_SOCKET, SO_LOCK_FILTER, 0),
        EPERM,
        "taking the lock off",
    );
    if must(get_int(&fd, SOL_SOCKET, SO_LOCK_FILTER), "SO_LOCK_FILTER") != 1 {
        fail("a locked filter reads as not locked");
    }
    let sent = frame(ETH_P_TEST, &pattern(8, 60));
    must(send(&sender, &sent, 0), "send of a frame to lo");
    if receive(&fd, WAIT_MS, |got| got == &sent[..20]).is_none() {
        fail("a filter that keeps 20 bytes of a frame did not");
    }
}
