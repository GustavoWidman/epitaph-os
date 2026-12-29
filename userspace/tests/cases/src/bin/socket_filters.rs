//! `SO_ATTACH_FILTER` on internet sockets: a classic BPF program decides
//! which packets a socket gets and how much of each. It sees a UDP
//! datagram and a TCP segment from the transport header on, a raw IPv4
//! datagram from its IP header and a raw IPv6 one from its payload, and may
//! ask for the ethertype and interface a packet came with. What it keeps
//! off a TCP socket is not acknowledged and comes again. Accepted
//! connections have the filter of their listener. On a packet socket one may
//! ask for the VLAN tag, which is beside the frame. Every socket gives its
//! program back.

use std::ffi::c_int;
use std::net::SocketAddr;
use std::os::fd::{AsRawFd, OwnedFd};
use std::time::{Duration, Instant};

use cases::ev::{EINVAL, EPERM};
use cases::fail;
use cases::net::*;
use cases::networks::Machine;
use cases::packet::*;

const ENOENT: i32 = 2;

const IPPROTO_ICMP: c_int = 1;
const IPPROTO_ICMPV6: c_int = 58;

/// More instructions, and the offsets that ask about a packet.
const LD_W_ABS: u16 = 0x20;
const SKF_AD_PROTOCOL: u32 = 0xffff_f000;
const SKF_AD_PKTTYPE: u32 = SKF_AD_PROTOCOL + 4;
const SKF_AD_IFINDEX: u32 = SKF_AD_PROTOCOL + 8;
const SKF_AD_VLAN_TAG: u32 = SKF_AD_PROTOCOL + 44;
const SKF_AD_VLAN_TAG_PRESENT: u32 = SKF_AD_PROTOCOL + 48;
const SKF_AD_VLAN_TPID: u32 = SKF_AD_PROTOCOL + 60;
const ALL: u32 = u32::MAX;

const ETH_P_8021Q: u16 = 0x8100;

fn main() {
    refusals();
    given_back();
    udp();
    raw_v4();
    raw_v6();
    tcp();
    vlan();
}

/// A program that keeps `keep` bytes of packets for which every load gives
/// its value, and nothing of the others.
fn every(loads: &[(u16, u32, u32)], keep: u32) -> Vec<SockFilter> {
    let mut program = Vec::new();
    for (at, &(load, offset, value)) in loads.iter().enumerate() {
        let left = (loads.len() - at - 1) as u8;
        program.push(insn(load, 0, 0, offset));
        program.push(insn(JEQ_K, 0, 2 * left + 1, value));
    }
    program.push(insn(RET_K, 0, 0, keep));
    program.push(insn(RET_K, 0, 0, 0));
    program
}

fn detach(fd: &OwnedFd) -> std::io::Result<()> {
    set_int(fd, SOL_SOCKET, SO_DETACH_FILTER, 0)
}

fn local(address: &str) -> SocketAddr {
    address.parse().expect("an address")
}

/// A socket bound to `address` and where it is.
fn bound_to(kind: c_int, address: &str) -> (OwnedFd, SocketAddr) {
    let address = local(address);
    let family = if address.is_ipv6() { AF_INET6 } else { AF_INET };
    let fd = must(socket(family, kind), "socket");
    must(bind(&fd, address), "bind");
    let address = must(local_addr(&fd), "getsockname");
    (fd, address)
}

/// What `fd` receives within `ms`.
fn next(fd: &OwnedFd, ms: c_int) -> Option<Vec<u8>> {
    if must(poll_one(fd, POLLIN, ms), "poll") == 0 {
        return None;
    }
    let mut buf = [0; 2048];
    let n = must(recv(fd, &mut buf, MSG_DONTWAIT), "recv");
    Some(buf[..n].to_vec())
}

fn expect(got: Option<Vec<u8>>, want: &[u8], what: &str) {
    if got.as_deref() != Some(want) {
        fail(format!("{what}: got {got:?}, want {want:?}"));
    }
}

fn refusals() {
    for kind in [SOCK_DGRAM, SOCK_STREAM] {
        let fd = must(socket(AF_INET, kind), "socket");
        must_fail(detach(&fd), ENOENT, "detaching no filter");
        must_fail(
            attach(&fd, &[insn(LD_LEN, 0, 0, 0)]),
            EINVAL,
            "a program that does not return",
        );
        must_fail(attach(&fd, &[]), EINVAL, "an empty program");
        must(attach(&fd, &[insn(RET_K, 0, 0, 0)]), "SO_ATTACH_FILTER");
        must(detach(&fd), "SO_DETACH_FILTER");
        must_fail(detach(&fd), ENOENT, "detaching a filter twice");
    }
}

/// Reading `SO_ATTACH_FILTER` gives the program, with lengths in instructions.
fn given_back() {
    let program = [insn(LD_LEN, 0, 0, 0), insn(RET_K, 0, 0, 77)];
    let word = |one: &SockFilter| {
        let code = u64::from(one.code) | u64::from(one.k) << 32;
        code.to_ne_bytes()
    };
    let bytes = program.iter().flat_map(word).collect::<Vec<u8>>();
    let read = |fd: &OwnedFd, room: u32| {
        let (mut value, mut length) = ([0u8; 24], room);
        let at = value.as_mut_ptr().cast();
        // SAFETY: the program that the socket has is shorter than `value`.
        let done = unsafe {
            raw::getsockopt(
                fd.as_raw_fd(),
                SOL_SOCKET,
                SO_ATTACH_FILTER,
                at,
                &mut length,
            )
        };
        let told = (done == 0).then_some(length);
        (told, value)
    };
    for (family, kind) in [
        (AF_INET, SOCK_DGRAM),
        (AF_INET6, SOCK_STREAM),
        (AF_INET, SOCK_RAW),
        (AF_PACKET, SOCK_RAW),
        (AF_NETLINK, SOCK_RAW),
    ] {
        let protocol = if family == AF_INET && kind == SOCK_RAW {
            IPPROTO_ICMP
        } else {
            0
        };
        let fd = must(socket_of(family, kind, protocol), "socket");
        let what = format!("family {family}, kind {kind}");
        assert_eq!(read(&fd, 3), (Some(0), [0; 24]), "no filter: {what}");
        must(attach(&fd, &program), "SO_ATTACH_FILTER");
        // Without room only the length is told.
        for (room, told) in [(0, Some(2)), (1, None)] {
            assert_eq!(read(&fd, room), (told, [0; 24]), "room for {room}: {what}");
        }
        let (told, value) = read(&fd, 3);
        assert_eq!((told, &value[..16]), (Some(2), &bytes[..]), "{what}");
    }
}

fn udp() {
    let lo = if_index("lo") as u32;
    for (address, ethertype) in [("127.0.0.1:0", 0x0800), ("[::1]:0", 0x86dd)] {
        let (receiver, to) = bound_to(SOCK_DGRAM, address);
        let (sender, _) = bound_to(SOCK_DGRAM, address);
        must(connect(&sender, to), "connect");
        let put = |data: &[u8]| {
            must(send(&sender, data, 0), "send");
        };
        let header = [
            (LD_H_ABS, 2, u32::from(to.port())),
            (LD_LEN, 0, 8 + 5),
            (LD_B_ABS, 8, u32::from(b'h')),
            (LD_W_ABS, SKF_AD_PROTOCOL, ethertype),
            (LD_W_ABS, SKF_AD_PKTTYPE, PACKET_HOST.into()),
            (LD_W_ABS, SKF_AD_IFINDEX, lo),
        ];
        must(attach(&receiver, &every(&header, ALL)), "SO_ATTACH_FILTER");
        for data in [&b"other"[..], b"hi", b"hello"] {
            put(data);
        }
        expect(next(&receiver, WAIT_MS), b"hello", "the datagram picked");
        // Attaching replaces the program there was. The header always stays.
        for (keep, left) in [(8 + 3, &b"hel"[..]), (3, b"")] {
            must(attach(&receiver, &every(&[], keep)), "SO_ATTACH_FILTER");
            put(b"hello");
            expect(next(&receiver, WAIT_MS), left, "a datagram cut short");
        }
        must(detach(&receiver), "SO_DETACH_FILTER");
        put(b"other");
        expect(next(&receiver, WAIT_MS), b"other", "without a filter");
    }
}

/// Two frames of one type cross a link, one of them in a VLAN: a filter
/// tells them apart by the tag alone.
fn vlan() {
    let (here, there) = (Machine::new(), Machine::new());
    here.join("eth0", &there, "eth0");
    let end = there.index("eth0");
    let watch = |loads: &[(u16, u32, u32)]| {
        let fd = there.on(|| bound(SOCK_RAW, ETH_P_ALL, end));
        let mut all = vec![(LD_H_ABS, 12, ETH_P_TEST.into())];
        all.extend(loads);
        must(attach(&fd, &every(&all, ALL)), "SO_ATTACH_FILTER");
        // What the link says of itself may have come before the filter.
        while next(&fd, 0).is_some() {}
        fd
    };
    let tagged = watch(&[
        (LD_B_ABS, SKF_AD_VLAN_TAG_PRESENT, 1),
        (LD_H_ABS, SKF_AD_VLAN_TAG, 0x6005),
        (LD_W_ABS, SKF_AD_VLAN_TPID, ETH_P_8021Q.into()),
    ]);
    let plain = watch(&[
        (LD_B_ABS, SKF_AD_VLAN_TAG_PRESENT, 0),
        (LD_H_ABS, SKF_AD_VLAN_TAG, 0),
    ]);
    let sender = here.on(|| bound(SOCK_RAW, ETH_P_TEST, here.index("eth0")));
    let put = |ethertype: u16, payload: &[u8]| {
        let mut frame = frame(ethertype, payload);
        frame[..6].fill(0xff);
        frame.resize(60, 0);
        must(send(&sender, &frame, 0), "send of a frame");
    };
    let tag = [&[0x60, 0x05][..], &ETH_P_TEST.to_be_bytes(), b"in a VLAN"].concat();
    put(ETH_P_8021Q, &tag);
    put(ETH_P_TEST, b"in none");
    for (fd, want) in [(&tagged, &b"in a VLAN"[..]), (&plain, b"in none")] {
        let got = next(fd, WAIT_MS).unwrap_or_default();
        if got.get(14..14 + want.len()) != Some(want) {
            fail(format!("a filter for a frame {want:?} gave {got:?}"));
        }
        if let Some(more) = next(fd, 0) {
            fail(format!("a filter for a frame {want:?} also gave {more:?}"));
        }
    }
}

/// An ICMP echo message.
fn echo(kind: u8, v6: bool) -> Vec<u8> {
    let mut message = vec![kind, 0, 0, 0, 0x77, 0x31, 0, 1];
    message.extend(b"filtered");
    if !v6 {
        let sum: u32 = message
            .chunks(2)
            .map(|pair| u32::from(u16::from_be_bytes([pair[0], pair[1]])))
            .sum();
        let sum = !((sum & 0xffff) + (sum >> 16)) as u16;
        message[2..4].copy_from_slice(&sum.to_be_bytes());
    }
    message
}

fn raw_v4() {
    let fd = must(socket_of(AF_INET, SOCK_RAW, IPPROTO_ICMP), "a raw socket");
    // An IPv4 header without options and an echo reply of this test, of
    // which the IP header is kept and four bytes more.
    let reply = [
        (LD_B_ABS, 0, 0x45),
        (LD_B_ABS, 9, IPPROTO_ICMP as u32),
        (LD_H_ABS, 20, 0),
        (LD_H_ABS, 24, 0x7731),
    ];
    must(attach(&fd, &every(&reply, 24)), "SO_ATTACH_FILTER");
    must(connect(&fd, local("127.0.0.1:0")), "connect");
    must(send(&fd, &echo(8, false), 0), "send of an echo request");
    let got = next(&fd, WAIT_MS).unwrap_or_default();
    if got.len() != 24 || got[9] != IPPROTO_ICMP as u8 || got[20..22] != [0, 0] {
        fail(format!("a filter for an echo reply gave {got:?}"));
    }
    if let Some(more) = next(&fd, 0) {
        fail(format!("a filter for an echo reply also gave {more:?}"));
    }
}

fn raw_v6() {
    let fd = must(
        socket_of(AF_INET6, SOCK_RAW, IPPROTO_ICMPV6),
        "a raw socket",
    );
    let reply = [(LD_B_ABS, 0, 129), (LD_H_ABS, 4, 0x7731)];
    must(attach(&fd, &every(&reply, ALL)), "SO_ATTACH_FILTER");
    must(connect(&fd, local("[::1]:0")), "connect");
    must(send(&fd, &echo(128, true), 0), "send of an echo request");
    let got = next(&fd, WAIT_MS).unwrap_or_default();
    if got.first() != Some(&129) || !got.ends_with(b"filtered") {
        fail(format!("a filter for an ICMPv6 echo reply gave {got:?}"));
    }
    if let Some(more) = next(&fd, 0) {
        fail(format!("a filter for an echo reply also gave {more:?}"));
    }
}

fn counter(file: &str, group: &str, name: &str) -> u64 {
    let text = std::fs::read_to_string(format!("/proc/net/{file}")).unwrap();
    let mut lines = text.lines().filter(|line| line.starts_with(group));
    let at = lines
        .next()
        .unwrap()
        .split_whitespace()
        .position(|field| field == name)
        .unwrap();
    lines
        .next()
        .unwrap()
        .split_whitespace()
        .nth(at)
        .unwrap()
        .parse()
        .unwrap()
}

fn tcp() {
    let retransmits = || counter("snmp", "Tcp:", "RetransSegs");
    let syns = || counter("netstat", "TcpExt:", "TCPSynRetrans");
    let timeouts = || counter("netstat", "TcpExt:", "TCPTimeouts");
    let before = (retransmits(), syns(), timeouts());
    let (listener, to) = bound_to(SOCK_STREAM, "127.0.0.1:0");
    must(listen(&listener, 8), "listen");
    let nothing = [insn(RET_K, 0, 0, 0)];
    must(attach(&listener, &nothing), "SO_ATTACH_FILTER");
    let client = must(socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK), "socket");
    must_fail(connect(&client, to), EINPROGRESS, "connect");
    if must(poll_one(&client, POLLOUT, QUIET_MS), "poll") != 0 {
        fail("a listener whose filter keeps nothing answered");
    }

    // Segments to the listener's port pass, so the next try connects.
    let port = [(LD_H_ABS, 2, u32::from(to.port()))];
    must(attach(&listener, &every(&port, ALL)), "SO_ATTACH_FILTER");
    must(
        set_int(&listener, SOL_SOCKET, SO_LOCK_FILTER, 1),
        "SO_LOCK_FILTER",
    );
    if must(poll_one(&client, POLLOUT, 5000), "poll") & POLLOUT == 0 {
        fail("a listener whose filter keeps everything did not answer");
    }
    let (server, _) = must(accept(&listener, 0), "accept");
    assert!(
        retransmits() > before.0 && syns() > before.1 && timeouts() > before.2,
        "the first SYN timed out and another reached the listener"
    );
    if must(
        get_int(&server, SOL_SOCKET, SO_LOCK_FILTER),
        "SO_LOCK_FILTER",
    ) != 1
    {
        fail("an accepted connection does not have its listener's filter");
    }
    must_fail(detach(&server), EPERM, "detaching the listener's filter");

    // A filter on the client's end, which is not locked.
    must(attach(&client, &nothing), "SO_ATTACH_FILTER");
    must(send(&server, b"held back", 0), "send");
    if let Some(got) = next(&client, QUIET_MS) {
        fail(format!("a filter that keeps nothing let through {got:?}"));
    }
    must(detach(&client), "SO_DETACH_FILTER");
    expect(
        next(&client, 5000),
        b"held back",
        "after the filter is gone",
    );

    // Cut to a byte more than its header with every option there is room
    // for, a segment still brings all its bytes in the end.
    must(attach(&client, &every(&[], 60 + 1)), "SO_ATTACH_FILTER");
    let data = pattern(9, 200);
    must(send(&server, &data, 0), "send");
    let mut got = next(&client, 5000).unwrap_or_default();
    if got.is_empty() || got.len() >= data.len() {
        fail(format!(
            "of a segment of {} bytes cut short, {} came at once",
            data.len(),
            got.len()
        ));
    }
    must(detach(&client), "SO_DETACH_FILTER");
    let start = Instant::now();
    while got.len() < data.len() && start.elapsed() < Duration::from_secs(5) {
        got.extend(next(&client, 1000).unwrap_or_default());
    }
    if got != data {
        fail("a segment cut short did not bring its bytes in order");
    }
}
