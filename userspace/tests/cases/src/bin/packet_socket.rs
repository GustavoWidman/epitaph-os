//! Packet sockets on `lo`, the interface DHCP clients read and write
//! frames through. A raw socket bound to `lo` sees a frame another one
//! sends there twice, going out and coming in, with its link-layer address
//! in `sockaddr_ll`; a datagram socket gets the frame's payload and has the
//! kernel build its header; `PACKET_AUXDATA` adds the frame's lengths; UDP
//! over 127.0.0.1 shows up as frames; and a classic BPF filter keeps the
//! frames it accepts, while the kernel refuses a filter that jumps out of
//! range or does not end in a return.

use std::ffi::c_int;
use std::net::{Ipv4Addr, UdpSocket};
use std::os::fd::{AsRawFd, OwnedFd};

use cases::ev::EINVAL;
use cases::fail;
use cases::net::*;

const ETH_P_ALL: u16 = 0x0003;
const ETH_P_IP: u16 = 0x0800;
/// The ethertype IEEE keeps for local experiments, which nothing else on
/// `lo` sends.
const ETH_P_TEST: u16 = 0x88b5;
const SOL_PACKET: c_int = 263;
const PACKET_AUXDATA: c_int = 8;
const SO_ATTACH_FILTER: c_int = 26;
const PACKET_HOST: u8 = 0;
const PACKET_OUTGOING: u8 = 4;
const ETH_HEADER: usize = 14;
/// How long to wait for a frame that should come, and for one that should
/// not.
const WAIT_MS: c_int = 2000;
const QUIET_MS: c_int = 200;

/// `struct sockaddr_ll`; the protocol is in network order.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq)]
struct SockaddrLl {
    family: u16,
    protocol: u16,
    ifindex: c_int,
    hatype: u16,
    pkttype: u8,
    halen: u8,
    addr: [u8; 8],
}

const _: () = assert!(size_of::<SockaddrLl>() == 20);

/// `struct sock_filter`, one classic BPF instruction.
#[repr(C)]
#[derive(Clone, Copy)]
struct SockFilter {
    code: u16,
    jt: u8,
    jf: u8,
    k: u32,
}

/// `struct sock_fprog`.
#[repr(C)]
struct SockFprog {
    len: u16,
    filter: *const SockFilter,
}

/// `struct tpacket_auxdata`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
struct TpacketAuxdata {
    status: u32,
    len: u32,
    snaplen: u32,
    mac: u16,
    net: u16,
    vlan_tci: u16,
    vlan_tpid: u16,
}

const _: () = assert!(size_of::<TpacketAuxdata>() == 20);

/// Classic BPF opcodes, from `linux/bpf_common.h`.
const LD_H_ABS: u16 = 0x28;
const LD_B_ABS: u16 = 0x30;
const LD_H_IND: u16 = 0x48;
const LDX_B_MSH: u16 = 0xb1;
const LD_IMM: u16 = 0x00;
const JEQ_K: u16 = 0x15;
const JSET_K: u16 = 0x45;
const RET_K: u16 = 0x06;

fn insn(code: u16, jt: u8, jf: u8, k: u32) -> SockFilter {
    SockFilter { code, jt, jf, k }
}

fn main() {
    let lo = if_index("lo");
    raw_frames(lo);
    datagrams(lo);
    udp_frames(lo);
    filters(lo);
}

/// A packet socket of `kind` for frames of `protocol` on `lo`.
fn bound(kind: c_int, protocol: u16, lo: c_int) -> OwnedFd {
    let fd = must(
        socket_of(AF_PACKET, kind, c_int::from(protocol.to_be())),
        "socket(AF_PACKET)",
    );
    bind_to(&fd, protocol, lo);
    fd
}

fn bind_to(fd: &OwnedFd, protocol: u16, lo: c_int) {
    let addr = SockaddrLl {
        family: AF_PACKET as u16,
        protocol: protocol.to_be(),
        ifindex: lo,
        ..Default::default()
    };
    must(bind_raw(fd, &addr), "bind to lo");
}

/// An Ethernet frame on `lo`, whose addresses are zeros, of `ethertype`
/// and `payload`.
fn frame(ethertype: u16, payload: &[u8]) -> Vec<u8> {
    let mut frame = vec![0; 12];
    frame.extend_from_slice(&ethertype.to_be_bytes());
    frame.extend_from_slice(payload);
    frame
}

/// The next frame `fd` receives within `ms` that `wanted` picks, with its
/// address, or `None`.
fn receive(
    fd: &OwnedFd,
    ms: c_int,
    wanted: impl Fn(&[u8]) -> bool,
) -> Option<(Vec<u8>, SockaddrLl)> {
    let mut buf = vec![0; 70_000];
    loop {
        if must(poll_one(fd, POLLIN, ms), "poll") == 0 {
            return None;
        }
        let (n, from) = must(
            recv_from_raw::<SockaddrLl>(fd, &mut buf, MSG_DONTWAIT),
            "recvfrom",
        );
        if wanted(&buf[..n]) {
            return Some((buf[..n].to_vec(), from));
        }
    }
}

fn raw_frames(lo: c_int) {
    let sender = bound(SOCK_RAW, ETH_P_ALL, lo);
    let watcher = bound(SOCK_RAW, ETH_P_ALL, lo);
    let sent = frame(ETH_P_TEST, &pattern(1, 64));
    let n = must(send(&sender, &sent, 0), "send of a frame to lo");
    if n != sent.len() {
        fail(format!("send of a {}-byte frame sent {n}", sent.len()));
    }
    // `lo` hands the frame back as it arrives: a socket other than the
    // sender's sees it go out and come in.
    let mut seen = Vec::new();
    for _ in 0..2 {
        let Some((_, from)) = receive(&watcher, WAIT_MS, |got| got == sent) else {
            fail(format!(
                "a frame sent to lo reached another raw socket {} times, expected 2",
                seen.len()
            ));
        };
        let want = SockaddrLl {
            family: AF_PACKET as u16,
            protocol: ETH_P_TEST.to_be(),
            ifindex: lo,
            hatype: ARPHRD_LOOPBACK,
            pkttype: from.pkttype,
            halen: 6,
            addr: [0; 8],
        };
        if from != want {
            fail(format!("recvfrom gave {from:?}, expected {want:?}"));
        }
        seen.push(from.pkttype);
    }
    seen.sort();
    if seen != [PACKET_HOST, PACKET_OUTGOING] {
        fail(format!(
            "the frame came with packet types {seen:?}, expected host and outgoing"
        ));
    }
    // The sender sees its frame come in, but not go out.
    let Some((_, from)) = receive(&sender, WAIT_MS, |got| got == sent) else {
        fail("the sender of a frame to lo never saw it come in");
    };
    if from.pkttype != PACKET_HOST {
        fail(format!(
            "the sender saw its frame as packet type {}",
            from.pkttype
        ));
    }
    if receive(&sender, QUIET_MS, |got| got == sent).is_some() {
        fail("the sender of a frame to lo saw it twice");
    }
    auxdata(&sender, &watcher);
}

/// `PACKET_AUXDATA` puts the frame's length, how much of it was copied
/// and where its network header starts in a control message.
fn auxdata(sender: &OwnedFd, watcher: &OwnedFd) {
    must(
        set_int(watcher, SOL_PACKET, PACKET_AUXDATA, 1),
        "PACKET_AUXDATA",
    );
    let sent = frame(ETH_P_TEST, &pattern(2, 100));
    must(send(sender, &sent, 0), "send of a frame to lo");
    let mut buf = vec![0; 2048];
    let mut control = [0u64; 16];
    loop {
        if must(poll_one(watcher, POLLIN, WAIT_MS), "poll") == 0 {
            fail("the frame for PACKET_AUXDATA never came");
        }
        let mut iov = Iovec {
            base: buf.as_mut_ptr().cast(),
            len: buf.len(),
        };
        let mut msg = MsgHdr::new(&mut iov, None);
        msg.control = control.as_mut_ptr().cast();
        msg.controllen = size_of_val(&control) as u32;
        // SAFETY: `msg` points at live buffers of the lengths it says.
        let n = unsafe { raw::recvmsg(watcher.as_raw_fd(), &mut msg, 0) };
        let n = must(
            if n < 0 {
                Err(std::io::Error::last_os_error())
            } else {
                Ok(n as usize)
            },
            "recvmsg",
        );
        if buf[..n] != sent[..] {
            continue;
        }
        // One `struct cmsghdr` of 16 bytes and the auxdata after it.
        let words = control;
        let (len, level, kind) = (
            words[0],
            words[1] as u32 as c_int,
            (words[1] >> 32) as c_int,
        );
        if (msg.controllen as usize) < 16 + size_of::<TpacketAuxdata>()
            || level != SOL_PACKET
            || kind != PACKET_AUXDATA
            || len != (16 + size_of::<TpacketAuxdata>()) as u64
        {
            fail(format!(
                "recvmsg gave {} bytes of control, first level {level} type {kind} length {len}, \
                 expected PACKET_AUXDATA",
                msg.controllen
            ));
        }
        // SAFETY: the control buffer holds the auxdata after the header.
        let aux = unsafe {
            control
                .as_ptr()
                .cast::<u8>()
                .add(16)
                .cast::<TpacketAuxdata>()
                .read_unaligned()
        };
        let len = sent.len() as u32;
        if aux.len != len || aux.snaplen != len || aux.net != ETH_HEADER as u16 {
            fail(format!(
                "PACKET_AUXDATA gave {aux:?}, expected len and snaplen {len} and net {ETH_HEADER}"
            ));
        }
        break;
    }
}

/// A datagram socket sends a payload, whose header the kernel builds, and
/// another one receives the payload alone.
fn datagrams(lo: c_int) {
    let receiver = bound(SOCK_DGRAM, ETH_P_TEST, lo);
    let sender = must(
        socket_of(AF_PACKET, SOCK_DGRAM, c_int::from(ETH_P_TEST.to_be())),
        "socket(AF_PACKET, SOCK_DGRAM)",
    );
    let to = SockaddrLl {
        family: AF_PACKET as u16,
        protocol: ETH_P_TEST.to_be(),
        ifindex: lo,
        halen: 6,
        ..Default::default()
    };
    let payload = pattern(3, 80);
    must(
        send_to_raw(&sender, &payload, &to),
        "sendto of a datagram to lo",
    );
    let Some((_, from)) = receive(&receiver, WAIT_MS, |got| got == payload) else {
        fail("a datagram socket's payload never reached another one on lo");
    };
    if from.protocol != ETH_P_TEST.to_be() || from.ifindex != lo || from.hatype != ARPHRD_LOOPBACK {
        fail(format!("recvfrom of a datagram gave {from:?}"));
    }
    // A raw socket sees the header the kernel built.
    let watcher = bound(SOCK_RAW, ETH_P_TEST, lo);
    must(
        send_to_raw(&sender, &payload, &to),
        "sendto of a datagram to lo",
    );
    let sent = frame(ETH_P_TEST, &payload);
    if receive(&watcher, WAIT_MS, |got| got == sent).is_none() {
        fail("a datagram socket's payload did not reach a raw socket as an Ethernet frame");
    }
}

/// A UDP datagram to `port` over 127.0.0.1, `payload` long.
fn send_udp(port: u16, payload: &[u8]) {
    let socket = must(
        UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)),
        "bind a UDP socket",
    );
    must(
        socket.send_to(payload, (Ipv4Addr::LOCALHOST, port)),
        "sendto over UDP",
    );
}

/// Whether `frame` is an IPv4 UDP datagram to `port` holding `payload`.
fn is_udp_to(frame: &[u8], port: u16, payload: &[u8]) -> bool {
    if frame.len() < ETH_HEADER + 20 || frame[12..14] != ETH_P_IP.to_be_bytes() {
        return false;
    }
    let ip = &frame[ETH_HEADER..];
    let udp = ip.get(usize::from(ip[0] & 0xf) * 4..).unwrap_or_default();
    ip[9] == 17 && udp.len() >= 8 && udp[2..4] == port.to_be_bytes() && udp[8..] == *payload
}

/// A UDP datagram over 127.0.0.1 appears on a socket of every protocol.
fn udp_frames(lo: c_int) {
    let watcher = bound(SOCK_RAW, ETH_P_ALL, lo);
    let target = must(
        UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)),
        "bind a UDP socket",
    );
    let port = must(target.local_addr(), "getsockname").port();
    let payload = pattern(4, 32);
    send_udp(port, &payload);
    if receive(&watcher, WAIT_MS, |got| is_udp_to(got, port, &payload)).is_none() {
        fail("a UDP datagram over 127.0.0.1 never reached an ETH_P_ALL packet socket");
    }
}

/// `SO_ATTACH_FILTER` of `program` on `fd`.
fn attach(fd: &OwnedFd, program: &[SockFilter]) -> std::io::Result<()> {
    let fprog = SockFprog {
        len: program.len() as u16,
        filter: program.as_ptr(),
    };
    set_opt(fd, SOL_SOCKET, SO_ATTACH_FILTER, &fprog)
}

/// A packet socket whose filter is `program`, bound to `lo` only once the
/// filter is there, so that no frame slips in before it.
fn filtered(program: &[SockFilter], lo: c_int) -> OwnedFd {
    let fd = must(socket_of(AF_PACKET, SOCK_RAW, 0), "socket(AF_PACKET)");
    must(attach(&fd, program), "SO_ATTACH_FILTER");
    bind_to(&fd, ETH_P_ALL, lo);
    fd
}

fn filters(lo: c_int) {
    let target = must(
        UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)),
        "bind a UDP socket",
    );
    let other = must(
        UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)),
        "bind a UDP socket",
    );
    let port = must(target.local_addr(), "getsockname").port();
    let other_port = must(other.local_addr(), "getsockname").port();
    // IPv4, UDP, not a fragment, destination port `port`: as udhcpc's
    // filter keeps DHCP replies.
    let udp_port = [
        insn(LD_H_ABS, 0, 0, 12),
        insn(JEQ_K, 0, 8, u32::from(ETH_P_IP)),
        insn(LD_B_ABS, 0, 0, 23),
        insn(JEQ_K, 0, 6, 17),
        insn(LD_H_ABS, 0, 0, 20),
        insn(JSET_K, 4, 0, 0x1fff),
        insn(LDX_B_MSH, 0, 0, ETH_HEADER as u32),
        insn(LD_H_IND, 0, 0, ETH_HEADER as u32 + 2),
        insn(JEQ_K, 0, 1, u32::from(port)),
        insn(RET_K, 0, 0, 0x40000),
        insn(RET_K, 0, 0, 0),
    ];
    let keeps_port = filtered(&udp_port, lo);
    let drops_all = filtered(&[insn(RET_K, 0, 0, 0)], lo);
    let payload = pattern(5, 24);
    send_udp(other_port, &payload);
    send_udp(port, &payload);
    let Some((got, _)) = receive(&keeps_port, WAIT_MS, |_| true) else {
        fail(format!(
            "a filter for UDP port {port} let no datagram to it through"
        ));
    };
    if !is_udp_to(&got, port, &payload) {
        fail(format!(
            "a filter for UDP port {port} let through a frame of {} bytes that is not to it",
            got.len()
        ));
    }
    if receive(&keeps_port, QUIET_MS, |got| !is_udp_to(got, port, &payload)).is_some() {
        fail(format!(
            "a filter for UDP port {port} let another frame through"
        ));
    }
    if let Some((got, _)) = receive(&drops_all, QUIET_MS, |_| true) {
        fail(format!(
            "a filter that drops everything let a frame of {} bytes through",
            got.len()
        ));
    }

    let fd = must(socket_of(AF_PACKET, SOCK_RAW, 0), "socket(AF_PACKET)");
    let out_of_range = [insn(JEQ_K, 5, 0, 0), insn(RET_K, 0, 0, 0)];
    must_fail(
        attach(&fd, &out_of_range),
        EINVAL,
        "SO_ATTACH_FILTER of a jump past the end",
    );
    let no_return = [insn(RET_K, 0, 0, 0), insn(LD_IMM, 0, 0, 1)];
    must_fail(
        attach(&fd, &no_return),
        EINVAL,
        "SO_ATTACH_FILTER of a program that does not end in a return",
    );
    must_fail(
        attach(&fd, &[]),
        EINVAL,
        "SO_ATTACH_FILTER of no instructions",
    );
}
