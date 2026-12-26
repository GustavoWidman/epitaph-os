//! Packet sockets on `lo` and classic BPF programs.

use std::ffi::c_int;
use std::os::fd::{AsRawFd, OwnedFd};

use crate::net::*;

pub const ETH_P_ALL: u16 = 0x0003;
pub const ETH_P_IP: u16 = 0x0800;
pub const ETH_P_IPV6: u16 = 0x86dd;
/// The ethertype IEEE keeps for local experiments, which nothing else on
/// `lo` sends.
pub const ETH_P_TEST: u16 = 0x88b5;
pub const SOL_PACKET: c_int = 263;
pub const SO_ATTACH_FILTER: c_int = 26;
pub const SO_DETACH_FILTER: c_int = 27;
pub const SO_LOCK_FILTER: c_int = 44;
pub const PACKET_HOST: u8 = 0;
pub const PACKET_OUTGOING: u8 = 4;
pub const ETH_HEADER: usize = 14;
/// How long to wait for a frame that should come, and for one that should
/// not.
pub const WAIT_MS: c_int = 2000;
pub const QUIET_MS: c_int = 200;

/// `struct sockaddr_ll`; the protocol is in network order.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct SockaddrLl {
    pub family: u16,
    pub protocol: u16,
    pub ifindex: c_int,
    pub hatype: u16,
    pub pkttype: u8,
    pub halen: u8,
    pub addr: [u8; 8],
}

const _: () = assert!(size_of::<SockaddrLl>() == 20);

/// `struct sock_filter`, one classic BPF instruction.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct SockFilter {
    pub code: u16,
    pub jt: u8,
    pub jf: u8,
    pub k: u32,
}

/// `struct sock_fprog`.
#[repr(C)]
pub struct SockFprog {
    pub len: u16,
    pub filter: *const SockFilter,
}

/// Classic BPF opcodes, from `linux/bpf_common.h`.
pub const LD_H_ABS: u16 = 0x28;
pub const LD_B_ABS: u16 = 0x30;
pub const LD_H_IND: u16 = 0x48;
pub const LDX_B_MSH: u16 = 0xb1;
pub const LD_IMM: u16 = 0x00;
pub const LD_LEN: u16 = 0x80;
pub const JEQ_K: u16 = 0x15;
pub const JGE_K: u16 = 0x35;
pub const JSET_K: u16 = 0x45;
pub const RET_K: u16 = 0x06;

pub fn insn(code: u16, jt: u8, jf: u8, k: u32) -> SockFilter {
    SockFilter { code, jt, jf, k }
}

/// A packet socket of `kind` for frames of `protocol` on `lo`.
pub fn bound(kind: c_int, protocol: u16, lo: c_int) -> OwnedFd {
    let fd = must(
        socket_of(AF_PACKET, kind, c_int::from(protocol.to_be())),
        "socket(AF_PACKET)",
    );
    bind_to(&fd, protocol, lo);
    fd
}

pub fn bind_to(fd: &OwnedFd, protocol: u16, lo: c_int) {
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
pub fn frame(ethertype: u16, payload: &[u8]) -> Vec<u8> {
    let mut frame = vec![0; 12];
    frame.extend_from_slice(&ethertype.to_be_bytes());
    frame.extend_from_slice(payload);
    frame
}

/// The next frame `fd` receives within `ms` that `wanted` picks, with its
/// address, or `None`.
pub fn receive(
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

/// `SO_ATTACH_FILTER` of `program` on `fd`.
pub fn attach(fd: &impl AsRawFd, program: &[SockFilter]) -> std::io::Result<()> {
    let fprog = SockFprog {
        len: program.len() as u16,
        filter: program.as_ptr(),
    };
    set_opt(fd, SOL_SOCKET, SO_ATTACH_FILTER, &fprog)
}
