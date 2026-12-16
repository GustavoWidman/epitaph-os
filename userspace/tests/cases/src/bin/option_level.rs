//! An Internet socket has no options at a level it does not know. Asking an
//! IPv4 socket for one is `EOPNOTSUPP`, and all else `ENOPROTOOPT`, as for
//! an unknown option.

use std::os::fd::AsRawFd;

use cases::identity::{expect, must};
use cases::net::{socket_of, AF_INET, AF_INET6, SOCK_DGRAM, SOCK_RAW, SOCK_STREAM};
use cases::raw::{call, Sys};

const ENOPROTOOPT: i32 = 92;
const EOPNOTSUPP: i32 = 95;
const SOL_TCP: u64 = 6;
const SOL_UDP: u64 = 17;
const SOL_ICMPV6: u64 = 58;
const SOL_RAW: u64 = 255;
const ICMP_FILTER: u64 = 1;
/// No socket has an option of this number at any level used here.
const UNKNOWN: u64 = 200;
/// A protocol for experiments.
const PROTOCOL: i32 = 253;

/// The errors for getting and setting options of a socket: each has its
/// level and its number.
fn check(family: i32, kind: i32, protocol: i32, options: &[(u64, u64, i32, i32)]) {
    let socket = must(socket_of(family, kind, protocol), "a socket");
    for &(level, name, get, set) in options {
        let what = format!("option {name} at {level}, socket type {kind}, family {family}");
        let (mut value, mut length) = ([1u32; 8], 32u32);
        let (fd, at) = (socket.as_raw_fd() as u64, &raw mut value as u64);
        let args = [fd, level, name, at, 32];
        expect(call(Sys::setsockopt, args), Err(set), &what);
        let args = [fd, level, name, at, &raw mut length as u64];
        expect(call(Sys::getsockopt, args), Err(get), &what);
    }
}

fn main() {
    let unknown = [(500, UNKNOWN, EOPNOTSUPP, ENOPROTOOPT)];
    check(AF_INET, SOCK_STREAM, 0, &unknown);
    check(AF_INET, SOCK_DGRAM, 0, &unknown);
    check(AF_INET, SOCK_RAW, PROTOCOL, &unknown);
    let tcp = [
        (SOL_TCP, UNKNOWN, ENOPROTOOPT, ENOPROTOOPT),
        (SOL_UDP, UNKNOWN, EOPNOTSUPP, ENOPROTOOPT),
    ];
    check(AF_INET, SOCK_STREAM, 0, &tcp);
    let raw = [
        (SOL_RAW, UNKNOWN, ENOPROTOOPT, ENOPROTOOPT),
        (SOL_RAW, ICMP_FILTER, EOPNOTSUPP, EOPNOTSUPP),
    ];
    check(AF_INET, SOCK_RAW, PROTOCOL, &raw);

    let unknown = [(500, UNKNOWN, ENOPROTOOPT, ENOPROTOOPT)];
    check(AF_INET6, SOCK_STREAM, 0, &unknown);
    check(AF_INET6, SOCK_DGRAM, 0, &unknown);
    check(AF_INET6, SOCK_RAW, PROTOCOL, &unknown);
    let filter = [(SOL_ICMPV6, ICMP_FILTER, EOPNOTSUPP, EOPNOTSUPP)];
    check(AF_INET6, SOCK_RAW, PROTOCOL, &filter);
}
