//! `TCPMSS` of iptables limits the largest segment that a SYN asks for, to a
//! size or to what the path takes. A SYN that says none gets one, and a
//! segment whose header is not all there is dropped.

use std::ffi::c_int;
use std::net::SocketAddr;
use std::os::fd::OwnedFd;

use cases::identity::{expect, must};
use cases::net::{connect, poll_one, recv, send, socket_of, AF_INET, AF_INET6, POLLIN, SOCK_RAW};
use cases::networks::Machine;
use cases::nftables::*;

const TCP: u8 = 6;
const SYN: u8 = 2;
/// Nobody listens here.
const PORT: u16 = 7311;
const HEADER: usize = 20;
/// The size that stands for the one of the path.
const OF_PATH: u16 = u16::MAX;
const MTU: u16 = 1400;

/// One's complement sum of what goes from `lo` to `lo`.
fn sum(family: c_int, upper: &[u8]) -> u16 {
    let address: &[u8] = match family {
        AF_INET => &[127, 0, 0, 1],
        _ => &[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
    };
    let length = (upper.len() as u16).to_be_bytes();
    let mut bytes = [address, address, &[0, TCP], &length, upper].concat();
    bytes.resize(bytes.len().next_multiple_of(2), 0);
    let words = bytes.chunks(2);
    let mut sum: u32 = words
        .map(|word| u32::from(u16::from_be_bytes([word[0], word[1]])))
        .sum();
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum as u16
}

/// A SYN that says that its header has `words`, with `rest` behind the part
/// that all have.
fn segment(family: c_int, words: usize, rest: &[u8]) -> Vec<u8> {
    let mut upper = [&[4, 0], &PORT.to_be_bytes()[..], &[0, 0, 0, 1, 0, 0, 0, 0]].concat();
    upper.extend([(words as u8) << 4, SYN, 0x40, 0, 0, 0, 0, 0]);
    upper.extend(rest);
    let checksum = !sum(family, &upper);
    upper[16..18].copy_from_slice(&checksum.to_be_bytes());
    upper
}

/// What of `segment` arrives behind the fixed part of its header.
fn arrives(socket: &OwnedFd, family: c_int, segment: &[u8]) -> Option<Vec<u8>> {
    // The one who sends hears of a rule that drops it.
    let _ = send(socket, segment, 0);
    let mut data = [0; 256];
    while must(poll_one(socket, POLLIN, 200), "a wait") == POLLIN {
        let length = must(recv(socket, &mut data, 0), "a segment");
        let start = match family {
            AF_INET => {
                let told = u16::from_be_bytes([data[2], data[3]]);
                expect(usize::from(told), length, "the length of its header");
                20
            }
            _ => 0,
        };
        let upper = &data[start..length];
        // There are also the answers.
        if upper.get(2..4) == Some(&PORT.to_be_bytes()) {
            let options = upper[HEADER..].to_vec();
            // Linux gets the sum wrong for a size at an odd byte.
            if options.first() != Some(&1) {
                expect(sum(family, upper), 0xffff, "the sum of a segment");
            }
            return Some(options);
        }
    }
    None
}

fn sizes(family: c_int) {
    let machine = Machine::new();
    machine.raise("lo");
    machine.mtu("lo", MTU.into());
    let v6 = family == AF_INET6;
    let to: SocketAddr = if v6 { "[::1]:0" } else { "127.0.0.1:0" }.parse().unwrap();
    let socket = machine.on(|| must(socket_of(family, SOCK_RAW, TCP.into()), "a raw socket"));
    must(connect(&socket, to), "connect");
    let table = if v6 { 10 } else { 2 };
    let under = |size: u16, segment: &[u8]| {
        let target = extension("target", "TCPMSS", 0, &size.to_ne_bytes());
        let rule = [to_port(TCP, PORT), target];
        Batch::of_family(table)
            .table()
            .base("out", ("filter", OUTPUT, 0), ACCEPT)
            .rule_for("out", TCP, &rule)
            .load(&machine);
        let found = arrives(&socket, family, segment);
        Batch::of_family(table).forget().load(&machine);
        found
    };
    let path = MTU - if v6 { 60 } else { 40 };
    let unsaid = if v6 { 1220 } else { 536 };
    let option = |size: u16| [&[2, 4], &size.to_be_bytes()[..]].concat();
    let odd = |size: u16| [&[1], &option(size)[..], &[1, 1, 1]].concat();
    let behind_end = |size: u16| [&[0; 4], &option(size)[..]].concat();
    let first = |size: u16, others: &[u8]| [&option(size), others].concat();
    const SCALE: [u8; 4] = [3, 3, 7, 1];
    for (what, size, words, rest, wanted) in [
        ("a larger one", 1000, 6, option(1300), Some(option(1000))),
        ("a smaller one", 1000, 6, option(900), Some(option(900))),
        (
            "one of the path",
            OF_PATH,
            6,
            option(9000),
            Some(option(path)),
        ),
        ("one at an odd byte", 1000, 7, odd(1300), Some(odd(1000))),
        (
            "one behind the end",
            1000,
            7,
            behind_end(1300),
            Some(behind_end(1000)),
        ),
        ("none", 500, 5, vec![], Some(option(500))),
        (
            "none, by a large size",
            1300,
            5,
            vec![],
            Some(option(unsaid)),
        ),
        (
            "none, by the path",
            OF_PATH,
            5,
            vec![],
            Some(option(unsaid)),
        ),
        (
            "none among others",
            500,
            6,
            SCALE.to_vec(),
            Some(first(500, &SCALE)),
        ),
        ("none and no room", 500, 15, vec![1; 40], Some(vec![1; 40])),
        (
            "none, with data",
            500,
            5,
            b"data".to_vec(),
            Some(b"data".to_vec()),
        ),
        ("less than a header", 500, 4, vec![], None),
        ("half a header", 500, 7, vec![1; 4], None),
    ] {
        let found = under(size, &segment(family, words, &rest));
        expect(found, wanted, &format!("{what} of {family}"));
    }
    let short = &segment(family, 5, &[])[..HEADER - 1];
    expect(under(500, short), None, "a part of the fixed header");
}

fn main() {
    sizes(AF_INET);
    sizes(AF_INET6);
}
