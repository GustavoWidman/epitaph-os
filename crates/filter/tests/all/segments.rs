//! What `TCPMSS` makes of the largest segment that a SYN asks for.

use crate::common;

use std::net::IpAddr;

use common::{checked, datagram, extension, hook, packet, sum, Batch, World, ACCEPT, SYN};
use filter::{
    context::{
        family::{IPV4, IPV6},
        Hook, Meta,
    },
    hooks::Outcome,
};

const TCP: u8 = 6;
/// The size that stands for the one of the path.
const OF_PATH: u16 = u16::MAX;
const HEADER: usize = 20;

fn ip_header(v6: bool) -> usize {
    if v6 {
        40
    } else {
        20
    }
}

/// A SYN with `options`, which says that its header has `words`.
fn segment(v6: bool, words: usize, options: &[u8]) -> Vec<u8> {
    let (src, dst): (IpAddr, IpAddr) = match v6 {
        false => ([192, 0, 2, 9].into(), [10, 0, 0, 2].into()),
        true => ("2001:db8::9".parse().unwrap(), "fd00::2".parse().unwrap()),
    };
    let mut upper = vec![4, 0, 0, 80, 0, 0, 0, 1, 0, 0, 0, 0];
    upper.extend([(words as u8) << 4, SYN, 0x40, 0, 0, 0, 0, 0]);
    upper.extend(options);
    packet(src, dst, TCP, &upper, 16)
}

/// What a rule that sets the size lets by of a packet.
fn limited(size: u16, bytes: Vec<u8>) -> Option<Vec<u8>> {
    let mut packet = datagram(bytes);
    let family = if packet.src.is_ipv4() { IPV4 } else { IPV6 };
    let target = extension("target", "TCPMSS", 0, &size.to_ne_bytes());
    let mut world = World::new();
    world.load(
        &Batch::named(family, "mangle")
            .table()
            .base("base", "filter", (hook::OUTPUT, 0), ACCEPT)
            .rule_for("base", TCP.into(), &[target])
            .end(),
    );
    let mut meta = Meta::default();
    match world.hook(Hook::Output, &mut packet, &mut meta, None, None) {
        Outcome::Accept => {
            assert_eq!(packet.packet.len(), packet.end);
            Some(packet.packet.to_wire())
        }
        Outcome::Drop => None,
        outcome => panic!("{outcome:?}"),
    }
}

/// The TCP header of a packet that has to be right, with its options.
fn options(v6: bool, bytes: &[u8]) -> Vec<u8> {
    let bytes = checked(&datagram(bytes.to_vec()));
    let header = &bytes[ip_header(v6)..];
    assert_eq!(usize::from(header[12] >> 4) * 4, header.len());
    header[HEADER..].to_vec()
}

#[test]
fn an_option_is_lowered_wherever_it_is() {
    for v6 in [false, true] {
        for (before, after) in [
            (&[][..], &[][..]),
            (&[1], &[1, 1, 1]),
            (&[1, 1], &[1, 1]),
            (&[3, 3, 7], &[1]),
            // One of no length counts as one byte, and the end does not end.
            (&[9, 0, 1], &[1]),
            (&[0, 0, 0], &[0]),
        ] {
            let with = |size: u16| {
                let size = size.to_be_bytes();
                [before, &[2, 4], &size, after].concat()
            };
            let words = 5 + with(0).len() / 4;
            for (asked, size, left) in [
                (1460, 1000, 1000),
                (1000, 1000, 1000),
                (900, 1000, 900),
                (0xffff, 0x1234, 0x1234),
                (9000, OF_PATH, if v6 { 1440 } else { 1460 }),
            ] {
                let bytes = limited(size, segment(v6, words, &with(asked))).unwrap();
                assert_eq!(options(v6, &bytes), with(left), "{asked} by {size}");
            }
        }
    }
}

#[test]
fn a_header_without_the_option_gets_it_first() {
    for v6 in [false, true] {
        let unsaid: u16 = if v6 { 1220 } else { 536 };
        for others in [&[][..], &[3, 3, 7, 1], &[1; 36]] {
            for (size, left) in [(500, 500), (1300, unsaid), (OF_PATH, unsaid)] {
                let bytes = segment(v6, 5 + others.len() / 4, others);
                let bytes = limited(size, bytes).unwrap();
                let wanted = [&[2, 4], &left.to_be_bytes()[..], others].concat();
                assert_eq!(options(v6, &bytes), wanted);
            }
        }
    }
}

#[test]
fn a_packet_without_room_for_the_option_stays_as_it_is() {
    for v6 in [false, true] {
        for bytes in [
            segment(v6, 15, &[1; 40]),
            // With data.
            segment(v6, 5, b"a"),
            segment(v6, 6, b"\x01\x01\x01\x01data"),
        ] {
            assert_eq!(limited(1000, bytes.clone()), Some(bytes));
        }
    }
}

#[test]
fn a_header_that_is_not_all_there_drops_the_segment() {
    for v6 in [false, true] {
        for words in [0, 4, 7, 15] {
            assert_eq!(limited(1000, segment(v6, words, &[1; 4])), None);
        }
        for length in 0..HEADER {
            let mut bytes = segment(v6, 5, &[]);
            bytes.truncate(ip_header(v6) + length);
            let at = if v6 { 4 } else { 2 };
            let told = if v6 { length } else { bytes.len() } as u16;
            bytes[at..at + 2].copy_from_slice(&told.to_be_bytes());
            if !v6 {
                bytes[10..12].fill(0);
                let checksum = !sum(&bytes[..20]);
                bytes[10..12].copy_from_slice(&checksum.to_be_bytes());
            }
            assert_eq!(limited(1000, bytes), None, "{length} bytes");
        }
    }
}
