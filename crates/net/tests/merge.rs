//! Received segments that are merged: which are, and that cutting them again
//! gives the frames that came.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::net::{Ipv4Addr, Ipv6Addr};

use net::{
    bytes::{Checksum, PIECES},
    gso, ip,
    merge::Merger,
    tcp::Segment,
    wire::{
        ethernet::{ethertype, Header, Mac, Tag},
        ipv4, ipv6, protocol,
        tcp::{self, Flags},
    },
    Bytes, Packet, Payload,
};

thread_local! {
    /// Allocations of this many bytes and more fail on this thread.
    static MOST: Cell<usize> = const { Cell::new(usize::MAX) };
}

struct Limited;

// SAFETY: it is the system's, but for those that it refuses.
unsafe impl GlobalAlloc for Limited {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if layout.size() >= MOST.try_with(Cell::get).unwrap_or(usize::MAX) {
            return std::ptr::null_mut();
        }
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, at: *mut u8, layout: Layout) {
        unsafe { System.dealloc(at, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Limited = Limited;

/// A segment to come in a frame of its own.
#[derive(Clone)]
struct Sent {
    v6: bool,
    port: u16,
    id: u16,
    dont_fragment: bool,
    tos: u8,
    ttl: u8,
    seq: u32,
    ack: u32,
    flags: Flags,
    window: u16,
    stamp: u32,
    data: usize,
    tag: Option<Tag>,
}

const ACK: Flags = Flags::ACK;
const PSH: Flags = Flags(Flags::ACK.0 | Flags::PSH.0);
const FIN: Flags = Flags(Flags::ACK.0 | Flags::FIN.0);

impl Sent {
    fn new(v6: bool) -> Sent {
        Sent {
            v6,
            port: 80,
            id: 7,
            dont_fragment: true,
            tos: 0,
            ttl: 64,
            seq: u32::MAX - 5000,
            ack: 9,
            flags: ACK,
            window: 500,
            stamp: 3,
            data: 1000,
            tag: None,
        }
    }

    /// The one that follows.
    fn next(&self) -> Sent {
        Sent {
            seq: self.seq.wrapping_add(self.data as u32),
            id: self.id.wrapping_add(1),
            ..self.clone()
        }
    }

    fn header(&self) -> Header {
        let kind = if self.v6 {
            ethertype::IPV6
        } else {
            ethertype::IPV4
        };
        let mut header = Header::new(Mac([2; 6]), Mac([4; 6]), kind);
        header.tag = self.tag;
        header
    }

    fn wire(&self) -> Vec<u8> {
        let header = tcp::Header {
            src_port: self.port,
            dst_port: 5000,
            seq: self.seq,
            ack: self.ack,
            flags: self.flags,
            window: self.window,
            options: tcp::Options {
                timestamp: Some((self.stamp, 1)),
                ..tcp::Options::default()
            },
            ..tcp::Header::default()
        };
        let mut upper = [0; tcp::MAX_HEADER];
        let length = header.emit(&mut upper);
        let mut upper = upper[..length].to_vec();
        upper.extend((0..self.data).map(|at| (self.seq as usize).wrapping_add(at) as u8));
        let mut front = vec![0; if self.v6 { ipv6::HEADER } else { ipv4::HEADER }];
        if self.v6 {
            ipv6::Header {
                traffic_class: self.tos,
                flow_label: 5,
                payload_len: upper.len(),
                hop_limit: self.ttl,
                src: Ipv6Addr::LOCALHOST,
                dst: Ipv6Addr::LOCALHOST,
                protocol: protocol::TCP,
                upper_offset: ipv6::HEADER,
                fragmented: false,
            }
            .emit(&mut front);
        } else {
            ipv4::Header {
                tos: self.tos,
                header_len: ipv4::HEADER,
                total_len: ipv4::HEADER + upper.len(),
                id: self.id,
                dont_fragment: self.dont_fragment,
                more_fragments: false,
                fragment_offset: 0,
                ttl: self.ttl,
                protocol: protocol::TCP,
                src: Ipv4Addr::new(10, 0, 0, 1),
                dst: Ipv4Addr::new(10, 0, 0, 2),
            }
            .emit(&mut front);
        }
        front.extend(upper);
        let mut packet = Packet::from_wire(Bytes::from_vec(front));
        packet.checksum = Checksum::Missing;
        gso::finish_checksum(&mut packet).unwrap();
        packet.to_wire()
    }

    fn packet(&self) -> Packet {
        Packet::from_wire(Bytes::from_vec(self.wire()))
    }
}

/// What a merger makes of frames that one poll finds.
fn merged(frames: impl IntoIterator<Item = (Header, Packet)>) -> Vec<(Header, Packet)> {
    let mut out = Vec::new();
    let mut merger = Merger::default();
    for (header, packet) in frames {
        merger.take(header, packet, &mut |header, packet| {
            out.push((header, packet))
        });
    }
    merger.finish(&mut |header, packet| out.push((header, packet)));
    out
}

fn frames(sent: &[Sent]) -> Vec<(Header, Packet)> {
    sent.iter()
        .map(|one| (one.header(), one.packet()))
        .collect()
}

/// The frames that `packet` is cut into for a card, as they are on the wire.
fn cut(packet: &Packet) -> Vec<Vec<u8>> {
    let Some(mss) = packet.gso else {
        assert_ne!(packet.checksum, Checksum::Missing);
        return vec![packet.to_wire()];
    };
    let whole = |mut packet: Packet| {
        gso::finish_checksum(&mut packet).unwrap();
        packet.to_wire()
    };
    let segments = gso::segment(packet, mss.into()).unwrap();
    let segments: Vec<_> = segments.into_iter().map(whole).collect();
    let parts = gso::shorten(packet, mss.into()).unwrap();
    assert!(parts
        .iter()
        .all(|part| part.payload.pieces().len() <= PIECES));
    let again = parts.iter().flat_map(|part| match part.gso {
        Some(_) => gso::segment(part, mss.into()).unwrap(),
        None => vec![part.clone()],
    });
    assert_eq!(again.map(whole).collect::<Vec<_>>(), segments);
    segments
}

/// How many packets a run of `count` segments becomes when `change` was done to
/// the one at `at`.
fn packets(first: &Sent, count: usize, at: usize, change: impl Fn(&mut Sent)) -> usize {
    let mut sent = vec![first.clone()];
    for index in 1..count {
        sent.push(sent[index - 1].next());
    }
    change(&mut sent[at]);
    let out = merged(frames(&sent));
    let wire: Vec<_> = sent.iter().map(Sent::wire).collect();
    let came: Vec<_> = out.iter().flat_map(|(_, packet)| cut(packet)).collect();
    assert!(came == wire, "cutting gives other frames, or another order");
    out.len()
}

#[test]
fn segments_that_follow_become_one() {
    for v6 in [false, true] {
        let first = Sent::new(v6);
        assert_eq!(packets(&first, 40, 0, |_| {}), 1);
        let out = merged(frames(&[first.clone(), first.next(), first.next().next()]));
        let [(header, packet)] = &out[..] else {
            panic!("{} packets", out.len());
        };
        assert_eq!(*header, first.header());
        assert_eq!(packet.gso, Some(1000));
        let datagram = ip::parse(packet.clone()).unwrap();
        let segment = Segment::parse(&datagram).unwrap();
        assert_eq!((segment.count(), segment.payload.len()), (3, 3000));
        assert_eq!(segment.header.seq, first.seq);
        // As long as a packet can be, and not longer.
        let length = first.wire().len();
        let most = (65_535 - length) / 1000 + 1;
        assert_eq!(packets(&first, most, 0, |_| {}), 1);
        assert_eq!(packets(&first, most + 1, 0, |_| {}), 2);
    }
}

#[test]
fn only_what_follows_joins() {
    let tag = |control| {
        Some(Tag {
            protocol: ethertype::VLAN,
            control,
        })
    };
    type Change = (&'static str, usize, fn(&mut Sent));
    // How many packets four segments are if the third has the change. It starts
    // a run of its own that the fourth joins if it agrees with it.
    let changes: [Change; 14] = [
        ("nothing", 1, |_| {}),
        ("the last is shorter", 1, |sent| sent.data = 1000),
        ("a gap", 3, |sent| sent.seq = sent.seq.wrapping_add(1)),
        ("it came before", 3, |sent| {
            sent.seq = sent.seq.wrapping_sub(1000)
        }),
        ("the acknowledgment", 3, |sent| sent.ack += 1),
        ("the window", 3, |sent| sent.window += 1),
        ("a timestamp", 3, |sent| sent.stamp += 1),
        ("congestion met", 3, |sent| sent.tos = 3),
        ("TTL", 3, |sent| sent.ttl -= 1),
        ("SYN", 3, |sent| sent.flags = Flags(ACK.0 | Flags::SYN.0)),
        ("RST", 3, |sent| sent.flags = Flags(ACK.0 | Flags::RST.0)),
        ("URG", 3, |sent| sent.flags = Flags(ACK.0 | Flags::URG.0)),
        ("CWR", 3, |sent| sent.flags = Flags(ACK.0 | 0x80)),
        ("congestion echoed", 3, |sent| {
            sent.flags = Flags(ACK.0 | 0x40)
        }),
    ];
    for v6 in [false, true] {
        let first = Sent::new(v6);
        for (what, count, change) in changes {
            assert_eq!(packets(&first, 4, 2, change), count, "{what}, v6: {v6}");
        }
        // PSH and FIN end a run, and what comes after starts one.
        assert_eq!(packets(&first, 5, 2, |sent| sent.flags = PSH), 2);
        assert_eq!(packets(&first, 3, 2, |sent| sent.flags = FIN), 1);
        assert_eq!(packets(&first, 3, 0, |sent| sent.flags = PSH), 2);
        // A shorter one ends it, a longer one is not of it.
        assert_eq!(packets(&first, 3, 2, |sent| sent.data = 1), 1);
        assert_eq!(packets(&first, 3, 2, |sent| sent.data = 1001), 2);
        assert_eq!(packets(&first, 3, 2, |sent| sent.data = 0), 2);
        let tagged = |sent: &mut Sent| {
            sent.tag = Some(Tag {
                protocol: ethertype::VLAN,
                control: 5,
            })
        };
        assert_eq!(packets(&first, 4, 2, tagged), 3);
        let first = Sent {
            tag: tag(5),
            ..first
        };
        assert_eq!(packets(&first, 4, 0, |_| {}), 1);
    }
}

#[test]
fn ids_count_up_or_stay() {
    let run = |ids: &[u16], dont_fragment| {
        let mut sent = vec![Sent::new(false)];
        for index in 1..ids.len() {
            sent.push(sent[index - 1].next());
        }
        for (sent, id) in sent.iter_mut().zip(ids) {
            (sent.id, sent.dont_fragment) = (*id, dont_fragment);
        }
        let out = merged(frames(&sent));
        let wire: Vec<_> = sent.iter().map(Sent::wire).collect();
        let came: Vec<_> = out.iter().flat_map(|(_, packet)| cut(packet)).collect();
        assert!(came == wire, "cutting gives other ids");
        out.len()
    };
    for dont_fragment in [false, true] {
        assert_eq!(run(&[65534, 65535, 0, 1], dont_fragment), 1);
        assert_eq!(run(&[0, 1, 2, 4], dont_fragment), 2);
        assert_eq!(run(&[0, 1, 1], dont_fragment), 2);
    }
    assert_eq!(run(&[0; 6], true), 1);
    assert_eq!(run(&[0; 3], false), 3);
    assert_eq!(run(&[0, 0, 1], true), 2);
}

/// A wrong checksum joins no run and spoils none, and whoever the segment is for
/// finds it, as if nothing was merged.
#[test]
fn a_wrong_checksum_goes_on_alone() {
    for v6 in [false, true] {
        for bad in 0..5 {
            let mut sent = vec![Sent::new(v6)];
            for index in 1..5 {
                sent.push(sent[index - 1].next());
            }
            let mut came = frames(&sent);
            let mut wire = sent[bad].wire();
            *wire.last_mut().unwrap() ^= 1;
            came[bad].1 = Packet::from_wire(Bytes::from_vec(wire.clone()));
            let out = merged(came);
            let alone: Vec<_> = out
                .iter()
                .filter(|(_, packet)| packet.checksum == Checksum::Unchecked)
                .collect();
            let [(_, packet)] = alone[..] else {
                panic!("{} are not checked", alone.len());
            };
            assert_eq!(packet.to_wire(), wire);
            assert!(Segment::parse(&ip::parse(packet.clone()).unwrap()).is_err());
            let good: usize = out
                .iter()
                .filter_map(|(_, packet)| Segment::parse(&ip::parse(packet.clone()).unwrap()).ok())
                .map(|segment| segment.payload.len())
                .sum();
            assert_eq!(good, 4000);
            // Before it, itself, after it.
            assert_eq!(out.len(), 1 + usize::from(bad > 0) + usize::from(bad < 4));
        }
        // What the card has checked is not checked again.
        let mut came = frames(&[Sent::new(v6), Sent::new(v6).next()]);
        for (_, packet) in &mut came {
            packet.checksum = Checksum::Valid;
        }
        assert_eq!(merged(came).len(), 1);
    }
}

/// Without memory for a run its segments go on by themselves, and nothing is lost
/// or comes in another order.
#[test]
fn segments_go_on_without_memory() {
    for most in [1, 600] {
        let mut sent = vec![Sent::new(false)];
        for index in 1..20 {
            sent.push(sent[index - 1].next());
        }
        let came = frames(&sent);
        let mut out = Vec::with_capacity(came.len());
        let mut merger = Merger::default();
        if most == 600 {
            // A run has begun, and finds no room for more pieces.
            let other = Sent {
                port: 81,
                ..Sent::new(false)
            };
            merger.take(other.header(), other.packet(), &mut |_, _| {
                panic!("it is held")
            });
        }
        MOST.set(most);
        for (header, packet) in came {
            merger.take(header, packet, &mut |header, packet| {
                out.push((header, packet))
            });
        }
        merger.finish(&mut |header, packet| out.push((header, packet)));
        MOST.set(usize::MAX);
        out.retain(|(_, packet)| packet.front()[21] == 80);
        let wire: Vec<_> = sent.iter().map(Sent::wire).collect();
        let came: Vec<_> = out.iter().flat_map(|(_, packet)| cut(packet)).collect();
        assert!(came == wire, "segments were lost, or changed places");
        // A few pieces take no memory of their own.
        assert_eq!(out.len(), if most == 1 { 20 } else { 5 });
    }
}

/// Frames of many flows, some broken and some of no flow, come out as they went
/// in once they are cut, and those of a flow in their order.
#[test]
fn whatever_comes_goes_on() {
    let mut state = 1u32;
    let mut random = |below: usize| {
        state = state.wrapping_mul(1_103_515_245).wrapping_add(12_345);
        (state >> 16) as usize % below
    };
    let mut runs = 0;
    for _ in 0..300 {
        let mut flows: Vec<_> = (0..1 + random(12))
            .map(|index| Sent {
                port: index as u16,
                ..Sent::new(index % 3 == 0)
            })
            .collect();
        let mut sent = Vec::new();
        for _ in 0..random(120) {
            let index = random(flows.len());
            let flow = &mut flows[index];
            for _ in 0..1 + random(4) {
                let mut one = flow.clone();
                match random(40) {
                    0 => one.flags = PSH,
                    1 => one.data = random(1000),
                    2 => one.ack += 1,
                    3 => one.id = random(3) as u16,
                    4 => one.tos = 3,
                    _ => {}
                }
                *flow = one.next();
                let mut wire = one.wire();
                match random(60) {
                    // Broken somewhere, cut short, or padded.
                    0 => {
                        let at = random(wire.len());
                        wire[at] ^= 1 << random(8);
                    }
                    1 => wire.truncate(random(wire.len())),
                    2 => wire.push(0),
                    _ => {}
                }
                sent.push((one.header(), wire));
            }
        }
        // The first piece has all headers, the rest comes in others at times.
        let frame = |wire: &[u8], at: usize| {
            let mut pieces = Payload::new();
            let at = at.clamp(80.min(wire.len()), wire.len());
            pieces.push(Bytes::copy_from(&wire[..at]));
            pieces.push(Bytes::copy_from(&wire[at..]));
            Packet::from_pieces(pieces)
        };
        let came: Vec<_> = sent
            .iter()
            .map(|(header, wire)| (*header, frame(wire, random(3000))))
            .collect();
        let out = merged(came);
        runs += out
            .iter()
            .filter(|(_, packet)| packet.gso.is_some())
            .count();
        let cut: Vec<_> = out.iter().flat_map(|(_, packet)| cut(packet)).collect();
        let mut all: Vec<_> = sent.iter().map(|(_, wire)| wire.clone()).collect();
        // The addresses and ports, which name another flow where they broke.
        fn flow(wire: &[u8]) -> Option<&[u8]> {
            match wire.first()? >> 4 {
                6 => wire.get(8..44),
                _ => wire.get(12..24),
            }
        }
        for name in all.iter().map(|wire| flow(wire)) {
            let of = |wire: &&Vec<u8>| flow(wire) == name;
            let (before, after) = (all.iter().filter(of), cut.iter().filter(of));
            assert!(
                before.eq(after),
                "a flow has other frames, or another order"
            );
        }
        let mut cut = cut;
        cut.sort();
        all.sort();
        assert!(cut == all, "frames were lost or changed");
    }
    assert!(runs > 1000, "{runs} runs");
}
