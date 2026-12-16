//! What a program that has a TUN or TAP device reads and writes: one packet
//! or frame at a time, after up to two headers. `struct tun_pi` has the
//! packet's ethertype, and the virtio header of [`vnet`] what is left to do
//! for it, which is how super-segments pass whole.

use core::sync::atomic::{AtomicU16, Ordering};

use crate::{
    bytes::{Bytes, Packet},
    checksum::ip_octets,
    gso::Headers,
    vnet,
    wire::{
        ethernet::{self, ethertype, Header, Mac},
        Malformed, Result,
    },
};

/// The `IFF_*` flags of `TUNSETIFF`.
pub mod flags {
    pub const TUN: u32 = 0x1;
    pub const TAP: u32 = 0x2;
    pub const NAPI: u32 = 0x10;
    pub const NAPI_FRAGS: u32 = 0x20;
    pub const NO_CARRIER: u32 = 0x40;
    /// A full ring stops a device with a queueing discipline. The
    /// noqueue device records the option and keeps dropping excess frames.
    pub const BACKPRESSURE: u32 = 0x80;
    pub const MULTI_QUEUE: u32 = 0x100;
    pub const ATTACH_QUEUE: u32 = 0x200;
    pub const DETACH_QUEUE: u32 = 0x400;
    pub const PERSIST: u32 = 0x800;
    pub const NO_PI: u32 = 0x1000;
    pub const ONE_QUEUE: u32 = 0x2000;
    pub const VNET_HDR: u32 = 0x4000;
    pub const EXCL: u32 = 0x8000;
    /// Those a device keeps as its program chose them.
    pub const FEATURES: u32 =
        NO_PI | ONE_QUEUE | VNET_HDR | MULTI_QUEUE | NAPI | NAPI_FRAGS | BACKPRESSURE;
}

/// The `TUN_F_*` flags of `TUNSETOFFLOAD`: what a reader does itself.
pub mod offload {
    pub const CSUM: u32 = 0x1;
    pub const TSO4: u32 = 0x2;
    pub const TSO6: u32 = 0x4;
    pub const TSO_ECN: u32 = 0x8;
    pub const UFO: u32 = 0x10;
    pub const USO4: u32 = 0x20;
    pub const USO6: u32 = 0x40;

    /// Whether a device can have `wanted`. Whoever cuts segments finishes
    /// their checksums, so all others need [`CSUM`]. Datagrams are cut over
    /// both versions of IP or over none.
    pub fn possible(wanted: u32) -> bool {
        let both = USO4 | USO6;
        let wanted = match wanted & (both | CSUM) == both | CSUM {
            true => wanted & !both,
            false => wanted,
        };
        let segments = wanted & (TSO4 | TSO6) != 0;
        let known = match (wanted & CSUM != 0, segments) {
            (false, _) => 0,
            (true, false) => CSUM | UFO,
            (true, true) => CSUM | TSO4 | TSO6 | TSO_ECN | UFO,
        };
        wanted & !known == 0
    }
}

/// `struct tun_pi`: flags, then the ethertype in network byte order.
const INFO: usize = 4;
/// The flag of a packet that a read cut short.
const CUT: u16 = 1;

/// The longest virtio header a program may have: what is past
/// [`vnet::LEN`] is zero in one it reads and ignored in one it writes.
pub const MOST_HEADER: usize = 64;
/// The longest front a packet has: both headers and the link's.
pub const MOST_FRONT: usize = INFO + MOST_HEADER + ethernet::HEADER + ethernet::TAG;
/// The longest packet with its front.
pub const MOST: usize = 65536 + MOST_FRONT;

/// How the packets of a device look to its program.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Format {
    /// They are Ethernet frames.
    pub tap: bool,
    /// `struct tun_pi` comes first.
    pub info: bool,
    /// The length of the virtio header, zero without one.
    pub header: usize,
}

/// The headers in front of a packet that is read.
pub struct Front {
    bytes: [u8; MOST_FRONT],
    len: usize,
}

impl Front {
    pub fn as_slice(&self) -> &[u8] {
        &self.bytes[..self.len]
    }

    fn push(&mut self, bytes: &[u8]) {
        self.bytes[self.len..self.len + bytes.len()].copy_from_slice(bytes);
        self.len += bytes.len();
    }
}

impl Format {
    /// What a program wrote: the packet and the header of its frame, which
    /// is made up for a device without frames.
    pub fn parse(self, written: Bytes) -> Result<(Header, Packet)> {
        let mut at = 0;
        let mut proto = None;
        if self.info {
            let &[_, _, a, b] = written.first_chunk::<INFO>().ok_or(Malformed::Truncated)?;
            proto = Some(u16::from_be_bytes([a, b]));
            at = INFO;
        }
        let mut offload = vnet::Header::default();
        if self.header > 0 {
            let header = written.get(at..at + self.header);
            let header = header.ok_or(Malformed::Truncated)?;
            offload = vnet::Header::parse(header.first_chunk().ok_or(Malformed::Truncated)?);
            at += self.header;
        }
        let body = &written[at..];
        if usize::from(offload.hdr_len) > body.len() {
            return Err(Malformed::Truncated);
        }
        let header = if self.tap {
            Header::parse(body)?
        } else {
            let version = body.first().map(|byte| byte >> 4);
            let ethertype = match (proto, version) {
                (Some(proto), _) => proto,
                (None, Some(4)) => ethertype::IPV4,
                (None, Some(6)) => ethertype::IPV6,
                _ => return Err(Malformed::BadField),
            };
            Header::new(Mac::ZERO, Mac::ZERO, ethertype)
        };
        let link = if self.tap { header.len() } else { 0 };
        let mut body = written;
        body.advance(at + link);
        let mut packet = Packet::from_wire(body);
        offload.apply(link, &mut packet)?;
        Ok((header, packet))
    }

    /// The front of `packet`, whose frame has `header`, for a program that
    /// reads at most `room` bytes: an error if that does not hold the headers
    /// before the link's.
    pub fn front(self, header: &Header, packet: &mut Packet, room: usize) -> Result<Front> {
        let mut front = Front {
            bytes: [0; MOST_FRONT],
            len: 0,
        };
        let link = if self.tap { header.len() } else { 0 };
        let mut room = room;
        if self.info {
            room = room.checked_sub(INFO).ok_or(Malformed::Truncated)?;
            let cut = room < self.header + link + packet.len();
            front.push(&(if cut { CUT } else { 0 }).to_ne_bytes());
            let proto = header.tag.map_or(header.ethertype, |tag| tag.protocol);
            front.push(&proto.to_be_bytes());
        }
        if self.header > 0 {
            if room < self.header {
                return Err(Malformed::Truncated);
            }
            let offload = vnet::Header::describe(link, packet)?;
            front.push(&offload.emit());
            front.len += self.header - vnet::LEN;
        }
        if self.tap {
            header.emit(&mut front.bytes[front.len..]);
            front.len += link;
        }
        Ok(front)
    }
}

/// How many flows a device with several queues remembers.
const FLOWS: usize = 1024;

/// Which queue a packet goes to: the one its flow's packets came from last,
/// so that one thread of the program has both directions of a connection, or
/// else one by the hash of the flow.
pub struct Steering {
    /// The queue of each flow plus one, zero for none.
    flows: [AtomicU16; FLOWS],
}

impl Default for Steering {
    fn default() -> Steering {
        Steering {
            flows: [const { AtomicU16::new(0) }; FLOWS],
        }
    }
}

impl Steering {
    /// Notes that `packet` came from `queue`.
    pub fn learn(&self, packet: &Packet, queue: u16) {
        let flow = &self.flows[flow(packet) as usize % FLOWS];
        let wanted = queue.saturating_add(1);
        if flow.load(Ordering::Relaxed) != wanted {
            flow.store(wanted, Ordering::Relaxed);
        }
    }

    /// The queue for `packet`, out of `count`.
    pub fn choose(&self, packet: &Packet, count: usize) -> usize {
        if count <= 1 {
            return 0;
        }
        let hash = flow(packet);
        let known = usize::from(self.flows[hash as usize % FLOWS].load(Ordering::Relaxed));
        match known {
            1.. if known <= count => known - 1,
            _ => ((u64::from(hash) * count as u64) >> 32) as usize,
        }
    }
}

/// A hash of a packet's connection, the same in both directions.
fn flow(packet: &Packet) -> u32 {
    let Ok(headers) = Headers::parse(packet) else {
        return 0;
    };
    let ports = packet.front().get(headers.upper..headers.upper + 4);
    let ports = ports.map_or([0, 0], |p| {
        [[p[0], p[1]], [p[2], p[3]]].map(u16::from_be_bytes)
    });
    let end = |address, port| {
        let octets = u128::from_le_bytes(ip_octets(address));
        mix(octets as u64 ^ mix((octets >> 64) as u64) ^ u64::from(port))
    };
    let both = end(headers.src, ports[0]).wrapping_add(end(headers.dst, ports[1]));
    (mix(both ^ u64::from(headers.protocol)) >> 32) as u32
}

fn mix(value: u64) -> u64 {
    let value = (value ^ value >> 33).wrapping_mul(0xff51_afd7_ed55_8ccd);
    value ^ value >> 33
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use super::*;
    use crate::{
        bytes::Checksum,
        ip::{self, Route},
        wire::ethernet::Tag,
        Payload,
    };

    const BARE: Format = Format {
        tap: false,
        info: false,
        header: 0,
    };

    fn tcp(ports: [u16; 2], turned: bool, length: usize) -> Packet {
        let mut header = [0u8; 20];
        header[..2].copy_from_slice(&ports[0].to_be_bytes());
        header[2..4].copy_from_slice(&ports[1].to_be_bytes());
        header[12] = 5 << 4;
        let [one, other] = ["10.0.0.1", "10.0.0.2"].map(|a| a.parse().unwrap());
        let (src, dst) = if turned { (other, one) } else { (one, other) };
        let route = Route {
            src,
            dst,
            ttl: 64,
            tos: 0,
            dont_fragment: true,
            offload: true,
        };
        let payload = Payload::from_bytes(Bytes::from_vec(alloc::vec![7; length]));
        ip::build(&route, ip::TCP, &header, 16, payload)
    }

    fn parse(format: Format, written: &[u8]) -> Result<(Header, Packet)> {
        format.parse(Bytes::copy_from(written))
    }

    fn read(format: Format, header: &Header, packet: &Packet, room: usize) -> Vec<u8> {
        let mut packet = packet.clone();
        let front = format.front(header, &mut packet, room).unwrap();
        let mut out = front.as_slice().to_vec();
        out.extend(packet.to_wire());
        out.truncate(room);
        out
    }

    #[test]
    fn what_is_read_can_be_written() {
        let frame = Header {
            tag: Some(Tag {
                protocol: ethertype::VLAN,
                control: 7,
            }),
            ..Header::new(Mac([2; 6]), Mac([4; 6]), ethertype::IPV4)
        };
        let untagged = Header { tag: None, ..frame };
        let bare = Header::new(Mac::ZERO, Mac::ZERO, ethertype::IPV4);
        let mut packet = tcp([1, 2], false, 4000);
        packet.gso = Some(1400);
        for info in [false, true] {
            for header in [0, 10, 12, MOST_HEADER] {
                for (tap, sent) in [(false, bare), (true, untagged), (true, frame)] {
                    let format = Format { tap, info, header };
                    let wire = read(format, &sent, &packet, MOST);
                    let link = if tap { sent.len() } else { 0 };
                    let front = if info { 4 } else { 0 } + header + link;
                    assert_eq!(wire.len(), front + packet.len());
                    let (got, back) = parse(format, &wire).unwrap();
                    assert_eq!(got, sent);
                    assert!(back.to_wire() == wire[front..]);
                    let passed = header != 0;
                    assert_eq!(back.gso, packet.gso.filter(|_| passed));
                    assert_eq!(back.checksum == Checksum::Missing, passed);
                }
            }
        }
    }

    #[test]
    fn the_info_tells_the_protocol_and_what_was_cut() {
        let format = Format { info: true, ..BARE };
        let header = Header::new(Mac::ZERO, Mac::ZERO, ethertype::IPV6);
        let packet = tcp([1, 2], false, 60);
        assert_eq!(read(format, &header, &packet, 104)[..4], [0, 0, 0x86, 0xdd]);
        let cut = read(format, &header, &packet, 103);
        assert_eq!(cut[..2], 1u16.to_ne_bytes());
        // It decides what a packet is, whatever that looks like.
        let (got, _) = parse(format, &[0, 0, 8, 6, 0]).unwrap();
        assert_eq!(got.ethertype, ethertype::ARP);
        assert!(format.front(&header, &mut packet.clone(), 3).is_err());
        let format = Format {
            header: 12,
            ..format
        };
        assert!(format.front(&header, &mut packet.clone(), 15).is_err());
        assert!(format.front(&header, &mut packet.clone(), 16).is_ok());
    }

    #[test]
    fn what_is_too_short_is_refused() {
        let tap = Format { tap: true, ..BARE };
        assert!(parse(tap, &[0; 13]).is_err());
        assert!(parse(tap, &[0; 14]).is_ok());
        assert!(parse(BARE, &[]).is_err());
        assert!(parse(BARE, &[0x50; 40]).is_err());
        for short in 0..14 {
            let both = Format {
                tap: false,
                info: true,
                header: 10,
            };
            let written = alloc::vec![0; short];
            assert!(parse(both, &written).is_err(), "{short}");
        }
        // Headers that would be longer than the packet.
        let format = Format { header: 10, ..BARE };
        let header = vnet::Header {
            hdr_len: 41,
            ..vnet::Header::default()
        };
        let mut written = header.emit().to_vec();
        written.extend([0x45; 40]);
        assert!(parse(format, &written).is_err());
        written.push(0);
        assert!(parse(format, &written).is_ok());
    }

    #[test]
    fn a_flow_stays_with_the_queue_that_has_it() {
        let steering = Steering::default();
        let (there, back) = (tcp([50000, 443], false, 0), tcp([443, 50000], true, 0));
        assert_eq!(flow(&there), flow(&back));
        steering.learn(&back, 3);
        assert_eq!(steering.choose(&there, 4), 3);
        // Fewer queues are left than then.
        assert!(steering.choose(&there, 3) < 3);
        assert_eq!(steering.choose(&there, 1), 0);
        let mut used = [false; 4];
        for port in 0..64 {
            used[Steering::default().choose(&tcp([port, 80], false, 0), 4)] = true;
        }
        assert_eq!(used, [true; 4]);
    }

    #[test]
    fn offloads_need_a_finished_checksum() {
        use offload::{possible, CSUM, TSO4, TSO6, TSO_ECN, UFO, USO4, USO6};
        let datagrams = CSUM | USO4 | USO6;
        let all = datagrams | TSO4 | TSO6 | TSO_ECN | UFO;
        for wanted in [0, CSUM, CSUM | TSO4, datagrams, all] {
            assert!(possible(wanted), "{wanted:#x}");
        }
        for wanted in [TSO4, TSO_ECN, CSUM | TSO_ECN, CSUM | 0x20, 0x80] {
            assert!(!possible(wanted), "{wanted:#x}");
        }
    }
}
