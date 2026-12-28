//! The errors a host or a router sends about a packet it does not deliver,
//! RFC 792, RFC 1122, RFC 1812 and RFC 4443, and how many of them it sends.

use alloc::{boxed::Box, vec};
use core::{
    net::{IpAddr, Ipv4Addr},
    time::Duration,
};

use crate::{
    gso,
    ip::{self, Datagram, Route},
    wire::{
        icmp::{self, v4, v6, Header},
        ipv4, ipv6,
    },
    Bytes, Instant, Packet, Payload,
};

/// What went wrong with a packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    NoRoute,
    Host,
    Protocol,
    Port,
    /// Somebody forbids it, with a route for example.
    Prohibited,
    /// A link-local source, which means nothing on another link.
    BeyondScope,
    /// It is longer than the link it has to leave by takes, and may not be
    /// cut.
    TooBig(usize),
    /// It passed all the routers it may.
    HopLimit,
    /// It entered all the tunnels it may, as the byte at this place says.
    TooDeep(usize),
    /// The sender had better send to this router itself. IPv6 has a Neighbor
    /// Discovery message for that.
    Redirect(Ipv4Addr),
    /// A rule of the packet filter has it told this.
    Filtered {
        kind: u8,
        code: u8,
    },
}

impl Error {
    /// The header of the message: `None` for an error the family lacks.
    fn header(self, to_v6: bool) -> Option<Header> {
        let mut rest = [0; 4];
        let (kind, code) = if let Error::Filtered { kind, code } = self {
            (kind, code)
        } else if to_v6 {
            match self {
                Error::NoRoute => (v6::DEST_UNREACHABLE, v6::NO_ROUTE),
                Error::Prohibited => (v6::DEST_UNREACHABLE, v6::PROHIBITED),
                Error::BeyondScope => (v6::DEST_UNREACHABLE, v6::BEYOND_SCOPE),
                Error::Host => (v6::DEST_UNREACHABLE, v6::ADDRESS_UNREACHABLE),
                Error::Port => (v6::DEST_UNREACHABLE, v6::PORT_UNREACHABLE),
                Error::TooBig(mtu) => {
                    rest = u32::try_from(mtu).unwrap_or(u32::MAX).to_be_bytes();
                    (v6::PACKET_TOO_BIG, 0)
                }
                Error::HopLimit => (v6::TIME_EXCEEDED, 0),
                Error::TooDeep(at) => {
                    rest = (at as u32).to_be_bytes();
                    (v6::PARAMETER_PROBLEM, 0)
                }
                // The parameter problem points at the next header field,
                // byte 6 of a header without extensions.
                Error::Protocol => {
                    rest = 6u32.to_be_bytes();
                    (v6::PARAMETER_PROBLEM, v6::UNKNOWN_NEXT_HEADER)
                }
                Error::Redirect(_) | Error::Filtered { .. } => return None,
            }
        } else {
            match self {
                Error::NoRoute => (v4::DEST_UNREACHABLE, v4::NET_UNREACHABLE),
                Error::Host => (v4::DEST_UNREACHABLE, v4::HOST_UNREACHABLE),
                Error::Protocol => (v4::DEST_UNREACHABLE, v4::PROTOCOL_UNREACHABLE),
                Error::Port => (v4::DEST_UNREACHABLE, v4::PORT_UNREACHABLE),
                Error::Prohibited => (v4::DEST_UNREACHABLE, v4::PROHIBITED),
                Error::TooBig(mtu) => {
                    let mtu = u16::try_from(mtu).unwrap_or(u16::MAX);
                    rest[2..].copy_from_slice(&mtu.to_be_bytes());
                    (v4::DEST_UNREACHABLE, v4::FRAGMENTATION_NEEDED)
                }
                Error::HopLimit => (v4::TIME_EXCEEDED, 0),
                Error::Redirect(gateway) => {
                    rest = gateway.octets();
                    (v4::REDIRECT, v4::REDIRECT_HOST)
                }
                Error::BeyondScope | Error::TooDeep(_) | Error::Filtered { .. } => return None,
            }
        };
        Some(Header {
            kind,
            code,
            checksum: 0,
            rest,
        })
    }
}

/// The most of the offending datagram an error quotes: what keeps an ICMPv4
/// error within 576 bytes and an ICMPv6 one within 1280.
fn quote_limit(to_v6: bool) -> usize {
    if to_v6 {
        ipv6::MIN_MTU - ipv6::HEADER - icmp::HEADER
    } else {
        576 - ipv4::HEADER - icmp::HEADER
    }
}

/// Whether an error may answer `datagram`: none answers an error, a group or
/// a fragment of IPv4 that is not the first. That the destination is no broadcast
/// address is for the caller to know.
pub fn may_answer(datagram: &Datagram) -> bool {
    let group = |addr: IpAddr| match addr {
        IpAddr::V4(v4) => v4.is_multicast() || v4.is_broadcast(),
        IpAddr::V6(v6) => v6.is_multicast(),
    };
    if datagram.src.is_unspecified() || group(datagram.src) || group(datagram.dst) {
        return false;
    }
    let front = datagram.packet.front();
    if datagram.fragment {
        let later = match datagram.dst {
            IpAddr::V4(_) => ipv4::Header::parse_unchecked(front, datagram.packet.len())
                .map_or(true, |header| header.fragment_offset != 0),
            IpAddr::V6(_) => {
                matches!(ipv6::Fragment::find(front), Ok(Some(part)) if part.offset != 0)
            }
        };
        if later {
            return datagram.dst.is_ipv6();
        }
    }
    if matches!(datagram.protocol, ip::ICMP | ip::ICMPV6) {
        let header = Header::parse(datagram.upper_front());
        return header.is_ok_and(|header| !header.is_error(datagram.dst.is_ipv6()));
    }
    true
}

/// The message that tells the sender of `datagram` of `error`, from `src`.
/// Its type, for [`limited`], comes with it. That of a super-segment knows only
/// of the segments it was sent as, so the message is about the first of these.
pub fn message(datagram: &Datagram, error: Error, src: IpAddr) -> Option<(Packet, u8)> {
    if let Some(mss) = datagram.packet.gso {
        let segments = gso::segment(&datagram.packet, mss.into()).ok()?;
        let mut first = segments.into_iter().next()?;
        gso::finish_checksum(&mut first).ok()?;
        return message(&ip::parse(first).ok()?, error, src);
    }
    let to_v6 = datagram.src.is_ipv6();
    let header = error.header(to_v6)?;
    let mut quote = datagram.packet.to_wire();
    quote.truncate(quote_limit(to_v6).min(datagram.end));
    let mut bytes = [0u8; icmp::HEADER];
    header.emit(&mut bytes);
    let route = Route {
        src,
        dst: datagram.src,
        ttl: 64,
        // Internetwork control, with the bits of the packet that are no
        // precedence.
        tos: if to_v6 { 0 } else { datagram.tos & 0x1e | 0xc0 },
        dont_fragment: false,
        offload: false,
    };
    let protocol = if to_v6 { ip::ICMPV6 } else { ip::ICMP };
    let quote = Payload::from_bytes(Bytes::from_vec(quote));
    Some((ip::build(&route, protocol, &bytes, 2, quote), header.kind))
}

/// How many errors go out, `net.ipv4.icmp_*` and `net.ipv6.icmp.*`.
#[derive(Clone, Copy, Debug)]
pub struct Rates {
    /// Between two errors to one peer, in milliseconds, `icmp_ratelimit`.
    pub v4: i32,
    pub v6: i32,
    /// The ICMP types that this and the rate over all peers hold back,
    /// `icmp_ratemask`.
    pub v4_mask: i32,
    /// Errors a second to all peers, and how many of them at once.
    pub per_second: i32,
    pub burst: i32,
}

impl Default for Rates {
    fn default() -> Rates {
        Rates {
            v4: 1000,
            v6: 1000,
            // Destination unreachable, source quench, time exceeded and
            // parameter problem.
            v4_mask: 0x1818,
            per_second: 1000,
            burst: 50,
        }
    }
}

/// Whether `rates` hold back messages of `kind` at all. What tells a sender
/// the size a path takes always goes.
pub fn limited(rates: &Rates, to_v6: bool, kind: u8, error: Error) -> bool {
    if matches!(error, Error::TooBig(_)) {
        return false;
    }
    if to_v6 {
        kind < 128
    } else {
        kind < 32 && rates.v4_mask & 1 << kind != 0
    }
}

/// What one peer, or several that share a slot, were sent.
#[derive(Clone, Copy, Debug, Default)]
struct Peer {
    /// Nanoseconds saved up for errors, and when they were counted: never
    /// for a peer that has had none, which may get a whole burst.
    saved: u64,
    counted: Option<Instant>,
    /// Redirects sent in a row, and when the last one went.
    redirects: u32,
    redirected: Instant,
}

/// The peers kept apart. Those whose hashes meet share their rate, so a
/// flood of made-up senders takes no memory and no time.
const PEERS: usize = 1024;

/// Errors a peer may get at once, `XRLIM_BURST_FACTOR`.
const BURST: u64 = 6;

/// How Linux spaces redirects, `ip_rt_redirect_*`: a pause that doubles with
/// each, silence after the ninth, and a new start after a while without.
const REDIRECT_PAUSE: Duration = Duration::from_millis(20);
const REDIRECTS: u32 = 9;
const REDIRECT_SILENCE: Duration = Duration::from_millis(20 << 10);

/// Whose rate holds an error back.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HeldBack {
    ForAll,
    ForPeer,
}

/// Holds back errors to one peer, and to all of them.
#[derive(Default)]
pub struct Limiter {
    peers: Option<Box<[Peer]>>,
    credit: u64,
    counted: Option<Instant>,
}

/// What one error takes of the credit for all of them.
const SECOND: u64 = 1_000_000_000;

/// The nanoseconds since `counted`, which becomes `now`: without end the
/// first time.
fn earned(counted: &mut Option<Instant>, now: Instant) -> u64 {
    let before = counted.replace(now);
    before.map_or(u64::MAX, |before| now.since(before).as_nanos() as u64)
}

impl Limiter {
    pub const fn new() -> Limiter {
        Limiter {
            peers: None,
            credit: 0,
            counted: None,
        }
    }

    fn peer(&mut self, hash: u32) -> &mut Peer {
        let peers = self
            .peers
            .get_or_insert_with(|| vec![Peer::default(); PEERS].into_boxed_slice());
        &mut peers[hash as usize % PEERS]
    }

    /// Whether an error may go to the peer of `hash`, one every `every`.
    pub fn allow(&mut self, now: Instant, hash: u32, every: Duration) -> bool {
        let every = every.as_nanos() as u64;
        let peer = self.peer(hash);
        let earned = earned(&mut peer.counted, now);
        peer.saved = peer.saved.saturating_add(earned).min(BURST * every);
        if peer.saved < every {
            return false;
        }
        peer.saved -= every;
        true
    }

    /// Counts an error that goes to `peer`, by its hash and the time between
    /// two of its errors, or to one that has no rate of its own. What the peer
    /// does not get takes nothing from the others.
    pub fn admit(
        &mut self,
        now: Instant,
        rates: &Rates,
        peer: Option<(u32, Duration)>,
    ) -> Result<(), HeldBack> {
        if !self.allow_any(now, rates) {
            return Err(HeldBack::ForAll);
        }
        if peer.is_some_and(|(hash, every)| !self.allow(now, hash, every)) {
            self.credit += SECOND;
            return Err(HeldBack::ForPeer);
        }
        Ok(())
    }

    /// Whether an error may go to anybody.
    fn allow_any(&mut self, now: Instant, rates: &Rates) -> bool {
        let rate = u64::from(rates.per_second.max(0) as u32);
        let burst = u64::from(rates.burst.max(0) as u32);
        let earned = earned(&mut self.counted, now);
        self.credit = (self.credit.saturating_add(earned.saturating_mul(rate))).min(burst * SECOND);
        if self.credit < SECOND {
            return false;
        }
        self.credit -= SECOND;
        true
    }

    /// Whether the peer of `hash` is to hear once more of a better router.
    pub fn redirect(&mut self, now: Instant, hash: u32) -> bool {
        let peer = self.peer(hash);
        if now.since(peer.redirected) > REDIRECT_SILENCE {
            peer.redirects = 0;
        }
        if peer.redirects >= REDIRECTS {
            // Whoever does not listen stays in silence while it sends.
            peer.redirected = now;
            return false;
        }
        let pause = REDIRECT_PAUSE * (1 << peer.redirects);
        if peer.redirects != 0 && now.since(peer.redirected) < pause {
            return false;
        }
        peer.redirects += 1;
        peer.redirected = now;
        true
    }
}

/// What an error this host gets says of a datagram it sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Quoted {
    pub src: IpAddr,
    pub dst: IpAddr,
    pub protocol: u8,
    /// The first eight bytes after its IP header: ports, and the sequence
    /// number of TCP.
    pub upper: [u8; 8],
    /// Where what follows those eight bytes begins.
    pub payload_at: usize,
}

impl Quoted {
    /// Reads the datagram at the front of `bytes`, which may be cut short;
    /// its header checksum is as the routers on the way left it.
    pub fn parse(bytes: &[u8]) -> Option<Quoted> {
        let (src, dst, protocol, at): (IpAddr, IpAddr, u8, usize) = match bytes.first()? >> 4 {
            4 => {
                let header = ipv4::Header::parse_unchecked(bytes, usize::MAX).ok()?;
                let (src, dst) = (header.src.into(), header.dst.into());
                (src, dst, header.protocol, header.header_len)
            }
            6 => {
                let header = ipv6::Header::parse(bytes, usize::MAX).ok()?;
                let (src, dst) = (header.src.into(), header.dst.into());
                (src, dst, header.protocol, header.upper_offset)
            }
            _ => return None,
        };
        let upper = bytes.get(at..at + 8)?.try_into().ok()?;
        Some(Quoted {
            src,
            dst,
            protocol,
            upper,
            payload_at: at + 8,
        })
    }

    /// Where what follows its IP header begins.
    pub fn upper_at(&self) -> usize {
        self.payload_at - self.upper.len()
    }

    pub fn source_port(&self) -> u16 {
        u16::from_be_bytes([self.upper[0], self.upper[1]])
    }

    pub fn destination_port(&self) -> u16 {
        u16::from_be_bytes([self.upper[2], self.upper[3]])
    }

    pub fn sequence(&self) -> u32 {
        u32::from_be_bytes([self.upper[4], self.upper[5], self.upper[6], self.upper[7]])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::udp;

    fn datagram(src: &str, dst: &str, protocol: u8, upper: &[u8]) -> Datagram {
        let route = Route {
            src: src.parse().unwrap(),
            dst: dst.parse().unwrap(),
            ttl: 1,
            tos: 0x12,
            dont_fragment: true,
            offload: false,
        };
        let packet = ip::build(&route, protocol, upper, 6, Payload::new());
        ip::parse(Packet::from_wire(Bytes::from_vec(packet.to_wire()))).unwrap()
    }

    const UDP: [u8; udp::HEADER] = [0x10, 0, 0x20, 0, 0, 8, 0, 0];

    #[test]
    fn errors_quote_the_packet() {
        let lost = datagram("10.0.0.1", "10.9.0.1", ip::UDP, &UDP);
        assert!(may_answer(&lost));
        let router = "10.0.0.254".parse().unwrap();
        let (packet, kind) = message(&lost, Error::TooBig(1400), router).unwrap();
        assert_eq!(kind, v4::DEST_UNREACHABLE);
        let answer = ip::parse(packet).unwrap();
        assert_eq!((answer.src, answer.dst), (router, lost.src));
        assert_eq!(answer.tos, 0xd2);
        let (header, quote) = answer.icmp().unwrap();
        assert_eq!((header.code, header.rest), (4, [0, 0, 5, 120]));
        let quoted = Quoted::parse(&quote.to_vec()).unwrap();
        assert_eq!((quoted.src, quoted.dst), (lost.src, lost.dst));
        assert_eq!(quoted.source_port(), 0x1000);
        assert_eq!(quoted.destination_port(), 0x2000);
        // No error is told of, so that two hosts never talk of nothing else.
        assert!(!may_answer(&answer));
    }

    #[test]
    fn errors_of_ipv6() {
        let lost = datagram("2001:db8::1", "2001:db8:1::1", ip::UDP, &UDP);
        let router = "2001:db8::ff".parse().unwrap();
        for (error, kind, code, rest) in [
            (Error::NoRoute, 1, 0, 0),
            (Error::Prohibited, 1, 1, 0),
            (Error::BeyondScope, 1, 2, 0),
            (Error::Host, 1, 3, 0),
            (Error::TooBig(1280), 2, 0, 1280),
            (Error::HopLimit, 3, 0, 0),
        ] {
            let (packet, _) = message(&lost, error, router).unwrap();
            let answer = ip::parse(packet).unwrap();
            let (header, _) = answer.icmp().unwrap();
            assert_eq!((header.kind, header.code), (kind, code), "{error:?}");
            assert_eq!(u32::from_be_bytes(header.rest), rest);
            assert!(!may_answer(&answer));
        }
    }

    #[test]
    fn groups_get_no_answer() {
        assert!(!may_answer(&datagram(
            "10.0.0.1",
            "224.0.0.9",
            ip::UDP,
            &UDP
        )));
        assert!(!may_answer(&datagram("0.0.0.0", "10.0.0.1", ip::UDP, &UDP)));
        assert!(!may_answer(&datagram("fe80::1", "ff02::1", ip::UDP, &UDP)));
    }

    #[test]
    fn a_quote_cut_short_is_no_panic() {
        let whole = datagram("10.0.0.1", "10.9.0.1", ip::UDP, &UDP)
            .packet
            .to_wire();
        for end in 0..whole.len() {
            assert_eq!(Quoted::parse(&whole[..end]), None);
        }
        assert!(Quoted::parse(&whole).is_some());
    }

    #[test]
    fn a_peer_gets_a_burst_and_then_one_a_second() {
        let mut limiter = Limiter::new();
        let second = Duration::from_secs(1);
        let start = Instant(1);
        let sent =
            |limiter: &mut Limiter, now| (0..20).filter(|_| limiter.allow(now, 7, second)).count();
        assert_eq!(sent(&mut limiter, start), 6);
        assert_eq!(sent(&mut limiter, start + second / 2), 0);
        assert_eq!(sent(&mut limiter, start + second), 1);
        assert!(limiter.allow(start + second, 8, second));
        assert_eq!(sent(&mut limiter, start + second * 60), 6);
    }

    #[test]
    fn all_peers_together_get_a_thousand_a_second() {
        let mut limiter = Limiter::new();
        let rates = Rates::default();
        let start = Instant(1);
        let sent = |limiter: &mut Limiter, now| {
            (0..200).filter(|_| limiter.allow_any(now, &rates)).count()
        };
        assert_eq!(sent(&mut limiter, start), 50);
        assert_eq!(sent(&mut limiter, start + Duration::from_millis(10)), 10);
    }

    #[test]
    fn a_peer_that_asks_too_much_leaves_the_others_theirs() {
        let mut limiter = Limiter::new();
        let rates = Rates::default();
        let second = Duration::from_secs(1);
        let start = Instant(1);
        let mut sent = |peer, times| {
            let admit = |_: &i32| limiter.admit(start, &rates, Some((peer, second))).is_ok();
            (0..times).filter(admit).count()
        };
        assert_eq!(sent(1, 1000), 6);
        assert_eq!(sent(2, 1), 1);
        // Seven are gone of the fifty that all get at once.
        assert_eq!((3..100).map(|peer| sent(peer, 1)).sum::<usize>(), 43);
        assert_eq!(limiter.admit(start, &rates, None), Err(HeldBack::ForAll));
    }

    #[test]
    fn redirects_slow_down_and_stop() {
        let mut limiter = Limiter::new();
        let mut now = Instant(0) + Duration::from_secs(100);
        let mut sent = 0;
        for _ in 0..30_000 {
            sent += u32::from(limiter.redirect(now, 3));
            now = now + Duration::from_millis(1);
        }
        assert_eq!(sent, REDIRECTS);
        assert!(limiter.redirect(now + Duration::from_secs(21), 3));
    }
}
