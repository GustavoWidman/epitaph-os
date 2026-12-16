//! What the stack counts of its packets in each network namespace, for
//! `/proc/net/snmp` and its like, by the names of the standard MIBs. Each
//! CPU has counters of its own, so that counting shares no cache line.

use alloc::boxed::Box;
use core::sync::atomic::{AtomicU64, Ordering};

use net::Packet;

use crate::percpu::{self, MAX_CPUS};

/// A counter, which IPv4 and IPv6 each have. The ones of TCP are with those
/// of IPv4 for both.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(usize)]
pub enum Stat {
    /// Packets that arrived, good or not, and their bytes.
    InReceives,
    InOctets,
    InHeaderErrors,
    /// Packets that came for another machine to a host that is no router.
    InAddressErrors,
    InNoRoutes,
    InTooBig,
    InUnknownProtocols,
    /// Packets for this machine, of which TCP's are in `TcpIn` alone.
    InDelivers,
    OutRequests,
    OutOctets,
    OutForwarded,
    OutNoRoutes,
    ReassemblyNeeded,
    Reassembled,
    ReassemblyFailed,
    Fragmented,
    FragmentationFailed,
    FragmentsMade,

    IcmpIn,
    IcmpInErrors,
    IcmpInChecksumErrors,
    IcmpOut,
    IcmpOutLimitedGlobally,
    IcmpOutLimitedByHost,

    UdpIn,
    UdpNoPorts,
    UdpInErrors,
    UdpOut,
    UdpReceiveBufferErrors,
    UdpInChecksumErrors,

    TcpActiveOpens,
    TcpPassiveOpens,
    /// Connections that failed before they were there, and reset ones.
    TcpAttemptFails,
    TcpEstablishedResets,
    /// Segments that arrived, each also a packet of its version.
    TcpIn,
    TcpOut,
    TcpRetransmitted,
    TcpInErrors,
    TcpOutResets,
    TcpInChecksumErrors,
    /// Handshakes a listener with a full queue did not take.
    ListenOverflows,
    ListenDrops,
    RequestQueueFull,
    Timeout,
    SynRetransmit,
    FastRetransmit,
    OutOfOrder,
    OutOfOrderDrop,
    ZeroWindowDrop,
    WindowProbe,
    KeepAlive,
    DelayedAck,

    /// What went from one socket of this machine to another without segments,
    /// in the packets it would have taken. It is also in each count that those
    /// would be in.
    Straight,
    StraightOctets,
}

const STATS: usize = Stat::StraightOctets as usize + 1;

/// One CPU's counters, IPv4's and IPv6's.
#[repr(align(64))]
struct Counters([[AtomicU64; STATS]; 2]);

/// The ICMP types counted one by one: those of IPv4 and the errors of IPv6,
/// and from `0x80` on the rest of IPv6.
const ICMP_TYPES: usize = 64;

pub struct Stats {
    cpus: Box<[Counters]>,
    /// ICMP messages in and out by version and type, shared by the CPUs.
    icmp: Box<[[[AtomicU64; ICMP_TYPES]; 2]]>,
}

impl Default for Stats {
    fn default() -> Stats {
        let counters = || {
            Counters(core::array::from_fn(|_| {
                [const { AtomicU64::new(0) }; STATS]
            }))
        };
        let types = || core::array::from_fn(|_| [const { AtomicU64::new(0) }; ICMP_TYPES]);
        Stats {
            cpus: (0..MAX_CPUS).map(|_| counters()).collect(),
            icmp: (0..2).map(|_| types()).collect(),
        }
    }
}

/// Where an ICMP type is among those counted.
fn slot(kind: u8) -> Option<usize> {
    match kind {
        0..32 => Some(kind.into()),
        0x80..0xa0 => Some(usize::from(kind) - 0x80 + 32),
        _ => None,
    }
}

impl Stats {
    #[inline]
    pub fn add(&self, v6: bool, stat: Stat, value: usize) {
        let counters = &self.cpus[percpu::this().id].0[usize::from(v6)];
        counters[stat as usize].fetch_add(value as u64, Ordering::Relaxed);
    }

    #[inline]
    pub fn count(&self, v6: bool, stat: Stat) {
        self.add(v6, stat, 1);
    }

    pub fn get(&self, v6: bool, stat: Stat) -> u64 {
        let sum = |v6: bool, stat: Stat| {
            let one =
                |cpu: &Counters| cpu.0[usize::from(v6)][stat as usize].load(Ordering::Relaxed);
            self.cpus
                .iter()
                .fold(0u64, |sum, cpu| sum.wrapping_add(one(cpu)))
        };
        let packets = sum(v6, Stat::Straight);
        let all = || sum(false, Stat::Straight).wrapping_add(sum(true, Stat::Straight));
        let more = match stat {
            Stat::InDelivers => sum(v6, Stat::TcpIn).wrapping_add(packets),
            Stat::TcpIn => sum(!v6, stat).wrapping_add(all()),
            Stat::TcpOut => all(),
            Stat::InReceives | Stat::OutRequests => packets,
            Stat::InOctets | Stat::OutOctets => sum(v6, Stat::StraightOctets),
            _ => 0,
        };
        sum(v6, stat).wrapping_add(more)
    }

    /// Counts an ICMP message of type `kind` that arrived, or was sent.
    pub fn icmp(&self, v6: bool, out: bool, kind: u8) {
        self.count(v6, if out { Stat::IcmpOut } else { Stat::IcmpIn });
        if let Some(slot) = slot(kind) {
            self.icmp[usize::from(v6)][usize::from(out)][slot].fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn icmp_of(&self, v6: bool, out: bool, kind: u8) -> u64 {
        slot(kind).map_or(0, |slot| {
            self.icmp[usize::from(v6)][usize::from(out)][slot].load(Ordering::Relaxed)
        })
    }

    /// Every ICMP type with a message that arrived, or was sent, and how
    /// many.
    pub fn icmp_types(&self, v6: bool, out: bool) -> impl Iterator<Item = (u8, u64)> + '_ {
        (0..32u8).chain(0x80..0xa0).filter_map(move |kind| {
            let count = self.icmp_of(v6, out, kind);
            (count != 0).then_some((kind, count))
        })
    }

    /// Counts a TCP packet this machine sends.
    #[inline]
    pub fn tcp_out(&self, packet: &Packet) {
        /// The flags among the bytes of the TCP header.
        const FLAGS: usize = 13;
        const RST: u8 = 4;
        let segments = match packet.gso {
            Some(mss) => packet.payload.len().div_ceil(usize::from(mss).max(1)),
            None => 1,
        };
        self.add(false, Stat::TcpOut, segments);
        if packet.payload.is_empty() {
            let front = packet.front();
            let ip = if front.first().is_some_and(|byte| byte >> 4 == 6) {
                net::wire::ipv6::HEADER
            } else {
                net::wire::ipv4::HEADER
            };
            if front.get(ip + FLAGS).is_some_and(|flags| flags & RST != 0) {
                self.count(false, Stat::TcpOutResets);
            }
        }
    }
}
