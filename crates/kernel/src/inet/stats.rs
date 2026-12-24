//! What the stack counts of its packets in each network namespace, for
//! `/proc/net/snmp` and its like, by the names of the standard MIBs. Each
//! CPU has counters of its own, so that counting shares no cache line.

use alloc::boxed::Box;
use core::sync::atomic::{AtomicU64, Ordering};

use net::Packet;

use crate::percpu;

/// A counter, which IPv4 and IPv6 each have. The ones of TCP are with those
/// of IPv4 for both.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(usize)]
pub enum Stat {
    /// Packets that arrived, good or not, and their bytes.
    InReceives,
    InOctets,
    InHeaderErrors,
    InCsumErrors,
    UdpIgnoredMulti,
    OutTransmits,
    InTruncatedPkts,
    InMcastPkts,
    OutMcastPkts,
    InBcastPkts,
    OutBcastPkts,
    InMcastOctets,
    OutMcastOctets,
    InBcastOctets,
    OutBcastOctets,
    InNoECTPkts,
    InECT1Pkts,
    InECT0Pkts,
    InCEPkts,

    /// Packets that came for another machine to a host that is no router.
    InAddressErrors,
    InNoRoutes,
    InTooBig,
    InUnknownProtocols,
    /// Packets for this machine, of which TCP's are in `TcpIn` alone.
    InDelivers,
    /// Unfiltered local output makes a request and a transmission together.
    LocalOutput,
    LocalOctets,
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
    /// Connections that came to be established and those that are so no more.
    TcpEstablished,
    TcpEstablishedOver,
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
    /// Those it reset instead.
    EmbryonicResets,
    RequestQueueFull,
    /// Connections that were over but for late segments, those of them that
    /// there was no room for, and those whose addresses a program took.
    TimeWaited,
    TimeWaitOverflow,
    TimeWaitRecycled,
    /// Connections reset as no program had them and there were too many.
    TcpAbortOnMemory,
    Timeout,
    SynRetransmit,
    FastRetransmit,
    LossProbe,
    LossProbeRecovery,
    OutOfOrder,
    OutOfOrderDrop,
    ReceiveDrop,
    ZeroWindowDrop,
    WindowProbe,
    KeepAlive,
    DelayedAck,
    AckCompressed,
    /// Segments with an old timestamp, and acknowledgments.
    OldSegment,
    OldAck,
    TcpMigrateReqSuccess,
    TcpMigrateReqFailure,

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

/// Separate lines for each CPU, protocol version and direction.
const ICMP_TYPES: usize = 256;
type Types = [AtomicU64; ICMP_TYPES];

pub struct Stats {
    cpus: Box<[Counters]>,
    icmp: Box<[Types]>,
}

impl Default for Stats {
    fn default() -> Stats {
        let count = percpu::all().count();
        Stats {
            cpus: (0..count)
                .map(|_| {
                    Counters(core::array::from_fn(|_| {
                        [const { AtomicU64::new(0) }; STATS]
                    }))
                })
                .collect(),
            icmp: (0..count * 4)
                .map(|_| [const { AtomicU64::new(0) }; ICMP_TYPES])
                .collect(),
        }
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
            // Every packet that parsed belongs to exactly one ECN class.
            // Count only failures separately on the receive path.
            Stat::InReceives => [
                Stat::InNoECTPkts,
                Stat::InECT1Pkts,
                Stat::InECT0Pkts,
                Stat::InCEPkts,
            ]
            .into_iter()
            .fold(packets, |n, class| n.wrapping_add(sum(v6, class))),
            Stat::OutRequests | Stat::OutTransmits => {
                packets.wrapping_add(sum(v6, Stat::LocalOutput))
            }
            Stat::InNoECTPkts => packets,
            Stat::InOctets => sum(v6, Stat::StraightOctets),
            Stat::OutOctets => {
                sum(v6, Stat::StraightOctets).wrapping_add(sum(v6, Stat::LocalOctets))
            }
            _ => 0,
        };
        sum(v6, stat).wrapping_add(more)
    }

    /// Traffic for groups is accounted separately from unicast.
    #[inline]
    pub fn group(&self, v6: bool, multicast: bool, sent: bool, len: usize) {
        let (packets, octets) = match (multicast, sent) {
            (true, false) => (Stat::InMcastPkts, Stat::InMcastOctets),
            (true, true) => (Stat::OutMcastPkts, Stat::OutMcastOctets),
            (false, false) => (Stat::InBcastPkts, Stat::InBcastOctets),
            (false, true) => (Stat::OutBcastPkts, Stat::OutBcastOctets),
        };
        self.count(v6, packets);
        self.add(v6, octets, len);
    }

    /// Counts an ICMP message of type `kind` that arrived, or was sent.
    pub fn icmp(&self, v6: bool, out: bool, kind: u8) {
        self.count(v6, if out { Stat::IcmpOut } else { Stat::IcmpIn });
        let line = percpu::this().id * 4 + usize::from(v6) * 2 + usize::from(out);
        self.icmp[line][usize::from(kind)].fetch_add(1, Ordering::Relaxed);
    }

    pub fn icmp_of(&self, v6: bool, out: bool, kind: u8) -> u64 {
        let line = usize::from(v6) * 2 + usize::from(out);
        self.icmp
            .as_chunks::<4>()
            .0
            .iter()
            .map(|cpu| cpu[line][usize::from(kind)].load(Ordering::Relaxed))
            .sum()
    }

    /// Every ICMP type with a message that arrived, or was sent, and how
    /// many.
    pub fn icmp_types(&self, v6: bool, out: bool) -> impl Iterator<Item = (u8, u64)> + '_ {
        (0..=u8::MAX).filter_map(move |kind| {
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
