//! The `/proc/net` files with what [`super::stats`] counts, in Linux's
//! formats. Programs find a number by its name, so the files leave out what
//! nothing here can make other than zero, but for the fixed tables of
//! `snmp`.

use alloc::{format, string::String, vec::Vec};
use core::fmt::Write;

use net::{
    conf::V4,
    wire::{icmp, ndp},
};

use super::{
    ports::SHARDS,
    proc::{tcp_sockets, TCP_SECTIONS},
    stats::{Stat, Stats},
    tcp::{Row, TcpSocket, PARTS},
    udp::UdpSocket,
    Family,
};
use crate::{
    namespace::Net,
    procfs::Lines,
    walk::{ByKey, Walk, MOST},
};

/// Two lines of a table, the names and the numbers.
fn table(out: &mut Lines, name: &str, rows: &[(&str, i64)]) {
    let names: Vec<&str> = rows.iter().map(|(name, _)| *name).collect();
    let numbers: Vec<String> = rows.iter().map(|(_, n)| format!("{n}")).collect();
    let _ = writeln!(out, "{name}: {}", names.join(" "));
    let _ = writeln!(out, "{name}: {}", numbers.join(" "));
}

/// Has `visit` see every connection that has a socket.
fn of_connections(net: &Net, mut visit: impl FnMut(&TcpSocket)) {
    let list = |part, from| Ok(net.inet.connections.some(part, from, MOST));
    let _ = ByKey::default().on((0..PARTS).enumerate(), list, |_, _, row| {
        if let Row::Open(socket) = row {
            visit(&socket);
        }
        true
    });
}

/// Has `visit` see every UDP socket.
fn of_udp(net: &Net, mut visit: impl FnMut(&UdpSocket)) {
    let list = |shard, from| net.inet.udp.sockets_from(shard, from, MOST);
    Walk::default().on(SHARDS, list, |socket| {
        visit(&socket);
        true
    });
}

/// The established connections there are.
fn established(net: &Net) -> usize {
    const ESTABLISHED: u8 = 1;
    const CLOSE_WAIT: u8 = 8;
    let there = |state| matches!(state, ESTABLISHED | CLOSE_WAIT);
    let mut count = 0;
    of_connections(net, |socket| {
        count += usize::from(there(socket.proc_entry().state));
    });
    count
}

/// The ICMP types that `snmp` names, in its order, and their numbers.
const ICMP_V4: [(&str, u8); 11] = [
    ("DestUnreachs", icmp::v4::DEST_UNREACHABLE),
    ("TimeExcds", icmp::v4::TIME_EXCEEDED),
    ("ParmProbs", 12),
    ("SrcQuenchs", 4),
    ("Redirects", icmp::v4::REDIRECT),
    ("Echos", icmp::v4::ECHO_REQUEST),
    ("EchoReps", icmp::v4::ECHO_REPLY),
    ("Timestamps", 13),
    ("TimestampReps", 14),
    ("AddrMasks", 17),
    ("AddrMaskReps", 18),
];

const ICMP_V6: [(&str, u8); 15] = [
    ("DestUnreachs", icmp::v6::DEST_UNREACHABLE),
    ("PktTooBigs", icmp::v6::PACKET_TOO_BIG),
    ("TimeExcds", icmp::v6::TIME_EXCEEDED),
    ("ParmProblems", icmp::v6::PARAMETER_PROBLEM),
    ("Echos", icmp::v6::ECHO_REQUEST),
    ("EchoReplies", icmp::v6::ECHO_REPLY),
    ("GroupMembQueries", 130),
    ("GroupMembResponses", 131),
    ("GroupMembReductions", 132),
    ("RouterSolicits", ndp::ROUTER_SOLICITATION),
    ("RouterAdvertisements", ndp::ROUTER_ADVERTISEMENT),
    ("NeighborSolicits", ndp::NEIGHBOR_SOLICITATION),
    ("NeighborAdvertisements", ndp::NEIGHBOR_ADVERTISEMENT),
    ("Redirects", 137),
    ("MLDv2Reports", 143),
];

const UDP: [(&str, Option<Stat>); 9] = [
    ("InDatagrams", Some(Stat::UdpIn)),
    ("NoPorts", Some(Stat::UdpNoPorts)),
    ("InErrors", Some(Stat::UdpInErrors)),
    ("OutDatagrams", Some(Stat::UdpOut)),
    ("RcvbufErrors", Some(Stat::UdpReceiveBufferErrors)),
    ("SndbufErrors", None),
    ("InCsumErrors", Some(Stat::UdpInChecksumErrors)),
    ("IgnoredMulti", Some(Stat::UdpIgnoredMulti)),
    ("MemErrors", None),
];

fn number(stats: &Stats, v6: bool, stat: Option<Stat>) -> i64 {
    stat.map_or(0, |stat| stats.get(v6, stat) as i64)
}

/// `/proc/net/snmp`
pub fn snmp(net: &Net, out: &mut Lines) {
    let stats = &net.inet.stats;
    let get = |stat| stats.get(false, stat) as i64;
    let timeouts = net.inet.reassembler(false).lock().timeouts as i64;
    let forwards = net.config().conf4.all.get(V4::Forwarding) != 0;
    table(
        out,
        "Ip",
        &[
            ("Forwarding", if forwards { 1 } else { 2 }),
            ("DefaultTTL", net.inet.settings.default_ttl().into()),
            ("InReceives", get(Stat::InReceives)),
            ("InHdrErrors", get(Stat::InHeaderErrors)),
            ("InAddrErrors", get(Stat::InAddressErrors)),
            ("ForwDatagrams", get(Stat::OutForwarded)),
            ("InUnknownProtos", get(Stat::InUnknownProtocols)),
            ("InDiscards", 0),
            ("InDelivers", get(Stat::InDelivers)),
            ("OutRequests", get(Stat::OutRequests)),
            ("OutDiscards", 0),
            ("OutNoRoutes", get(Stat::OutNoRoutes)),
            ("ReasmTimeout", timeouts),
            ("ReasmReqds", get(Stat::ReassemblyNeeded)),
            ("ReasmOKs", get(Stat::Reassembled)),
            ("ReasmFails", get(Stat::ReassemblyFailed) + timeouts),
            ("FragOKs", get(Stat::Fragmented)),
            ("FragFails", get(Stat::FragmentationFailed)),
            ("FragCreates", get(Stat::FragmentsMade)),
            ("OutTransmits", get(Stat::OutTransmits)),
        ],
    );
    let mut rows: Vec<(String, i64)> = Vec::new();
    for (name, stat) in [
        ("InMsgs", Some(Stat::IcmpIn)),
        ("InErrors", Some(Stat::IcmpInErrors)),
        ("InCsumErrors", Some(Stat::IcmpInChecksumErrors)),
    ] {
        rows.push((name.into(), number(stats, false, stat)));
    }
    let types = |rows: &mut Vec<(String, i64)>, way: &str, out| {
        for (name, kind) in ICMP_V4 {
            let count = stats.icmp_of(false, out, kind) as i64;
            rows.push((format!("{way}{name}"), count));
        }
    };
    types(&mut rows, "In", false);
    for (name, stat) in [
        ("OutMsgs", Some(Stat::IcmpOut)),
        ("OutErrors", None),
        ("OutRateLimitGlobal", Some(Stat::IcmpOutLimitedGlobally)),
        ("OutRateLimitHost", Some(Stat::IcmpOutLimitedByHost)),
    ] {
        rows.push((name.into(), number(stats, false, stat)));
    }
    types(&mut rows, "Out", true);
    table(out, "Icmp", &borrowed(&rows));
    rows.clear();
    for (way, sent) in [("In", false), ("Out", true)] {
        for (kind, count) in stats.icmp_types(false, sent) {
            rows.push((format!("{way}Type{kind}"), count as i64));
        }
    }
    if !rows.is_empty() {
        table(out, "IcmpMsg", &borrowed(&rows));
    }
    table(
        out,
        "Tcp",
        &[
            ("RtoAlgorithm", 1),
            ("RtoMin", 200),
            ("RtoMax", 120_000),
            ("MaxConn", -1),
            ("ActiveOpens", get(Stat::TcpActiveOpens)),
            ("PassiveOpens", get(Stat::TcpPassiveOpens)),
            ("AttemptFails", get(Stat::TcpAttemptFails)),
            ("EstabResets", get(Stat::TcpEstablishedResets)),
            ("CurrEstab", established(net) as i64),
            ("InSegs", get(Stat::TcpIn)),
            ("OutSegs", get(Stat::TcpOut)),
            ("RetransSegs", get(Stat::TcpRetransmitted)),
            ("InErrs", get(Stat::TcpInErrors)),
            ("OutRsts", get(Stat::TcpOutResets)),
            ("InCsumErrors", get(Stat::TcpInChecksumErrors)),
        ],
    );
    table(
        out,
        "Udp",
        &UDP.map(|(name, stat)| (name, number(stats, false, stat))),
    );
}

fn borrowed(rows: &[(String, i64)]) -> Vec<(&str, i64)> {
    rows.iter().map(|(name, n)| (name.as_str(), *n)).collect()
}

/// `/proc/net/snmp6`
pub fn snmp6(net: &Net, out: &mut Lines) {
    let stats = &net.inet.stats;
    let mut line = |name: &str, value: u64| {
        let _ = writeln!(out, "{name:<32}\t{value}");
    };
    for (name, stat) in [
        ("Ip6InReceives", Stat::InReceives),
        ("Ip6InTruncatedPkts", Stat::InTruncatedPkts),
        ("Ip6InMcastPkts", Stat::InMcastPkts),
        ("Ip6OutMcastPkts", Stat::OutMcastPkts),
        ("Ip6InMcastOctets", Stat::InMcastOctets),
        ("Ip6OutMcastOctets", Stat::OutMcastOctets),
        ("Ip6InBcastOctets", Stat::InBcastOctets),
        ("Ip6OutBcastOctets", Stat::OutBcastOctets),
        ("Ip6InNoECTPkts", Stat::InNoECTPkts),
        ("Ip6InECT1Pkts", Stat::InECT1Pkts),
        ("Ip6InECT0Pkts", Stat::InECT0Pkts),
        ("Ip6InCEPkts", Stat::InCEPkts),
        ("Ip6OutTransmits", Stat::OutTransmits),
        ("Ip6InHdrErrors", Stat::InHeaderErrors),
        ("Ip6InTooBigErrors", Stat::InTooBig),
        ("Ip6InNoRoutes", Stat::InNoRoutes),
        ("Ip6InAddrErrors", Stat::InAddressErrors),
        ("Ip6InUnknownProtos", Stat::InUnknownProtocols),
        ("Ip6InDelivers", Stat::InDelivers),
        ("Ip6OutForwDatagrams", Stat::OutForwarded),
        ("Ip6OutRequests", Stat::OutRequests),
        ("Ip6OutNoRoutes", Stat::OutNoRoutes),
        ("Ip6ReasmReqds", Stat::ReassemblyNeeded),
        ("Ip6ReasmOKs", Stat::Reassembled),
        ("Ip6ReasmFails", Stat::ReassemblyFailed),
        ("Ip6FragOKs", Stat::Fragmented),
        ("Ip6FragFails", Stat::FragmentationFailed),
        ("Ip6FragCreates", Stat::FragmentsMade),
        ("Ip6InOctets", Stat::InOctets),
        ("Ip6OutOctets", Stat::OutOctets),
        ("Icmp6InMsgs", Stat::IcmpIn),
        ("Icmp6InErrors", Stat::IcmpInErrors),
        ("Icmp6OutMsgs", Stat::IcmpOut),
        ("Icmp6InCsumErrors", Stat::IcmpInChecksumErrors),
        ("Icmp6OutRateLimitHost", Stat::IcmpOutLimitedByHost),
    ] {
        line(name, stats.get(true, stat));
    }
    for (way, sent) in [("In", false), ("Out", true)] {
        for (name, kind) in ICMP_V6 {
            let count = stats.icmp_of(true, sent, kind);
            line(&format!("Icmp6{way}{name}"), count);
        }
    }
    for (way, sent) in [("In", false), ("Out", true)] {
        for (kind, count) in stats.icmp_types(true, sent) {
            line(&format!("Icmp6{way}Type{kind}"), count);
        }
    }
    for (name, stat) in UDP {
        line(&format!("Udp6{name}"), number(stats, true, stat) as u64);
    }
}

/// `/proc/net/netstat`: what Linux counts beyond the standard MIBs.
pub fn netstat(net: &Net, out: &mut Lines) {
    let stats = &net.inet.stats;
    let get = |stat| stats.get(false, stat) as i64;
    table(
        out,
        "TcpExt",
        &[
            ("EmbryonicRsts", get(Stat::EmbryonicResets)),
            ("TW", get(Stat::TimeWaited)),
            ("TWRecycled", get(Stat::TimeWaitRecycled)),
            ("ListenOverflows", get(Stat::ListenOverflows)),
            ("ListenDrops", get(Stat::ListenDrops)),
            ("TCPTimeWaitOverflow", get(Stat::TimeWaitOverflow)),
            ("TCPReqQFullDrop", get(Stat::RequestQueueFull)),
            // There are no SYN cookies or TCP receive memory reservations.
            // A full advertised window is a separate event.
            ("SyncookiesSent", 0),
            ("SyncookiesRecv", 0),
            ("SyncookiesFailed", 0),
            ("TCPRcvQDrop", 0),
            ("TCPTimeouts", get(Stat::Timeout)),
            ("TCPLossProbes", get(Stat::LossProbe)),
            ("TCPLossProbeRecovery", get(Stat::LossProbeRecovery)),
            ("TCPSynRetrans", get(Stat::SynRetransmit)),
            ("TCPFastRetrans", get(Stat::FastRetransmit)),
            ("TCPOFOQueue", get(Stat::OutOfOrder)),
            ("TCPOFODrop", get(Stat::OutOfOrderDrop)),
            ("TCPZeroWindowDrop", get(Stat::ZeroWindowDrop)),
            ("TCPWinProbe", get(Stat::WindowProbe)),
            ("TCPKeepAlive", get(Stat::KeepAlive)),
            ("DelayedACKs", get(Stat::DelayedAck)),
            ("TCPAckCompressed", get(Stat::AckCompressed)),
            ("TCPMigrateReqSuccess", get(Stat::TcpMigrateReqSuccess)),
            ("TCPMigrateReqFailure", get(Stat::TcpMigrateReqFailure)),
        ],
    );
    let overlaps = net.inet.reassembler(false).lock().overlaps;
    table(
        out,
        "IpExt",
        &[
            ("InNoRoutes", get(Stat::InNoRoutes)),
            ("ReasmOverlaps", overlaps as i64),
            ("InTruncatedPkts", get(Stat::InTruncatedPkts)),
            ("InMcastPkts", get(Stat::InMcastPkts)),
            ("OutMcastPkts", get(Stat::OutMcastPkts)),
            ("InBcastPkts", get(Stat::InBcastPkts)),
            ("OutBcastPkts", get(Stat::OutBcastPkts)),
            ("InMcastOctets", get(Stat::InMcastOctets)),
            ("OutMcastOctets", get(Stat::OutMcastOctets)),
            ("InBcastOctets", get(Stat::InBcastOctets)),
            ("OutBcastOctets", get(Stat::OutBcastOctets)),
            ("InNoECTPkts", get(Stat::InNoECTPkts)),
            ("InECT1Pkts", get(Stat::InECT1Pkts)),
            ("InECT0Pkts", get(Stat::InECT0Pkts)),
            ("InCEPkts", get(Stat::InCEPkts)),
            ("InCsumErrors", get(Stat::InCsumErrors)),
            ("InOctets", get(Stat::InOctets)),
            ("OutOctets", get(Stat::OutOctets)),
        ],
    );
}

/// The internet sockets that are in use, of one family.
struct Used {
    tcp: usize,
    /// Connections that nobody has open.
    orphans: usize,
    udp: usize,
    raw: usize,
}

impl Used {
    fn of(net: &Net, family: Family) -> Used {
        let v6 = family == Family::V6;
        let mut used = Used {
            tcp: 0,
            orphans: 0,
            udp: 0,
            raw: 0,
        };
        of_udp(net, |socket| {
            used.udp += usize::from(socket.family == family);
        });
        let raw = |_, from| net.inet.raw.sockets_from(from, MOST);
        Walk::default().on(1, raw, |socket| {
            used.raw += usize::from(socket.family == family);
            true
        });
        let tcp = |section, from| Ok(tcp_sockets(net, section, from));
        let _ = ByKey::default().on((0..TCP_SECTIONS).enumerate(), tcp, |_, _, row| {
            if let Some(Row::Open(socket)) = row {
                let line = socket.proc_entry();
                used.tcp += usize::from(line.v6 == v6);
                used.orphans += usize::from(line.v6 == v6 && line.inode == 0);
            }
            true
        });
        used
    }
}

/// How many datagrams of a family wait for a fragment, and their bytes.
fn pieces(net: &Net, v6: bool) -> (usize, usize) {
    let reassembler = net.inet.reassembler(v6).lock();
    (reassembler.in_progress(), reassembler.held())
}

/// `/proc/net/sockstat`
pub fn sockstat(net: &Net, out: &mut Lines) {
    let (v4, v6) = (Used::of(net, Family::V4), Used::of(net, Family::V6));
    let all = |used: &Used| used.tcp - used.orphans + used.udp + used.raw;
    let (pieces, held) = pieces(net, false);
    let tcp = v4.tcp + v6.tcp;
    // Both families share each protocol's memory budget. Charge what
    // the queues hold, in pages, without touching a counter on enqueue.
    let pages = |bytes: usize| bytes.div_ceil(crate::mm::PAGE_SIZE);
    let (mut tcp_held, mut udp_held) = (0, 0);
    of_connections(net, |socket| tcp_held += socket.buffered());
    of_udp(net, |socket| udp_held += socket.buffered());
    let (tcp_mem, udp_mem) = (pages(tcp_held), pages(udp_held));
    let _ = write!(
        out,
        "sockets: used {}\n\
         TCP: inuse {} orphan {} tw {} alloc {tcp} mem {tcp_mem}\n\
         UDP: inuse {} mem {udp_mem}\n\
         RAW: inuse {}\n\
         FRAG: inuse {pieces} memory {held}\n",
        all(&v4) + all(&v6),
        v4.tcp,
        v4.orphans + v6.orphans,
        net.inet.connections.closed(),
        v4.udp,
        v4.raw,
    );
}

/// `/proc/net/sockstat6`
pub fn sockstat6(net: &Net, out: &mut Lines) {
    let used = Used::of(net, Family::V6);
    let (pieces, held) = pieces(net, true);
    let _ = write!(
        out,
        "TCP6: inuse {}\nUDP6: inuse {}\nRAW6: inuse {}\n\
         FRAG6: inuse {pieces} memory {held}\n",
        used.tcp, used.udp, used.raw,
    );
}
