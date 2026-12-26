//! TCP as RFC 9293 describes it, one connection at a time.
//!
//! A [`Connection`] is the transmission control block of one connection,
//! from the first SYN to the end of `TIME_WAIT`. It never blocks and owns
//! no timer: the caller feeds it segments and the time, calls
//! [`Connection::on_timer`] once [`Connection::deadline`] passes, and
//! sends the packets it hands to an [`Output`].
//!
//! Congestion control is NewReno (RFC 5681). With SACK (RFC 2018), what is
//! lost is found by when it was sent (RACK, RFC 8985), and duplicate SACKs
//! (RFC 2883) say when that was wrong because segments overtook each other.
//! Without it, three duplicate acknowledgments mean a loss (RFC 6582). The
//! retransmission timeout follows RFC 6298 with Linux's 200 ms floor. With SACK,
//! a probe asks for a loss at the very end earlier than that (TLP, RFC 8985).

mod ack;
mod conn;
mod flight;
pub mod parts;
mod paws;
mod ranges;
mod records;
pub mod recv;
mod room;
pub mod send;
pub mod seq;
pub mod waiting;

use alloc::vec::Vec;
use core::{net::SocketAddr, time::Duration};

pub use conn::{Connection, LEAST_SEND};
pub use room::Room;
pub use seq::Seq;

use crate::{
    bytes::{Packet, Payload},
    ip::{self, Datagram, Route},
    wire::{tcp, Result},
};

/// The send and receive buffers a connection starts with: what Linux's
/// autotuning grows them to on a loopback transfer, short of its maximum.
pub const DEFAULT_SEND_BUFFER: usize = 1 << 20;
pub const DEFAULT_RECEIVE_BUFFER: usize = 1 << 20;
/// The smallest buffers, Linux's `SOCK_MIN_SNDBUF` and `SOCK_MIN_RCVBUF`.
pub const MIN_SEND_BUFFER: usize = 4608;
pub const MIN_RECEIVE_BUFFER: usize = 2304;

/// What a connection lets a program change.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Config {
    /// The largest packet the path to the peer takes.
    pub mtu: usize,
    /// The MSS to offer to the peer, zero for what `mtu` allows.
    pub advmss: u32,
    /// `TCP_MAXSEG`: the most the segments of both directions may have.
    pub max_segment: Option<u32>,
    pub send_buffer: usize,
    pub receive_buffer: usize,
    /// `TCP_NODELAY`: no Nagle.
    pub nodelay: bool,
    /// `TCP_CORK`: only full segments until uncorked.
    pub cork: bool,
    pub keepalive: bool,
    pub keep_idle: Duration,
    pub keep_interval: Duration,
    pub keep_count: u32,
    /// Retransmissions of a SYN before connecting fails, Linux's
    /// `tcp_syn_retries`.
    pub syn_retries: u32,
    /// How often a connection that no program has any more tries again without
    /// an answer, Linux's `tcp_orphan_retries`: 0 for 8 times, or fewer once
    /// the longest time passes between two.
    pub orphan_retries: u32,
    /// How long data may wait for an acknowledgment or an open window
    /// before the connection fails, zero for no user limit.
    pub user_timeout: Duration,
    /// Lifetime of an orphan in FIN_WAIT_2, or None to reset it.
    pub linger2: Option<Duration>,
    /// The first segments are acknowledged at once.
    pub quick_ack: bool,
    /// `SO_RCVLOWAT`: how much the program waits for.
    pub low_water: u32,
    pub ttl: u8,
    pub tos: u8,
    /// The packets never leave the machine, so checksums are skipped.
    pub offload: bool,
    /// The most payload one packet may carry when the output path segments
    /// it: whole segments of the MSS, the packet marked with the MSS in
    /// `Packet::gso`. Below one MSS, every packet is one segment.
    /// Congestion control, Nagle, retransmission and SACK count in MSS
    /// either way.
    pub segment_limit: u32,
}

impl Default for Config {
    fn default() -> Config {
        Config {
            mtu: 1500,
            advmss: 0,
            max_segment: None,
            send_buffer: DEFAULT_SEND_BUFFER,
            receive_buffer: DEFAULT_RECEIVE_BUFFER,
            nodelay: false,
            cork: false,
            keepalive: false,
            keep_idle: Duration::from_secs(7200),
            keep_interval: Duration::from_secs(75),
            keep_count: 9,
            syn_retries: 6,
            orphan_retries: 0,
            user_timeout: Duration::ZERO,
            linger2: Some(Duration::from_secs(60)),
            quick_ack: true,
            low_water: 1,
            ttl: 64,
            tos: 0,
            offload: false,
            segment_limit: 0,
        }
    }
}

/// The states of RFC 9293 section 3.3.2, without `LISTEN`, which belongs
/// to the socket that listens.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    SynSent,
    SynReceived,
    Established,
    FinWait1,
    FinWait2,
    CloseWait,
    Closing,
    LastAck,
    TimeWait,
    Closed,
}

impl State {
    /// The number Linux gives the state in `TCP_INFO` and `/proc/net/tcp`.
    pub fn linux(self) -> u8 {
        match self {
            State::Established => 1,
            State::SynSent => 2,
            State::SynReceived => 3,
            State::FinWait1 => 4,
            State::FinWait2 => 5,
            State::TimeWait => 6,
            State::Closed => 7,
            State::CloseWait => 8,
            State::LastAck => 9,
            State::Closing => 11,
        }
    }

    /// Whether the handshake is over, so data may flow.
    pub fn synchronized(self) -> bool {
        !matches!(self, State::SynSent | State::SynReceived | State::Closed)
    }
}

/// What a connection waits for, as Linux numbers it in `/proc/net/tcp`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Timer {
    /// The time to send something again.
    Retransmit = 1,
    /// The time to ask whether the peer is still there.
    Keepalive = 2,
    /// The end of `TIME_WAIT`.
    TimeWait = 3,
    /// The time to ask whether the peer's window opened.
    Probe = 4,
}

/// Why a connection failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// A reset answered the SYN: `ECONNREFUSED`.
    Refused,
    /// The peer reset the connection: `ECONNRESET`.
    Reset,
    /// It did so after its FIN, as it wants nothing more either: `EPIPE`.
    Broken,
    /// Retransmissions or keepalive probes went unanswered: `ETIMEDOUT`.
    TimedOut,
    /// A router knows no way to the peer: `ENETUNREACH`, or the peer is not
    /// where it should be: `EHOSTUNREACH`.
    NoRoute,
    NoHost,
    /// A router forbids it: `EACCES`.
    Forbidden,
}

/// What a call changed that the socket's waiters may care about.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Events(pub u8);

impl Events {
    pub const NONE: Events = Events(0);
    /// Data or the end of the stream arrived.
    pub const READABLE: Events = Events(1);
    /// Room opened in the send queue, or the connection became writable.
    pub const WRITABLE: Events = Events(2);
    /// The handshake completed.
    pub const ESTABLISHED: Events = Events(4);
    /// The connection failed; the error is pending.
    pub const ERROR: Events = Events(8);
    /// The connection reached `CLOSED` and may be forgotten.
    pub const CLOSED: Events = Events(16);
    /// The byte that the urgent pointer names came.
    pub const URGENT: Events = Events(32);
    /// A new urgent pointer arrived, possibly ahead of its byte.
    pub const URGENT_POINTER: Events = Events(64);

    pub fn has(self, other: Events) -> bool {
        self.0 & other.0 != 0
    }
}

impl core::ops::BitOr for Events {
    type Output = Events;

    fn bitor(self, other: Events) -> Events {
        Events(self.0 | other.0)
    }
}

impl core::ops::BitOrAssign for Events {
    fn bitor_assign(&mut self, other: Events) {
        self.0 |= other.0;
    }
}

/// Events reported to the network namespace of a connection.
#[derive(Clone, Copy, Debug)]
pub enum Counter {
    Timeout,
    SynRetransmit,
    FastRetransmit,
    LossProbe,
    /// One that made good a loss.
    LossProbeRecovery,
    OutOfOrder,
    OutOfOrderDrop,
    /// Data in order that there was no memory for.
    ReceiveDrop,
    ZeroWindowDrop,
    WindowProbe,
    KeepAlive,
    DelayedAck,
    /// An acknowledgment of data past a gap that the next one stands for.
    AckCompressed,
    /// A segment whose timestamp is older than those that came, and an
    /// acknowledgment like that, which another one overtook.
    OldSegment,
    OldAck,
}

/// Where a connection's packets go.
pub trait Output {
    fn send(&mut self, packet: Packet);

    /// The last packet sent carries `segments` that went before.
    fn resent(&mut self, _segments: u32) {}

    fn count(&mut self, _event: Counter) {}

    /// Whether less than `limit` bytes of what was sent wait on their way out.
    /// If not, [`Connection::on_timer`] is to be called once that is so.
    fn has_room(&mut self, _limit: impl FnOnce() -> usize) -> bool {
        true
    }
}

impl Output for alloc::vec::Vec<Packet> {
    fn send(&mut self, packet: Packet) {
        self.push(packet);
    }
}

impl Output for alloc::collections::VecDeque<Packet> {
    fn send(&mut self, packet: Packet) {
        self.push_back(packet);
    }
}

/// A segment as it arrived.
#[derive(Clone, Debug)]
pub struct Segment {
    pub header: tcp::Header,
    pub payload: Payload,
    /// How long the data of each segment was that this one stands for, but for
    /// the last one, if it stands for several.
    pub size: Option<u16>,
}

impl Segment {
    /// The TCP segment a datagram carries.
    pub fn parse(datagram: &Datagram) -> Result<Segment> {
        let (header, payload) = datagram.tcp()?;
        Ok(Segment {
            header,
            payload,
            size: datagram.packet.gso,
        })
    }

    /// How many segments it stands for.
    pub fn count(&self) -> u32 {
        let size = self.size.map_or(usize::MAX, usize::from);
        self.payload.len().div_ceil(size.max(1)).max(1) as u32
    }

    pub fn seq(&self) -> Seq {
        Seq(self.header.seq)
    }

    pub fn ack(&self) -> Seq {
        Seq(self.header.ack)
    }

    pub fn has(&self, flag: tcp::Flags) -> bool {
        self.header.flags.has(flag)
    }

    /// The sequence space the segment takes: its data, SYN and FIN.
    pub fn len(&self) -> usize {
        self.payload.len()
            + usize::from(self.has(tcp::Flags::SYN))
            + usize::from(self.has(tcp::Flags::FIN))
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// The reset RFC 9293 sends for a segment that reached no connection,
/// from `local` to `remote`; none for a reset.
pub fn reset_for(
    segment: &Segment,
    local: SocketAddr,
    remote: SocketAddr,
    offload: bool,
) -> Option<Packet> {
    if segment.has(tcp::Flags::RST) {
        return None;
    }
    let (seq, ack, flags) = if segment.has(tcp::Flags::ACK) {
        (segment.ack(), Seq(0), tcp::Flags::RST)
    } else {
        (
            Seq(0),
            segment.seq() + segment.len(),
            tcp::Flags::RST | tcp::Flags::ACK,
        )
    };
    let header = tcp::Header {
        src_port: local.port(),
        dst_port: remote.port(),
        seq: seq.0,
        ack: ack.0,
        flags,
        ..tcp::Header::default()
    };
    Some(build(
        &Route {
            src: local.ip(),
            dst: remote.ip(),
            ttl: 64,
            dont_fragment: true,
            tos: 0,
            offload,
        },
        &header,
        Payload::new(),
    ))
}

/// Builds the packet of one segment.
pub(crate) fn build(route: &Route, header: &tcp::Header, payload: Payload) -> Packet {
    let mut bytes = [0u8; tcp::MAX_HEADER];
    let length = header.emit(&mut bytes);
    ip::build(route, ip::TCP, &bytes[..length], 16, payload)
}

/// What `TCP_INFO` and `/proc/net/tcp` report about a connection.
#[derive(Clone, Copy, Debug, Default)]
pub struct Info {
    pub pacing_rate: u64,
    pub max_pacing_rate: u64,
    pub state: u8,
    /// Linux's congestion avoidance state: 0 open, 3 recovery, 4 loss.
    pub ca_state: u8,
    pub retransmits: u8,
    pub probes: u8,
    pub backoff: u8,
    /// `TCPI_OPT_*`: timestamps 1, SACK 2, window scale 4.
    pub options: u8,
    pub snd_wscale: u8,
    pub rcv_wscale: u8,
    pub rto_us: u32,
    pub ato_us: u32,
    pub snd_mss: u32,
    pub rcv_mss: u32,
    pub unacked: u32,
    pub sacked: u32,
    pub lost: u32,
    pub retrans: u32,
    pub last_data_sent_ms: u32,
    pub last_data_recv_ms: u32,
    pub last_ack_recv_ms: u32,
    pub pmtu: u32,
    pub rcv_ssthresh: u32,
    pub rtt_us: u32,
    pub rttvar_us: u32,
    pub snd_ssthresh: u32,
    pub snd_cwnd: u32,
    pub advmss: u32,
    pub reordering: u32,
    pub rcv_space: u32,
    pub total_retrans: u32,
    pub bytes_acked: u64,
    pub bytes_received: u64,
    pub segs_out: u32,
    pub segs_in: u32,
    pub data_segs_in: u32,
    pub data_segs_out: u32,
    pub snd_wnd: u32,
    pub bytes_sent: u64,
    pub bytes_retrans: u64,
    /// Bytes queued to send and not yet acknowledged.
    pub send_queue: u32,
    /// Those of them never sent.
    pub notsent_bytes: u32,
    /// Bytes received and not yet read.
    pub receive_queue: u32,
}

impl Info {
    /// `struct tcp_info` of Linux 6.x.
    pub fn to_linux(&self) -> Vec<u8> {
        const SIZE: usize = 248;
        let info = self;
        let mut out = alloc::vec![0u8; SIZE];
        out[0] = info.state;
        out[1] = info.ca_state;
        out[2] = info.retransmits;
        out[3] = info.probes;
        out[4] = info.backoff;
        out[5] = info.options;
        out[6] = (info.snd_wscale & 0xf) | (info.rcv_wscale << 4);
        let words: [(usize, u32); 24] = [
            (8, info.rto_us),
            (12, info.ato_us),
            (16, info.snd_mss),
            (20, info.rcv_mss),
            (24, info.unacked),
            (28, info.sacked),
            (32, info.lost),
            (36, info.retrans),
            (44, info.last_data_sent_ms),
            (52, info.last_data_recv_ms),
            (56, info.last_ack_recv_ms),
            (60, info.pmtu),
            (64, info.rcv_ssthresh),
            (68, info.rtt_us),
            (72, info.rttvar_us),
            (76, info.snd_ssthresh),
            (80, info.snd_cwnd),
            (84, info.advmss),
            (88, info.reordering),
            (96, info.rcv_space),
            (100, info.total_retrans),
            (136, info.segs_out),
            (140, info.segs_in),
            (228, info.snd_wnd),
        ];
        for (at, value) in words {
            out[at..at + 4].copy_from_slice(&value.to_ne_bytes());
        }
        for (at, value) in [(152, info.data_segs_in), (156, info.data_segs_out)] {
            out[at..at + 4].copy_from_slice(&value.to_ne_bytes());
        }
        for (at, value) in [
            (104, info.pacing_rate),
            (112, info.max_pacing_rate),
            (120, info.bytes_acked),
            (128, info.bytes_received),
            (200, info.bytes_sent),
            (208, info.bytes_retrans),
        ] {
            out[at..at + 8].copy_from_slice(&value.to_ne_bytes());
        }
        out
    }
}
