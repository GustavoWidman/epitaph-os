//! Connections of TCP. Their numbers are those of the segments, and go round
//! after 2^32.

use alloc::vec::Vec;

use super::{Address, PortRights};
use crate::wire::{bits, choices, fields};

fields! {
    /// The connection of a socket, which may be over. Its bytes are in sections
    /// of their own, one after the other: those to send, those to read, and
    /// those past a gap.
    pub struct TcpConnection {
        /// The number of the socket.
        pub socket: u32,
        pub stage: TcpStage,
        pub marks: TcpMarks,
        /// Where segments find it, if they still do. A peer on a link has the
        /// interface as its scope there.
        pub found_at: Option<TcpEnds>,
        pub ends: TcpEnds,
        /// When it was as it is here. No time of something that happened is
        /// after this.
        pub at: u64,
        pub state: TcpState,
        /// The last one before `Closed`.
        pub ended: TcpState,
        pub error: Option<TcpError>,
        pub settings: TcpSettings,
        pub sending: TcpSending,
        pub receiving: TcpReceiving,
        pub agreed: TcpAgreed,
        pub flight: TcpFlight,
        pub pace: TcpPace,
        pub timers: TcpTimers,
        pub answers: TcpAnswers,
        pub counts: TcpCounts,
    }

    /// The addresses of a connection.
    pub struct TcpEnds {
        pub local: Address,
        pub remote: Address,
    }

    /// A passive open that is not in the queue of its listener yet.
    pub struct TcpHandshake {
        /// The number of the socket that listens.
        pub listener: u32,
        /// How long it waits for data with `TCP_DEFER_ACCEPT`, and how often it
        /// found the queue full after that.
        pub deferred_until: Option<u64>,
        pub deferrals: u8,
    }

    /// What the options of the socket and the path to the peer made of the
    /// connection when it began, and since.
    pub struct TcpSettings {
        /// The largest packet that the path takes.
        pub mtu: u32,
        /// The segment size to offer, or 0 for what the path takes.
        pub offered_size: u32,
        pub max_segment: Option<u32>,
        /// For what is sent and what is received.
        pub buffers: [u32; 2],
        pub marks: TcpChoices,
        /// The time until the first keepalive probe, and between two.
        pub keep_times: [u64; 2],
        pub keep_count: u32,
        pub syn_retries: u32,
        pub orphan_retries: u32,
        /// 0 for none.
        pub user_timeout: u64,
        /// `TCP_LINGER2`, none for a reset.
        pub linger2: Option<u64>,
        pub low_water: u32,
        pub hops: u8,
        pub type_of_service: u8,
        /// The most bytes of one packet that somebody after TCP cuts.
        pub most_in_packet: u32,
    }

    pub struct TcpSending {
        /// The number of the SYN.
        pub first: u32,
        /// What the peer acknowledged, what goes out next, and the end of what
        /// ever went out.
        pub acknowledged: u32,
        pub next: u32,
        pub sent: u32,
        /// The end of what the program wrote.
        pub end: u32,
        /// How many bytes there are, from the first that is not acknowledged on.
        pub queued: u32,
        pub urgent: Option<u32>,
        /// The window of the peer, the widest that it had, and the number of the
        /// segment that said it last.
        pub window: u32,
        pub widest_window: u32,
        pub window_from: u32,
        pub window_scale: u8,
        /// Where the last segment ended that was not full.
        pub short_end: u32,
    }

    pub struct TcpReceiving {
        /// The number of the peer's SYN.
        pub first: u32,
        pub next: u32,
        /// What the peer knows: up to where its bytes came, and the end of the
        /// window.
        pub acknowledged: u32,
        pub window_end: u32,
        pub window_scale: u8,
        pub urgent: Option<u32>,
        /// A FIN that came ahead of a gap.
        pub fin_ahead: Option<u32>,
        /// How many bytes there are to read.
        pub ready: u32,
        /// The bytes past a gap, in order.
        pub ahead: Vec<TcpPiece>,
        /// Where the last of them came to.
        pub latest: Option<u32>,
        /// What came again, which the next segment says.
        pub came_again: Option<TcpStretch>,
    }

    pub struct TcpPiece {
        pub start: u32,
        pub len: u32,
    }

    pub struct TcpStretch {
        pub start: u32,
        pub end: u32,
    }

    /// What both ends said in the handshake, and what came of it.
    pub struct TcpAgreed {
        pub segment_size: u32,
        pub offered_size: u32,
        /// The largest segment that came.
        pub largest_size: u32,
        pub has_selective: bool,
        pub has_timestamps: bool,
        /// Added to the time in what this end says.
        pub timestamp_offset: u32,
        pub peer_clock: TcpClock,
    }

    /// The last timestamp of the peer, and when it came.
    pub struct TcpClock {
        pub recent: u32,
        pub taken_at: u64,
    }

    /// What is on its way.
    pub struct TcpFlight {
        /// The first byte that is not acknowledged, and the end.
        pub first: u32,
        pub end: u32,
        /// When each part of it was sent, in order.
        pub sent: Vec<TcpSent>,
        /// Where the last of those starts, or before that.
        pub last_begins: u32,
        /// What arrived past a gap, and what has to go out again.
        pub arrived: Vec<TcpStretch>,
        pub lost: Vec<TcpStretch>,
        /// What went out again and may be lost once more.
        pub repeats: Vec<TcpRepeat>,
        /// Up to where it is known what is lost.
        pub judged: u32,
        /// What was sent last of all that arrived.
        pub newest: Option<TcpNewest>,
        /// The shortest round trip, and when that was.
        pub least_round_trip: Option<[u64; 2]>,
        /// When to look again for what is lost.
        pub look_at: Option<u64>,
        pub is_reordered: bool,
        /// How many quarters of the shortest round trip a segment may be late,
        /// what has to arrive before that grows again, and how many recoveries
        /// it lasts.
        pub lateness: u8,
        pub lateness_until: u32,
        pub careful: u8,
        /// Bytes sent again that the peer did not say it had already.
        pub repeated: u64,
    }

    pub struct TcpSent {
        pub end: u32,
        pub at: u64,
        pub is_repeat: bool,
        /// Several writes share it.
        pub is_shared: bool,
    }

    pub struct TcpRepeat {
        pub start: u32,
        pub end: u32,
        pub at: u64,
    }

    pub struct TcpNewest {
        pub end: u32,
        pub at: u64,
        pub acknowledged_at: u64,
        pub is_repeat: bool,
    }

    /// How much may be on its way.
    pub struct TcpPace {
        /// The congestion window, and where its slow start ends.
        pub window: u64,
        pub threshold: Option<u64>,
        /// A loss is made good once this is acknowledged.
        pub recovery: Option<u32>,
        pub undo: TcpUndo,
        /// Without selective acknowledgments, how many said nothing new.
        pub duplicates: u32,
        /// The mean round trip, and how far others were from it, in
        /// microseconds.
        pub round_trip: Option<u64>,
        pub spread: u32,
        pub sample: Option<TcpSample>,
    }

    /// What was before a loss, in case there was none.
    pub struct TcpUndo {
        /// 0 if there is nothing to take back.
        pub window: u32,
        pub threshold: u32,
        pub first: u32,
        pub repeated: u32,
    }

    /// A segment whose round trip is timed.
    pub struct TcpSample {
        pub end: u32,
        pub at: u64,
    }

    /// When the connection does something next, and how often it did in vain.
    pub struct TcpTimers {
        pub repeat_at: Option<u64>,
        pub backoff: u8,
        pub retries: u8,
        pub retries_since: u64,
        pub probe: TcpProbe,
        pub probe_end: u32,
        /// Since when something waits for the peer.
        pub waits_since: Option<u64>,
        pub answer_at: Option<u64>,
        /// Probes of a shut window: since it was shut, and since the peer
        /// acknowledged anything.
        pub window_probe_at: Option<u64>,
        pub window_probes: u8,
        pub unanswered_probes: u8,
        pub keep_alive_at: Option<u64>,
        pub keep_alive_probes: u8,
        pub close_at: Option<u64>,
        pub uncork_at: Option<u64>,
        pub objected_at: Option<u64>,
        pub heard_at: u64,
    }

    /// The acknowledgments of this end.
    pub struct TcpAnswers {
        /// How long one may wait, in microseconds.
        pub patience: u32,
        /// When data came last.
        pub came_at: u64,
        /// How many go out at once.
        pub quick: u8,
        /// How many writes of the peer ended since the last.
        pub ends: u8,
        /// The next byte when data past a gap came last, and how often it did.
        pub gap: u32,
        pub times_at_gap: u8,
        /// How many of data past a gap wait, and until when.
        pub held_back: u8,
        pub held_until: u64,
    }

    /// What `TCP_INFO` tells. The pairs are what came and what went.
    pub struct TcpCounts {
        pub segments: [u32; 2],
        pub data_segments: [u32; 2],
        pub bytes: [u64; 2],
        pub acknowledged_bytes: u64,
        /// Segments sent again, the times that it happened after a timeout, and
        /// bytes.
        pub repeated: [u32; 2],
        pub repeated_bytes: u64,
        /// When data went, when it came, and when an acknowledgment did.
        pub last: [u64; 3],
    }

    /// A connection that has no socket any more and only answers what comes
    /// late.
    pub struct TcpClosed {
        /// The number of its network namespace.
        pub net: u32,
        /// Where segments find it.
        pub found_at: TcpEnds,
        pub is_v6: bool,
        /// When it was as it is here.
        pub at: u64,
        /// What it has of its port. The user does not count any more.
        pub port: Option<PortRights>,
        /// The options of the socket that its answers have.
        pub device: u32,
        pub mark: u32,
        pub priority: u32,
        pub hops: u8,
        pub type_of_service: u8,
        pub is_transparent: bool,
        /// What each end sends next, and how far past its own the peer may.
        pub next: u32,
        pub next_of_peer: u32,
        pub window: u32,
        pub window_scale: u8,
        /// The peer did not close yet.
        pub is_half_open: bool,
        pub has_timestamps: bool,
        pub timestamp_offset: u32,
        pub peer_clock: TcpClock,
        /// When both had closed, and when it is over.
        pub since: u64,
        pub until: u64,
        pub objected_at: Option<u64>,
    }
}

choices! {
    /// Who has a connection.
    pub enum TcpStage {
        /// Some file is open for its socket.
        1 => Open,
        /// It waits for `accept` in the queue of one that listens.
        2 => Waits,
        3 => Begins(TcpHandshake),
        /// Its program closed it, and the peer does not know all yet.
        4 => Orphan,
    }

    pub enum TcpState {
        1 => Established,
        2 => SynSent,
        3 => SynReceived,
        4 => FinWait1,
        5 => FinWait2,
        6 => TimeWait,
        7 => Closed,
        8 => CloseWait,
        9 => LastAck,
        11 => Closing,
    }

    /// Why a connection failed, which no call has told yet.
    pub enum TcpError {
        /// `ECONNREFUSED`, `ECONNRESET`, `EPIPE` and `ETIMEDOUT`.
        1 => Refused,
        2 => Reset,
        3 => Broken,
        4 => TimedOut,
        /// `ENETUNREACH`, `EHOSTUNREACH` and `EACCES`.
        5 => NoRoute,
        6 => NoHost,
        7 => Forbidden,
    }

    /// What asks the peer how far the data on its way got.
    pub enum TcpProbe {
        0 => None,
        /// Data that had not been sent.
        1 => New,
        /// The last segment again.
        2 => Repeat,
        /// The same, which the peer said it had already.
        3 => Needless,
    }
}

bits! {
    /// What is so with a connection.
    pub struct TcpMarks: u32 {
        /// No `connect` has told yet what became of the handshake.
        IS_CONNECTING = 1,
        /// The program reads no more.
        IS_READ_SHUT = 1 << 1,
        /// A writer wants to hear when there is room.
        LACKS_ROOM = 1 << 2,
        /// The peer is on this machine, and gets bytes without segments.
        IS_LOCAL = 1 << 3,
        IS_PAIRED = 1 << 4,
        /// The program closed the socket.
        IS_LEFT = 1 << 5,
        /// A FIN follows what is to be sent, and one came.
        SENDS_FIN = 1 << 6,
        HAS_FIN = 1 << 7,
        /// The segment that the program fills waits for more.
        IS_HELD = 1 << 8,
        /// The urgent byte was read by itself.
        IS_URGENT_READ = 1 << 9,
        /// Something that came past a gap had to be dropped.
        HAS_DROPPED = 1 << 10,
        /// The last data came without segments.
        IS_SEEN = 1 << 11,
        /// A timeout found the loss that is made good.
        IS_TIMED_OUT = 1 << 12,
        /// What is lost goes out once whatever the window says.
        REPEATS_NOW = 1 << 13,
        /// `repeat_at` is for a probe.
        PROBES_THEN = 1 << 14,
        /// An acknowledgment goes out at once, or there is something to
        /// acknowledge.
        ANSWERS_NOW = 1 << 15,
        OWES_ANSWER = 1 << 16,
        /// The ends take turns to send.
        TAKES_TURNS = 1 << 17,
    }

    /// The settings of a connection that are on or off.
    pub struct TcpChoices: u32 {
        NO_DELAY = 1,
        CORK = 1 << 1,
        KEEP_ALIVE = 1 << 2,
        QUICK_ACK = 1 << 3,
        /// Somebody after TCP works out the checksums.
        OFFLOAD = 1 << 4,
    }
}

impl TcpConnection {
    /// How many bytes each of its queues has, in the order in which they are
    /// written.
    pub fn queues(&self) -> impl Iterator<Item = u32> + '_ {
        let ahead = self.receiving.ahead.iter().map(|piece| piece.len);
        [self.sending.queued, self.receiving.ready]
            .into_iter()
            .chain(ahead)
    }
}
