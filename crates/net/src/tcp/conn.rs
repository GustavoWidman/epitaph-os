//! The transmission control block and the segment processing of RFC 9293
//! section 3.10.

pub mod parts;

use core::{net::SocketAddr, num::Wrapping, time::Duration};

use super::{
    ack::{micros, Acks},
    build,
    flight::{Flight, TIMER_SLACK},
    paws::PeerClock,
    recv::ReceiveQueue,
    send::SendQueue,
    waiting::{Waiting, TIME_WAIT},
    Config, Counter, Error, Events, Info, Output, Segment, Seq, State, Timer,
};
use crate::{
    bytes::{Bytes, Payload},
    charge,
    ip::{self, Route},
    time::Instant,
    wire::tcp::{self, Flags, Options},
};

const INITIAL_RTO: Duration = Duration::from_secs(1);
/// Linux's `TCP_RTO_MIN` and `TCP_RTO_MAX`.
const MIN_RTO: Duration = Duration::from_millis(200);
const MAX_RTO: Duration = Duration::from_secs(120);
/// The timers of connections go off at multiples of this, like those of Linux
/// with 250 ticks per second.
const TIMER_STEP: Duration = Duration::from_millis(4);
/// How long `TCP_CORK` or `MSG_MORE` may hold a partial segment.
const CORK_TIMEOUT: Duration = Duration::from_millis(200);
/// How often at most a segment without data that is out of place gets an
/// answer, `tcp_invalid_ratelimit` of Linux.
pub(super) const OBJECTION_INTERVAL: Duration = Duration::from_millis(500);
/// Linux's `tcp_retries2` and `tcp_synack_retries`.
const MAX_RETRIES: u32 = 15;
const SYNACK_RETRIES: u32 = 5;
/// So many timeouts of a SYN come before the first that is longer,
/// `tcp_syn_linear_timeouts` of Linux.
const STEADY_SYNS: u32 = 4;
/// How often a connection that no program has any more tries again if
/// [`Config::orphan_retries`] leaves it open.
const ORPHAN_RETRIES: u32 = 8;
/// The initial congestion window in segments, RFC 6928.
const INITIAL_WINDOW: usize = 10;
/// What a send queue may hold when there is no memory: a page, as on Linux.
pub const LEAST_SEND: usize = 4096;
/// The window scale offered, Linux's for its default `tcp_rmem`.
const WINDOW_SCALE: u8 = 7;
/// The MSS assumed when the peer sends none, RFC 9293 and RFC 8200.
const DEFAULT_MSS_V4: usize = 536;
const DEFAULT_MSS_V6: usize = 1220;
/// The timestamp option's length on every segment.
const TIMESTAMP_LEN: usize = 12;

/// What the last recovery took from the congestion window, for when the peer
/// says that nothing was lost.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Undo {
    /// The window before it, or zero if there is nothing to take back.
    pub cwnd: u32,
    pub ssthresh: u32,
    /// What was not acknowledged then. A timeout before that changed is before
    /// `una` if it did not begin the recovery.
    pub una: Seq,
    /// Bytes that went out again of which the peer did not say yet that it had
    /// them already. Repeats of an earlier recovery that lie past `una` count
    /// too, as what the peer says of them looks the same.
    pub repeated: u32,
}

impl Undo {
    const NOTHING: Undo = Undo {
        cwnd: 0,
        ssthresh: 0,
        una: Seq(0),
        repeated: 0,
    };

    /// A FIN alone counts as a byte, of which the peer never says that it had
    /// it, so what was sent again with it stays.
    fn sent_again(&mut self, length: usize) {
        self.repeated = self.repeated.saturating_add(length.max(1) as u32);
    }

    /// The peer had `start..end` already.
    fn was_needless(&mut self, start: Seq, end: Seq) {
        let length = end.since(start) as u32;
        // Of a recovery before the last one it says nothing about that.
        if end > self.una && length <= self.repeated {
            self.repeated -= length;
        }
    }

    /// Whether the peer had all that was sent again, which may be nothing.
    fn is_due(&self) -> bool {
        self.cwnd > 0 && self.repeated == 0
    }
}

/// What the last probe for a loss at the end was, until it is known what came
/// of it.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Probe {
    None,
    /// Data that had not been sent.
    New,
    /// The last segment again.
    Repeat,
    /// The last segment again, which the peer had already.
    Needless,
}

pub struct Connection {
    pub config: Config,
    local: SocketAddr,
    remote: SocketAddr,
    state: State,
    /// The last one before `CLOSED`.
    ended: State,
    /// Why it failed, or while it goes on what a router last said of its way.
    error: Option<Error>,

    iss: Seq,
    snd_una: Seq,
    snd_nxt: Seq,
    /// The highest sequence sent; `snd_nxt` falls below it while a SYN is to
    /// be sent again.
    snd_max: Seq,
    /// Where the data the program wrote ends.
    snd_end: Seq,
    /// The byte after the last urgent one sent, until it is acknowledged.
    urgent_out: Option<Seq>,
    /// The last urgent byte announced, until the reader is past it, and
    /// whether the program took it apart from the stream.
    urgent_in: Option<Seq>,
    urgent_read: bool,
    snd_wnd: u32,
    max_snd_wnd: u32,
    /// Where the last segment that was not full ended.
    short_end: Seq,
    snd_wl1: Seq,
    snd_wscale: u8,
    send: SendQueue,
    /// The program shut down writing: a FIN follows the data.
    fin_wanted: bool,
    /// The program wants the segment it is filling held, `MSG_MORE`.
    hold: bool,
    /// There is no memory for more in the queues of any connection. Whoever has
    /// data for one says so before.
    pub is_short: bool,

    irs: Seq,
    rcv_nxt: Seq,
    /// The last acknowledgment sent.
    rcv_acked: Seq,
    /// The right edge of the window last advertised.
    rcv_adv: Seq,
    rcv_wscale: u8,
    receive: ReceiveQueue,
    fin_received: bool,
    /// A FIN that arrived ahead of a gap.
    fin_ahead: Option<Seq>,

    /// The most payload bytes one segment carries.
    mss: usize,
    /// The MSS offered to the peer.
    adv_mss: u32,
    /// The most that the peer and the program let a segment carry, options
    /// included. Zero after a hot restart, which does not pass it on.
    peer_mss: u16,
    /// The largest segment received.
    rcv_mss: u32,
    timestamps: bool,
    peer_clock: PeerClock,
    ts_offset: u32,
    sack: bool,
    /// Data of the peer that came again, which the next segment tells it.
    came_again: Option<(Seq, Seq)>,
    flight: Flight,

    cwnd: usize,
    ssthresh: usize,
    /// From a loss on, until this, the highest sequence sent then, is
    /// acknowledged.
    recovery: Option<Seq>,
    /// A timeout found that loss.
    loss: bool,
    undo: Undo,
    /// What is lost goes out once even if the congestion window has no room.
    repeats_now: bool,
    /// Without SACK, how many segments arrived past a gap.
    dupacks: u32,

    srtt: Option<Duration>,
    /// In microseconds.
    rttvar: u32,
    /// The segment being timed: its end and when it went out.
    rtt_sample: Option<(Seq, Instant)>,
    backoff: u8,
    retries: u8,
    /// When the first of the `retries` was due.
    repeats_since: Instant,

    rto_at: Option<Instant>,
    /// A probe goes out then rather than all again.
    probes_then: bool,
    probe: Probe,
    /// Where what was sent ended after the probe.
    probe_end: Seq,
    /// When a SYN or data first waited for an acknowledgment or for a closed
    /// window to reopen. A probe reply alone makes no progress.
    unacked_since: Option<Instant>,
    ack_at: Option<Instant>,
    persist_at: Option<Instant>,
    keepalive_at: Option<Instant>,
    /// The end of `TIME_WAIT`, or of an orphan's `FIN_WAIT_2`.
    close_at: Option<Instant>,
    cork_at: Option<Instant>,
    /// Zero window probes since the window closed.
    persist_probes: u8,
    /// Those since the peer last acknowledged anything.
    unanswered_probes: u8,
    /// The last answer to a segment without data that was not as it should be.
    objected_at: Option<Instant>,
    /// Keepalive probes since the peer was last heard.
    keepalive_probes: u8,
    last_heard: Instant,

    ack_now: bool,
    acks: Acks,
    /// The program closed the socket: it reads nothing more.
    orphaned: bool,
    /// The last data came through [`Connection::take_over`], from a peer that
    /// sees by itself how much room there is.
    is_seen: bool,

    stats: Stats,
}

/// What a connection counted, and when it did last.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Stats {
    // These go round after 2^32 segments, as on Linux.
    pub segs_in: Wrapping<u32>,
    pub segs_out: Wrapping<u32>,
    pub data_segs_in: Wrapping<u32>,
    pub data_segs_out: Wrapping<u32>,
    pub retransmitted: Wrapping<u32>,
    pub total_retrans: Wrapping<u32>,
    pub bytes_acked: u64,
    pub bytes_received: u64,
    pub bytes_sent: u64,
    pub bytes_retrans: u64,
    pub last_data_sent: Instant,
    pub last_data_received: Instant,
    pub last_ack_received: Instant,
}

impl Connection {
    fn new(
        config: Config,
        local: SocketAddr,
        remote: SocketAddr,
        state: State,
        iss: Seq,
        ts_offset: u32,
        now: Instant,
    ) -> Connection {
        let adv_mss = match config.advmss {
            0 => advertised_mss(remote, config.mtu),
            mss => mss as usize,
        }
        .min(config.max_segment.map_or(usize::MAX, |most| most as usize));
        Connection {
            config,
            local,
            remote,
            state,
            ended: State::Closed,
            error: None,
            iss,
            snd_una: iss,
            snd_nxt: iss,
            snd_max: iss,
            snd_end: iss + 1,
            urgent_out: None,
            urgent_in: None,
            urgent_read: false,
            snd_wnd: 0,
            max_snd_wnd: 0,
            snd_wl1: Seq(0),
            snd_wscale: 0,
            send: SendQueue::default(),
            fin_wanted: false,
            hold: false,
            is_short: false,
            irs: Seq(0),
            rcv_nxt: Seq(0),
            rcv_acked: Seq(0),
            rcv_adv: Seq(0),
            rcv_wscale: 0,
            receive: ReceiveQueue::default(),
            fin_received: false,
            fin_ahead: None,
            mss: default_mss(remote).min(advertised_mss(remote, config.mtu)),
            adv_mss: adv_mss as u32,
            peer_mss: 0,
            rcv_mss: default_mss(remote) as u32,
            timestamps: false,
            peer_clock: PeerClock::default(),
            ts_offset,
            sack: false,
            came_again: None,
            flight: Flight::new(iss + 1),
            cwnd: INITIAL_WINDOW * default_mss(remote),
            ssthresh: usize::MAX,
            recovery: None,
            undo: Undo::NOTHING,
            loss: false,
            repeats_now: false,
            dupacks: 0,
            srtt: None,
            rttvar: 0,
            rtt_sample: None,
            backoff: 0,
            retries: 0,
            repeats_since: now,
            rto_at: None,
            short_end: iss,
            probes_then: false,
            probe: Probe::None,
            probe_end: iss,
            unacked_since: None,
            ack_at: None,
            persist_at: None,
            keepalive_at: None,
            close_at: None,
            cork_at: None,
            persist_probes: 0,
            unanswered_probes: 0,
            objected_at: None,
            keepalive_probes: 0,
            last_heard: now,
            ack_now: false,
            acks: Acks::new(config.quick_ack),
            orphaned: false,
            is_seen: false,
            stats: Stats {
                last_data_sent: now,
                last_data_received: now,
                last_ack_received: now,
                ..Stats::default()
            },
        }
    }

    /// An active open: the connection in `SYN_SENT`, its SYN sent by the
    /// next [`Connection::output`].
    pub fn connect(
        config: Config,
        local: SocketAddr,
        remote: SocketAddr,
        iss: Seq,
        ts_offset: u32,
        now: Instant,
    ) -> Connection {
        Connection::new(config, local, remote, State::SynSent, iss, ts_offset, now)
    }

    /// A passive open from a SYN a listening socket took: the connection
    /// in `SYN_RECEIVED`, its SYN-ACK sent by the next output.
    pub fn accept(
        config: Config,
        local: SocketAddr,
        remote: SocketAddr,
        syn: &Segment,
        iss: Seq,
        ts_offset: u32,
        now: Instant,
    ) -> Connection {
        let mut connection = Connection::new(
            config,
            local,
            remote,
            State::SynReceived,
            iss,
            ts_offset,
            now,
        );
        connection.irs = syn.seq();
        connection.rcv_nxt = syn.seq() + 1;
        connection.rcv_adv = connection.rcv_nxt;
        connection.negotiate(now, &syn.header.options);
        connection.snd_wnd = syn.header.window.into();
        connection.max_snd_wnd = connection.snd_wnd;
        connection.snd_wl1 = syn.seq();
        connection
    }

    pub fn local(&self) -> SocketAddr {
        self.local
    }

    pub fn remote(&self) -> SocketAddr {
        self.remote
    }

    pub fn state(&self) -> State {
        self.state
    }

    /// The state in which the connection became `CLOSED`.
    pub fn ended(&self) -> State {
        self.ended
    }

    /// Why the connection failed.
    pub fn error(&self) -> Option<Error> {
        self.error.filter(|_| self.state == State::Closed)
    }

    pub fn take_error(&mut self) -> Option<Error> {
        self.error()?;
        self.error.take()
    }

    /// Takes why the connection failed, or what a router last said if it goes
    /// on, which is what `SO_ERROR` tells.
    pub fn take_any_error(&mut self) -> Option<Error> {
        self.error.take()
    }

    pub fn mss(&self) -> usize {
        self.mss
    }

    /// Whether the byte at `seq` is on its way, so that an error about it can
    /// be true.
    pub fn has_sent(&self, seq: Seq) -> bool {
        self.snd_una <= seq && seq < self.snd_max
    }

    /// Hears from a router that the path takes packets of `mtu` bytes at
    /// most, about the segment at `seq`: cuts the data into smaller segments
    /// from the first that is not acknowledged on, which the next output
    /// sends again. That says nothing of congestion, so the window stays.
    pub fn path_mtu(&mut self, seq: Seq, mtu: usize) -> bool {
        if !self.state.synchronized() || !self.has_sent(seq) || mtu >= self.config.mtu {
            return false;
        }
        self.config.mtu = mtu;
        let overhead = if self.timestamps { TIMESTAMP_LEN } else { 0 };
        let mss = advertised_mss(self.remote, mtu).saturating_sub(overhead);
        if mss >= self.mss {
            return false;
        }
        self.mss = mss.max(1);
        self.flight.lose_all();
        self.rtt_sample = None;
        true
    }

    /// Whether the path took less than both ends do and `segment` ends a round
    /// trip, so that it is time to look whether the path takes more again.
    #[inline]
    pub fn asks_path(&self, segment: &Segment) -> bool {
        let ends = |(end, _)| segment.has(Flags::ACK) && segment.ack() >= end;
        self.rtt_sample.is_some_and(ends) && self.is_narrow()
    }

    fn is_narrow(&self) -> bool {
        let most = u32::from(self.peer_mss).min(self.adv_mss);
        advertised_mss(self.remote, self.config.mtu) < most as usize
    }

    /// The path takes packets of `mtu` bytes, as far as anybody knows. More than
    /// before counts from the next segment on.
    pub fn path_takes(&mut self, mtu: usize) {
        if mtu <= self.config.mtu {
            return;
        }
        self.config.mtu = mtu;
        let overhead = if self.timestamps { TIMESTAMP_LEN } else { 0 };
        let most = advertised_mss(self.remote, mtu).min(self.peer_mss.into());
        self.mss = self.mss.max(most.saturating_sub(overhead));
    }

    /// Hears that the segment at `seq` did not get there. A connection that is
    /// being made ends with `error`, as on Linux. Any other goes on, as the way
    /// may come back, and `error` is why it ends if the peer never answers.
    pub fn unreachable(&mut self, seq: Seq, error: Error) -> Events {
        if self.state == State::SynSent && seq == self.iss {
            return self.finish(Some(error));
        }
        if self.state.synchronized() && self.snd_una <= seq && seq <= self.snd_max {
            self.error = Some(error);
        }
        Events::NONE
    }

    /// Hears that a router got the segment at `seq` and knows no way for it. So
    /// it was not lost as the network is full, and the next try need not wait
    /// longer than the last: RFC 6069.
    pub fn try_sooner(&mut self, seq: Seq) {
        let is_repeated = self.retries > 0 && self.backoff > 0 && !self.probes_then;
        if !self.state.synchronized() || seq != self.snd_una || !is_repeated {
            return;
        }
        let late = self.rto();
        self.backoff -= 1;
        let sooner = late - self.rto();
        self.rto_at = self.rto_at.map(|at| at - sooner);
    }

    /// Why the connection ends when the peer does not answer.
    fn silence(&self) -> Error {
        self.error.unwrap_or(Error::TimedOut)
    }

    /// Takes the peer's SYN options.
    fn negotiate(&mut self, now: Instant, options: &Options) {
        let peer_mss = options
            .mss
            .map_or(default_mss(self.remote), |mss| usize::from(mss).max(64));
        if let Some(scale) = options.window_scale {
            self.snd_wscale = scale;
            self.rcv_wscale = WINDOW_SCALE;
        }
        self.sack = options.sack_permitted;
        if let Some((value, _)) = options.timestamp {
            self.timestamps = true;
            self.peer_clock.set(value, now);
        }
        let overhead = if self.timestamps { TIMESTAMP_LEN } else { 0 };
        let peer_mss = peer_mss.min(
            self.config
                .max_segment
                .map_or(usize::MAX, |most| most as usize),
        );
        self.peer_mss = peer_mss as u16;
        let mss = |most: usize| peer_mss.min(most).saturating_sub(overhead).max(1);
        self.mss = mss(advertised_mss(self.remote, self.config.mtu));
        self.rcv_mss = mss(self.adv_mss as usize) as u32;
        self.cwnd = INITIAL_WINDOW * self.mss;
    }

    // The program's side.

    /// The memory that the queues keep, with what waits past a gap.
    pub fn memory(&self) -> usize {
        self.send.kept() + self.flight.memory() + self.receive.kept()
    }

    /// Bytes the send queue has room for, beside what it takes to know when
    /// each was sent.
    pub fn send_space(&self) -> usize {
        let taken = self.queued() + self.flight.memory();
        self.send_limit().saturating_sub(taken)
    }

    /// How much the send queue may hold. A little always: its acknowledgment
    /// wakes who waits for room, which nobody else does once there is memory.
    fn send_limit(&self) -> usize {
        match self.is_short {
            true => self.config.send_buffer.min(LEAST_SEND),
            false => self.config.send_buffer,
        }
    }

    /// The bytes written that the peer did not acknowledge yet.
    pub fn queued(&self) -> usize {
        self.snd_end.since(self.snd_una)
    }

    /// Whether the peer has yet to acknowledge something that was sent.
    pub fn is_under_way(&self) -> bool {
        self.snd_una != self.snd_max
    }

    /// Bytes written and never sent.
    pub fn unsent(&self) -> usize {
        self.snd_end.since(self.snd_max)
    }

    /// The bytes that, written next, fill the last packet of what was not sent
    /// yet, or a whole one if none is left open.
    pub fn completes_packet(&self) -> usize {
        let size = self.segment_size();
        let whole = whole_segments(self.super_segment(size), size);
        whole - self.unsent() % whole
    }

    /// Whether `poll` reports the socket writable: the queue at most two
    /// thirds full, as Linux's `sk_stream_is_writeable` has it.
    pub fn writable(&self) -> bool {
        self.can_send() && self.has_much_space()
    }

    /// Whether a third of the send queue is free, for which it is worth waking
    /// who waits for room, as Linux's `sk_stream_write_space` does.
    fn has_much_space(&self) -> bool {
        let space = self.send_space();
        space > 0 && space >= self.queued() / 2
    }

    /// Whether the program may still write.
    pub fn can_send(&self) -> bool {
        !self.fin_wanted && matches!(self.state, State::Established | State::CloseWait)
    }

    /// Copies as much of `data` into the send queue as it has room for.
    /// `more` holds a partial segment back for the next write.
    pub fn write(&mut self, data: &[u8], more: bool) -> usize {
        let taken = data.len().min(self.send_space());
        self.write_copy(&data[..taken], more);
        taken
    }

    /// Queues a copy of all of `data`, even if there is no room for it.
    pub fn write_copy(&mut self, data: &[u8], more: bool) {
        self.snd_end = self.snd_end + data.len();
        self.send.write(data);
        self.hold = more;
    }

    /// Queues a whole buffer, even if there is no room for it.
    pub fn write_bytes(&mut self, bytes: Bytes, more: bool) {
        self.snd_end = self.snd_end + bytes.len();
        self.send.push(bytes);
        self.hold = more;
    }

    /// Marks the last byte written as urgent.
    pub fn mark_urgent(&mut self) {
        self.urgent_out = Some(self.snd_end);
    }

    /// How far into what is to be read the urgent byte is, whether it came
    /// yet or not.
    pub fn urgent_offset(&self) -> Option<usize> {
        let at = self.urgent_in?;
        usize::try_from(at.diff(self.read_to())).ok()
    }

    /// Whether the urgent byte came and waits to be read.
    pub fn urgent_pending(&self) -> bool {
        !self.urgent_read
            && self
                .urgent_offset()
                .is_some_and(|offset| offset < self.readable())
    }

    /// Reads the urgent byte, once, or looks at it. It keeps its place in
    /// the stream.
    pub fn urgent_byte(&mut self, peek: bool) -> Option<Bytes> {
        if self.urgent_read {
            return None;
        }
        let byte = self.peek(self.urgent_offset()?, 1)?;
        self.urgent_read = !peek;
        Some(byte)
    }

    /// Bytes ready to read.
    pub fn readable(&self) -> usize {
        self.receive.ready()
    }

    /// Whether the peer's FIN has been read up to: reads return 0.
    pub fn read_closed(&self) -> bool {
        self.fin_received && self.receive.ready() == 0
    }

    pub fn fin_received(&self) -> bool {
        self.fin_received
    }

    /// Takes up to `max` bytes, in one slice.
    ///
    /// [`Self::answer_read`] follows the last piece of a read.
    pub fn read(&mut self, max: usize) -> Option<Bytes> {
        let bytes = self.receive.take(max)?;
        if self.urgent_in.is_some_and(|at| at < self.read_to()) {
            self.urgent_in = None;
        }
        Some(bytes)
    }

    /// Puts back what [`Self::read`] returned last. The window that was told
    /// in between stays.
    pub fn put_back(&mut self, bytes: Bytes) {
        self.receive.put_back(bytes);
    }

    /// Up to `max` bytes from `offset` on, left queued.
    pub fn peek(&self, offset: usize, max: usize) -> Option<Bytes> {
        self.receive.peek(offset, max)
    }

    /// The program read, which made room. Whether that needs output: to
    /// acknowledge more than a segment, for which [`Self::answer_data`] left
    /// it to the read, or the end of what the peer wrote, or to tell of a
    /// window at least twice as large. `tcp_cleanup_rbuf` of Linux.
    pub fn answer_read(&mut self) -> bool {
        if !self.state.synchronized() {
            return self.ack_now;
        }
        let left = self.rcv_adv.since(self.rcv_nxt);
        if self.is_seen {
            self.rcv_adv = self.rcv_nxt + self.window_space().max(left);
            return self.ack_now;
        }
        if self.acks.is_owed() {
            let is_drained = self.receive.held() == 0;
            self.ack_now |= self.rcv_nxt.since(self.rcv_acked) > self.rcv_mss as usize
                || is_drained && self.acks.follows_read();
        }
        if !self.ack_now && !self.fin_received && 2 * left <= self.config.receive_buffer {
            let offer = self.offer();
            self.ack_now = offer > 0 && offer >= 2 * left;
        }
        self.ack_now
    }

    /// Whether `ready` bytes are worth reading for a program that waits for
    /// `least`: also fewer if no more come before it reads, because the window
    /// is closed or there is no memory. `tcp_epollin_ready` of Linux.
    pub fn is_worth_reading(&self, ready: usize, least: usize) -> bool {
        let left = self.rcv_adv.since(self.rcv_nxt);
        ready > 0 && (ready >= least || self.is_short || left <= self.rcv_mss as usize)
    }

    /// Decides when the data that just came is acknowledged,
    /// `__tcp_ack_snd_check` of Linux. More than one segment is at once if the
    /// peer may then send as much again. If not, the program is behind, and its
    /// next read acknowledges all that came by then.
    fn answer_data(&mut self, now: Instant, out: &mut impl Output) {
        let promised = self.rcv_adv.since(self.rcv_acked);
        let has_more = self.rcv_nxt.since(self.rcv_acked) > self.rcv_mss as usize;
        self.ack_now |= has_more
            && (self.receive.ready() < self.config.low_water as usize || self.offer() >= promised)
            || self.acks.is_quick();
        if self.ack_now {
            return;
        }
        if !self.receive.has_gap() {
            self.ack_at = self.acks.delayed(now, self.ack_at, self.srtt);
            self.ack_now = self.ack_at.is_none();
        } else if !self.sack || self.came_again.is_some() || self.receive.is_scattered() {
            self.ack_now = true;
        } else {
            let rtt = self.srtt.unwrap_or(Duration::ZERO);
            self.ack_now = self.acks.tells_gap(now, self.rcv_nxt, rtt);
            if self.acks.held_back() > 1 {
                out.count(Counter::AckCompressed);
            }
        }
    }

    /// The window that is worth telling, `__tcp_select_window` of Linux: none
    /// while there is little room, for which the peer would send small pieces.
    fn offer(&mut self) -> usize {
        let whole = self.config.receive_buffer;
        let space = self.window_space();
        if space < whole / 2 {
            self.acks.calm();
            if space < whole / 16 || space < whole.min(self.rcv_mss as usize) {
                return 0;
            }
        }
        space
    }

    /// The peer sent what it had no need to send, and may miss an
    /// acknowledgment.
    fn answer_needless(&mut self) {
        self.acks
            .missed(self.rcv_adv.since(self.rcv_acked), self.rcv_mss as usize);
        self.ack_now = true;
    }

    /// `shutdown(SHUT_WR)`: a FIN follows the queued data.
    pub fn shutdown(&mut self) {
        if matches!(self.state, State::Closed | State::TimeWait) {
            return;
        }
        self.fin_wanted = true;
    }

    /// The last descriptor closed. With unread data the connection is
    /// reset, as Linux does; otherwise it finishes on its own.
    pub fn close(&mut self, now: Instant, out: &mut impl Output) -> Events {
        match self.state {
            State::Closed | State::TimeWait => return Events::NONE,
            State::SynSent => return self.finish(None),
            _ => {}
        }
        if self.receive.ready() > 0 {
            return self.abort(out);
        }
        self.orphaned = true;
        self.shutdown();
        self.output(now, out);
        if self.state == State::FinWait2 {
            return self.orphan_fin_wait(now, out);
        }
        Events::NONE
    }

    /// The file and the acknowledgment of our FIN can go in either order.
    fn orphan_fin_wait(&mut self, now: Instant, out: &mut impl Output) -> Events {
        let Some(wait) = self.config.linger2 else {
            return self.abort(out);
        };
        self.close_at = Some(now + wait);
        Events::NONE
    }

    /// Resets the connection: `SO_LINGER` with a zero timeout, or a
    /// keepalive that went unanswered.
    pub fn abort(&mut self, out: &mut impl Output) -> Events {
        if !matches!(self.state, State::SynSent | State::Closed | State::TimeWait) {
            // The peer ignores one past its window.
            let seq = match self.state {
                State::SynReceived => self.snd_nxt,
                _ => self.after_all(),
            };
            let header = self.header(seq, Flags::RST | Flags::ACK, 0);
            out.send(build(&self.route(), &header, Payload::new()));
        }
        self.finish(None)
    }

    /// The program gives up a connection that is being made, which who waits
    /// for it hears of.
    pub fn give_up(&mut self) -> Events {
        self.finish(Some(Error::Reset))
    }

    fn finish(&mut self, error: Option<Error>) -> Events {
        if self.state != State::Closed {
            self.ended = self.state;
            self.error = None;
        }
        self.state = State::Closed;
        if error.is_some() {
            self.error = error;
        }
        self.rto_at = None;
        self.unacked_since = None;
        self.ack_at = None;
        self.persist_at = None;
        self.keepalive_at = None;
        self.close_at = None;
        self.cork_at = None;
        self.acks.let_go();
        self.flight = Flight::new(self.snd_max);
        // Nothing goes out any more, but the program may keep the socket.
        self.send = SendQueue::default();
        let mut events = Events::CLOSED | Events::READABLE | Events::WRITABLE;
        if error.is_some() {
            events |= Events::ERROR;
        }
        events
    }

    fn enter_time_wait(&mut self, now: Instant) {
        self.state = State::TimeWait;
        self.rto_at = None;
        self.persist_at = None;
        self.keepalive_at = None;
        self.cork_at = None;
        self.acks.let_go();
        self.close_at = Some(now + TIME_WAIT);
    }

    /// Whether it only has to answer late segments any more: the peer closed
    /// too, or nobody is left here to read what it sends.
    pub fn is_over(&self) -> bool {
        match self.state {
            State::TimeWait => true,
            State::FinWait2 => self.orphaned,
            _ => false,
        }
    }

    /// What answers for a connection that [`Connection::is_over`] until its
    /// time is up.
    pub fn waiting(&self, now: Instant) -> Waiting {
        Waiting {
            snd_nxt: self.snd_max,
            rcv_nxt: self.rcv_nxt,
            window: self.rcv_adv.since(self.rcv_nxt) as u32,
            window_scale: self.rcv_wscale,
            is_half_open: self.state == State::FinWait2,
            timestamps: self.timestamps,
            ts_offset: self.ts_offset,
            peer_clock: self.peer_clock,
            since: now,
            until: self.close_at.unwrap_or(now + TIME_WAIT),
            objected_at: self.objected_at,
        }
    }

    /// Ends a connection for which [`Connection::waiting`] answers.
    pub fn retire(&mut self, now: Instant) -> (Waiting, Events) {
        (self.waiting(now), self.finish(None))
    }

    // Data that goes to a peer on the same machine without segments. Both
    // ends count it as if it had been sent and acknowledged, so that segments
    // may go before it and after it.

    /// The first sequence number of this end and of the other.
    pub fn begins(&self) -> (Seq, Seq) {
        (self.iss, self.irs)
    }

    /// Where the data written ends.
    pub fn written_to(&self) -> Seq {
        self.snd_end
    }

    /// Where the data read ends.
    pub fn read_to(&self) -> Seq {
        self.rcv_nxt - usize::from(self.fin_received) - self.receive.ready()
    }

    /// Whether the peer has everything that was written, so that what the
    /// program writes next may be handed over.
    pub fn is_up_to_date(&self) -> bool {
        self.can_send()
            && !self.config.cork
            && self.snd_una == self.snd_end
            && self.snd_max == self.snd_end
    }

    /// `length` bytes that the program wrote went to the peer.
    pub fn handed_over(&mut self, now: Instant, length: usize) {
        self.snd_end = self.snd_end + length;
        self.snd_una = self.snd_end;
        self.snd_nxt = self.snd_end;
        self.snd_max = self.snd_end;
        self.flight.restart(self.snd_end);
        let segments = length.div_ceil(self.mss).max(1) as u32;
        self.stats.segs_out += Wrapping(segments);
        self.stats.data_segs_out += Wrapping(segments);
        self.stats.bytes_sent += length as u64;
        self.stats.bytes_acked += length as u64;
        self.stats.last_data_sent = now;
        self.stats.last_ack_received = now;
    }

    /// The peer has room for `room` bytes, which no segment said. The window
    /// is what one could say of that.
    pub fn saw_window(&mut self, room: usize) {
        self.snd_wnd = (room >> self.snd_wscale << self.snd_wscale) as u32;
        self.max_snd_wnd = self.max_snd_wnd.max(self.snd_wnd);
    }

    /// The peer goes by segments again and may know of less room than there
    /// is: the next one says how much.
    pub fn show_window(&mut self) {
        if self.is_seen {
            self.is_seen = false;
            self.ack_now = true;
        }
    }

    /// Takes in the next bytes of the peer, which handed them over.
    pub fn take_over(&mut self, now: Instant, bytes: Bytes) {
        let length = bytes.len();
        self.receive.limit(self.config.receive_buffer);
        self.receive.push(bytes);
        self.rcv_nxt = self.rcv_nxt + length;
        self.rcv_acked = self.rcv_nxt;
        self.rcv_adv = self.rcv_adv.max(self.rcv_nxt + self.window_space());
        self.snd_wl1 = self.rcv_nxt;
        self.is_seen = true;
        self.last_heard = now;
        self.keepalive_probes = 0;
        if self.config.keepalive {
            self.rearm_keepalive(now);
        }
        let segments = length.div_ceil(self.mss).max(1) as u32;
        self.stats.segs_in += Wrapping(segments);
        self.stats.data_segs_in += Wrapping(segments);
        self.stats.bytes_received += length as u64;
        self.stats.last_data_received = now;
    }

    /// `TCP_QUICKACK`: acknowledges at once what the program has read, or
    /// waits for data that takes the acknowledgment along.
    pub fn quick_ack(&mut self, on: bool) {
        self.acks.set_quick(on);
        if on && matches!(self.state, State::Established | State::CloseWait) {
            self.answer_read();
        }
    }

    /// What `TCP_QUICKACK` says: the ends do not take turns, so that nothing
    /// is known to take an acknowledgment along.
    pub fn acks_quickly(&self) -> bool {
        !self.acks.takes_turns()
    }

    // Timers.

    /// When data has gone unacknowledged for the time of `TCP_USER_TIMEOUT`.
    fn user_deadline(&self) -> Option<Instant> {
        if self.config.user_timeout.is_zero() {
            return None;
        }
        self.unacked_since.map(|at| at + self.config.user_timeout)
    }

    /// When [`Connection::on_timer`] wants to run next.
    pub fn deadline(&self) -> Option<Instant> {
        self.deadline_in_steps()
            .into_iter()
            .chain(self.acks.held_until())
            .min()
    }

    /// When to run [`Connection::on_timer`] next. Many connections with data on
    /// its way want that every few milliseconds, each at a time of its own, and
    /// in a virtual machine an interrupt for each can cost more than what it
    /// does. So they wait for the next [`TIMER_STEP`], which they have in common.
    /// Only an acknowledgment that is held back for a millisecond at most cannot.
    pub fn wakes_at(&self) -> Option<Instant> {
        let step = self.deadline_in_steps().map(|at| at.round_up(TIMER_STEP));
        step.into_iter().chain(self.acks.held_until()).min()
    }

    /// The first of the deadlines that may wait for a step.
    fn deadline_in_steps(&self) -> Option<Instant> {
        [
            self.rto_at,
            self.flight.look_at(),
            self.user_deadline(),
            self.ack_at,
            self.persist_at,
            self.keepalive_at,
            self.close_at,
            self.cork_at,
        ]
        .into_iter()
        .flatten()
        .min()
    }

    /// The timer that runs, how often it went off without an answer, and how
    /// long it has left.
    pub fn timer(&self, now: Instant) -> Option<(Timer, u32, Duration)> {
        let time_wait = self.close_at.filter(|_| self.state == State::TimeWait);
        [
            (Timer::Retransmit, self.retries, self.rto_at),
            (Timer::Probe, self.persist_probes, self.persist_at),
            (Timer::TimeWait, 0, time_wait),
            (Timer::Keepalive, self.keepalive_probes, self.keepalive_at),
        ]
        .into_iter()
        .find_map(|(timer, tries, at)| Some((timer, tries.into(), at?.since(now))))
    }

    /// How long to wait for an acknowledgment. As on Linux the least time is
    /// what is added to the round trip: one that hardly varies says nothing of
    /// an answer that the peer delays.
    fn rto(&self) -> Duration {
        let base = match self.srtt {
            Some(srtt) => {
                let spread = 4 * Duration::from_micros(self.rttvar.into());
                srtt + spread.max(MIN_RTO)
            }
            None => INITIAL_RTO,
        };
        base.saturating_mul(1 << self.backoff.min(16)).min(MAX_RTO)
    }

    /// RFC 6298 section 2.
    fn sample_rtt(&mut self, now: Instant, rtt: Duration) {
        match self.srtt {
            None => {
                // `flight` knows those of data, but not that of the handshake.
                self.flight.took(now, rtt);
                self.srtt = Some(rtt);
                self.rttvar = micros(rtt / 2);
            }
            Some(srtt) => {
                let delta = srtt.abs_diff(rtt);
                self.rttvar = self.rttvar - self.rttvar / 4 + micros(delta) / 4;
                self.srtt = Some((srtt * 7 + rtt) / 8);
            }
        }
    }

    pub fn on_timer(&mut self, now: Instant, out: &mut impl Output) -> Events {
        let due = |at: Option<Instant>| at.is_some_and(|at| at <= now);
        if due(self.user_deadline()) {
            return self.finish(Some(self.silence()));
        }
        if due(self.close_at) {
            return self.finish(None);
        }
        let mut events = Events::NONE;
        if due(self.rto_at) && self.probes_then {
            self.send_tail_probe(now, out);
        } else if due(self.rto_at) {
            self.rto_at = None;
            if self.snd_una != self.snd_max {
                out.count(Counter::Timeout);
            }
            events |= self.retransmit_timeout(now, out);
            if self.state == State::Closed {
                return events;
            }
        }
        if due(self.flight.look_at()) {
            self.find_lost(now);
        }
        if due(self.persist_at) {
            self.persist_at = None;
            if self.snd_wnd == 0 && self.snd_end > self.snd_nxt {
                if self.is_shut_out() {
                    return self.finish(Some(self.silence()));
                }
                out.count(Counter::WindowProbe);
                self.send_probe(now, out);
                self.persist_probes = self.persist_probes.saturating_add(1);
                self.unanswered_probes = self.unanswered_probes.saturating_add(1);
                self.persist_at = Some(now + self.probe_interval());
            }
        }
        // The time may have become longer since the timer was set.
        let patience = self.last_heard + self.config.keep_idle;
        if due(self.keepalive_at) && self.keepalive_probes == 0 && patience > now {
            self.keepalive_at = Some(patience);
        }
        if due(self.keepalive_at) && (self.is_under_way() || self.unsent() > 0) {
            // What waits for an acknowledgment or for room asks already, and
            // goes on for longer.
            self.keepalive_at = Some(now + self.config.keep_idle);
        }
        if due(self.keepalive_at) {
            self.keepalive_at = None;
            if self.is_given_up_idle(now) {
                let error = self.silence();
                let mut events = self.abort(out);
                self.error = Some(error);
                events |= Events::ERROR;
                return events;
            }
            out.count(Counter::KeepAlive);
            self.send_probe(now, out);
            self.keepalive_probes = self.keepalive_probes.saturating_add(1);
            self.keepalive_at = Some(now + self.config.keep_interval);
        }
        if due(self.ack_at) {
            out.count(Counter::DelayedAck);
            self.ack_at = None;
            self.acks.waited(self.rto());
            self.ack_now = true;
        }
        if due(self.acks.held_until()) {
            self.ack_now = true;
        }
        if due(self.cork_at) {
            self.cork_at = None;
            self.hold = false;
            self.flush_partial(now, out);
        }
        self.output(now, out);
        events
    }

    /// Whether the peer let the time pass to acknowledge something or to open
    /// its window, so that what is due at `now` is another try.
    pub fn tries_again(&self, now: Instant) -> bool {
        let due = |at: Option<Instant>| at.is_some_and(|at| at <= now);
        due(self.rto_at) && !self.probes_then && self.snd_una != self.snd_max
            || due(self.persist_at)
    }

    /// How many a connection that tries again counts for when there are too many
    /// that no program has any more: twice if it sent no data for long, as in
    /// `tcp_out_of_resources` of Linux.
    pub fn weight(&self, now: Instant) -> usize {
        1 + usize::from(now.since(self.stats.last_data_sent) > 2 * MAX_RTO)
    }

    /// How long to wait for an answer to the last probe of a shut window.
    fn probe_interval(&self) -> Duration {
        self.rto()
            .saturating_mul(1 << self.persist_probes.min(10))
            .min(MAX_RTO)
    }

    /// Whether to give up on a shut window. A peer may keep one for as long
    /// as it answers and there is a program that waits.
    fn is_shut_out(&self) -> bool {
        match self.orphaned {
            true => {
                let interval = self.probe_interval();
                let tries = self.orphan_tries(interval);
                let all = interval == MAX_RTO && u32::from(self.persist_probes) >= tries;
                all || u32::from(self.unanswered_probes) >= tries
            }
            false => u32::from(self.unanswered_probes) >= MAX_RETRIES,
        }
    }

    /// How often a connection that no program has any more tries again, the
    /// last time after `interval`: `tcp_orphan_retries` of Linux.
    fn orphan_tries(&self, interval: Duration) -> u32 {
        match self.config.orphan_retries {
            0 if interval < MAX_RTO => ORPHAN_RETRIES,
            tries => tries,
        }
    }

    /// Whether a connection that no program has any more repeated for as long
    /// as its tries take from the shortest timeout on. A slow path has fewer
    /// in that time, `retransmits_timed_out` of Linux.
    fn is_given_up(&self, now: Instant) -> bool {
        let tries = self.orphan_tries(self.rto());
        now.since(self.repeats_since) >= patience(MIN_RTO, tries)
    }

    /// Whether the peer left enough questions of the keepalive without an answer.
    /// `TCP_USER_TIMEOUT` says how long that may take in place of how many.
    fn is_given_up_idle(&self, now: Instant) -> bool {
        let patience = self.config.user_timeout;
        match patience.is_zero() {
            true => u32::from(self.keepalive_probes) >= self.config.keep_count,
            false => self.keepalive_probes > 0 && self.last_heard + patience <= now,
        }
    }

    fn retransmit_timeout(&mut self, now: Instant, out: &mut impl Output) -> Events {
        if self.snd_una == self.snd_max {
            return Events::NONE;
        }
        if self.retries == 0 {
            self.repeats_since = now;
        }
        self.retries = self.retries.saturating_add(1);
        let is_syn = self.state == State::SynSent;
        let limit = match self.state {
            State::SynSent => self.config.syn_retries.saturating_add(STEADY_SYNS),
            _ => SYNACK_RETRIES,
        };
        // A peer that shut its window over data on its way is alive as long as
        // it answers.
        let is_shut = self.snd_wnd == 0 && self.state.synchronized() && !self.orphaned;
        let gives_up = if is_shut {
            now.since(self.stats.last_ack_received) > 2 * MAX_RTO
        } else if self.orphaned {
            self.retries > 1 && self.is_given_up(now)
        } else if self.state.synchronized() {
            // By the time, as the tries may come faster than they do alone.
            now.since(self.repeats_since) >= patience(MIN_RTO, MAX_RETRIES)
        } else {
            // The setting says how often a SYN goes out again if each waits
            // twice as long as the last, and with that for how long.
            let waited = self.unacked_since.map(|since| now.since(since));
            let is_late =
                |waited| waited >= INITIAL_RTO + patience(INITIAL_RTO, self.config.syn_retries);
            u32::from(self.retries) > limit || is_syn && waited.is_some_and(is_late)
        };
        if gives_up {
            return self.finish(Some(self.silence()));
        }
        // What is lost of a handshake is mostly lost by chance.
        if !is_syn || u32::from(self.retries) > STEADY_SYNS {
            self.backoff = self.backoff.saturating_add(1);
        }
        if self.state.synchronized() {
            if self.recovery.is_some() && !self.loss && self.undo.una == self.snd_una {
                self.undo.una = self.undo.una - 1;
            }
            self.recover();
            self.loss = true;
            self.repeats_now = false;
            self.cwnd = self.mss;
            self.dupacks = 0;
            self.flight.lose_all();
        } else {
            self.snd_nxt = self.snd_una;
        }
        self.rtt_sample = None;
        self.stats.total_retrans += Wrapping(1);
        self.rto_at = Some(now + self.rto());
        if self.snd_wnd == 0 && self.state.synchronized() {
            // Nothing else goes into a shut window, and the answer to this
            // says when it is open.
            let size = self.segment_size();
            self.send_again(now, self.snd_una, self.snd_max, size, out);
        }
        Events::NONE
    }

    /// A segment that only asks for an acknowledgment: one byte before
    /// the window, which the peer answers with its current window. Zero
    /// window probes and keepalives both use it, as Linux does. It has the
    /// options of any other segment, as a peer that agreed to timestamps may
    /// drop one without, RFC 7323 section 3.2.
    fn send_probe(&mut self, now: Instant, out: &mut impl Output) {
        let window = self.rcv_adv.since(self.rcv_nxt) >> self.rcv_wscale;
        let mut header = self.header(self.snd_una - 1, Flags::ACK, window.min(65535) as u16);
        header.options = self.ack_options(now);
        self.stats.segs_out += Wrapping(1);
        out.send(build(&self.route(), &header, Payload::new()));
    }

    fn rearm_keepalive(&mut self, now: Instant) {
        self.keepalive_at = (self.config.keepalive && self.state.synchronized())
            .then(|| now + self.config.keep_idle);
    }

    /// Restarts the keepalive timer after a change of its settings.
    pub fn keepalive_changed(&mut self, now: Instant) {
        self.keepalive_probes = 0;
        self.rearm_keepalive(now);
    }

    // Input.

    /// Processes one segment for this connection.
    pub fn input(&mut self, now: Instant, segment: &Segment, out: &mut impl Output) -> Events {
        self.take(now, segment, true, out)
    }

    /// [`Connection::input`] when the program reads nothing more. If it sends
    /// nothing more either, data that still comes resets the connection, as on
    /// Linux: the peer would wait for ever for room.
    pub fn input_unread(
        &mut self,
        now: Instant,
        segment: &Segment,
        out: &mut impl Output,
    ) -> Events {
        self.take(now, segment, false, out)
    }

    fn take(
        &mut self,
        now: Instant,
        segment: &Segment,
        is_read: bool,
        out: &mut impl Output,
    ) -> Events {
        self.stats.segs_in += Wrapping(segment.count());
        let events = match self.state {
            State::Closed => Events::NONE,
            State::SynSent => self.input_syn_sent(now, segment, out),
            _ => self.input_synchronized(now, segment, is_read, out),
        };
        if self.state != State::Closed {
            self.output(now, out);
        }
        events
    }

    /// Whether `segment` ends the handshake of a passive open, so that
    /// [`Connection::input`] would establish the connection.
    pub fn is_opened_by(&self, segment: &Segment) -> bool {
        let flags = segment.header.flags;
        self.state == State::SynReceived
            && flags.has(Flags::ACK)
            && !flags.has(Flags::RST)
            && !flags.has(Flags::SYN)
            && self.acceptable(segment)
            && self.takes_ack(segment.ack())
    }

    /// Whether `ack` acknowledges the SYN-ACK.
    fn takes_ack(&self, ack: Seq) -> bool {
        self.snd_una < ack && ack <= self.snd_max
    }

    fn input_syn_sent(&mut self, now: Instant, segment: &Segment, out: &mut impl Output) -> Events {
        let ack = segment.ack();
        let has_ack = segment.has(Flags::ACK);
        if has_ack && (ack <= self.iss || ack > self.snd_max) {
            if !segment.has(Flags::RST) {
                let header = self.header(ack, Flags::RST, 0);
                out.send(build(&self.route(), &header, Payload::new()));
            }
            return Events::NONE;
        }
        if segment.has(Flags::RST) {
            if has_ack {
                return self.finish(Some(Error::Refused));
            }
            return Events::NONE;
        }
        if !segment.has(Flags::SYN) {
            return Events::NONE;
        }
        self.irs = segment.seq();
        self.rcv_nxt = segment.seq() + 1;
        self.rcv_adv = self.rcv_nxt;
        self.negotiate(now, &segment.header.options);
        self.last_heard = now;
        if has_ack {
            self.snd_una = ack;
            // The window of a SYN is never scaled, RFC 7323.
            self.snd_wnd = segment.header.window.into();
            self.max_snd_wnd = self.snd_wnd;
            self.snd_wl1 = segment.seq();
            self.rto_at = None;
            self.unacked_since = None;
            let is_first = self.retries == 0;
            self.retries = 0;
            if let Some((_, at)) = self.rtt_sample.take() {
                if is_first {
                    self.sample_rtt(now, now.since(at));
                }
            }
            self.backoff = 0;
            self.state = State::Established;
            self.rearm_keepalive(now);
            self.ack_now = true;
            return Events::ESTABLISHED | Events::WRITABLE;
        }
        // A simultaneous open: answer with a SYN-ACK.
        self.state = State::SynReceived;
        self.snd_wnd = segment.header.window.into();
        self.snd_wl1 = segment.seq();
        self.snd_nxt = self.iss;
        Events::NONE
    }

    /// Whether a segment falls in the receive window, RFC 9293 section
    /// 3.10.7.4's four cases. What comes next is good even when the window is
    /// closed: its acknowledgment counts, and a FIN needs no room. So is one
    /// without data at the end of the window, behind all that the peer may
    /// send.
    fn acceptable(&self, segment: &Segment) -> bool {
        let window = self.rcv_adv.since(self.rcv_nxt);
        let seq = segment.seq();
        let inside = |s: Seq| self.rcv_nxt <= s && s < self.rcv_nxt + window;
        match segment.len() {
            0 => inside(seq) || seq == self.rcv_nxt + window,
            len => seq == self.rcv_nxt || inside(seq) || inside(seq + len - 1),
        }
    }

    /// Whether a reset at `seq` is one of the peer, which knows where it is: at
    /// the next byte, or behind the last that came past a gap. Some systems do
    /// not count their FIN. `tcp_validate_incoming` of Linux.
    fn is_reset_at(&self, seq: Seq) -> bool {
        let is_closed = matches!(
            self.state,
            State::CloseWait | State::LastAck | State::Closing
        );
        seq == self.rcv_nxt
            || is_closed && seq + 1 == self.rcv_nxt
            || self.sack && self.receive.ahead_end() == Some(seq)
    }

    /// Answers `segment`, which is not as it should be, with what would be.
    /// One without data or a FIN may be such an answer itself, and two ends
    /// that do not agree would go on for ever, so those get one only now and
    /// then.
    fn object(&mut self, now: Instant, segment: &Segment) {
        self.note_old(segment);
        if !segment.is_empty() && !segment.has(Flags::SYN) {
            self.answer_needless();
        } else if self.may_object(now) {
            self.ack_now = true;
        }
    }

    /// Whether another segment without data that is out of place gets an
    /// answer.
    fn may_object(&mut self, now: Instant) -> bool {
        let is_soon = |at: Instant| now.since(at) < OBJECTION_INTERVAL;
        if self.objected_at.is_some_and(is_soon) {
            return false;
        }
        self.objected_at = Some(now);
        true
    }

    /// Keeps in mind which data of `segment` was acknowledged before.
    fn note_old(&mut self, segment: &Segment) {
        let start = segment.seq();
        let end = (start + segment.payload.len()).min(self.rcv_nxt);
        if start < end {
            self.came_again = Some((start, end));
        }
    }

    fn timestamp_of(&self, segment: &Segment) -> Option<u32> {
        let (value, _) = segment.header.options.timestamp?;
        self.timestamps.then_some(value)
    }

    /// Whether the timestamp of `segment` is that of an old one, RFC 7323
    /// section 5. A duplicate acknowledgment that says nothing new may be as
    /// old as a retransmission of the peer takes, as on Linux.
    fn is_replay(&self, now: Instant, segment: &Segment) -> bool {
        let Some(value) = self.timestamp_of(segment) else {
            return false;
        };
        if !self.peer_clock.is_replay(value, now) {
            return false;
        }
        let window = u32::from(segment.header.window) << self.snd_wscale;
        let is_duplicate = segment.has(Flags::ACK)
            && segment.is_empty()
            && segment.seq() == self.rcv_nxt
            && segment.ack() == self.snd_una
            && !self.takes_window(segment, window);
        let ticks = self.rto().as_millis() as i32;
        !is_duplicate || self.peer_clock.age(value, now) > ticks + ticks / 5
    }

    fn input_synchronized(
        &mut self,
        now: Instant,
        segment: &Segment,
        is_read: bool,
        out: &mut impl Output,
    ) -> Events {
        let flags = segment.header.flags;
        if !flags.has(Flags::RST) && self.is_replay(now, segment) {
            // Acknowledgments that others overtook are common.
            let is_old_ack = flags.has(Flags::ACK) && segment.is_empty();
            if !is_old_ack || segment.seq() >= self.rcv_nxt {
                out.count(Counter::OldSegment);
                self.object(now, segment);
            } else {
                out.count(Counter::OldAck);
            }
            return Events::NONE;
        }
        if self.state == State::SynReceived
            && flags.has(Flags::SYN)
            && !flags.has(Flags::ACK)
            && !flags.has(Flags::RST)
            && segment.seq() == self.irs
        {
            // The SYN again: the SYN-ACK was lost.
            if self.may_object(now) {
                self.snd_nxt = self.iss;
            }
            return Events::NONE;
        }
        if flags.has(Flags::RST) {
            if self.is_reset_at(segment.seq()) {
                let error = match self.state {
                    State::SynReceived | State::TimeWait => None,
                    State::CloseWait => Some(Error::Broken),
                    _ => Some(Error::Reset),
                };
                return self.finish(error);
            }
            if self.acceptable(segment) {
                // RFC 5961 section 3: a challenge acknowledgment.
                self.object(now, segment);
            }
            return Events::NONE;
        }
        if !self.acceptable(segment) {
            self.object(now, segment);
            return Events::NONE;
        }
        self.last_heard = now;
        self.keepalive_probes = 0;
        if let Some(value) = self.timestamp_of(segment) {
            // Not that of a later segment, as the peer times what is
            // acknowledged by what comes back, RFC 7323 section 4.3.
            if segment.seq() <= self.rcv_acked {
                self.peer_clock.advance(value, now);
            }
        }
        if flags.has(Flags::SYN) {
            // RFC 5961 section 4.
            self.object(now, segment);
            return Events::NONE;
        }
        if !flags.has(Flags::ACK) {
            return Events::NONE;
        }
        let mut events = Events::NONE;
        if self.state == State::SynReceived {
            let ack = segment.ack();
            if !self.takes_ack(ack) {
                let header = self.header(ack, Flags::RST, 0);
                out.send(build(&self.route(), &header, Payload::new()));
                return Events::NONE;
            }
            self.state = State::Established;
            self.rto_at = None;
            self.unacked_since = None;
            self.retries = 0;
            if let Some((_, at)) = self.rtt_sample.take() {
                if self.backoff == 0 {
                    self.sample_rtt(now, now.since(at));
                }
            }
            self.backoff = 0;
            self.snd_una = self.iss + 1;
            self.snd_nxt = self.snd_nxt.max(self.snd_una);
            self.snd_wl1 = segment.seq();
            self.snd_wnd = u32::from(segment.header.window) << self.snd_wscale;
            self.max_snd_wnd = self.snd_wnd;
            self.rearm_keepalive(now);
            events |= Events::ESTABLISHED | Events::WRITABLE;
        }
        match self.process_ack(now, segment, out) {
            Some(acked) => events |= acked,
            None => return events,
        }
        if self.state == State::Closed {
            return events;
        }
        let pending = self.urgent_pending();
        if segment.header.flags.has(Flags::URG) && segment.header.urgent != 0 {
            let at = segment.seq() + usize::from(segment.header.urgent) - 1;
            if at >= self.read_to() && self.urgent_in.is_none_or(|old| at > old) {
                self.urgent_in = Some(at);
                self.urgent_read = false;
                events |= Events::URGENT_POINTER;
            }
        }
        events |= self.process_data(now, segment, is_read, out);
        if !pending && self.urgent_pending() {
            events |= Events::URGENT;
        }
        if self.config.keepalive && self.state.synchronized() && self.state != State::TimeWait {
            self.rearm_keepalive(now);
        }
        events
    }

    /// The acknowledgment of a segment; `None` drops the segment.
    fn process_ack(
        &mut self,
        now: Instant,
        segment: &Segment,
        out: &mut impl Output,
    ) -> Option<Events> {
        let ack = segment.ack();
        // What a segment that is on its way still may acknowledge, RFC 5961
        // section 5.
        let window = u64::from(self.max_snd_wnd).min(self.stats.bytes_acked);
        if ack > self.snd_max || ack < self.snd_una - window as usize {
            self.object(now, segment);
            return None;
        }
        self.stats.last_ack_received = now;
        self.unanswered_probes = 0;
        self.error = None;
        let lost = self.loss.then(|| self.flight.lost());
        if self.sack {
            self.take_sack(now, segment);
        }
        if lost.is_some_and(|lost| self.was_early(now, segment, lost)) {
            self.flight.retract();
            self.take_back();
            // So late an answer can be.
            let echoed = self.echoed(now, segment).map(|at| now.since(at));
            if let Some(rtt) = echoed.or_else(|| self.flight.round_trip()) {
                self.sample_rtt(now, rtt);
            }
        }
        let window = u32::from(segment.header.window) << self.snd_wscale;
        let window_changed = window != self.snd_wnd;
        if self.probe != Probe::None && ack >= self.probe_end {
            let is_new = ack > self.snd_una || window_changed || !segment.is_empty();
            if self.probe_answered(ack, is_new) {
                out.count(Counter::LossProbeRecovery);
            }
        }
        let takes_window = self.takes_window(segment, window);
        let mut events = Events::NONE;
        if ack > self.snd_una {
            events |= self.new_ack(now, ack, out);
        } else if !self.sack
            && ack == self.snd_una
            && segment.is_empty()
            && !window_changed
            && self.snd_max > self.snd_una
        {
            self.duplicate_ack();
        }
        if takes_window {
            let opened = window > self.snd_wnd;
            self.snd_wnd = window;
            self.max_snd_wnd = self.max_snd_wnd.max(window);
            self.snd_wl1 = segment.seq();
            if window > 0 && opened {
                if self.persist_at.take().is_some() {
                    self.unacked_since = None;
                }
                self.persist_probes = 0;
            }
        }
        if self.sack {
            if self.undo.is_due() && !self.flight.has_lost() {
                self.take_back();
            }
            self.find_lost(now);
        }
        Some(events)
    }

    /// Whether the timeout that began the recovery came before an answer that was
    /// merely late, now that `segment` is the first to say something new. `lost`
    /// is how much was taken for lost before it.
    fn was_early(&self, now: Instant, segment: &Segment, lost: usize) -> bool {
        if self.undo.cwnd == 0 || self.undo.una != self.snd_una {
            return false;
        }
        // Something arrived that did not go out again, F-RTO of RFC 5682.
        if self.flight.lost() < lost {
            return true;
        }
        // The answer is to what went out before anything did again, RFC 3522. A
        // probe that repeated a single segment did so before the timeout.
        let is_single = self.snd_max.since(self.snd_una) <= self.mss;
        let is_probed = self.undo.repeated as usize > usize::from(self.retries) * self.mss;
        let is_older = |echoed: Instant| echoed.millis() < self.repeats_since.millis();
        segment.ack() > self.snd_una
            && !(is_single && is_probed)
            && self.echoed(now, segment).is_some_and(is_older)
    }

    /// The acknowledgment of a segment on a connection with SACK.
    fn take_sack(&mut self, now: Instant, segment: &Segment) {
        let ack = segment.ack();
        let echoed = self.echoed(now, segment);
        let blocks = segment.header.options.sack_blocks();
        if blocks.is_empty() {
            let none = core::iter::empty();
            return self.flight.acknowledged(now, ack, none, echoed);
        }
        let mut blocks = blocks.iter().map(|&(left, right)| (Seq(left), Seq(right)));
        // The first may say what came twice, RFC 2883: it is acknowledged, or
        // part of the second.
        let mut others = blocks.clone();
        if let Some((left, right)) = others.next() {
            let is_part = |(from, to)| from <= left && right <= to;
            if left < right && (left < ack || others.next().is_some_and(is_part)) {
                blocks.next();
                self.was_needless(left, right);
            }
        }
        let (una, max) = (self.snd_una.max(ack), self.snd_max);
        let blocks = blocks.filter(|&(left, right)| left < right && right <= max);
        self.flight.acknowledged(now, una, blocks, echoed);
    }

    /// The peer had `start..end` already that came again.
    fn was_needless(&mut self, start: Seq, end: Seq) {
        let is_probe = self.probe == Probe::Repeat && end == self.probe_end;
        if is_probe {
            self.probe = Probe::Needless;
        }
        if !self.loss {
            self.flight.was_needless(end.since(start), is_probe);
        }
        self.undo.was_needless(start, end);
    }

    /// Ends a recovery that was for nothing, or makes up for it if it ended
    /// already, as Linux's `tcp_try_undo_dsack` does.
    #[cold]
    fn take_back(&mut self) {
        let undo = core::mem::replace(&mut self.undo, Undo::NOTHING);
        self.cwnd = self.cwnd.max(undo.cwnd as usize);
        let ssthresh = match undo.ssthresh {
            u32::MAX => usize::MAX,
            ssthresh => ssthresh as usize,
        };
        self.ssthresh = self.ssthresh.max(ssthresh);
        self.recovery = None;
        self.loss = false;
        self.repeats_now = false;
    }

    /// Whether `segment` says what window there is, rather than what there was
    /// before one that overtook it. Of two that say the same but for that, the
    /// wider window is the later one, as on Linux.
    fn takes_window(&self, segment: &Segment, window: u32) -> bool {
        let (seq, ack) = (segment.seq(), segment.ack());
        ack > self.snd_una
            || ack == self.snd_una
                && (seq > self.snd_wl1
                    || seq == self.snd_wl1 && (window > self.snd_wnd || window == 0))
    }

    fn new_ack(&mut self, now: Instant, ack: Seq, out: &mut impl Output) -> Events {
        let acked = ack.since(self.snd_una);
        // A window that is hardly used says nothing of what the path takes, RFC
        // 7661.
        let is_used = 2 * self.snd_max.since(self.snd_una) > self.cwnd;
        let data_acked = ack.min(self.snd_end).since(self.snd_una);
        self.send.consume(data_acked);
        self.snd_una = ack;
        if self.urgent_out.is_some_and(|end| end <= ack) {
            self.urgent_out = None;
        }
        if !self.sack {
            let none = core::iter::empty();
            self.flight.acknowledged(now, ack, none, None);
        }
        self.stats.bytes_acked += acked as u64;
        if let Some((end, at)) = self.rtt_sample {
            if ack >= end {
                self.sample_rtt(now, now.since(at));
                self.rtt_sample = None;
            }
        }
        self.retries = 0;
        self.backoff = 0;
        let recovers = self.recovery.is_some() && !self.loss;
        if !recovers {
            self.dupacks = 0;
            // An acknowledgment of a super-segment is one of each of its
            // segments: double every round trip, then one segment more.
            if !is_used {
                // The program sends less than it may.
            } else if self.cwnd < self.ssthresh {
                self.cwnd += acked;
            } else {
                self.cwnd += (self.mss * acked / self.cwnd).clamp(1, self.mss);
            }
            self.cwnd = self.cwnd.min(self.config.send_buffer.max(self.mss) * 2);
        }
        if self.recovery.is_some_and(|recover| ack >= recover) {
            self.recovery = None;
            self.loss = false;
            self.repeats_now = false;
            self.flight.recovered();
            if recovers {
                self.cwnd = self.ssthresh.max(self.mss);
                self.dupacks = 0;
            }
        } else if recovers && !self.sack {
            // A partial acknowledgment, RFC 6582: what comes next is lost, and
            // the others that it covers were those that arrived past the gap.
            let arrived = acked.div_ceil(self.mss) as u32 - 1;
            self.dupacks = self.dupacks.saturating_sub(arrived);
            self.flight.lose_first(self.mss);
            self.repeats_now = true;
        }
        self.unacked_since = (self.snd_una < self.snd_max.min(self.snd_end)).then_some(now);
        self.rto_at = None;
        if self.snd_una != self.snd_max {
            self.await_answer(now, now);
        }
        let mut events = Events::NONE;
        if data_acked > 0 && self.has_much_space() {
            events |= Events::WRITABLE;
        }
        if self.fin_wanted && ack > self.snd_end {
            // Our FIN is acknowledged.
            match self.state {
                State::FinWait1 => {
                    self.state = State::FinWait2;
                    if self.orphaned {
                        events |= self.orphan_fin_wait(now, out);
                    }
                }
                State::Closing => self.enter_time_wait(now),
                State::LastAck => return self.finish(None),
                _ => {}
            }
        }
        events
    }

    /// Begins to make good a loss, unless it is one of those that were found
    /// already.
    fn recover(&mut self) {
        if self.recovery.is_none() {
            self.undo = Undo {
                cwnd: self.cwnd.try_into().unwrap_or(u32::MAX),
                ssthresh: self.ssthresh.try_into().unwrap_or(u32::MAX),
                una: self.snd_una,
                repeated: self.flight.repeated_ahead() as u32,
            };
        }
        self.probe = Probe::None;
        let flight = self.snd_max.since(self.snd_una);
        self.ssthresh = (flight / 2).max(2 * self.mss);
        self.recovery = Some(self.snd_max);
        self.repeats_now = true;
    }

    /// Sets the timer for data on its way, of which the oldest was sent at
    /// `since`.
    fn await_answer(&mut self, now: Instant, since: Instant) {
        let timeout = since + self.rto();
        let probe = self.probe_after().map(|after| now + after);
        self.probes_then = probe.is_some();
        self.rto_at = Some(probe.map_or(timeout, |probe| probe.min(timeout)));
    }

    /// How long nothing is heard of data on its way before a probe asks for
    /// it, RFC 8985 section 7, if one may. Only an answer with SACK says what
    /// else is lost, and in a recovery what is sent again asks already. The
    /// peer may delay its answer to a single segment.
    fn probe_after(&self) -> Option<Duration> {
        let srtt = self.srtt.filter(|_| self.sack && self.snd_wnd > 0)?;
        let is_open = self.recovery.is_none() && self.flight.sacked() == 0;
        let is_single = self.flight.in_flight() <= self.mss;
        let more = if is_single { MIN_RTO } else { TIMER_SLACK };
        (is_open && self.probe == Probe::None).then(|| 2 * srtt + more)
    }

    /// Sends one segment to be answered, as nothing sent later shows a loss at
    /// the end: new data even if the congestion window has no room, or else the
    /// last segment again.
    fn send_tail_probe(&mut self, now: Instant, out: &mut impl Output) {
        self.probes_then = false;
        let before = self.snd_max;
        let size = self.segment_size();
        let cwnd = self.cwnd;
        self.cwnd = self.in_flight() + size;
        self.send_data(now, out, true);
        self.cwnd = cwnd;
        let probe = if self.snd_max > before {
            Probe::New
        } else if self.flight.sacked() == 0 && self.repeat_last(now, size, out) {
            Probe::Repeat
        } else {
            let since = self.flight.first_sent().unwrap_or(now);
            self.rto_at = Some((since + self.rto()).max(now + TIMER_SLACK));
            return;
        };
        out.count(Counter::LossProbe);
        self.probe = probe;
        self.probe_end = self.snd_max;
        self.rto_at = Some(now + self.rto());
    }

    /// Goes on at `now` after nobody listened since `quiet`, as while another
    /// kernel starts.
    ///
    /// What measures how long the peer is silent leaves that time out, as it was
    /// not the peer. What is a promise about time does not: `TIME_WAIT` and
    /// acknowledgments that wait. Answers that came meanwhile are lost, and the
    /// peer does not repeat them. So a connection that waits for one asks for it
    /// at once with a single segment. A timeout would take all for lost that is
    /// on its way.
    pub fn resume(&mut self, quiet: Instant, now: Instant, out: &mut impl Output) {
        if self.state == State::Closed {
            return;
        }
        let pause = now.since(quiet);
        for timer in [
            &mut self.rto_at,
            &mut self.persist_at,
            &mut self.keepalive_at,
        ] {
            *timer = timer.map(|at| at + pause);
        }
        // Something may have happened since the end of the pause.
        let later = |at: Instant| (at + pause).min(now);
        self.unacked_since = self.unacked_since.map(later);
        self.repeats_since = later(self.repeats_since);
        self.last_heard = later(self.last_heard);
        self.stats.last_ack_received = later(self.stats.last_ack_received);
        // The answer took as long as the pause.
        self.rtt_sample = None;
        if self.state.synchronized() && self.is_under_way() {
            self.ask(now, out);
        } else if self.persist_at.is_some() {
            // The peer says only once that its window opened.
            self.send_probe(now, out);
            self.persist_at = Some(now + self.probe_interval());
        }
        self.output(now, out);
    }

    /// Has the peer say what it has of the data on its way: by the last segment
    /// again or a new one, or if that says nothing, by the first.
    fn ask(&mut self, now: Instant, out: &mut impl Output) {
        // The answer may be on its way back already.
        self.flight.look_later();
        self.probe = Probe::None;
        let is_open = self.recovery.is_none() && self.flight.sacked() == 0;
        if self.sack && self.snd_wnd > 0 && is_open {
            return self.send_tail_probe(now, out);
        }
        self.probes_then = false;
        let size = self.segment_size();
        self.send_again(now, self.snd_una, self.snd_max, size, out);
    }

    /// Sends the last segment again, of `size` at most.
    fn repeat_last(&mut self, now: Instant, size: usize, out: &mut impl Output) -> bool {
        let start = self.flight.last_start();
        let length = self.snd_end.min(self.snd_max).since(start);
        let start = start + length.saturating_sub(1) / size * size;
        self.send_again(now, start, self.snd_max, size, out)
    }

    /// All up to the end of the last probe is acknowledged. If that was the last
    /// segment again and the peer never said that it had it already, it made
    /// good a loss, which narrows the window like any other. Returns whether it
    /// did.
    fn probe_answered(&mut self, ack: Seq, is_new: bool) -> bool {
        let is_repeat = self.probe == Probe::Repeat;
        if is_repeat && ack == self.probe_end && is_new {
            // The peer may still say that it came twice.
            return false;
        }
        self.probe = Probe::None;
        let made_good = is_repeat && ack > self.probe_end;
        if made_good {
            self.ssthresh = (self.cwnd / 2).max(2 * self.mss);
            self.cwnd = self.ssthresh;
        }
        made_good
    }

    /// Without SACK, three acknowledgments that say nothing new mean a loss.
    fn duplicate_ack(&mut self) {
        self.dupacks = self.dupacks.saturating_add(1);
        if self.dupacks == 3 && self.recovery.is_none() {
            self.recover();
            self.cwnd = self.ssthresh;
            self.flight.lose_first(self.mss);
        }
    }

    /// With SACK, looks for what must be lost by now.
    fn find_lost(&mut self, now: Instant) {
        let recovers = self.recovery.is_some();
        let found = self.flight.find_lost(now, recovers, self.srtt, self.mss);
        if found && !recovers {
            self.recover();
            self.cwnd = self.ssthresh;
        }
    }

    /// Bytes in the network, as far as the acknowledgments tell.
    fn in_flight(&self) -> usize {
        let arrived = self.dupacks as usize * self.mss;
        self.flight.in_flight().saturating_sub(arrived)
    }

    /// Sends what is lost, as far as the windows allow.
    fn send_lost(&mut self, now: Instant, out: &mut impl Output) {
        while let Some((start, end)) = self.flight.next_lost() {
            let size = self.segment_size();
            let in_flight = self.in_flight();
            let room = self.cwnd.saturating_sub(in_flight);
            let is_full = in_flight > 0 && room < size.min(end.since(start));
            if is_full && !self.repeats_now {
                break;
            }
            let window = (self.snd_una + self.snd_wnd as usize).since(start);
            let most = self.super_segment(size).min(room.max(size)).min(window);
            // What is lost may wait behind new data, but not for all of it.
            if !self.may_queue(2, most.min(end.since(start)), out) {
                break;
            }
            self.repeats_now = false;
            if !self.send_again(now, start, end, most, out) {
                break;
            }
        }
    }

    /// Sends the first `most` bytes of `start..end` again, and the FIN if that
    /// is next. Returns whether there was something to send.
    fn send_again(
        &mut self,
        now: Instant,
        start: Seq,
        end: Seq,
        most: usize,
        out: &mut impl Output,
    ) -> bool {
        let length = end.min(self.snd_end).since(start).min(most);
        let mut payload = self.send.payload(start.since(self.snd_una), length);
        payload.truncate(whole_segments(payload.len(), self.segment_size()));
        let length = payload.len();
        let fin = start + length == self.snd_end && self.snd_end < end;
        if length == 0 && !fin {
            return false;
        }
        let mut flags = Flags::ACK;
        if length > 0 && start + length == self.snd_end {
            flags = flags | Flags::PSH;
        }
        if fin {
            flags = flags | Flags::FIN;
        }
        self.transmit(now, start, flags, payload, out);
        self.undo.sent_again(length);
        if start == self.snd_una {
            self.rto_at = Some(now + self.rto());
        }
        true
    }

    /// The text of a segment and its FIN, RFC 9293 section 3.10.7.4 steps
    /// seven and eight.
    fn process_data(
        &mut self,
        now: Instant,
        segment: &Segment,
        is_read: bool,
        out: &mut impl Output,
    ) -> Events {
        let receiving = matches!(
            self.state,
            State::Established | State::FinWait1 | State::FinWait2
        );
        if !receiving || segment.is_empty() {
            return Events::NONE;
        }
        let mut seq = segment.seq();
        let mut payload = segment.payload.clone();
        let mut fin = segment.has(Flags::FIN);
        if seq < self.rcv_nxt {
            self.note_old(segment);
            let skip = self.rcv_nxt.since(seq);
            if skip > payload.len() {
                // Everything, FIN included, came before.
                self.answer_needless();
                return Events::NONE;
            }
            payload = payload.split_off_front(skip);
            seq = self.rcv_nxt;
        }
        if self.fin_wanted && !is_read && !payload.is_empty() {
            let events = self.abort(out);
            self.error = Some(Error::Reset);
            return events | Events::ERROR;
        }
        let room = self
            .rcv_adv
            .since(self.rcv_nxt)
            .max(self.window_space())
            .saturating_sub(seq.since(self.rcv_nxt));
        if payload.len() > room {
            if room == 0 {
                out.count(Counter::ZeroWindowDrop);
            }
            payload.truncate(room);
            fin = false;
            self.answer_needless();
        }
        let mut events = Events::NONE;
        if !payload.is_empty() {
            if self.orphaned {
                // Nobody will read it: reset, as Linux does.
                return self.abort(out);
            }
            let in_order = seq == self.rcv_nxt;
            if self.is_short && !(in_order && self.receive.ready() == 0) {
                // The peer sends it again. What the program waits for comes in,
                // so that it can read and make room.
                out.count(match in_order {
                    true => Counter::ReceiveDrop,
                    false => Counter::OutOfOrderDrop,
                });
                self.ack_now = true;
                // A program that waits for more has to read what there is.
                return match self.receive.ready() {
                    0 => Events::NONE,
                    _ => Events::READABLE,
                };
            }
            let length = payload.len();
            self.is_seen = false;
            self.stats.data_segs_in += Wrapping(segment.count());
            self.stats.last_data_received = now;
            let sent_as = segment.size.map_or(length, |size| length.min(size.into()));
            let is_end = sent_as < self.rcv_mss as usize || segment.has(Flags::PSH);
            self.rcv_mss = self.rcv_mss.max(sent_as.min(self.adv_mss as usize) as u32);
            let had_gap = self.receive.has_gap();
            if had_gap {
                let held = self.receive.held_part(seq, seq + length);
                self.came_again = held.or(self.came_again);
            }
            self.receive.limit(self.config.receive_buffer);
            let moved = self.receive.insert(self.rcv_nxt, seq, payload);
            if !in_order {
                out.count(if self.receive.dropped() {
                    Counter::OutOfOrderDrop
                } else {
                    Counter::OutOfOrder
                });
            }
            self.rcv_nxt = self.rcv_nxt + moved;
            self.stats.bytes_received += moved as u64;
            if moved > 0 {
                events |= Events::READABLE;
            }
            let window = (self.rcv_adv.since(self.rcv_acked), self.rcv_mss as usize);
            self.acks.came(now, in_order, is_end, window, self.rto());
            // Filling a gap: acknowledge at once, RFC 5681 section 4.2.
            self.ack_now |= had_gap && !self.receive.has_gap();
            self.answer_data(now, out);
        }
        let fin_at = if fin {
            Some(segment.seq() + segment.payload.len())
        } else {
            self.fin_ahead
        };
        if let Some(at) = fin_at {
            if at == self.rcv_nxt {
                self.fin_ahead = None;
                self.rcv_nxt = self.rcv_nxt + 1;
                self.fin_received = true;
                self.ack_now = true;
                events |= Events::READABLE;
                match self.state {
                    State::Established => self.state = State::CloseWait,
                    State::FinWait1 => self.state = State::Closing,
                    State::FinWait2 => self.enter_time_wait(now),
                    _ => {}
                }
            } else if at > self.rcv_nxt {
                self.fin_ahead = Some(at);
                self.ack_now = true;
            }
        }
        events
    }

    /// The receive window there is room for, a multiple of the scale.
    fn window_space(&self) -> usize {
        let space = self
            .config
            .receive_buffer
            .saturating_sub(self.receive.held());
        let unit = 1usize << self.rcv_wscale;
        space / unit * unit
    }

    /// The window field to send. What was promised before stays good, also
    /// where the field has no room to say so.
    fn advertise(&mut self) -> u16 {
        let promised = self.rcv_adv.since(self.rcv_nxt);
        let window = self.window_space().max(promised);
        let field = (window >> self.rcv_wscale).min(65535);
        let edge = self.rcv_nxt + (field << self.rcv_wscale);
        self.rcv_adv = self.rcv_adv.max(edge);
        field as u16
    }

    // Output.

    fn route(&self) -> Route {
        Route {
            src: self.local.ip(),
            dst: self.remote.ip(),
            ttl: self.config.ttl,
            tos: self.config.tos,
            dont_fragment: true,
            offload: self.config.offload,
        }
    }

    fn ts_value(&self, now: Instant) -> u32 {
        (now.millis() as u32).wrapping_add(self.ts_offset)
    }

    /// When this end wrote the timestamp that `segment` echoes, to the
    /// millisecond. An echo of zero is none.
    fn echoed(&self, now: Instant, segment: &Segment) -> Option<Instant> {
        let (_, echo) = segment.header.options.timestamp?;
        let age = self.ts_value(now).wrapping_sub(echo);
        let is_known = self.timestamps && echo != 0;
        let nanos = u64::from(age) * 1_000_000;
        let at = now.nanos().checked_sub(nanos).filter(|_| is_known);
        at.map(Instant::from_nanos)
    }

    /// A header with the options every segment carries; the window and
    /// timestamps are filled in by `transmit`.
    fn header(&mut self, seq: Seq, flags: Flags, window: u16) -> tcp::Header {
        if flags.has(Flags::ACK) {
            self.rcv_acked = self.rcv_nxt;
        }
        tcp::Header {
            src_port: self.local.port(),
            dst_port: self.remote.port(),
            seq: seq.0,
            ack: if flags.has(Flags::ACK) {
                self.rcv_nxt.0
            } else {
                0
            },
            flags,
            window,
            ..tcp::Header::default()
        }
    }

    /// Whether the next segment has SACK blocks.
    #[inline]
    fn has_sack(&self) -> bool {
        self.sack && (self.came_again.is_some() || self.receive.has_gap())
    }

    /// What came twice, RFC 2883, and what arrived past a gap, as the next
    /// segment tells the peer.
    fn sack_blocks(&self) -> ([(Seq, Seq); tcp::MAX_SACK], usize) {
        let mut blocks = [(Seq(0), Seq(0)); tcp::MAX_SACK];
        let room = if self.timestamps { 3 } else { tcp::MAX_SACK };
        let twice = usize::from(self.came_again.is_some());
        blocks[0] = self.came_again.unwrap_or(blocks[0]);
        let mut count = twice;
        if self.receive.has_gap() {
            count += self.receive.sack_blocks(&mut blocks[twice..room]);
        }
        (blocks, count)
    }

    /// The data of a full segment: the MSS, less the room its SACK blocks
    /// take.
    #[inline]
    fn segment_size(&self) -> usize {
        if !self.has_sack() {
            return self.mss.max(1);
        }
        let options = Options {
            sack_count: self.sack_blocks().1,
            ..Options::default()
        };
        self.mss.saturating_sub(options.len()).max(1)
    }

    /// The most that goes into one super-segment of segments of `size`. What
    /// cuts it repeats its urgent pointer, which would then name another byte
    /// in each segment, so with one out each goes alone.
    fn super_segment(&self, size: usize) -> usize {
        match self.urgent_out {
            Some(_) => size,
            None => size.max(self.config.segment_limit as usize),
        }
    }

    /// Whether `length` more bytes may go behind what waits at this machine:
    /// Linux's TCP small queues. A connection that fills a queue drops its own
    /// packets there, and all that share it wait for what it has in it. It may
    /// go while less waits than two packets of its size, so that the device has
    /// the next one when it is done with the first, or than goes in a
    /// millisecond, or `times` that.
    ///
    /// With no more than one packet on its way the next one may always go, as
    /// nothing else would tell of a loss.
    fn may_queue(&self, times: usize, length: usize, out: &mut impl Output) -> bool {
        const MOST: usize = 4 << 20;
        let limit = || {
            let packets = 2 * charge::size_of_stream(length);
            times * packets.max(self.pace()).min(MOST)
        };
        let outstanding = self.snd_max.since(self.snd_una);
        outstanding <= self.super_segment(self.segment_size()) || out.has_room(limit)
    }

    /// The bytes that go in a millisecond, with what Linux adds so that the
    /// window can grow.
    fn pace(&self) -> usize {
        let Some(rtt) = self.srtt else {
            return usize::MAX;
        };
        let percent = match self.cwnd < self.ssthresh / 2 {
            true => 200,
            false => 120,
        };
        let window = self.cwnd.max(self.flight.in_flight());
        let per_ms = window.saturating_mul(10 * percent);
        per_ms / (rtt.as_micros() as usize).max(1)
    }

    /// Sends one segment and does its bookkeeping.
    fn transmit(
        &mut self,
        now: Instant,
        seq: Seq,
        flags: Flags,
        payload: Payload,
        out: &mut impl Output,
    ) {
        let syn = flags.has(Flags::SYN);
        let window = if syn {
            let window = self.window_space().min(65535);
            if self.state == State::SynReceived {
                self.rcv_adv = self.rcv_nxt + window;
            }
            window as u16
        } else {
            self.advertise()
        };
        let mut header = self.header(seq, flags, window);
        if syn {
            header.options.mss = Some(self.adv_mss.min(65535) as u16);
            let offer = self.state == State::SynSent;
            if offer || self.rcv_wscale > 0 {
                header.options.window_scale = Some(WINDOW_SCALE);
            }
            header.options.sack_permitted = offer || self.sack;
            if offer || self.timestamps {
                header.options.timestamp = Some((self.ts_value(now), self.peer_clock.recent()));
            }
        } else {
            if self.timestamps {
                header.options.timestamp = Some((self.ts_value(now), self.peer_clock.recent()));
            }
            if self.has_sack() {
                let (blocks, count) = self.sack_blocks();
                for (slot, (left, right)) in header.options.sack.iter_mut().zip(&blocks[..count]) {
                    *slot = (left.0, right.0);
                }
                header.options.sack_count = count;
            }
        }
        if let Some(end) = self.urgent_out {
            let pointer = end.since(seq);
            if (1..=u16::MAX as usize).contains(&pointer) {
                header.flags = header.flags | Flags::URG;
                header.urgent = pointer as u16;
            }
        }
        let length = payload.len();
        let size = self.segment_size();
        let segments = length.div_ceil(size).max(1) as u32;
        let end = seq + length + usize::from(syn) + usize::from(flags.has(Flags::FIN));
        if length > 0 {
            self.stats.data_segs_out += Wrapping(segments);
            self.stats.last_data_sent = now;
            if seq < self.snd_max {
                self.stats.retransmitted += Wrapping(1);
                self.stats.total_retrans += Wrapping(1);
                self.stats.bytes_retrans += length as u64;
            } else {
                self.stats.bytes_sent += length as u64;
            }
        }
        if seq < self.snd_max && end > seq {
            out.resent(segments);
            if syn {
                out.count(Counter::SynRetransmit);
            } else if self.recovery.is_some() && !self.loss {
                out.count(Counter::FastRetransmit);
            }
        }
        if seq < self.snd_max {
            // Karn: a retransmitted segment is not timed.
            if self
                .rtt_sample
                .is_some_and(|(sample_end, _)| sample_end > seq)
            {
                self.rtt_sample = None;
            }
        } else if self.rtt_sample.is_none() && end > seq {
            self.rtt_sample = Some((end, now));
        }
        if !syn && end > seq {
            self.flight.sent(now, seq, end, self.mss);
        }
        self.snd_max = self.snd_max.max(end);
        if !syn {
            self.came_again = None;
        }
        if length > 0 || self.state == State::SynSent {
            self.unacked_since.get_or_insert(now);
        }
        if end > seq && (self.rto_at.is_none() || self.probes_then) {
            self.await_answer(now, self.flight.first_sent().unwrap_or(now));
        }
        if flags.has(Flags::ACK) {
            self.ack_now = false;
            self.ack_at = None;
            self.acks.sent(now, length > 0);
        }
        self.stats.segs_out += Wrapping(segments);
        let mut packet = build(&self.route(), &header, payload);
        if length > size {
            packet.gso = Some(size as u16);
        }
        out.send(packet);
    }

    /// Sends what may be sent now: the SYN, data the windows allow, a FIN,
    /// and an acknowledgment if one is due.
    pub fn output(&mut self, now: Instant, out: &mut impl Output) {
        match self.state {
            State::Closed => return,
            State::SynSent | State::SynReceived => {
                if self.snd_nxt == self.iss {
                    let flags = if self.state == State::SynSent {
                        Flags::SYN
                    } else {
                        Flags::SYN | Flags::ACK
                    };
                    self.transmit(now, self.iss, flags, Payload::new(), out);
                    self.snd_nxt = self.iss + 1;
                }
                if self.ack_now && self.state == State::SynReceived {
                    // An unacceptable segment in a simultaneous open.
                    self.transmit(now, self.snd_nxt, Flags::ACK, Payload::new(), out);
                }
                self.ack_now = false;
                return;
            }
            State::TimeWait => {
                if self.ack_now {
                    let header = self.header(self.snd_max, Flags::ACK, 0);
                    let header = tcp::Header {
                        window: self.advertise(),
                        options: self.ack_options(now),
                        ..header
                    };
                    self.ack_now = false;
                    self.stats.segs_out += Wrapping(1);
                    out.send(build(&self.route(), &header, Payload::new()));
                }
                return;
            }
            _ => {}
        }
        if self.flight.has_lost() {
            self.send_lost(now, out);
        }
        self.send_data(now, out, false);
        if self.ack_now {
            self.transmit(now, self.after_all(), Flags::ACK, Payload::new(), out);
        }
        let unsent = self.snd_end.since(self.snd_nxt);
        if self.snd_wnd == 0
            && unsent > 0
            && self.snd_max == self.snd_una
            && self.persist_at.is_none()
        {
            self.unacked_since.get_or_insert(now);
            self.persist_at = Some(now + self.rto());
        }
    }

    /// The sequence number of a segment without data: behind all that was sent,
    /// as far as the peer has room for it.
    fn after_all(&self) -> Seq {
        self.snd_max.min(self.snd_una + self.snd_wnd as usize)
    }

    fn ack_options(&self, now: Instant) -> Options {
        Options {
            timestamp: self
                .timestamps
                .then(|| (self.ts_value(now), self.peer_clock.recent())),
            ..Options::default()
        }
    }

    /// Sends a held partial segment once the cork's time is up.
    fn flush_partial(&mut self, now: Instant, out: &mut impl Output) {
        self.send_data(now, out, true);
    }

    /// Whether a segment that was not full is on its way. Another one waits for
    /// it: Nagle's rule (RFC 896) as Minshall changed it and Linux has it, so
    /// that the short end of a long write need not wait for the rest of it.
    fn awaits_short(&self) -> bool {
        self.short_end > self.snd_una && self.short_end <= self.snd_max
    }

    /// Whether the short end of what is written may leave behind the full
    /// segments before it, in one super-segment with them.
    fn short_may_leave(&self) -> bool {
        !self.config.cork && !self.hold && (self.config.nodelay || !self.awaits_short())
    }

    fn send_data(&mut self, now: Instant, out: &mut impl Output, force: bool) {
        let can_send_data = matches!(
            self.state,
            State::Established
                | State::CloseWait
                | State::FinWait1
                | State::Closing
                | State::LastAck
        );
        if !can_send_data {
            return;
        }
        while !self.flight.has_lost() {
            let fin_at = self.fin_wanted.then_some(self.snd_end);
            let fin_due = fin_at.is_some_and(|fin| self.snd_nxt <= fin);
            let unsent = self.snd_end.since(self.snd_nxt);
            if unsent == 0 && !fin_due {
                break;
            }
            let size = self.segment_size();
            let window = (self.snd_una + self.snd_wnd as usize).since(self.snd_nxt);
            let room = window.min(self.cwnd.saturating_sub(self.in_flight()));
            let limit = self.super_segment(size);
            let length = limit.min(unsent).min(room);
            let fin = fin_due && self.snd_nxt + length == self.snd_end;
            if length == 0 && !fin {
                break;
            }
            if length > 0 && length < size && !fin && !force && self.urgent_out.is_none() {
                let window_limited = length < unsent;
                let outstanding = self.snd_max > self.snd_una;
                if self.config.cork || self.hold {
                    if self.cork_at.is_none() {
                        self.cork_at = Some(now + CORK_TIMEOUT);
                    }
                    break;
                }
                if !self.config.nodelay && self.awaits_short() {
                    break;
                }
                if window_limited && length < self.max_snd_wnd as usize / 2 && outstanding {
                    // Sender-side silly window avoidance.
                    break;
                }
            }
            let mut payload = self.send.payload(self.snd_nxt.since(self.snd_una), length);
            let is_whole = length == unsent && payload.len() == length;
            if !is_whole || !(fin || force || self.short_may_leave()) {
                // What is not a full segment goes alone, through the checks
                // above.
                payload.truncate(whole_segments(payload.len(), size));
            }
            let length = payload.len();
            let fin = fin && self.snd_nxt + length == self.snd_end;
            if length == 0 && !fin {
                break;
            }
            if !self.may_queue(1, length, out) {
                break;
            }
            let mut flags = Flags::ACK;
            if length > 0 && self.snd_nxt + length == self.snd_end {
                flags = flags | Flags::PSH;
            }
            if fin {
                flags = flags | Flags::FIN;
            }
            let seq = self.snd_nxt;
            self.transmit(now, seq, flags, payload, out);
            self.snd_nxt = seq + length + usize::from(fin);
            if !length.is_multiple_of(size) {
                self.short_end = self.snd_nxt;
            }
            if length >= size.min(unsent) || fin {
                self.cork_at = None;
            }
            if fin {
                match self.state {
                    State::Established => self.state = State::FinWait1,
                    State::CloseWait => self.state = State::LastAck,
                    _ => {}
                }
                break;
            }
        }
    }

    /// What `TCP_INFO` reports.
    pub fn info(&self, now: Instant) -> Info {
        let since = |at: Instant| now.since(at).as_millis() as u32;
        let segments = |bytes: usize| bytes.div_ceil(self.mss.max(1)) as u32;
        let mut options = 0;
        if self.timestamps {
            options |= 1;
        }
        if self.sack {
            options |= 2;
        }
        if self.rcv_wscale > 0 {
            options |= 4;
        }
        let srtt = self.srtt.unwrap_or(Duration::ZERO);
        Info {
            pacing_rate: u64::MAX,
            max_pacing_rate: u64::MAX,
            state: self.state.linux(),
            ca_state: if self.loss {
                4
            } else if self.recovery.is_some() {
                3
            } else {
                0
            },
            retransmits: self.retries,
            probes: self.persist_probes.max(self.keepalive_probes),
            backoff: self.backoff,
            options,
            snd_wscale: self.snd_wscale,
            rcv_wscale: self.rcv_wscale,
            rto_us: self.rto().as_micros() as u32,
            ato_us: self.acks.patience(),
            snd_mss: self.mss as u32,
            rcv_mss: self.rcv_mss,
            unacked: segments(self.snd_max.since(self.snd_una)),
            sacked: segments(self.flight.sacked()),
            lost: segments(self.flight.lost()),
            retrans: 0,
            last_data_sent_ms: since(self.stats.last_data_sent),
            last_data_recv_ms: since(self.stats.last_data_received),
            last_ack_recv_ms: since(self.stats.last_ack_received),
            pmtu: self.config.mtu as u32,
            rcv_ssthresh: self.window_space() as u32,
            rtt_us: (srtt.as_micros() as u32).max(u32::from(self.srtt.is_some())),
            rttvar_us: self.rttvar,
            snd_ssthresh: if self.ssthresh == usize::MAX {
                0x7fff_ffff
            } else {
                segments(self.ssthresh)
            },
            snd_cwnd: segments(self.cwnd),
            advmss: self.adv_mss,
            reordering: 3,
            rcv_space: self.config.receive_buffer as u32,
            total_retrans: self.stats.total_retrans.0,
            bytes_acked: self.stats.bytes_acked,
            bytes_received: self.stats.bytes_received,
            segs_out: self.stats.segs_out.0,
            segs_in: self.stats.segs_in.0,
            data_segs_in: self.stats.data_segs_in.0,
            data_segs_out: self.stats.data_segs_out.0,
            snd_wnd: self.snd_wnd,
            bytes_sent: self.stats.bytes_sent,
            bytes_retrans: self.stats.bytes_retrans,
            send_queue: self.snd_end.since(self.snd_una) as u32,
            notsent_bytes: self.unsent() as u32,
            receive_queue: self.receive.ready() as u32,
        }
    }
}

/// How long `tries` take that each wait twice as long as the one before, up to
/// the longest timeout, if the first waits twice `least`.
fn patience(least: Duration, tries: u32) -> Duration {
    let doublings = (MAX_RTO.as_millis() / least.as_millis()).ilog2();
    let doubled = least * ((2 << tries.min(doublings)) - 2);
    doubled + MAX_RTO * tries.saturating_sub(doublings)
}

/// The MSS offered over a link of `mtu` bytes: what an IP datagram holds
/// after the IP and TCP headers.
fn advertised_mss(remote: SocketAddr, mtu: usize) -> usize {
    ip::max_payload(remote.ip(), mtu)
        .saturating_sub(tcp::HEADER)
        .clamp(64, 65535)
}

/// `length` cut to a multiple of `mss` when it spans more than one
/// segment.
fn whole_segments(length: usize, mss: usize) -> usize {
    if length > mss {
        length - length % mss
    } else {
        length
    }
}

fn default_mss(remote: SocketAddr) -> usize {
    if remote.is_ipv4() {
        DEFAULT_MSS_V4
    } else {
        DEFAULT_MSS_V6
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{charge::SendMemory, Packet};
    use alloc::{
        collections::{BTreeMap, VecDeque},
        sync::{Arc, Weak},
        vec,
        vec::Vec,
    };
    use core::sync::atomic::{AtomicUsize, Ordering};

    fn segment(packet: Packet) -> Segment {
        Segment::parse(&ip::parse(packet).unwrap()).unwrap()
    }

    #[test]
    fn urgent_pointer_survives_segmentation_and_loss() {
        for segment_limit in [0, 64 << 10] {
            let config = Config {
                segment_limit,
                ..Config::default()
            };
            let local = "192.0.2.1:1234".parse().unwrap();
            let remote = "192.0.2.2:5678".parse().unwrap();
            let now = Instant(0);
            let mut wire = Vec::new();
            // The urgent write crosses sequence number zero.
            let mut tx = Connection::connect(config, local, remote, Seq(u32::MAX - 2000), 0, now);
            tx.output(now, &mut wire);
            let syn = segment(wire.pop().unwrap());
            let mut rx = Connection::accept(config, remote, local, &syn, Seq(10), 0, now);
            rx.output(now, &mut wire);
            tx.input(now, &segment(wire.pop().unwrap()), &mut wire);
            rx.input(now, &segment(wire.pop().unwrap()), &mut wire);
            assert!(wire.is_empty());

            let first = tx.written_to();
            let data = [42; 10_000];
            assert_eq!(tx.write(&data, false), data.len());
            tx.mark_urgent();
            tx.output(now, &mut wire);
            let check = |packet: Packet| {
                assert_eq!(packet.gso, None);
                let seg = segment(packet);
                assert!(seg.has(Flags::URG));
                assert_eq!(
                    seg.seq() + usize::from(seg.header.urgent),
                    first + data.len()
                );
                seg
            };
            let sent: Vec<_> = wire.drain(..).map(check).collect();
            assert!(sent.len() >= 6);
            assert_eq!(sent[0].seq(), first);
            let last = sent.last().unwrap();
            assert_eq!(last.seq() + last.len(), first + data.len());

            // Lose two adjacent segments. The next three SACKs report a
            // hole large enough for a super-segment on an offloading route.
            for seg in [&sent[0], &sent[3], &sent[4], &sent[5]] {
                let mut replies = Vec::new();
                rx.input(now, seg, &mut replies);
                for ack in replies {
                    tx.input(now, &segment(ack), &mut wire);
                }
            }
            assert!(!wire.is_empty());
            for (i, packet) in wire.into_iter().enumerate() {
                let resent = check(packet);
                assert_eq!(resent.seq(), sent[i + 1].seq());
                assert_eq!(resent.len(), sent[i + 1].len());
            }
        }
    }

    /// Two ends that are connected at the start of time.
    fn connected(config: Config) -> (Connection, Connection) {
        let local = "192.0.2.1:1234".parse().unwrap();
        let remote = "192.0.2.2:5678".parse().unwrap();
        let now = Instant(0);
        let mut wire = Vec::new();
        let mut tx = Connection::connect(config, local, remote, Seq(1), 0, now);
        tx.output(now, &mut wire);
        let syn = segment(wire.pop().unwrap());
        let mut rx = Connection::accept(config, remote, local, &syn, Seq(10), 0, now);
        rx.output(now, &mut wire);
        tx.input(now, &segment(wire.pop().unwrap()), &mut wire);
        rx.input(now, &segment(wire.pop().unwrap()), &mut wire);
        assert!(wire.is_empty());
        // As after the first segments, which are all acknowledged at once.
        rx.quick_ack(false);
        // That took no time, which no round trip does.
        tx.flight = Flight::new(tx.snd_una);
        tx.srtt = None;
        (tx, rx)
    }

    /// The segments of `count` times the MSS that `tx` sends at the start of
    /// time.
    fn stream(tx: &mut Connection, count: usize) -> Vec<Segment> {
        stream_at(tx, Instant(0), count)
    }

    fn stream_at(tx: &mut Connection, now: Instant, count: usize) -> Vec<Segment> {
        assert!(count <= INITIAL_WINDOW);
        let data = vec![42; count * tx.mss()];
        assert_eq!(tx.write(&data, false), data.len());
        let mut sent = Vec::new();
        tx.output(now, &mut sent);
        assert_eq!(sent.len(), count);
        sent.into_iter().map(segment).collect()
    }

    /// A peer that tells no more than how far it got is asked by the first
    /// segment, as it has the last.
    #[test]
    fn asks_a_peer_without_selective_acknowledgments_after_a_pause() {
        let (mut tx, mut rx) = connected(Config::default());
        (tx.sack, rx.sack) = (false, false);
        let mut lost = Vec::new();
        for segment in stream(&mut tx, 8) {
            rx.input(LATER, &segment, &mut lost);
        }
        let cwnd = tx.cwnd;
        let (again, mut wire) = (LATER + Duration::from_secs(5), Vec::new());
        tx.resume(LATER, again, &mut wire);
        let asks = segment(wire.pop().unwrap());
        assert!(wire.is_empty());
        assert_eq!((asks.seq(), asks.payload.len()), (tx.snd_una, tx.mss()));
        rx.input(again, &asks, &mut wire);
        tx.input(again, &segment(wire.pop().unwrap()), &mut Vec::new());
        assert_eq!((tx.snd_una, tx.rto_at), (tx.snd_max, None));
        assert!(tx.cwnd >= cwnd);
    }

    /// An acknowledgment that waits for more data past a gap does not keep the
    /// timer of a connection that ends before.
    #[test]
    fn no_acknowledgment_waits_once_a_connection_ended() {
        for is_reset in [true, false] {
            let (mut tx, mut rx) = connected(Config::default());
            let mut sent = stream(&mut tx, 8);
            let mut wire = Vec::new();
            rx.shutdown();
            rx.output(LATER, &mut wire);
            for sent in &sent[1..] {
                rx.input(LATER, sent, &mut wire);
            }
            assert!(rx.acks.held_until().is_some());
            let mut last = sent.remove(0);
            last.header.ack = rx.snd_max.0;
            let ended = if is_reset {
                last.header.flags = Flags::RST;
                last.payload = Payload::new();
                State::Closed
            } else {
                // All again, and the end.
                last.header.flags = last.header.flags | Flags::FIN;
                last.payload = Payload::from_bytes(Bytes::from_vec(vec![42; 8 * tx.mss()]));
                State::TimeWait
            };
            rx.input(LATER, &last, &mut wire);
            assert_eq!((rx.state(), rx.deadline()), (ended, rx.close_at));
        }
    }

    #[test]
    fn the_counters_of_segments_go_round() {
        let (mut tx, mut rx) = connected(Config::default());
        tx.stats.segs_out = Wrapping(u32::MAX);
        rx.stats.segs_in = Wrapping(u32::MAX - 1);
        for sent in stream(&mut tx, 4) {
            rx.input(Instant(0), &sent, &mut Vec::new());
        }
        assert_eq!(tx.info(Instant(0)).segs_out, 3);
        assert_eq!(rx.info(Instant(0)).segs_in, 2);
    }

    /// A receiver knows of a super-segment what it knows of the segments it is
    /// cut into: how many came, and how long the sender makes them.
    #[test]
    fn a_super_segment_counts_as_its_segments() {
        const SIZE: usize = 1000;
        let config = Config {
            segment_limit: 64 << 10,
            ..Config::default()
        };
        let received = |is_cut: bool| {
            let (mut tx, mut rx) = connected(config);
            tx.mss = SIZE;
            // Until something comes it is taken for what the ends agreed on.
            rx.rcv_mss = 1;
            let data = [42; 4 * SIZE + 1];
            assert_eq!(tx.write(&data, false), data.len());
            let mut sent = Vec::new();
            tx.output(Instant(0), &mut sent);
            assert_eq!((sent.len(), sent[0].gso), (1, Some(SIZE as u16)));
            if is_cut {
                sent = crate::gso::segment(&sent[0], SIZE).unwrap();
            }
            for packet in sent {
                rx.input(Instant(0), &segment(packet), &mut Vec::new());
            }
            let info = rx.info(Instant(0));
            (info.segs_in, info.data_segs_in, info.rcv_mss)
        };
        let (_, data_segments, size) = received(false);
        assert_eq!((data_segments, size), (5, SIZE as u32));
        assert_eq!(received(false), received(true));
    }

    fn stamp(segment: &mut Segment, value: u32) {
        segment.header.options.timestamp.as_mut().unwrap().0 = value;
    }

    fn reset(from: &Connection, seq: Seq) -> Segment {
        let header = tcp::Header {
            seq: seq.0,
            flags: Flags::RST,
            ..tcp::Header::default()
        };
        segment(build(&from.route(), &header, Payload::new()))
    }

    #[test]
    fn a_fin_that_comes_again_has_an_answer_each_time() {
        let (mut tx, mut rx) = connected(Config::default());
        tx.shutdown();
        let mut wire = Vec::new();
        tx.output(Instant(0), &mut wire);
        let fin = segment(wire.pop().unwrap());
        for _ in 0..3 {
            rx.input(Instant(0), &fin, &mut wire);
            rx.output(Instant(0), &mut wire);
            let answer = segment(wire.pop().unwrap());
            assert_eq!((answer.ack(), wire.len()), (tx.snd_max, 0));
        }
    }

    #[test]
    fn a_reset_may_leave_out_the_fin_before_it() {
        let (mut tx, mut rx) = connected(Config::default());
        let mut wire = Vec::new();
        let early = reset(&tx, tx.snd_max - 1);
        rx.input(Instant(0), &early, &mut wire);
        assert_eq!(rx.state, State::Established);
        tx.shutdown();
        tx.output(Instant(0), &mut wire);
        rx.input(Instant(0), &segment(wire.pop().unwrap()), &mut wire);
        assert_eq!(rx.state, State::CloseWait);
        wire.clear();
        rx.input(Instant(0), &reset(&tx, tx.snd_max - 2), &mut wire);
        assert_eq!((rx.state, wire.len()), (State::CloseWait, 0));
        rx.input(Instant(0), &reset(&tx, tx.snd_max - 1), &mut wire);
        assert_eq!((rx.state, rx.error), (State::Closed, Some(Error::Broken)));
    }

    #[test]
    fn a_reset_tells_that_the_last_data_did_not_arrive() {
        let (mut tx, mut rx) = connected(Config::default());
        let mut wire = Vec::new();
        tx.shutdown();
        tx.output(Instant(0), &mut wire);
        rx.input(Instant(0), &segment(wire.pop().unwrap()), &mut wire);
        rx.write(b"last", false);
        rx.shutdown();
        rx.output(Instant(0), &mut Vec::new());
        assert_eq!(rx.state, State::LastAck);
        rx.input(Instant(0), &reset(&tx, tx.snd_max), &mut wire);
        assert_eq!((rx.state, rx.error), (State::Closed, Some(Error::Reset)));
    }

    #[test]
    fn a_reset_counts_behind_what_came_past_a_gap() {
        let (mut tx, mut rx) = connected(Config::default());
        let sent = stream(&mut tx, 4);
        let mut wire = Vec::new();
        rx.input(Instant(0), &sent[1], &mut wire);
        rx.input(Instant(0), &sent[2], &mut wire);
        wire.clear();
        rx.input(Instant(0), &reset(&tx, sent[2].seq()), &mut wire);
        let challenge = segment(wire.pop().unwrap());
        assert_eq!(
            (rx.state, challenge.ack()),
            (State::Established, tx.snd_una)
        );
        rx.input(Instant(0), &reset(&tx, sent[3].seq()), &mut wire);
        assert_eq!((rx.state, rx.error), (State::Closed, Some(Error::Reset)));
        assert!(wire.is_empty());
    }

    #[test]
    fn a_window_that_is_not_used_does_not_grow() {
        let (mut tx, mut rx) = connected(Config::default());
        let first = tx.cwnd;
        for turn in 0..1000 {
            let now = millis(20 * turn);
            tx.write(&[42; 1000], false);
            let mut wire = Vec::new();
            tx.output(now, &mut wire);
            let sent: Vec<_> = wire.into_iter().map(segment).collect();
            assert!(deliver(&mut tx, &mut rx, now, &sent).is_empty());
            assert_eq!((tx.snd_una, tx.cwnd), (tx.snd_max, first));
        }
        // What fills it doubles it.
        tx.write(&[42; 100_000], false);
        let mut wire = Vec::new();
        tx.output(millis(30_000), &mut wire);
        let sent: Vec<_> = wire.into_iter().map(segment).collect();
        assert_eq!(sent.len(), 10);
        deliver(&mut tx, &mut rx, millis(30_020), &sent);
        assert_eq!(tx.cwnd, 2 * first);
    }

    #[test]
    fn a_reset_is_within_the_window_of_the_peer() {
        let (mut tx, mut rx) = connected(Config::default());
        let sent = stream(&mut tx, 4);
        rx.input(Instant(0), &sent[0], &mut Vec::new());
        // The rest is lost, and the peer took back the room it had shown.
        tx.snd_una = rx.rcv_nxt;
        tx.snd_wnd = 100;
        rx.rcv_adv = rx.rcv_nxt + 100;
        let mut wire = Vec::new();
        tx.abort(&mut wire);
        let answers = {
            let mut answers = Vec::new();
            rx.input(Instant(0), &segment(wire.pop().unwrap()), &mut answers);
            answers
        };
        // It asks, and the answer to that ends it.
        assert_eq!((rx.state, answers.len()), (State::Established, 1));
    }

    #[test]
    fn a_syn_that_comes_again_has_its_answer_again() {
        let local = "192.0.2.1:1234".parse().unwrap();
        let remote = "192.0.2.2:5678".parse().unwrap();
        let config = Config::default();
        let mut wire = Vec::new();
        let mut tx = Connection::connect(config, local, remote, Seq(1), 0, Instant(0));
        tx.output(Instant(0), &mut wire);
        let syn = segment(wire.pop().unwrap());
        let mut rx = Connection::accept(config, remote, local, &syn, Seq(10), 0, Instant(0));
        rx.output(Instant(0), &mut wire);
        let lost = segment(wire.pop().unwrap());
        rx.input(millis(300), &syn, &mut wire);
        let again = segment(wire.pop().unwrap());
        assert!(again.has(Flags::SYN) && again.has(Flags::ACK));
        assert_eq!((again.seq(), again.ack()), (lost.seq(), lost.ack()));
        // Not each of many, as the sender need not be who it says.
        rx.input(millis(301), &syn, &mut wire);
        assert!(wire.is_empty());
        tx.input(millis(302), &again, &mut wire);
        rx.input(millis(303), &segment(wire.pop().unwrap()), &mut wire);
        assert_eq!(
            (tx.state, rx.state),
            (State::Established, State::Established)
        );
    }

    #[test]
    fn a_late_acknowledgment_does_not_narrow_the_window() {
        let (mut tx, mut rx) = connected(Config::default());
        let mut answers = Vec::new();
        for sent in stream(&mut tx, 4) {
            rx.input(Instant(0), &sent, &mut answers);
        }
        rx.ack_now = true;
        rx.output(Instant(0), &mut answers);
        rx.show_window();
        let early = segment(answers.pop().unwrap());
        while rx.read(usize::MAX).is_some() {}
        rx.ack_now = true;
        rx.output(Instant(0), &mut answers);
        let late = segment(answers.pop().unwrap());
        assert_eq!(early.ack(), late.ack());
        assert!(early.header.window < late.header.window);
        tx.input(Instant(0), &late, &mut Vec::new());
        let window = tx.snd_wnd;
        tx.input(Instant(0), &early, &mut Vec::new());
        assert_eq!(tx.snd_wnd, window);
        // One that shuts it counts, as nothing else would say so.
        let mut shut = early;
        shut.header.window = 0;
        tx.input(Instant(0), &shut, &mut Vec::new());
        assert_eq!(tx.snd_wnd, 0);
    }

    #[test]
    fn data_with_an_acknowledgment_from_long_ago_is_not_taken() {
        let (mut tx, mut rx) = connected(Config::default());
        // `rx` sent more than a window before, which `tx` acknowledged.
        rx.max_snd_wnd = 65_535;
        let sent = stream(&mut tx, 3);
        rx.stats.bytes_acked = 1 << 20;
        let (mut late, mut old) = (sent[0].clone(), sent[1].clone());
        late.header.ack = (sent[0].ack() - 65_535).0;
        old.header.ack = (sent[1].ack() - 65_536).0;
        rx.input(Instant(0), &late, &mut Vec::new());
        assert_eq!(rx.readable(), tx.mss());
        let mut answers = Vec::new();
        rx.input(Instant(0), &old, &mut answers);
        assert_eq!(rx.readable(), tx.mss());
        assert_eq!(segment(answers.pop().unwrap()).ack(), sent[1].seq());
        // Nothing before the first byte was ever sent.
        rx.stats.bytes_acked = 0;
        old.header.ack = (sent[1].ack() - 1).0;
        rx.input(Instant(0), &old, &mut answers);
        assert_eq!(rx.readable(), tx.mss());
        rx.input(Instant(0), &sent[1], &mut answers);
        assert_eq!(rx.readable(), 2 * tx.mss());
    }

    #[test]
    fn a_segment_may_be_one_tick_older_than_one_that_overtook_it() {
        let (mut tx, mut rx) = connected(Config::default());
        let mss = tx.mss();
        let mut sent = stream(&mut tx, 3);
        // As if it had been sent again when the clock had gone on.
        stamp(&mut sent[0], 1);
        rx.input(Instant(0), &sent[0], &mut Vec::new());
        assert_eq!(rx.peer_clock.recent(), 1);
        rx.input(Instant(0), &sent[1], &mut Vec::new());
        assert_eq!(rx.readable(), 2 * mss);
        stamp(&mut sent[2], u32::MAX);
        let mut answers = Vec::new();
        rx.input(Instant(0), &sent[2], &mut answers);
        assert_eq!(rx.readable(), 2 * mss);
        assert_eq!(answers.len(), 1);
    }

    #[test]
    fn the_timestamp_is_that_of_what_is_acknowledged() {
        let (mut tx, mut rx) = connected(Config::default());
        let mut sent = stream(&mut tx, 3);
        for (value, sent) in (1..).zip(&mut sent) {
            stamp(sent, value);
        }
        let mut answers = Vec::new();
        rx.input(Instant(0), &sent[0], &mut answers);
        assert!(answers.is_empty());
        rx.input(Instant(0), &sent[1], &mut answers);
        let answer = segment(answers.pop().unwrap());
        assert_eq!(answer.header.options.timestamp.unwrap().1, 1);
        rx.input(Instant(0), &sent[2], &mut answers);
        assert_eq!(rx.peer_clock.recent(), 3);
    }

    #[test]
    fn a_timestamp_of_zero_says_nothing_of_the_clock() {
        for value in [1, u32::MAX / 2 + 2, u32::MAX] {
            let (mut tx, mut rx) = connected(Config::default());
            assert_eq!(rx.peer_clock.recent(), 0);
            let mut sent = stream(&mut tx, 2);
            stamp(&mut sent[0], value);
            stamp(&mut sent[1], value.wrapping_sub(2));
            rx.input(Instant(0), &sent[0], &mut Vec::new());
            assert_eq!((rx.readable(), rx.peer_clock.recent()), (tx.mss(), value));
            rx.input(Instant(0), &sent[1], &mut Vec::new());
            assert_eq!(rx.readable(), tx.mss());
        }
    }

    #[test]
    fn a_silent_peer_may_have_any_timestamp() {
        let (mut tx, mut rx) = connected(Config::default());
        rx.peer_clock.set(1, Instant(0));
        let mss = tx.mss();
        let mut sent = stream(&mut tx, 2);
        for sent in &mut sent {
            stamp(sent, u32::MAX / 2 + 3);
        }
        let hour = Instant(0) + Duration::from_secs(3600);
        rx.input(Instant(0), &sent[0], &mut Vec::new());
        assert_eq!(rx.readable(), 0);
        rx.input(hour, &sent[0], &mut Vec::new());
        rx.input(hour, &sent[1], &mut Vec::new());
        assert_eq!(rx.readable(), 2 * mss);
    }

    #[test]
    fn old_acknowledgments_get_no_answer() {
        let (mut tx, mut rx) = connected(Config::default());
        rx.peer_clock.set(10, Instant(0));
        let mut wire = Vec::new();
        tx.ack_now = true;
        tx.output(Instant(0), &mut wire);
        let old = segment(wire.pop().unwrap());
        // It is older than what is there and says nothing new.
        rx.input(Instant(0), &old, &mut wire);
        assert!(wire.is_empty());
        assert_eq!(rx.objected_at, None);
        for sent in stream(&mut tx, 2) {
            rx.peer_clock.set(0, Instant(0));
            rx.input(Instant(0), &sent, &mut wire);
        }
        wire.clear();
        rx.peer_clock.set(10_000, Instant(0));
        rx.input(Instant(0), &old, &mut wire);
        assert!(wire.is_empty());
        assert_eq!(rx.objected_at, None);
    }

    /// Has `rx` take `packets` and `tx` what it answers, until neither has
    /// anything to say without a timer.
    /// The program of `rx` reads what there is.
    fn read_all(rx: &mut Connection, now: Instant, answers: &mut Vec<Packet>) -> usize {
        let mut read = 0;
        while let Some(bytes) = rx.read(usize::MAX) {
            read += bytes.len();
        }
        if read > 0 && rx.answer_read() {
            rx.output(now, answers);
        }
        read
    }

    fn converse(tx: &mut Connection, rx: &mut Connection, now: Instant, packets: Vec<Packet>) {
        let (mut now, mut packets) = (now, packets);
        while !packets.is_empty() {
            now = now + Duration::from_millis(1);
            let mut answers = Vec::new();
            for packet in packets.drain(..) {
                rx.input(now, &segment(packet), &mut answers);
            }
            for answer in answers {
                tx.input(now, &segment(answer), &mut packets);
            }
        }
    }

    #[test]
    fn segments_that_a_repeated_one_overtakes_are_taken() {
        let (mut tx, mut rx) = connected(Config::default());
        let data = [42; 14_480];
        assert_eq!(tx.write(&data, false), data.len());
        let mut sent = Vec::new();
        tx.output(Instant(0), &mut sent);
        assert_eq!(sent.len(), 10);
        // Four overtake the first four, which the sender takes for lost a
        // millisecond later.
        let mut late = sent.split_off(8);
        let early = sent.split_off(4);
        late.splice(0..0, sent);
        let mut answers = Vec::new();
        for packet in early {
            rx.input(Instant(0), &segment(packet), &mut answers);
        }
        let later = Instant(1_000_000);
        let mut repeated = Vec::new();
        for answer in answers {
            tx.input(later, &segment(answer), &mut repeated);
        }
        assert!(!repeated.is_empty());
        for packet in repeated.into_iter().chain(late) {
            rx.input(later, &segment(packet), &mut Vec::new());
        }
        assert_eq!(rx.readable(), data.len());
    }

    #[test]
    fn a_loss_at_the_end_waits_for_no_timer() {
        let (mut tx, mut rx) = connected(Config::default());
        let data = [42; 14_480];
        assert_eq!(tx.write(&data, false), data.len());
        let mut sent = Vec::new();
        tx.output(Instant(0), &mut sent);
        let arrived = sent.drain(1..6).collect();
        converse(&mut tx, &mut rx, Instant(0), arrived);
        assert_eq!(rx.readable(), data.len());
    }

    /// The answers of `rx` to `segments`, at `now`.
    /// What `rx` says to `segments`, whose program reads all that comes, and
    /// at last to those past a gap that it held back.
    fn answers(rx: &mut Connection, now: Instant, segments: &[Segment]) -> Vec<Segment> {
        let mut answers = Vec::new();
        for segment in segments {
            rx.input(now, segment, &mut answers);
            read_all(rx, now, &mut answers);
        }
        if let Some(until) = rx.acks.held_until() {
            rx.on_timer(until.max(now), &mut answers);
        }
        answers.into_iter().map(segment).collect()
    }

    const LATER: Instant = Instant(1_000_000);

    #[test]
    fn a_handshake_tells_the_first_round_trip() {
        let local = "192.0.2.1:1234".parse().unwrap();
        let remote = "192.0.2.2:5678".parse().unwrap();
        let mut wire = Vec::new();
        let config = Config::default();
        let mut tx = Connection::connect(config, local, remote, Seq(1), 0, Instant(0));
        tx.output(Instant(0), &mut wire);
        let syn = segment(wire.pop().unwrap());
        let mut rx = Connection::accept(config, remote, local, &syn, Seq(10), 0, Instant(0));
        rx.output(Instant(0), &mut wire);
        tx.input(LATER, &segment(wire.pop().unwrap()), &mut wire);
        assert_eq!(tx.srtt, Some(LATER.since(Instant(0))));
        assert_eq!(tx.flight.min_rtt(), tx.srtt);
    }

    #[test]
    fn what_comes_twice_is_told() {
        let (mut tx, mut rx) = connected(Config::default());
        let sent = stream(&mut tx, 4);
        let block = |first: usize, last: usize| {
            let end = sent[last].seq() + sent[last].len();
            (sent[first].seq().0, end.0)
        };
        let blocks = |answers: Vec<Segment>| {
            let last = answers.last().unwrap();
            last.header.options.sack_blocks().to_vec()
        };
        answers(&mut rx, LATER, &sent[..1]);
        // Before the gap, then behind it, where the second block has it.
        let answer = answers(&mut rx, LATER, &sent[..1]);
        assert_eq!(blocks(answer), [block(0, 0)]);
        let answer = answers(&mut rx, LATER, &sent[2..]);
        assert_eq!(blocks(answer), [block(2, 3)]);
        let answer = answers(&mut rx, LATER, &sent[3..]);
        assert_eq!(blocks(answer), [block(3, 3), block(2, 3)]);
        // It is told once.
        rx.ack_now = true;
        let mut answer = Vec::new();
        rx.output(LATER, &mut answer);
        let answer = answer.into_iter().map(segment).collect();
        assert_eq!(blocks(answer), [block(2, 3)]);
    }

    #[test]
    fn a_repeat_that_was_not_needed_teaches_to_wait() {
        let (mut tx, mut rx) = connected(Config::default());
        let sent = stream(&mut tx, 5);
        let mut repeats = Vec::new();
        for answer in answers(&mut rx, LATER, &sent[1..]) {
            tx.input(LATER, &answer, &mut repeats);
        }
        let repeats: Vec<_> = repeats.into_iter().map(segment).collect();
        assert_eq!(repeats.len(), 1);
        assert_eq!(repeats[0].seq(), sent[0].seq());
        let mut wire = Vec::new();
        for answer in answers(&mut rx, LATER, &[sent[0].clone(), repeats[0].clone()]) {
            tx.input(LATER, &answer, &mut wire);
        }
        assert_eq!(tx.recovery, None);
        // The next one that is overtaken does not go out again at once.
        tx.cwnd = 10 * tx.mss();
        let data = vec![42; 5 * tx.mss()];
        tx.write(&data, false);
        tx.output(LATER, &mut wire);
        let sent: Vec<_> = wire.drain(..).map(segment).collect();
        for answer in answers(&mut rx, Instant(2_000_000), &sent[1..]) {
            tx.input(Instant(2_000_000), &answer, &mut wire);
        }
        assert!(wire.is_empty());
        assert!(tx.deadline() < tx.rto_at);
        tx.on_timer(tx.deadline().unwrap(), &mut wire);
        assert_eq!(segment(wire.pop().unwrap()).seq(), sent[0].seq());
    }

    #[test]
    fn a_late_segment_costs_no_more_than_its_repeat() {
        let (mut tx, mut rx) = connected(Config::default());
        // A stamp of zero says nothing.
        tx.ts_offset = 1;
        let sent = stream(&mut tx, 8);
        let mut wire = Vec::new();
        for answer in answers(&mut rx, LATER, &sent[1..4]) {
            tx.input(LATER, &answer, &mut wire);
        }
        assert_eq!(wire.len(), 1);
        // The first one arrives after all, and its acknowledgment takes longer
        // than any before.
        for answer in answers(&mut rx, LATER, &sent[..1]) {
            tx.input(Instant(30_000_000), &answer, &mut wire);
        }
        assert_eq!(wire.len(), 1);
        assert_eq!(tx.flight.lost(), 0);
    }

    #[test]
    fn a_loss_is_found_while_the_window_changes() {
        let (mut tx, mut rx) = connected(Config::default());
        let sent = stream(&mut tx, 5);
        let mut wire = Vec::new();
        for (index, mut answer) in (0..).zip(answers(&mut rx, LATER, &sent[1..])) {
            answer.header.window += index;
            tx.input(LATER, &answer, &mut wire);
        }
        assert_eq!(wire.len(), 1);
        assert_eq!(segment(wire.pop().unwrap()).seq(), sent[0].seq());
    }

    #[test]
    fn without_sack_every_loss_of_a_window_is_made_good() {
        let (mut tx, mut rx) = connected(Config::default());
        tx.sack = false;
        rx.sack = false;
        let length = 10 * tx.mss();
        let mut sent = stream(&mut tx, 10);
        let last = sent.split_off(8);
        sent.remove(4);
        sent.remove(0);
        let mut wire = Vec::new();
        for answer in answers(&mut rx, LATER, &sent) {
            assert_eq!(answer.header.options.sack_count, 0);
            tx.input(LATER, &answer, &mut wire);
        }
        assert_eq!(wire.len(), 1);
        for answer in answers(&mut rx, LATER, &last) {
            tx.input(LATER, &answer, &mut wire);
        }
        converse(&mut tx, &mut rx, LATER, wire);
        assert_eq!(rx.readable(), length);
        assert_eq!(tx.stats.total_retrans.0, 2);
        assert_eq!((tx.recovery, tx.cwnd), (None, tx.ssthresh));
    }

    #[test]
    fn a_timeout_sends_all_again_that_did_not_arrive() {
        let (mut tx, mut rx) = connected(Config::default());
        let sent = stream(&mut tx, 10);
        let mut wire = Vec::new();
        for answer in answers(&mut rx, LATER, &sent[3..5]) {
            tx.input(LATER, &answer, &mut wire);
        }
        assert!(wire.is_empty());
        let time = tx.rto_at.unwrap();
        tx.on_timer(time, &mut wire);
        assert_eq!((wire.len(), tx.cwnd), (1, tx.mss()));
        assert_eq!(tx.info(time).ca_state, 4);
        converse(&mut tx, &mut rx, time + Duration::from_millis(1), wire);
        assert_eq!(rx.readable(), 10 * tx.mss());
        assert_eq!(tx.stats.total_retrans.0, 1 + 8);
        // The last acknowledgment is a delayed one.
        let mut wire = Vec::new();
        rx.on_timer(time + Duration::from_secs(1), &mut wire);
        tx.input(time, &segment(wire.pop().unwrap()), &mut wire);
        assert_eq!((tx.recovery, tx.loss), (None, false));
    }

    #[test]
    fn room_is_announced_once_a_third_is_free() {
        let config = Config {
            send_buffer: 20_000,
            ..Config::default()
        };
        let (mut tx, mut rx) = connected(config);
        tx.cwnd = config.send_buffer;
        let data = vec![42; 20_000];
        assert_eq!(tx.write(&data, false), data.len());
        let mut sent = Vec::new();
        tx.output(LATER, &mut sent);
        let sent: Vec<_> = sent.into_iter().map(segment).collect();
        assert!(sent.len() > 10 && tx.flight.memory() > 0);
        // Data that is gone while what is left takes more than there is.
        let answer = &answers(&mut rx, LATER, &sent[..2])[0];
        let mut wire = Vec::new();
        tx.config.send_buffer = tx.queued() - 2 * tx.mss();
        assert_eq!(tx.input(LATER, answer, &mut wire), Events::NONE);
        assert_eq!(tx.send_space(), 0);
        // Some room, for which nobody has to wake up yet.
        let answer = &answers(&mut rx, LATER, &sent[2..4])[0];
        assert_eq!(tx.input(LATER, answer, &mut wire), Events::NONE);
        assert!(tx.send_space() > 0 && !tx.writable());
        let mut at = 4;
        while !tx.writable() {
            let answer = &answers(&mut rx, LATER, &sent[at..at + 2])[0];
            let events = tx.input(LATER, answer, &mut wire);
            assert_eq!(events == Events::WRITABLE, tx.writable());
            at += 2;
        }
        assert!(tx.send_space() * 3 >= tx.config.send_buffer - 3 * tx.mss());
    }

    /// `count` times the MSS that `tx` sends at the start of time, however
    /// small its window is.
    fn burst(tx: &mut Connection, count: usize) -> Vec<Segment> {
        tx.cwnd = count * tx.mss();
        let data = vec![42; count * tx.mss()];
        assert_eq!(tx.write(&data, false), data.len());
        let mut sent = Vec::new();
        tx.output(Instant(0), &mut sent);
        assert_eq!(sent.len(), count);
        sent.into_iter().map(segment).collect()
    }

    /// A device that has yet to send all it gets.
    struct Slow {
        waiting: VecDeque<Packet>,
        memory: Arc<SendMemory>,
        told: Arc<AtomicUsize>,
    }

    struct Told(Arc<AtomicUsize>);

    impl charge::Sender for Told {
        fn has_room(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    impl Output for Slow {
        fn send(&mut self, mut packet: Packet) {
            if !packet.payload.is_empty() {
                let cost = charge::size_of_stream(packet.payload.len());
                packet.charge = Some(self.memory.charge(cost));
            }
            self.waiting.push_back(packet);
        }

        fn has_room(&mut self, limit: impl FnOnce() -> usize) -> bool {
            self.memory.is_below(limit())
        }
    }

    /// What `tx`, which may have a hundred segments on their way, leaves for
    /// a slow device if they come back after `rtt`.
    fn queued(tx: &mut Connection, rtt: Duration) -> (Arc<Told>, Slow) {
        tx.cwnd = 100 * tx.mss();
        tx.srtt = Some(rtt);
        tx.snd_wnd = 1 << 20;
        let data = vec![42; 200 * tx.mss()];
        tx.write(&data, false);
        let told = Arc::new(Told(Arc::default()));
        let sender: Weak<Told> = Arc::downgrade(&told);
        let mut slow = Slow {
            waiting: VecDeque::new(),
            memory: SendMemory::new(sender),
            told: told.0.clone(),
        };
        tx.output(Instant(0), &mut slow);
        (told, slow)
    }

    #[test]
    fn a_slow_device_has_two_packets_waiting() {
        let (mut tx, _) = connected(Config::default());
        let (_sender, mut slow) = queued(&mut tx, Duration::from_millis(200));
        assert_eq!(slow.waiting.len(), 2);
        assert_eq!(slow.told.load(Ordering::Relaxed), 0);
        for sent in 1..20 {
            // Another one takes the place of each that leaves.
            slow.waiting.pop_front();
            assert_eq!(slow.told.load(Ordering::Relaxed), sent);
            tx.on_timer(Instant(0), &mut slow);
            assert_eq!(slow.waiting.len(), 2);
        }
    }

    #[test]
    fn a_fast_connection_has_a_millisecond_of_data_waiting() {
        let (mut tx, _) = connected(Config::default());
        let (_sender, slow) = queued(&mut tx, Duration::from_millis(2));
        // Half of the window, and as much again so that it can double.
        let limit = 100 * tx.mss();
        let cost = charge::size_of_stream(tx.segment_size());
        assert_eq!(slow.waiting.len(), limit.div_ceil(cost));
    }

    #[test]
    fn what_is_lost_waits_behind_new_data_only_for_a_while() {
        let (mut tx, _) = connected(Config::default());
        let (_sender, mut slow) = queued(&mut tx, Duration::from_millis(200));
        while tx.snd_max.since(tx.snd_una) < 8 * tx.segment_size() {
            slow.waiting.pop_front();
            tx.on_timer(Instant(0), &mut slow);
        }
        // Two wait, and there may be four with those that go again.
        tx.recover();
        tx.flight.lose_all();
        tx.output(Instant(1), &mut slow);
        assert_eq!(slow.waiting.len(), 4);
        // Nothing new goes before all that is lost.
        slow.waiting.clear();
        tx.output(Instant(2), &mut slow);
        let next = segment(slow.waiting.pop_front().unwrap()).seq();
        assert!(next < tx.snd_max);
    }

    #[test]
    fn a_loss_goes_out_at_once_and_the_rest_as_there_is_room() {
        let (mut tx, mut rx) = connected(Config::default());
        let sent = burst(&mut tx, 20);
        let mut wire = Vec::new();
        // The first and the third are lost, and most is still on its way.
        let mut arrived = vec![sent[1].clone()];
        arrived.extend_from_slice(&sent[3..5]);
        for answer in answers(&mut rx, LATER, &arrived) {
            tx.input(LATER, &answer, &mut wire);
        }
        assert_eq!(tx.cwnd, 10 * tx.mss());
        assert!(tx.in_flight() > tx.cwnd);
        assert_eq!(wire.len(), 1);
        assert_eq!(segment(wire.pop().unwrap()).seq(), sent[0].seq());
        for answer in answers(&mut rx, LATER, &sent[5..13]) {
            tx.input(LATER, &answer, &mut wire);
        }
        assert_eq!(segment(wire.swap_remove(0)).seq(), sent[2].seq());
    }

    /// Has `rx` take `segments` and `tx` its answers, and returns what that
    /// sends.
    fn pass(tx: &mut Connection, rx: &mut Connection, segments: &[Segment]) -> Vec<Segment> {
        let mut wire = Vec::new();
        for answer in answers(rx, LATER, segments) {
            tx.input(LATER, &answer, &mut wire);
        }
        wire.into_iter().map(segment).collect()
    }

    #[test]
    fn a_needless_recovery_is_taken_back() {
        for ends_before in [false, true] {
            let (mut tx, mut rx) = connected(Config::default());
            let sent = stream(&mut tx, 10);
            let before = (tx.cwnd, tx.ssthresh);
            let last = usize::from(ends_before);
            let repeats = pass(&mut tx, &mut rx, &sent[1..9 + last]);
            assert_eq!(repeats.len(), 1);
            assert_eq!(tx.cwnd, 5 * tx.mss());
            pass(&mut tx, &mut rx, &sent[..1]);
            assert_eq!(tx.recovery.is_none(), ends_before);
            assert!(tx.cwnd < before.0);
            pass(&mut tx, &mut rx, &repeats);
            assert!(tx.cwnd >= before.0);
            assert_eq!((tx.ssthresh, tx.recovery), (before.1, None));
            assert_eq!(tx.undo.cwnd, 0);
        }
    }

    #[test]
    fn a_recovery_that_made_good_a_loss_stays() {
        let (mut tx, mut rx) = connected(Config::default());
        let sent = stream(&mut tx, 10);
        let mut arrived = vec![sent[1].clone()];
        arrived.extend_from_slice(&sent[3..]);
        let repeats = pass(&mut tx, &mut rx, &arrived);
        assert_eq!(repeats.len(), 2);
        // The first was lost, and the third came late.
        pass(&mut tx, &mut rx, &sent[2..3]);
        pass(&mut tx, &mut rx, &repeats);
        assert_eq!((tx.recovery, tx.cwnd), (None, tx.ssthresh));
        assert_eq!(tx.undo.repeated as usize, tx.mss());
        // What is said of the last recovery is not about the next.
        let sent = {
            tx.write(&vec![42; 5 * tx.mss()], false);
            let mut wire = Vec::new();
            tx.output(LATER, &mut wire);
            wire.into_iter().map(segment).collect::<Vec<_>>()
        };
        tx.recover();
        tx.undo.sent_again(tx.mss());
        let (start, end) = (repeats[0].seq(), repeats[0].seq() + repeats[0].len());
        tx.was_needless(start, end);
        assert!(!tx.undo.is_due());
        assert_eq!(sent.len(), 5);
    }

    #[test]
    fn a_recovery_stays_while_a_loss_waits_for_room() {
        let (mut tx, mut rx) = connected(Config::default());
        let sent = burst(&mut tx, 20);
        let mut arrived = vec![sent[1].clone()];
        arrived.extend_from_slice(&sent[3..5]);
        let repeats = pass(&mut tx, &mut rx, &arrived);
        assert_eq!(repeats.len(), 1);
        // The first came late, and the third has not gone out again.
        pass(&mut tx, &mut rx, &[sent[0].clone(), repeats[0].clone()]);
        assert!(tx.undo.is_due());
        assert_eq!(tx.flight.lost(), tx.mss());
        assert!(tx.recovery.is_some());
        assert_eq!(tx.cwnd, 10 * tx.mss());
    }

    #[test]
    fn a_needless_timeout_is_taken_back() {
        let (mut tx, mut rx) = connected(Config::default());
        let sent = stream(&mut tx, 3);
        let before = (tx.cwnd, tx.ssthresh);
        let mut wire = Vec::new();
        tx.on_timer(tx.rto_at.unwrap(), &mut wire);
        assert!(tx.loss);
        assert_eq!(tx.cwnd, tx.mss());
        let repeats: Vec<_> = wire.drain(..).map(segment).collect();
        assert_eq!(repeats.len(), 1);
        // The second arrives before it goes out again, so only the first and
        // what followed it came twice.
        let mut more = pass(&mut tx, &mut rx, &sent);
        more.splice(0..0, repeats);
        pass(&mut tx, &mut rx, &more);
        assert!(tx.cwnd >= before.0);
        assert_eq!((tx.ssthresh, tx.recovery, tx.loss), (before.1, None, false));
    }

    #[test]
    fn a_timeout_in_a_recovery_takes_back_both() {
        let (mut tx, mut rx) = connected(Config::default());
        let sent = stream(&mut tx, 10);
        let before = (tx.cwnd, tx.ssthresh);
        let mut repeats = pass(&mut tx, &mut rx, &sent[1..9]);
        let mut wire = Vec::new();
        tx.on_timer(tx.rto_at.unwrap(), &mut wire);
        assert!(tx.loss && tx.recovery.is_some());
        repeats.extend(wire.into_iter().map(segment));
        assert_eq!(repeats.len(), 2);
        // The last goes out again before it arrives.
        repeats.extend(pass(&mut tx, &mut rx, &sent[..1]));
        assert_eq!(repeats.len(), 3);
        pass(&mut tx, &mut rx, &sent[9..]);
        pass(&mut tx, &mut rx, &repeats);
        assert!(tx.cwnd >= before.0);
        assert_eq!((tx.ssthresh, tx.recovery, tx.loss), (before.1, None, false));
    }

    #[test]
    fn nothing_is_left_of_a_timeout_that_is_taken_back() {
        let (mut tx, _) = connected(Config::default());
        stream(&mut tx, 3);
        tx.on_timer(tx.rto_at.unwrap(), &mut Vec::new());
        tx.take_back();
        assert_eq!((tx.recovery, tx.loss, tx.repeats_now), (None, false, false));
    }

    /// Over a link that loses some segments and holds others back, a recovery is
    /// only taken back when each segment that it sent again arrived twice.
    #[test]
    fn a_loss_is_never_taken_back() {
        let mut random = 7u64;
        let mut one_of = |count: u64| {
            random = random.wrapping_mul(0x5851_f42d_4c95_7f2d).wrapping_add(1);
            (random >> 33).is_multiple_of(count)
        };
        let (mut tx, mut rx) = connected(Config::default());
        // What is on its way to each end, with the millisecond it arrives in.
        let (mut data, mut acks) = (Vec::new(), Vec::new());
        // How often each segment arrived.
        let mut copies = BTreeMap::new();
        let mut sent = Seq(0);
        // What the last recovery sent again, and which one that is.
        let (mut again, mut last) = (Vec::new(), None);
        let (mut taken_back, mut kept) = (0, 0);
        for tick in 1..60_000u64 {
            let now = Instant(tick * 1_000_000);
            let arrived = acks.extract_if(.., |(due, _): &mut (u64, Segment)| *due <= tick);
            let arrived: Vec<_> = arrived.map(|(_, answer)| Some(answer)).collect();
            for answer in arrived.into_iter().chain([None]) {
                let mut wire = Vec::new();
                let had = tx.undo.cwnd > 0;
                match answer {
                    Some(answer) => drop(tx.input(now, &answer, &mut wire)),
                    None => {
                        if tx.deadline().is_some_and(|due| due <= now) {
                            tx.on_timer(now, &mut wire);
                        }
                        // Whole segments, which go out again as they were.
                        let count = (tx.send_space() / tx.mss()).min(20);
                        tx.write(&vec![42; count * tx.mss()], false);
                        tx.output(now, &mut wire);
                    }
                }
                if had && tx.undo.cwnd == 0 {
                    taken_back += 1;
                    for seq in &again {
                        let repeats = again.iter().filter(|other| *other == seq).count();
                        assert!(copies[seq] > repeats, "{seq} was lost");
                    }
                }
                let which = tx.recovery.map(|end| (tx.undo.una, end));
                if which.is_some() && which != last {
                    kept += usize::from(had && tx.undo.cwnd > 0);
                    last = which;
                    again.clear();
                }
                let segments = wire.into_iter().map(segment);
                for segment in segments.filter(|segment| !segment.is_empty()) {
                    if segment.seq() < sent {
                        again.push(segment.seq().0);
                    }
                    sent = sent.max(segment.seq() + segment.len());
                    let late = if one_of(40) { 15 } else { 0 };
                    if !one_of(100) {
                        data.push((tick + 5 + late, segment));
                    }
                }
            }
            let mut answers = Vec::new();
            let arrived = data.extract_if(.., |(due, _)| *due <= tick);
            for (_, segment) in arrived.collect::<Vec<_>>() {
                *copies.entry(segment.seq().0).or_insert(0) += 1;
                rx.input(now, &segment, &mut answers);
            }
            read_all(&mut rx, now, &mut answers);
            if rx.deadline().is_some_and(|due| due <= now) {
                rx.on_timer(now, &mut answers);
            }
            acks.extend(
                answers
                    .into_iter()
                    .map(|answer| (tick + 5, segment(answer))),
            );
        }
        assert!(taken_back > 10 && kept > 100, "{taken_back} {kept}");
    }

    /// Two ends whose round trips took 20 ms.
    fn far_apart(config: Config) -> (Connection, Connection) {
        let (mut tx, rx) = connected(config);
        tx.srtt = Some(Duration::from_millis(20));
        tx.rttvar = 5000;
        (tx, rx)
    }

    /// What `tx` sends when its timer is due, and the time that takes.
    fn expire(tx: &mut Connection) -> (Instant, Vec<Segment>) {
        let now = tx.deadline().unwrap();
        let mut wire = Vec::new();
        tx.on_timer(now, &mut wire);
        (now, wire.into_iter().map(segment).collect())
    }

    /// What `tx` sends once `rx` got `segments` and acknowledged all of them,
    /// also the last, for which it may wait.
    fn deliver(
        tx: &mut Connection,
        rx: &mut Connection,
        now: Instant,
        segments: &[Segment],
    ) -> Vec<Segment> {
        let mut arrived = answers(rx, now, segments);
        if rx.ack_at.is_some() {
            let mut late = Vec::new();
            rx.ack_now = true;
            rx.output(now, &mut late);
            arrived.extend(late.into_iter().map(segment));
        }
        let mut wire = Vec::new();
        for answer in arrived {
            tx.input(now, &answer, &mut wire);
        }
        wire.into_iter().map(segment).collect()
    }

    fn millis(count: u64) -> Instant {
        Instant(count * 1_000_000)
    }

    #[test]
    fn what_asks_a_silent_peer_has_a_timestamp_and_the_window() {
        let config = Config {
            keepalive: true,
            ..Config::default()
        };
        let (mut idle, _) = connected(config);
        let (mut shut, _) = connected(Config::default());
        shut.snd_wnd = 0;
        shut.write(&[42; 10], false);
        shut.output(Instant(0), &mut Vec::new());
        for tx in [&mut idle, &mut shut] {
            let (now, sent) = expire(tx);
            let [probe] = &sent[..] else {
                panic!("{sent:?}");
            };
            assert_eq!((probe.seq(), probe.len()), (tx.snd_una - 1, 0));
            let stamp = (tx.ts_value(now), tx.peer_clock.recent());
            assert_eq!(probe.header.options.timestamp, Some(stamp));
            let window = usize::from(probe.header.window) << tx.rcv_wscale;
            assert_eq!(window, tx.rcv_adv.since(tx.rcv_nxt));
            assert!(window > 0);
        }
    }

    /// A connection that asks after 10 s, and twice more, each 5 s later.
    fn kept_alive(user_timeout: Duration) -> Connection {
        let config = Config {
            keepalive: true,
            keep_idle: Duration::from_secs(10),
            keep_interval: Duration::from_secs(5),
            keep_count: 3,
            user_timeout,
            ..Config::default()
        };
        connected(config).0
    }

    #[test]
    fn the_user_timeout_says_how_long_the_keepalive_asks() {
        for (timeout, seconds) in [(1, 15), (12, 15), (15, 15), (16, 20), (60, 60)] {
            let tx = kept_alive(Duration::from_secs(timeout));
            let (time, error) = time_alone(tx, Instant(0));
            assert_eq!(time.as_secs(), seconds, "{timeout}");
            assert_eq!(error, Some(Error::TimedOut));
        }
    }

    #[test]
    fn a_router_without_a_way_has_the_next_try_come_sooner() {
        let start = Instant(0);
        let (mut tx, _) = connected(Config::default());
        tx.sample_rtt(start, Duration::from_millis(1));
        tx.sack = false;
        stream(&mut tx, 2);
        let una = tx.snd_una;
        let first = tx.deadline().unwrap();
        tx.try_sooner(una);
        assert_eq!(tx.deadline(), Some(first));
        let rto = first.since(start);
        tx.on_timer(first, &mut Vec::new());
        assert_eq!(tx.rto_at, Some(first + 2 * rto));
        // Only of the one that was sent again.
        tx.try_sooner(una + tx.mss);
        assert_eq!(tx.rto_at, Some(first + 2 * rto));
        tx.try_sooner(una);
        tx.try_sooner(una);
        assert_eq!(tx.rto_at, Some(first + rto));

        // However many tries that makes, it lasts as long as without.
        let mut now = first;
        let mut tries = 0;
        while tx.state != State::Closed {
            now = tx.deadline().expect("a timer while it is open");
            tx.on_timer(now, &mut Vec::new());
            tx.try_sooner(una);
            tries += 1;
        }
        assert!((924..930).contains(&now.since(start).as_secs()), "{now:?}");
        assert!(tries > 1000, "{tries}");
        assert_eq!(tx.error(), Some(Error::TimedOut));
    }

    /// A connection whose timer went off for `sent`, its two ends, and when.
    fn timed_out(count: usize, sack: bool) -> (Connection, Connection, Vec<Segment>, Instant) {
        let (mut tx, mut rx) = far_apart(Config::default());
        (tx.sack, rx.sack) = (sack, sack);
        let sent = stream_at(&mut tx, millis(100), count);
        let mut now = millis(100);
        while !tx.loss {
            (now, _) = expire(&mut tx);
        }
        assert_eq!(tx.cwnd, tx.mss);
        (tx, rx, sent, now + Duration::from_millis(1))
    }

    #[test]
    fn a_timeout_before_a_late_answer_takes_nothing() {
        let before = INITIAL_WINDOW * 1448;
        // The timestamp tells it, or an answer to what did not go out again.
        for (sack, timestamps, first) in [(true, true, 1), (false, true, 1), (true, false, 3)] {
            let (mut tx, mut rx, sent, now) = timed_out(6, sack);
            (tx.timestamps, rx.timestamps) = (timestamps, timestamps);
            let sent: Vec<_> = sent
                .into_iter()
                .map(|mut segment| {
                    segment.header.options.timestamp =
                        segment.header.options.timestamp.filter(|_| timestamps);
                    segment
                })
                .collect();
            // Of two answers the first alone would have the rest go out again.
            let answer = answers(&mut rx, now, &sent[..first]).pop().unwrap();
            let mut wire = Vec::new();
            tx.input(now, &answer, &mut wire);
            let what = (sack, timestamps);
            assert!(!tx.loss && tx.recovery.is_none(), "{what:?}");
            assert!(tx.cwnd >= before, "{what:?}: {}", tx.cwnd);
            assert_eq!(tx.ssthresh, usize::MAX, "{what:?}");
            assert_eq!((wire.len(), tx.flight.lost()), (0, 0), "{what:?}");
            // The next answer may be as late.
            assert!(
                tx.rto() > now.since(millis(100)),
                "{what:?}: {:?}",
                tx.rto()
            );
            deliver(&mut tx, &mut rx, now, &sent[first..]);
            assert_eq!((tx.snd_una, tx.recovery), (tx.snd_max, None), "{what:?}");
        }
    }

    #[test]
    fn a_timeout_after_a_loss_counts() {
        for sack in [true, false] {
            // All of it was lost.
            let (mut tx, mut rx, _, now) = timed_out(6, sack);
            let mut again = Vec::new();
            for _ in 0..2 {
                again = expire(&mut tx).1;
            }
            assert_eq!(again.len(), 1);
            let wire = deliver(&mut tx, &mut rx, now + Duration::from_secs(2), &again);
            assert!(tx.loss && !wire.is_empty());
            assert!(tx.cwnd <= 2 * tx.mss && tx.ssthresh == 3 * tx.mss);
        }
        // What was lost first is no news once the timer goes off as well.
        let (mut tx, mut rx) = far_apart(Config::default());
        let sent = stream_at(&mut tx, millis(100), 6);
        let again = deliver(&mut tx, &mut rx, millis(120), &sent[1..4]);
        assert!(tx.recovery.is_some() && !tx.loss && !again.is_empty());
        let ssthresh = tx.ssthresh;
        let mut now = millis(120);
        while !tx.loss {
            (now, _) = expire(&mut tx);
        }
        deliver(&mut tx, &mut rx, now + Duration::from_millis(1), &sent[4..]);
        assert!(tx.loss && tx.ssthresh <= ssthresh);
    }

    #[test]
    fn segments_grow_again_with_the_path() {
        for max_segment in [None, Some(1200)] {
            let (mut tx, mut rx) = connected(Config {
                max_segment,
                ..Config::default()
            });
            let first = tx.mss;
            assert_eq!(first, max_segment.unwrap_or(1460) as usize - TIMESTAMP_LEN);
            let sent = stream(&mut tx, 2);
            // Nothing says that a path takes less.
            assert!(!tx.asks_path(&answers(&mut rx, LATER, &sent)[0]));
            assert!(tx.path_mtu(tx.snd_una, 1000));
            assert_eq!(tx.mss, 1000 - 40 - TIMESTAMP_LEN);

            let mut wire = Vec::new();
            tx.output(LATER, &mut wire);
            let sent: Vec<_> = wire.drain(..).map(segment).collect();
            deliver(&mut tx, &mut rx, LATER, &sent);
            let sent = stream_at(&mut tx, LATER, 2);
            let all = answers(&mut rx, LATER, &sent);
            assert!(tx.asks_path(&all[0]));
            for (mtu, mss) in [(900, 948), (1000, 948), (1100, 1048), (9000, first)] {
                tx.path_takes(mtu);
                assert_eq!(tx.mss, mss, "{mtu}");
            }
            assert!(!tx.asks_path(&all[0]));
            deliver(&mut tx, &mut rx, LATER, &sent);
            assert_eq!(stream_at(&mut tx, LATER, 2)[0].len(), first);
        }
    }

    #[test]
    fn a_syn_without_an_answer_goes_out_each_second_at_first() {
        let all: &[u64] = &[0, 1, 2, 3, 4, 5, 7, 11, 19, 35, 67, 131];
        let ends = [(1, 3), (2, 7), (3, 19), (4, 35), (5, 67), (6, 131)];
        for (syn_retries, end) in ends {
            let config = Config {
                syn_retries,
                ..Config::default()
            };
            let (local, remote) = ("192.0.2.1:1234", "192.0.2.2:5678");
            let (local, remote) = (local.parse().unwrap(), remote.parse().unwrap());
            let start = Instant(0);
            let mut tx = Connection::connect(config, local, remote, Seq(1), 0, start);
            let mut wire = Vec::new();
            let mut times = Vec::new();
            tx.output(start, &mut wire);
            let mut now = start;
            while tx.state != State::Closed {
                times.extend(wire.drain(..).map(|_| now.since(start).as_secs()));
                now = tx.deadline().expect("a timer while it is open");
                tx.on_timer(now, &mut wire);
            }
            times.push(now.since(start).as_secs());
            let last = all.iter().position(|&at| at == end).unwrap();
            assert_eq!(times, all[..=last], "{syn_retries}");
            assert_eq!(tx.error(), Some(Error::TimedOut));
        }
    }

    #[test]
    fn the_answer_to_a_syn_that_was_repeated_times_nothing() {
        for repeats in 0..3 {
            let (local, remote) = ("192.0.2.1:1234", "192.0.2.2:5678");
            let (local, remote) = (local.parse().unwrap(), remote.parse().unwrap());
            let (config, start) = (Config::default(), Instant(0));
            let mut tx = Connection::connect(config, local, remote, Seq(1), 0, start);
            let (mut now, mut wire) = (start, Vec::new());
            tx.output(now, &mut wire);
            for _ in 0..repeats {
                now = tx.deadline().unwrap();
                tx.on_timer(now, &mut wire);
            }
            let syn = segment(wire.pop().unwrap());
            let mut rx = Connection::accept(config, remote, local, &syn, Seq(10), 0, now);
            let mut answer = Vec::new();
            rx.output(now, &mut answer);
            tx.input(now, &segment(answer.pop().unwrap()), &mut Vec::new());
            assert_eq!(tx.state, State::Established);
            assert_eq!(tx.srtt.is_some(), repeats == 0, "{repeats}");
        }
    }

    #[test]
    fn the_user_timeout_ends_a_connect() {
        let config = Config {
            user_timeout: Duration::from_secs(5),
            ..Config::default()
        };
        let connect = || {
            let (local, remote) = ("192.0.2.1:1234", "192.0.2.2:5678");
            let (local, remote) = (local.parse().unwrap(), remote.parse().unwrap());
            let mut tx = Connection::connect(config, local, remote, Seq(1), 0, Instant(0));
            let mut wire = Vec::new();
            tx.output(Instant(0), &mut wire);
            (tx, segment(wire.pop().unwrap()))
        };
        let (tx, _) = connect();
        let (time, error) = time_alone(tx, Instant(0));
        assert_eq!((time.as_secs(), error), (5, Some(Error::TimedOut)));
        // Once it is connected nothing waits, also if both began.
        for is_mutual in [false, true] {
            let (mut tx, syn) = connect();
            let (local, remote) = (tx.local, tx.remote);
            let mut rx = match is_mutual {
                true => Connection::connect(config, remote, local, Seq(10), 0, Instant(0)),
                false => Connection::accept(config, remote, local, &syn, Seq(10), 0, Instant(0)),
            };
            let mut wire = Vec::new();
            rx.output(Instant(0), &mut wire);
            if is_mutual {
                rx.input(Instant(0), &syn, &mut Vec::new());
            }
            converse(&mut rx, &mut tx, Instant(0), wire);
            assert_eq!((tx.state, tx.unacked_since), (State::Established, None));
        }
    }

    #[test]
    fn data_for_a_program_that_shut_both_ways_resets_the_connection() {
        for sends in [true, false] {
            let (mut tx, mut rx) = connected(Config::default());
            let mut wire = Vec::new();
            if !sends {
                rx.shutdown();
                rx.output(LATER, &mut wire);
                assert_eq!(rx.state, State::FinWait1);
            }
            for packet in wire.split_off(0) {
                tx.input(LATER, &segment(packet), &mut wire);
            }
            for packet in wire.split_off(0) {
                rx.input_unread(LATER, &segment(packet), &mut wire);
            }
            let is_open = |rx: &Connection| rx.state.synchronized() && wire.is_empty();
            assert!(is_open(&rx), "{:?}", rx.state);
            // With no room left as well.
            rx.config.receive_buffer = 0;
            let data = stream_at(&mut tx, LATER, 1);
            let events = rx.input_unread(LATER, &data[0], &mut wire);
            if sends {
                assert!(rx.state.synchronized());
                continue;
            }
            assert!(events.has(Events::ERROR) && events.has(Events::CLOSED));
            assert_eq!((rx.state, rx.error()), (State::Closed, Some(Error::Reset)));
            let reset = segment(wire.pop().unwrap());
            assert!(reset.has(Flags::RST) && wire.is_empty());
            tx.input(LATER, &reset, &mut wire);
            assert_eq!((tx.state, tx.error()), (State::Closed, Some(Error::Broken)));
        }
    }

    #[test]
    fn what_a_router_said_is_why_a_silent_connection_ends() {
        let start = Instant(0);
        let sending = || {
            let (mut tx, rx) = connected(Config::default());
            let wire = stream(&mut tx, 2);
            (tx, rx, wire)
        };
        let ends_with = |tx: Connection| time_alone(tx, start).1;

        let (mut tx, ..) = sending();
        let (una, max) = (tx.snd_una, tx.snd_max);
        assert_eq!(tx.unreachable(una, Error::NoRoute), Events::NONE);
        assert_eq!(tx.unreachable(una, Error::NoHost), Events::NONE);
        // Neither of these can be about something that is on its way.
        tx.unreachable(una - 1, Error::NoRoute);
        tx.unreachable(max + 1, Error::NoRoute);
        assert_eq!((tx.state, tx.error()), (State::Established, None));
        assert_eq!(tx.take_error(), None);
        assert_eq!(ends_with(tx), Some(Error::NoHost));

        // `SO_ERROR` tells it once.
        let (mut tx, ..) = sending();
        tx.unreachable(tx.snd_una, Error::NoHost);
        assert_eq!(tx.take_any_error(), Some(Error::NoHost));
        assert_eq!(tx.take_any_error(), None);
        assert_eq!(ends_with(tx), Some(Error::TimedOut));

        // An answer says that the way is there.
        let (mut tx, mut rx, wire) = sending();
        tx.unreachable(tx.snd_una, Error::NoHost);
        let mut answers = Vec::new();
        for segment in wire {
            rx.input(start, &segment, &mut answers);
        }
        for answer in answers {
            tx.input(start, &segment(answer), &mut Vec::new());
        }
        stream(&mut tx, 1);
        assert_eq!(ends_with(tx), Some(Error::TimedOut));

        let mut tx = kept_alive(Duration::ZERO);
        tx.unreachable(tx.snd_una, Error::NoHost);
        assert_eq!(ends_with(tx), Some(Error::NoHost));

        // It is no reason for an end of another kind.
        let (mut tx, ..) = sending();
        tx.unreachable(tx.snd_una, Error::NoHost);
        tx.abort(&mut Vec::new());
        assert_eq!((tx.state, tx.error()), (State::Closed, None));
    }

    #[test]
    fn data_on_its_way_outlasts_the_keepalive() {
        let (time, error) = time_alone(kept_alive(Duration::ZERO), Instant(0));
        assert_eq!((time.as_secs(), error), (25, Some(Error::TimedOut)));
        let mut tx = kept_alive(Duration::ZERO);
        stream(&mut tx, 1);
        let (time, error) = time_alone(tx, Instant(0));
        assert!(time.as_secs() > 900, "{time:?}");
        assert_eq!(error, Some(Error::TimedOut));
    }

    #[test]
    fn an_answer_may_be_late_on_a_long_way_that_never_varies() {
        let (mut tx, mut rx) = connected(Config::default());
        (tx.sack, rx.sack) = (false, false);
        tx.srtt = Some(Duration::from_millis(300));
        tx.rttvar = 0;
        let sent = stream(&mut tx, 1);
        // The peer may hold its answer back for 200 ms.
        assert_eq!(tx.deadline(), Some(millis(500)));
        deliver(&mut tx, &mut rx, millis(499), &sent);
        assert_eq!((tx.snd_una, tx.stats.total_retrans.0), (tx.snd_max, 0));
    }

    #[test]
    fn a_probe_makes_good_a_loss_at_the_end() {
        let (mut tx, mut rx) = far_apart(Config::default());
        let sent = stream(&mut tx, 4);
        let before = tx.cwnd;
        let (now, probe) = expire(&mut tx);
        assert_eq!(now, millis(42));
        assert_eq!((probe.len(), probe[0].seq()), (1, sent[3].seq()));
        assert_eq!((probe[0].len(), tx.cwnd), (sent[3].len(), before));
        // Only the last was lost, and the others came late. That it was lost
        // shows once more is acknowledged and none came twice.
        let mut all = sent[..3].to_vec();
        all.extend(probe);
        let then = now + Duration::from_millis(20);
        deliver(&mut tx, &mut rx, then, &all);
        assert_eq!((tx.snd_una, tx.retries), (tx.snd_max, 0));
        let more = stream_at(&mut tx, then, 2);
        let before = tx.cwnd;
        deliver(&mut tx, &mut rx, now + Duration::from_millis(40), &more);
        assert_eq!(tx.snd_una, tx.snd_max);
        assert_eq!(tx.ssthresh, before / 2);
        assert_eq!(tx.recovery, None);
    }

    #[test]
    fn timers_wait_for_a_common_step() {
        let (mut tx, mut rx) = far_apart(Config::default());
        assert_eq!(tx.wakes_at(), None);
        let sent = stream(&mut tx, 10);
        assert_eq!(tx.deadline(), Some(millis(42)));
        assert_eq!(tx.wakes_at(), Some(millis(44)));
        // One that is due at a step does not wait for the next.
        let (mut tx, _) = far_apart(Config::default());
        stream_at(&mut tx, millis(2), 10);
        assert_eq!(tx.wakes_at(), Some(millis(44)));
        // What says how much arrived is not held back for longer.
        rx.input(millis(20), &sent[0], &mut Vec::new());
        for segment in &sent[2..] {
            rx.input(millis(20), segment, &mut Vec::new());
        }
        assert!(rx.acks.held_until().is_some());
        assert_eq!(rx.wakes_at(), rx.acks.held_until());
    }

    #[test]
    fn a_probe_shows_what_else_is_lost() {
        let (mut tx, mut rx) = far_apart(Config::default());
        let sent = stream(&mut tx, 6);
        deliver(&mut tx, &mut rx, millis(20), &sent[..2]);
        let (now, probe) = expire(&mut tx);
        assert_eq!(probe[0].seq(), sent[5].seq());
        let then = now + Duration::from_millis(20);
        let mut repeats = deliver(&mut tx, &mut rx, then, &probe);
        assert_eq!(repeats[0].seq(), sent[2].seq());
        assert!(tx.recovery.is_some() && !tx.loss);
        for round in 1..4 {
            let then = then + Duration::from_millis(20 * round);
            repeats = deliver(&mut tx, &mut rx, then, &repeats);
        }
        assert_eq!((tx.snd_una, tx.recovery), (tx.snd_max, None));
    }

    #[test]
    fn a_needless_probe_narrows_nothing() {
        let (mut tx, mut rx) = far_apart(Config::default());
        let sent = stream(&mut tx, 4);
        let before = (tx.cwnd, tx.ssthresh);
        let (now, probe) = expire(&mut tx);
        let then = now + Duration::from_millis(1);
        deliver(&mut tx, &mut rx, then, &sent);
        assert!(tx.probe == Probe::Repeat);
        deliver(&mut tx, &mut rx, then, &probe);
        assert!(tx.probe == Probe::None);
        let more = stream_at(&mut tx, then, 2);
        deliver(&mut tx, &mut rx, then, &more);
        assert_eq!(tx.snd_una, tx.snd_max);
        assert!(tx.cwnd >= before.0);
        assert_eq!(tx.ssthresh, before.1);
        assert!(!tx.flight.is_reordered());
        // One answer may say it along with the rest.
        let (mut tx, mut rx) = far_apart(Config::default());
        let mut all = stream(&mut tx, 4);
        let (now, probe) = expire(&mut tx);
        all.extend(probe);
        let last = answers(&mut rx, now, &all).pop().unwrap();
        tx.input(now, &last, &mut Vec::new());
        assert!(tx.snd_una == tx.snd_max && tx.probe == Probe::None);
    }

    #[test]
    fn a_probe_repeats_one_segment_of_many() {
        let config = Config {
            segment_limit: 65_536,
            ..Config::default()
        };
        let (mut tx, _) = far_apart(config);
        let length = 3 * tx.mss() + 100;
        tx.config.nodelay = true;
        assert_eq!(tx.write(&vec![42; length], false), length);
        let mut wire = Vec::new();
        tx.output(Instant(0), &mut wire);
        let sent: Vec<_> = wire.into_iter().map(segment).collect();
        assert_eq!((sent.len(), sent[0].len()), (1, length));
        let (_, probe) = expire(&mut tx);
        assert_eq!((probe[0].seq(), probe[0].len()), (tx.snd_max - 100, 100));
        // Without the short one it is the last of the others.
        let (mut tx, _) = far_apart(config);
        let length = 3 * tx.mss();
        assert_eq!(tx.write(&vec![42; length], false), length);
        tx.output(Instant(0), &mut Vec::new());
        let (_, probe) = expire(&mut tx);
        assert_eq!(probe[0].seq(), tx.snd_max - tx.mss());
        assert_eq!(probe[0].len(), tx.mss());
    }

    #[test]
    fn what_completes_a_packet_fills_it() {
        let config = Config {
            segment_limit: 65_215,
            ..Config::default()
        };
        let (mut tx, _) = far_apart(config);
        let whole = 65_215 / tx.mss() * tx.mss();
        tx.cwnd = 10 * whole;
        tx.snd_wnd = 10 * whole as u32;
        tx.config.cork = true;
        assert_eq!(tx.completes_packet(), whole);
        assert_eq!(tx.write(&[1; 250], false), 250);
        tx.output(Instant(0), &mut Vec::new());
        assert_eq!(tx.completes_packet(), whole - 250);
        for _ in 0..3 {
            let next = tx.completes_packet();
            tx.write_bytes(Bytes::copy_from(&vec![2; next]), false);
            let mut wire = Vec::new();
            tx.output(Instant(0), &mut wire);
            let sizes: Vec<_> = wire.into_iter().map(|out| segment(out).len()).collect();
            assert_eq!(sizes, [whole]);
            assert_eq!(tx.completes_packet(), whole);
        }
    }

    #[test]
    fn without_offload_a_packet_is_a_segment() {
        let (mut tx, _) = far_apart(Config::default());
        assert_eq!(tx.completes_packet(), tx.mss());
        tx.config.cork = true;
        tx.write(&[1; 1], false);
        assert_eq!(tx.completes_packet(), tx.mss() - 1);
    }

    #[test]
    fn a_probe_is_new_data_if_there_is_some() {
        let (mut tx, mut rx) = far_apart(Config::default());
        let sent = burst(&mut tx, 4);
        assert_eq!(tx.write(&[42; 100], false), 100);
        let (_, probe) = expire(&mut tx);
        assert_eq!((probe.len(), probe[0].len()), (1, 100));
        assert_eq!(probe[0].seq(), sent[3].seq() + sent[3].len());
        assert_eq!(tx.cwnd, 4 * tx.mss());
        // One at a time: what follows is a timeout.
        assert!(!tx.probes_then);
        deliver(&mut tx, &mut rx, LATER, &sent);
        assert!(tx.probe == Probe::New && !tx.probes_then);
        let (_, repeats) = expire(&mut tx);
        assert!(tx.loss);
        assert_eq!(repeats[0].seq(), probe[0].seq());
    }

    #[test]
    fn a_single_segment_has_time_for_a_delayed_answer() {
        let (mut tx, _) = far_apart(Config::default());
        let sent = stream(&mut tx, 1);
        let before = tx.cwnd;
        let (now, probe) = expire(&mut tx);
        // As late as the timeout, which is earlier than that takes.
        assert_eq!(now, millis(0) + tx.rto());
        assert_eq!((probe[0].seq(), tx.cwnd), (sent[0].seq(), before));
        let (then, repeats) = expire(&mut tx);
        assert_eq!(then, now + tx.rto() / 2);
        assert_eq!((repeats.len(), tx.cwnd), (1, tx.mss()));
    }

    #[test]
    fn a_fin_alone_is_asked_for_by_a_probe() {
        let (mut tx, mut rx) = far_apart(Config::default());
        let sent = stream(&mut tx, 3);
        tx.shutdown();
        let mut wire = Vec::new();
        tx.output(Instant(0), &mut wire);
        assert_eq!(wire.len(), 1);
        deliver(&mut tx, &mut rx, millis(1), &sent);
        let (now, probe) = expire(&mut tx);
        assert!(probe[0].has(Flags::FIN) && probe[0].payload.is_empty());
        deliver(&mut tx, &mut rx, now, &probe);
        assert_eq!(tx.snd_una, tx.snd_max);
    }

    #[test]
    fn nothing_is_probed_for_in_a_recovery_or_without_sack() {
        let (mut tx, mut rx) = far_apart(Config::default());
        let sent = stream(&mut tx, 10);
        assert!(tx.probes_then);
        deliver(&mut tx, &mut rx, millis(20), &sent[1..9]);
        assert!(tx.recovery.is_some() && !tx.probes_then);
        assert!(tx.rto_at > Some(millis(200)));
        // Also once part of what was on its way is acknowledged.
        let (mut tx, mut rx) = far_apart(Config::default());
        let sent = stream(&mut tx, 10);
        let mut arrived = vec![sent[1].clone()];
        arrived.extend_from_slice(&sent[3..9]);
        let repeats = deliver(&mut tx, &mut rx, millis(20), &arrived);
        deliver(&mut tx, &mut rx, millis(40), &repeats[..1]);
        assert_eq!(tx.snd_una, sent[2].seq());
        assert!(tx.recovery.is_some() && !tx.probes_then);
        // Or when a gap says that more will be known without one.
        let (mut tx, mut rx) = far_apart(Config::default());
        let sent = stream(&mut tx, 6);
        tx.input(
            millis(20),
            &answers(&mut rx, millis(20), &sent[1..2])[0],
            &mut Vec::new(),
        );
        deliver(
            &mut tx,
            &mut rx,
            millis(20),
            &[sent[3].clone(), sent[0].clone()],
        );
        assert_eq!((tx.snd_una, tx.recovery), (sent[2].seq(), None));
        assert!(!tx.probes_then);
        let (mut tx, _) = far_apart(Config::default());
        tx.sack = false;
        stream(&mut tx, 4);
        assert!(!tx.probes_then);
        assert_eq!(tx.rto_at, Some(millis(0) + tx.rto()));
    }

    #[test]
    fn a_short_end_travels_with_the_full_segments_before_it() {
        let config = Config {
            segment_limit: 65_536,
            ..Config::default()
        };
        let lengths = |tx: &mut Connection, length: usize| {
            assert_eq!(tx.write(&vec![42; length], false), length);
            let mut wire = Vec::new();
            tx.output(Instant(0), &mut wire);
            let lengths = wire.into_iter().map(|packet| segment(packet).len());
            lengths.collect::<Vec<_>>()
        };
        let (mut tx, _) = connected(config);
        let (full, length) = (3 * tx.mss(), 3 * tx.mss() + 100);
        assert_eq!(lengths(&mut tx, length), [length]);
        // That of the next write waits for it, as if it had gone alone.
        assert_eq!(lengths(&mut tx, length), [full]);
        // So does any while the program holds it back.
        let (mut tx, _) = connected(config);
        tx.config.cork = true;
        assert_eq!(lengths(&mut tx, length), [full]);
        assert!(tx.cork_at.is_some());
        // What the window cuts is no end.
        let (mut tx, _) = connected(config);
        tx.cwnd = length;
        assert_eq!(lengths(&mut tx, 2 * full), [full]);
    }

    #[test]
    fn the_short_end_of_a_write_waits_for_another_short_one_only() {
        let (mut tx, mut rx) = connected(Config::default());
        let length = 3 * tx.mss() + 100;
        let write = |tx: &mut Connection| {
            assert_eq!(tx.write(&vec![42; length], false), length);
            let mut wire = Vec::new();
            tx.output(Instant(0), &mut wire);
            wire.into_iter().map(segment).collect::<Vec<_>>()
        };
        let sent = write(&mut tx);
        assert_eq!((sent.len(), sent[3].len()), (4, 100));
        // Of the second write the end waits, until the first one's arrived.
        assert_eq!(write(&mut tx).len(), 3);
        let mut arrived = answers(&mut rx, Instant(0), &sent);
        // The end of the first is acknowledged by a timer.
        let mut late = Vec::new();
        rx.on_timer(rx.deadline().unwrap(), &mut late);
        arrived.extend(late.into_iter().map(segment));
        let mut more = Vec::new();
        for answer in arrived {
            tx.input(Instant(0), &answer, &mut more);
        }
        assert_eq!((more.len(), segment(more.remove(0)).len()), (1, 100));
    }

    #[test]
    fn a_fin_that_goes_out_again_takes_nothing_back() {
        let (mut tx, _) = connected(Config::default());
        let mut wire = Vec::new();
        tx.close(LATER, &mut wire);
        assert!(segment(wire.pop().unwrap()).has(Flags::FIN));
        tx.on_timer(tx.rto_at.unwrap(), &mut wire);
        let fin = segment(wire.pop().unwrap());
        assert!(fin.has(Flags::FIN) && fin.payload.is_empty());
        assert!(tx.loss && !tx.undo.is_due());
    }

    #[test]
    fn the_time_to_wait_begins_when_the_first_goes_out_again() {
        let (mut tx, mut rx) = connected(Config::default());
        let sent = stream(&mut tx, 5);
        let before = tx.rto_at.unwrap();
        let mut wire = Vec::new();
        for answer in answers(&mut rx, LATER, &sent[1..]) {
            tx.input(LATER, &answer, &mut wire);
        }
        assert_eq!(wire.len(), 1);
        assert_eq!(tx.rto_at, Some(before + Duration::from_millis(1)));
    }

    /// How long `tx` goes on without hearing anything, and how it ended.
    fn time_alone(mut tx: Connection, from: Instant) -> (Duration, Option<Error>) {
        let mut wire = Vec::new();
        let mut now = from;
        while tx.state != State::Closed {
            now = tx.deadline().expect("a timer while it is open");
            tx.on_timer(now, &mut wire);
            wire.clear();
        }
        (now.since(from), tx.error)
    }

    #[test]
    fn a_silent_peer_keeps_a_connection_without_a_program_for_less_time() {
        let start = Instant(0);
        // With data on its way, or the FIN alone.
        for bytes in [0, 10_000] {
            let (mut tx, _) = connected(Config::default());
            let mut wire = Vec::new();
            tx.sample_rtt(start, Duration::from_millis(1));
            tx.write(&vec![1; bytes], false);
            tx.output(start, &mut wire);
            tx.close(start, &mut wire);
            let (time, error) = time_alone(tx, start);
            assert!((100..=110).contains(&time.as_secs()), "{bytes}: {time:?}");
            assert_eq!(error, Some(Error::TimedOut));
        }
        // One more try takes twice as long, up to the longest timeout.
        for (orphan_retries, seconds) in [(1, 0), (3, 3), (9, 204), (10, 324)] {
            let (mut tx, _) = connected(Config {
                orphan_retries,
                ..Config::default()
            });
            // So that the first timeout is the shortest there is.
            tx.sample_rtt(start, Duration::ZERO);
            tx.close(start, &mut Vec::new());
            let (time, _) = time_alone(tx, start);
            assert_eq!(time.as_secs(), seconds, "{orphan_retries}: {time:?}");
        }
        // One that a program still has waits for Linux's `tcp_retries2`.
        let (mut tx, _) = connected(Config::default());
        let mut wire = Vec::new();
        tx.sample_rtt(start, Duration::from_millis(1));
        tx.write(&[1; 10_000], false);
        tx.output(start, &mut wire);
        let (time, _) = time_alone(tx, start);
        assert!((900..=1000).contains(&time.as_secs()), "{time:?}");
    }

    #[test]
    fn nothing_goes_out_again_past_the_window() {
        let (mut tx, mut rx) = connected(Config::default());
        let sent = stream(&mut tx, 6);
        let mut answers = answers(&mut rx, LATER, &sent[..5]);
        // The peer took back most of the room that it had shown.
        let last = answers.last_mut().unwrap();
        last.header.window = 1;
        tx.input(LATER, last, &mut Vec::new());
        tx.snd_wnd = 100;
        let mut wire = Vec::new();
        tx.flight.lose_all();
        tx.output(LATER, &mut wire);
        assert_eq!(wire.len(), 1);
        assert_eq!(segment(wire.pop().unwrap()).len(), 100);
    }

    #[test]
    fn the_end_drops_what_did_not_go_out_and_keeps_what_came_in() {
        let (mut tx, mut rx) = connected(Config::default());
        for sent in burst(&mut rx, 1) {
            tx.input(LATER, &sent, &mut Vec::new());
        }
        let came = tx.readable();
        assert_eq!(tx.write(&[7; 100_000], false), 100_000);
        assert!(came > 0 && tx.memory() > 100_000);
        let mut wire = Vec::new();
        rx.abort(&mut wire);
        let reset = segment(wire.pop().unwrap());
        tx.input(LATER, &reset, &mut Vec::new());
        assert_eq!((tx.state(), tx.send.kept()), (State::Closed, 0));
        assert_eq!(tx.queued(), 100_000);
        assert_eq!(tx.read(came).unwrap().len(), came);
        assert_eq!(tx.memory(), 0);
    }

    #[test]
    fn records_take_room_from_the_send_buffer() {
        let (mut tx, _) = connected(Config::default());
        stream(&mut tx, 10);
        let records = 10 * 16;
        let free = tx.config.send_buffer - 10 * tx.mss();
        assert_eq!(tx.send_space(), free - records);
    }

    #[test]
    fn without_memory_only_what_a_reader_waits_for_comes_in() {
        let (mut tx, mut rx) = connected(Config::default());
        let sent = burst(&mut tx, 6);
        let mss = tx.mss();
        let kept = |rx: &Connection| (rx.readable(), rx.receive.held());
        let (start, mut wire) = (rx.rcv_nxt, Vec::new());
        rx.is_short = true;
        // A hole at the front: nothing past it comes in, but it is answered.
        for past in &sent[1..3] {
            rx.input(LATER, past, &mut wire);
            assert_eq!(kept(&rx), (0, 0));
            assert_eq!(segment(wire.pop().unwrap()).header.ack, start.0);
        }
        // The first that the program waits for does, and no other until it reads.
        assert_eq!(rx.input(LATER, &sent[0], &mut wire), Events::READABLE);
        assert_eq!(kept(&rx), (mss, mss));
        wire.clear();
        assert!(!rx.is_worth_reading(0, 1));
        assert!(rx.is_worth_reading(mss, 2 * mss));
        assert_eq!(rx.input(LATER, &sent[1], &mut wire), Events::READABLE);
        assert_eq!(kept(&rx), (mss, mss));
        assert_eq!(segment(wire.pop().unwrap()).header.ack, (start + mss).0);
        assert_eq!(rx.read(mss).unwrap().len(), mss);
        rx.input(LATER, &sent[1], &mut wire);
        assert_eq!(kept(&rx), (mss, mss));
        // What was past a hole before memory ran out comes with what fills it.
        rx.is_short = false;
        rx.input(LATER, &sent[3], &mut wire);
        rx.is_short = true;
        assert_eq!(rx.read(mss).unwrap().len(), mss);
        rx.input(LATER, &sent[2], &mut wire);
        assert_eq!(kept(&rx), (2 * mss, 2 * mss));
    }

    #[test]
    fn little_is_worth_reading_once_the_window_is_closed() {
        let (mut tx, mut rx) = connected(Config {
            receive_buffer: 32 << 10,
            ..Config::default()
        });
        let window = |rx: &Connection| rx.rcv_adv.since(rx.rcv_nxt);
        let count = window(&rx) / tx.mss();
        for segment in burst(&mut tx, count) {
            assert!(!rx.is_worth_reading(rx.readable(), 1 << 30));
            rx.input(LATER, &segment, &mut Vec::new());
            assert!(rx.is_worth_reading(rx.readable(), rx.readable()));
        }
        assert!(window(&rx) <= rx.rcv_mss as usize);
        assert!(rx.is_worth_reading(rx.readable(), 1 << 30));
    }

    #[test]
    fn without_memory_a_little_goes_out_and_its_answer_makes_room() {
        let (mut tx, mut rx) = connected(Config::default());
        tx.is_short = true;
        assert_eq!(tx.write(&[7; 100_000], false), LEAST_SEND);
        assert_eq!(tx.send_space(), 0);
        assert!(!tx.writable());
        let mut sent = Vec::new();
        tx.output(LATER, &mut sent);
        let sent: Vec<_> = sent.into_iter().map(segment).collect();
        let mut events = Events::NONE;
        for answer in answers(&mut rx, LATER, &sent) {
            events |= tx.input(LATER, &answer, &mut Vec::new());
        }
        assert!(events.has(Events::WRITABLE) && tx.writable());
        tx.is_short = false;
        assert_eq!(tx.write(&[7; 100_000], false), 100_000);
    }

    #[test]
    fn without_sack_what_arrived_past_a_gap_is_counted_once() {
        let (mut tx, mut rx) = connected(Config::default());
        tx.sack = false;
        rx.sack = false;
        let sent = burst(&mut tx, 12);
        let mut arrived = sent[1..4].to_vec();
        arrived.extend_from_slice(&sent[5..9]);
        let mut wire = Vec::new();
        for answer in answers(&mut rx, LATER, &arrived) {
            tx.input(LATER, &answer, &mut wire);
        }
        // The first answer says how wide the window is, so it does not count.
        assert_eq!(tx.dupacks, 6);
        // The first arrives. Those up to the next gap are no longer past one.
        let repeat = segment(wire.swap_remove(0));
        for answer in answers(&mut rx, LATER, &[repeat]) {
            tx.input(LATER, &answer, &mut wire);
        }
        assert_eq!(tx.dupacks, 3);
        assert_eq!(tx.flight.in_flight() - tx.in_flight(), 3 * tx.mss());
    }

    /// `count` full segments for `rx`, and how many of them each answer
    /// acknowledges. The program reads nothing.
    fn arrive(rx: &mut Connection, now: Instant, segments: &[Segment]) -> Vec<usize> {
        let mut wire = Vec::new();
        for segment in segments {
            rx.input(now, segment, &mut wire);
        }
        let base = segments[0].seq();
        let covered = |packet| segment(packet).ack().since(base) / rx.mss();
        wire.into_iter().map(covered).collect()
    }

    #[test]
    fn a_read_acknowledges_all_that_came_before_it() {
        let (mut tx, mut rx) = connected(Config::default());
        // The handshake told of less than half the buffer, which the first
        // read would make up for.
        rx.ack_now = true;
        rx.output(LATER, &mut Vec::new());
        let sent = burst(&mut tx, 12);
        // Nothing waits when the second comes, so the peer may send as much
        // again.
        let mut wire = Vec::new();
        rx.input(LATER, &sent[0], &mut wire);
        assert_eq!(read_all(&mut rx, LATER, &mut wire), rx.mss());
        assert!(wire.is_empty());
        assert_eq!(arrive(&mut rx, LATER, &sent[1..12]), []);
        read_all(&mut rx, LATER, &mut wire);
        assert_eq!(wire.len(), 1);
        let answer = segment(wire.pop().unwrap());
        assert_eq!(answer.ack(), sent[11].seq() + rx.mss());
        assert_eq!(rx.deadline(), None);
    }

    #[test]
    fn a_program_that_does_not_read_owes_an_acknowledgment() {
        let config = Config {
            receive_buffer: 64 << 10,
            ..Config::default()
        };
        let (mut tx, mut rx) = connected(config);
        let count = (64 << 10) / rx.mss();
        let sent = burst(&mut tx, count);
        assert_eq!(arrive(&mut rx, LATER, &sent), []);
        let due = rx.deadline().unwrap();
        assert!(due.since(LATER) <= Duration::from_millis(40));
        let mut wire = Vec::new();
        rx.on_timer(due, &mut wire);
        let told = segment(wire.pop().unwrap());
        assert_eq!(told.ack(), sent[count - 1].seq() + rx.mss());
        assert!(usize::from(told.header.window) << 7 < rx.mss());
        // Little room is not worth telling, much is.
        rx.read(rx.mss()).unwrap();
        assert!(!rx.answer_read());
        read_all(&mut rx, due, &mut wire);
        let told = segment(wire.pop().unwrap());
        assert_eq!(usize::from(told.header.window) << 7, 64 << 10);
    }

    #[test]
    fn the_first_segments_and_those_after_a_pause_are_acknowledged_at_once() {
        let (mut tx, mut rx) = connected(Config::default());
        rx.quick_ack(true);
        let sent = burst(&mut tx, 24);
        let each: Vec<_> = (1..=16).collect();
        assert_eq!(arrive(&mut rx, LATER, &sent[..20]), each);
        let mut wire = Vec::new();
        read_all(&mut rx, LATER, &mut wire);
        let long = LATER + rx.rto() + Duration::from_millis(1);
        assert_eq!(arrive(&mut rx, long, &sent[20..23]), [1, 2, 3]);
    }

    #[test]
    fn an_answer_takes_the_acknowledgment_along() {
        let (mut tx, mut rx) = connected(Config::default());
        rx.quick_ack(true);
        for turn in 0..5 {
            let mut wire = Vec::new();
            tx.write(b"question", false);
            tx.output(LATER, &mut wire);
            let mut said = Vec::new();
            rx.input(LATER, &segment(wire.pop().unwrap()), &mut said);
            read_all(&mut rx, LATER, &mut said);
            // Only the first time nothing is known of the program.
            assert_eq!(said.len(), usize::from(turn == 0));
            rx.write(b"answer", false);
            rx.output(LATER, &mut said);
            assert_eq!(rx.deadline(), rx.rto_at);
            for packet in said {
                tx.input(LATER, &segment(packet), &mut wire);
            }
            read_all(&mut tx, LATER, &mut wire);
            wire.clear();
            tx.ack_now = true;
            tx.output(LATER, &mut wire);
            rx.input(LATER, &segment(wire.pop().unwrap()), &mut Vec::new());
        }
        assert!(!rx.acks_quickly());
    }

    #[test]
    fn the_end_of_a_write_is_acknowledged_once_it_is_read() {
        let (mut tx, mut rx) = connected(Config::default());
        rx.quick_ack(true);
        rx.acks.calm();
        rx.acks.sent(LATER, false);
        for data in [&[42; 9000][..], b"end"] {
            tx.write(data, false);
        }
        let mut sent = Vec::new();
        tx.cwnd = 20 * tx.mss();
        tx.output(LATER, &mut sent);
        let mut wire = Vec::new();
        for packet in sent {
            rx.input(LATER, &segment(packet), &mut wire);
            rx.acks.calm();
        }
        wire.clear();
        read_all(&mut rx, LATER, &mut wire);
        assert_eq!(segment(wire.pop().unwrap()).ack(), rx.rcv_nxt);
    }

    #[test]
    fn a_program_that_waits_for_more_has_it_acknowledged() {
        let config = Config {
            low_water: 9000,
            ..Config::default()
        };
        let (mut tx, mut rx) = connected(config);
        let sent = burst(&mut tx, 10);
        assert_eq!(arrive(&mut rx, LATER, &sent), [2, 4, 6]);
    }

    #[test]
    fn what_comes_past_a_gap_is_acknowledged_at_once_and_then_together() {
        let (mut tx, mut rx) = connected(Config::default());
        let sent = burst(&mut tx, 14);
        rx.srtt = Some(Duration::from_millis(1));
        let answers = arrive(&mut rx, LATER, &sent[1..12]);
        assert_eq!(answers.len(), 3);
        let until = LATER + Duration::from_micros(330);
        assert_eq!(rx.deadline(), Some(until));
        let mut wire = Vec::new();
        rx.on_timer(until, &mut wire);
        let told = segment(wire.pop().unwrap());
        assert_eq!(told.ack(), sent[0].seq());
        assert_eq!(
            told.header.options.sack_blocks()[0],
            (sent[1].seq().0, sent[12].seq().0)
        );
        // What was there already, and what fills the gap, at once.
        assert_eq!(arrive(&mut rx, until, &sent[5..6]).len(), 1);
        assert_eq!(arrive(&mut rx, until, &sent[..1]), [12]);
        assert_eq!(rx.deadline(), None);
    }
}
