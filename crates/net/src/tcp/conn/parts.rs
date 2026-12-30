//! [`Connection`] as its parts, and back.

use alloc::vec::Vec;
use core::{mem, net::SocketAddr, time::Duration};

use super::{
    advertised_mss, Acks, Connection, Probe, Stats, Undo, CORK_TIMEOUT, MAX_RTO, TIMESTAMP_LEN,
};
use crate::{
    bytes::Bytes,
    tcp::{
        ack,
        flight::{Flight, FlightParts},
        parts::{check, is_past, is_within, Wrong},
        paws::PeerClock,
        recv::{ReceiveParts, ReceiveQueue},
        send::SendQueue,
        waiting::TIME_WAIT,
        Config, Error, Room, Seq, State,
    },
    time::Instant,
    wire::tcp::MAX_WINDOW_SCALE,
};

/// What a [`Connection`] has of lists.
struct Queues {
    send: SendQueue,
    receive: ReceiveQueue,
    flight: Flight,
}

/// Lists the fields that both have as they are.
macro_rules! parts {
    ($($name:ident: $kind:ty,)*) => {
        /// All that a [`Connection`] consists of. The meaning of each part is
        /// there.
        #[derive(Clone, Debug, PartialEq)]
        pub struct Parts {
            /// When the connection was this.
            pub at: Instant,
            $(pub $name: $kind,)*
            pub send: Vec<Bytes>,
            pub receive: ReceiveParts,
            pub flight: FlightParts,
        }

        impl Connection {
            /// What it consists of at `now`, with its lists in `room`, or
            /// nothing if that has to grow for them. Its bytes are shared, not
            /// copied.
            pub fn parts(&self, now: Instant, room: &mut Room) -> Option<Parts> {
                let &Connection {
                    $($name,)*
                    // Whoever has data for one says so before.
                    is_short: _,
                    peer_mss: _,
                    ref send,
                    ref receive,
                    ref flight,
                } = self;
                let fits = [send.fits(room), receive.fits(room), flight.fits(room)];
                (fits == [true; 3]).then(|| Parts {
                    at: now,
                    $($name,)*
                    send: send.to_vec(room),
                    receive: receive.parts(room),
                    flight: flight.parts(room),
                })
            }

            /// The connection that consisted of `parts`, to go on as if nothing
            /// had been. It takes the lists out of them.
            pub fn from_parts(parts: &mut Parts) -> Result<Connection, Wrong> {
                let queues = Queues {
                    send: SendQueue::from_vec(mem::take(&mut parts.send))?,
                    receive: {
                        let receive = mem::take(&mut parts.receive);
                        ReceiveQueue::from_parts(receive, parts.rcv_nxt)?
                    },
                    flight: Flight::from_parts(mem::take(&mut parts.flight), parts.at)?,
                };
                Connection::from_rest(parts, queues)
            }

            /// The connection with these `queues`, and the rest of `parts`. It
            /// is never inlined, as a connection takes much of a small stack,
            /// which making the queues needs too.
            #[inline(never)]
            fn from_rest(parts: &Parts, queues: Queues) -> Result<Connection, Wrong> {
                let Parts {
                    at,
                    $($name,)*
                    // The queues are made of these.
                    send: _,
                    receive: _,
                    flight: _,
                } = *parts;
                let Queues {
                    send,
                    receive,
                    flight,
                } = queues;
                let connection = Connection {
                    $($name,)*
                    is_short: false,
                    peer_mss: 0,
                    send,
                    receive,
                    flight,
                };
                connection.check(at)?;
                Ok(connection)
            }
        }
    };
}

parts! {
    config: Config,
    local: SocketAddr,
    remote: SocketAddr,
    state: State,
    ended: State,
    error: Option<Error>,
    iss: Seq,
    snd_una: Seq,
    snd_nxt: Seq,
    snd_max: Seq,
    snd_end: Seq,
    urgent_out: Option<Seq>,
    urgent_in: Option<Seq>,
    urgent_read: bool,
    snd_wnd: u32,
    max_snd_wnd: u32,
    short_end: Seq,
    snd_wl1: Seq,
    snd_wscale: u8,
    fin_wanted: bool,
    hold: bool,
    irs: Seq,
    rcv_nxt: Seq,
    rcv_acked: Seq,
    rcv_adv: Seq,
    rcv_wscale: u8,
    fin_received: bool,
    fin_ahead: Option<Seq>,
    mss: usize,
    adv_mss: u32,
    rcv_mss: u32,
    timestamps: bool,
    peer_clock: PeerClock,
    ts_offset: u32,
    sack: bool,
    came_again: Option<(Seq, Seq)>,
    cwnd: usize,
    ssthresh: usize,
    recovery: Option<Seq>,
    loss: bool,
    undo: Undo,
    repeats_now: bool,
    dupacks: u32,
    srtt: Option<Duration>,
    rttvar: u32,
    rtt_sample: Option<(Seq, Instant)>,
    backoff: u8,
    retries: u8,
    repeats_since: Instant,
    rto_at: Option<Instant>,
    probes_then: bool,
    probe: Probe,
    probe_end: Seq,
    unacked_since: Option<Instant>,
    ack_at: Option<Instant>,
    persist_at: Option<Instant>,
    keepalive_at: Option<Instant>,
    close_at: Option<Instant>,
    cork_at: Option<Instant>,
    persist_probes: u8,
    unanswered_probes: u8,
    objected_at: Option<Instant>,
    keepalive_probes: u8,
    last_heard: Instant,
    ack_now: bool,
    acks: Acks,
    orphaned: bool,
    is_seen: bool,
    stats: Stats,
}

impl Connection {
    /// Fails if something would break that it does later on. Its queues and what
    /// is on its way are in order by themselves.
    fn check(&self, now: Instant) -> Result<(), Wrong> {
        self.check_settings()?;
        self.check_counts()?;
        self.check_times(now)?;
        self.acks.check(now)?;
        if self.state == State::Closed {
            return self.check_closed();
        }
        self.check_sequence()?;
        self.check_congestion()
    }

    fn check_settings(&self) -> Result<(), Wrong> {
        /// What a packet of IP can hold.
        const MOST_PAYLOAD: u32 = 1 << 16;
        /// What every link takes, RFC 791.
        const LEAST_MTU: usize = 68;
        let is_right = self.local.is_ipv4() == self.remote.is_ipv4();
        check(is_right, "pair of addresses")?;
        let buffers = [self.config.send_buffer, self.config.receive_buffer];
        let is_right = buffers.iter().all(|&size| u32::try_from(size).is_ok());
        check(is_right, "size of a buffer")?;
        check(self.config.segment_limit <= MOST_PAYLOAD, "segment limit")?;
        let scales = [self.snd_wscale, self.rcv_wscale];
        let is_right = scales.iter().all(|&scale| scale <= MAX_WINDOW_SCALE);
        check(is_right, "window scale")?;
        check(self.config.mtu >= LEAST_MTU, "MTU of the path")?;
        // Its timer would go off for ever at the same moment.
        let is_right = !self.config.keep_interval.is_zero();
        check(is_right, "keepalive interval")?;
        let overhead = if self.timestamps { TIMESTAMP_LEN } else { 0 };
        let most = advertised_mss(self.remote, self.config.mtu) - overhead;
        check((1..=most).contains(&self.mss), "segment size")
    }

    fn check_counts(&self) -> Result<(), Wrong> {
        /// More bytes than any network carries.
        const MOST: u64 = 1 << 62;
        let stats = &self.stats;
        let counts = [
            stats.bytes_acked,
            stats.bytes_received,
            stats.bytes_sent,
            stats.bytes_retrans,
        ];
        check(counts.iter().all(|&count| count <= MOST), "count of bytes")
    }

    /// Nothing happened after `now`, and no timer waits longer than it can.
    fn check_times(&self, now: Instant) -> Result<(), Wrong> {
        // At the end of the clock a timer would go off for ever at the same
        // moment.
        check(now.0 <= u64::MAX / 2, "clock")?;
        let stats = &self.stats;
        let past = [
            Some(self.peer_clock.taken_at),
            self.rtt_sample.map(|(_, at)| at),
            Some(self.repeats_since),
            self.unacked_since,
            self.objected_at,
            Some(self.last_heard),
            Some(stats.last_data_sent),
            Some(stats.last_data_received),
            Some(stats.last_ack_received),
        ];
        let is_right = past.into_iter().flatten().all(|at| is_past(at, now));
        check(is_right, "time of something that happened")?;
        let time_wait = self.close_at.filter(|_| self.state == State::TimeWait);
        let timers = [
            (self.rto_at, MAX_RTO),
            (self.persist_at, MAX_RTO),
            (self.ack_at, Duration::from_micros(ack::MOST.into())),
            (self.cork_at, CORK_TIMEOUT),
            (time_wait, TIME_WAIT),
        ];
        let is_right = timers
            .into_iter()
            .all(|(at, most)| at.is_none_or(|at| is_within(at, now, most)));
        check(is_right, "timer")?;
        // All round trips were timed by this clock.
        let is_right = self.srtt.is_none_or(|rtt| rtt <= now.since(Instant(0)));
        check(is_right, "round trip time")
    }

    /// Nothing goes out any more, but the program may read what came.
    fn check_closed(&self) -> Result<(), Wrong> {
        let timers = [
            self.rto_at,
            self.unacked_since,
            self.ack_at,
            self.persist_at,
            self.keepalive_at,
            self.close_at,
            self.cork_at,
            self.acks.held_until(),
        ];
        let (una, end) = self.flight.span();
        let is_right = timers.iter().all(Option::is_none) && self.send.is_empty() && una == end;
        check(is_right, "end")
    }

    fn check_sequence(&self) -> Result<(), Wrong> {
        let is_open = self.state.synchronized();
        let is_fin_sent = matches!(
            self.state,
            State::FinWait1 | State::FinWait2 | State::Closing | State::LastAck | State::TimeWait
        );
        // The SYN comes before the first byte, and the FIN after the last.
        let first = match is_open {
            true => self.snd_una,
            false => self.iss + 1,
        };
        let end = self.snd_end + usize::from(is_fin_sent);
        let far = |seq: Seq| seq.0.wrapping_sub(self.snd_una.0) as usize;
        let is_right = far(self.snd_nxt) <= far(self.snd_max)
            && far(self.snd_max) <= far(end)
            && far(end) <= i32::MAX as usize
            && match is_open {
                true => self.snd_nxt == self.snd_max,
                false => self.snd_una == self.iss && far(self.snd_max) <= 1,
            };
        check(is_right, "end of what was sent")?;
        let is_acknowledged = self.snd_una == self.snd_max;
        let is_right = match self.state {
            State::FinWait2 | State::TimeWait => is_acknowledged && self.snd_max == end,
            _ if is_fin_sent => !is_acknowledged && self.snd_max == end,
            _ => true,
        };
        let is_wanted = self.fin_wanted || !is_fin_sent && !self.orphaned;
        check(is_right && is_wanted, "FIN of this end")?;
        let is_received = matches!(
            self.state,
            State::CloseWait | State::Closing | State::LastAck | State::TimeWait
        );
        check(self.fin_received == is_received, "FIN of the peer")?;
        let is_right = self.send.len() == self.snd_end.since(first);
        check(is_right, "queue of bytes to send")?;
        let is_right = self
            .urgent_out
            .is_none_or(|end| self.snd_una < end && end <= self.snd_end);
        check(is_right, "urgent byte")?;
        let is_right = self.flight.span() == (first, self.snd_max.max(first));
        check(is_right, "record of when it was sent")?;
        // Nothing else would ever send it again, or end the connection.
        check(is_acknowledged || self.rto_at.is_some(), "timer")?;
        let ends = self.state == State::TimeWait || self.state == State::FinWait2 && self.orphaned;
        check(self.close_at.is_some() == ends, "timer")?;
        // Nothing would take this back in the others.
        let is_right = is_open && self.state != State::TimeWait || self.acks.held_until().is_none();
        check(is_right, "timer")
    }

    fn check_congestion(&self) -> Result<(), Wrong> {
        /// More than twice any send buffer.
        const MOST: usize = 1 << 34;
        let windows = [self.snd_wnd, self.max_snd_wnd];
        let is_right = windows.iter().all(|&window| i32::try_from(window).is_ok());
        check(is_right, "window of the peer")?;
        check((1..=MOST).contains(&self.cwnd), "congestion window")?;
        let is_right = match self.ssthresh {
            // What a recovery ends with.
            usize::MAX => self.recovery.is_none(),
            ssthresh => (1..=MOST).contains(&ssthresh),
        };
        check(is_right, "slow start threshold")?;
        let is_right = match self.recovery {
            Some(until) => self.snd_una < until && until <= self.snd_max,
            None => !self.loss,
        };
        check(is_right, "recovery")
    }
}
