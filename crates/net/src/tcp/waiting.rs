//! What stands in for a connection that has nothing left to do but to answer
//! late segments: in `TIME_WAIT`, or in `FIN_WAIT_2` once no program has it
//! open. It keeps what those answers need and nothing else, as there can be
//! very many of them. The rules are those of RFC 9293 and RFC 6191, where
//! Linux has them.

use core::time::Duration;

use super::{
    build,
    conn::OBJECTION_INTERVAL,
    parts::{check, is_past, is_within, Wrong},
    paws::PeerClock,
    Segment, Seq,
};
use crate::{
    bytes::{Packet, Payload},
    ip::Route,
    time::Instant,
    wire::tcp::{self, Flags, Options, MAX_WINDOW_SCALE},
};

/// Linux's `TCP_TIMEWAIT_LEN`.
pub(super) const TIME_WAIT: Duration = Duration::from_secs(60);

/// How far past the last sequence number of a connection the next one with the
/// same addresses starts: more than a window without a scale.
const APART: usize = 65535 + 2;

/// What a segment to the addresses of a [`Waiting`] calls for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reply {
    Nothing,
    /// [`Waiting::acknowledgment`] goes out.
    Acknowledge,
    /// The wait is over.
    End,
    /// The wait is over, and a reset answers the segment.
    Reset,
    /// The segment asks for a new connection, which a listener may take in
    /// place of the old one, and which begins at this sequence number. Without
    /// a listener an acknowledgment goes out.
    Begin(Seq),
}

/// Lists the fields that both have as they are.
macro_rules! parts {
    ($($(#[$about:meta])* $name:ident: $kind:ty,)*) => {
        pub struct Waiting {
            $($(#[$about])* pub(super) $name: $kind,)*
        }

        /// All that a [`Waiting`] consists of. The meaning of each part is there.
        #[derive(Clone, Debug, PartialEq)]
        pub struct WaitingParts {
            /// When it was this.
            pub at: Instant,
            $(pub $name: $kind,)*
        }

        impl Waiting {
            /// What it consists of at `now`.
            pub fn parts(&self, now: Instant) -> WaitingParts {
                let &Waiting { $($name,)* } = self;
                WaitingParts { at: now, $($name,)* }
            }

            /// The one that consisted of `parts`, to go on as if nothing had been.
            pub fn from_parts(parts: WaitingParts) -> Result<Waiting, Wrong> {
                let WaitingParts { at, $($name,)* } = parts;
                let waiting = Waiting { $($name,)* };
                waiting.check(at)?;
                Ok(waiting)
            }
        }
    };
}

parts! {
    snd_nxt: Seq,
    rcv_nxt: Seq,
    /// How far past `rcv_nxt` the peer may send.
    window: u32,
    window_scale: u8,
    /// The peer has not closed yet: `FIN_WAIT_2`.
    is_half_open: bool,
    timestamps: bool,
    ts_offset: u32,
    peer_clock: PeerClock,
    /// When both ends had closed.
    since: Instant,
    until: Instant,
    /// The last answer to a segment that was not as it should be.
    objected_at: Option<Instant>,
}

impl Waiting {
    /// Fails if something would break that it does later on.
    fn check(&self, now: Instant) -> Result<(), Wrong> {
        check(self.window_scale <= MAX_WINDOW_SCALE, "window scale")?;
        let past = [
            Some(self.peer_clock.taken_at),
            Some(self.since),
            self.objected_at,
        ];
        let is_right = past.into_iter().flatten().all(|at| is_past(at, now));
        check(is_right, "time of something that happened")?;
        // A program says how long half a connection may last.
        let is_right = self.is_half_open || is_within(self.until, now, TIME_WAIT);
        check(is_right, "timer")
    }

    /// When the wait is over.
    pub fn until(&self) -> Instant {
        self.until
    }

    /// Whether the peer may still send, `FIN_WAIT_2`.
    pub fn is_half_open(&self) -> bool {
        self.is_half_open
    }

    /// Where the next connection with the same addresses starts, past anything
    /// that this one sent.
    pub fn next_iss(&self) -> Seq {
        match self.snd_nxt + APART {
            Seq(0) => Seq(1),
            next => next,
        }
    }

    /// Whether a program here may connect with the same addresses: timestamps
    /// tell the segments of both apart, and those of the old one had `delay` to
    /// arrive.
    pub fn may_be_replaced(&self, now: Instant, delay: Duration) -> bool {
        self.timestamps && !self.is_half_open && now.since(self.since) > delay
    }

    /// Whether timestamps tell the segments of this connection from those of
    /// the next, which lets a program that asks for exactly these addresses
    /// have them at once.
    pub fn has_timestamps(&self) -> bool {
        self.timestamps
    }

    /// Takes a segment. A reset ends `TIME_WAIT` unless `resists`, which is
    /// what RFC 1337 asks for.
    pub fn input(&mut self, now: Instant, segment: &Segment, resists: bool) -> Reply {
        let has = |flag| segment.has(flag);
        let stamp = segment.header.options.timestamp;
        let stamp = stamp.map(|(value, _)| value).filter(|_| self.timestamps);
        let age = stamp.map_or(0, |value| match has(Flags::RST) {
            true => self.peer_clock.age_of_reset(value, now),
            false => self.peer_clock.age(value, now),
        });
        let is_old = age > 0;
        let (start, end) = (segment.seq(), segment.seq() + segment.len());
        if self.is_half_open {
            if is_old || !self.is_in_window(start, end) {
                return self.object(now, segment);
            }
            if has(Flags::RST) {
                return Reply::End;
            }
            if has(Flags::SYN) && start >= self.rcv_nxt {
                return Reply::Reset;
            }
            if !has(Flags::ACK) || end <= self.rcv_nxt || segment.is_empty() {
                return Reply::Nothing;
            }
            // Nobody is left to read data.
            if !has(Flags::FIN) || end != self.rcv_nxt + 1 {
                return Reply::Reset;
            }
            self.is_half_open = false;
            self.rcv_nxt = end;
            if let Some(value) = stamp {
                self.peer_clock.set(value, now);
            }
            self.since = now;
            self.until = now + TIME_WAIT;
            return Reply::Acknowledge;
        }
        if !is_old && start == self.rcv_nxt && (segment.is_empty() || has(Flags::RST)) {
            if has(Flags::RST) {
                if !resists {
                    return Reply::End;
                }
            } else {
                self.until = now + TIME_WAIT;
            }
            if let Some(value) = stamp {
                self.peer_clock.set(value, now);
            }
            return Reply::Nothing;
        }
        let asks = has(Flags::SYN) && !has(Flags::RST) && !has(Flags::ACK);
        if asks && !is_old && (start > self.rcv_nxt || age < 0) {
            return Reply::Begin(self.next_iss());
        }
        if has(Flags::RST) {
            return Reply::Nothing;
        }
        // A SYN without an acknowledgment can be from a new connection whose
        // number happens to be lower, for which the wait gets no longer.
        if is_old || has(Flags::ACK) {
            self.until = now + TIME_WAIT;
        }
        self.object(now, segment)
    }

    fn is_in_window(&self, start: Seq, end: Seq) -> bool {
        let edge = self.rcv_nxt + self.window as usize;
        start == self.rcv_nxt || end > self.rcv_nxt && start < edge || start == edge && start == end
    }

    /// Answers what does not fit. Two ends that each object to what the other
    /// says would go on for ever without a limit.
    fn object(&mut self, now: Instant, segment: &Segment) -> Reply {
        let is_data = !segment.is_empty() && !segment.has(Flags::SYN);
        let is_soon = |at: Instant| now.since(at) < OBJECTION_INTERVAL;
        if !is_data {
            if self.objected_at.is_some_and(is_soon) {
                return Reply::Nothing;
            }
            self.objected_at = Some(now);
        }
        Reply::Acknowledge
    }

    /// What says to the peer how far the connection got, to go along `route`.
    pub fn acknowledgment(&self, now: Instant, route: &Route, ports: (u16, u16)) -> Packet {
        let time = (now.millis() as u32).wrapping_add(self.ts_offset);
        let header = tcp::Header {
            src_port: ports.0,
            dst_port: ports.1,
            seq: self.snd_nxt.0,
            ack: self.rcv_nxt.0,
            flags: Flags::ACK,
            window: (self.window >> self.window_scale).min(65535) as u16,
            options: Options {
                timestamp: self.timestamps.then(|| (time, self.peer_clock.recent())),
                ..Options::default()
            },
            ..tcp::Header::default()
        };
        build(route, &header, Payload::new())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{bytes::Bytes, ip};

    const SENT: Seq = Seq(5000);
    const TAKEN: Seq = Seq(700);
    const STAMP: u32 = 40;
    const MINUTE: Duration = Duration::from_secs(60);

    fn at(seconds: u64) -> Instant {
        Instant(0) + Duration::from_secs(seconds)
    }

    fn waiting(is_half_open: bool) -> Waiting {
        let mut peer_clock = PeerClock::default();
        peer_clock.set(STAMP, at(0));
        Waiting {
            snd_nxt: SENT,
            rcv_nxt: TAKEN,
            window: 1000 << 7,
            window_scale: 7,
            is_half_open,
            timestamps: true,
            ts_offset: 9,
            peer_clock,
            since: at(0),
            until: at(60),
            objected_at: None,
        }
    }

    /// A segment `past` what was taken, with `data` bytes and a timestamp
    /// `later` than the last.
    fn segment(flags: Flags, past: i32, data: usize, later: i32) -> Segment {
        Segment {
            header: tcp::Header {
                seq: TAKEN.0.wrapping_add_signed(past),
                ack: SENT.0,
                flags,
                options: Options {
                    timestamp: Some((STAMP.wrapping_add_signed(later), 0)),
                    ..Options::default()
                },
                ..tcp::Header::default()
            },
            payload: Payload::from_bytes(Bytes::from_vec(alloc::vec![0; data])),
            size: None,
        }
    }

    const FIN: Flags = Flags(Flags::FIN.0 | Flags::ACK.0);

    #[test]
    fn goes_on_from_its_parts() {
        for is_half_open in [false, true] {
            let mut one = waiting(is_half_open);
            one.input(at(50), &segment(Flags::ACK, -1, 0, 0), false);
            let parts = one.parts(at(51));
            let again = Waiting::from_parts(parts.clone()).unwrap();
            assert_eq!(again.parts(at(51)), parts);
        }
    }

    #[test]
    fn is_not_made_of_wrong_parts() {
        const TIME: &str = "time of something that happened";
        let right = waiting(false).parts(at(1));
        let refuses = |name, change: fn(&mut WaitingParts)| {
            let mut parts = right.clone();
            change(&mut parts);
            assert_eq!(Waiting::from_parts(parts).err(), Some(Wrong(name)));
        };
        refuses("window scale", |parts| parts.window_scale = 15);
        refuses(TIME, |parts| parts.since = at(2));
        refuses(TIME, |parts| parts.objected_at = Some(at(2)));
        refuses(TIME, |parts| parts.peer_clock.taken_at = at(2));
        refuses("timer", |parts| parts.until = at(62));
        // As long as a program likes.
        let mut parts = waiting(true).parts(at(1));
        parts.until = at(900);
        assert!(Waiting::from_parts(parts).is_ok());
    }

    #[test]
    fn a_fin_again_is_acknowledged_and_starts_the_wait_again() {
        let mut waiting = waiting(false);
        let fin = segment(FIN, -1, 0, 0);
        assert_eq!(waiting.input(at(50), &fin, false), Reply::Acknowledge);
        assert_eq!(waiting.until(), at(50) + MINUTE);
        // However often it comes.
        assert_eq!(waiting.input(at(51), &fin, false), Reply::Acknowledge);
        assert_eq!(waiting.until(), at(51) + MINUTE);
    }

    #[test]
    fn not_each_of_many_old_acknowledgments_is_answered() {
        let mut waiting = waiting(false);
        let old = segment(Flags::ACK, -1, 0, 0);
        let (first, soon) = (at(50), at(50) + OBJECTION_INTERVAL / 2);
        assert_eq!(waiting.input(first, &old, false), Reply::Acknowledge);
        assert_eq!(waiting.input(soon, &old, false), Reply::Nothing);
        assert_eq!(waiting.until(), soon + MINUTE);
        let later = first + OBJECTION_INTERVAL;
        assert_eq!(waiting.input(later, &old, false), Reply::Acknowledge);
    }

    #[test]
    fn a_reset_ends_the_wait_unless_it_is_to_resist() {
        for (resists, reply) in [(false, Reply::End), (true, Reply::Nothing)] {
            let mut waiting = waiting(false);
            let reset = |past, later| segment(Flags::RST, past, 0, later);
            for (past, later) in [(1, 0), (-1, 0), (0, -1)] {
                let reply = waiting.input(at(1), &reset(past, later), resists);
                assert_eq!(reply, Reply::Nothing, "{past} {later}");
            }
            assert_eq!(waiting.input(at(1), &reset(0, 0), resists), reply);
            assert_eq!(waiting.until(), at(60));
        }
    }

    #[test]
    fn a_reset_with_an_old_timestamp_counts_once_the_last_one_is_old_too() {
        let old = segment(Flags::RST, 0, 0, -1);
        for half_open in [false, true] {
            let mut waiting = waiting(half_open);
            let reply = waiting.input(at(59), &old, false);
            assert_ne!(reply, Reply::End, "{half_open}");
            assert_eq!(waiting.input(at(60), &old, false), Reply::End);
        }
        // Nothing else does.
        let mut waiting = waiting(false);
        let late = segment(Flags::ACK, 0, 0, -1);
        assert_eq!(waiting.input(at(60), &late, false), Reply::Acknowledge);
    }

    #[test]
    fn a_newer_syn_begins_a_connection_past_the_old_one() {
        for (past, later, begins) in [(1, 0, true), (-1, 0, false), (-1, 1, true), (1, -1, false)] {
            let mut waiting = waiting(false);
            let reply = match begins {
                true => Reply::Begin(SENT + 65537),
                false => Reply::Acknowledge,
            };
            let syn = segment(Flags::SYN, past, 0, later);
            assert_eq!(waiting.input(at(1), &syn, false), reply, "{past} {later}");
            // Only what is surely from the old connection makes it longer.
            let until = if later < 0 { at(61) } else { at(60) };
            assert_eq!(waiting.until(), until, "{past} {later}");
        }
        let mut wraps = waiting(false);
        wraps.snd_nxt = Seq(0u32.wrapping_sub(65537));
        assert_eq!(wraps.next_iss(), Seq(1));
    }

    #[test]
    fn a_half_open_one_takes_a_fin_and_no_data() {
        let mut waiting_one = waiting(true);
        let reply = waiting_one.input(at(5), &segment(FIN, 0, 0, 3), false);
        assert_eq!(reply, Reply::Acknowledge);
        assert!(!waiting_one.is_half_open());
        assert_eq!(waiting_one.until(), at(5) + MINUTE);
        let route = Route {
            src: "192.0.2.1".parse().unwrap(),
            dst: "192.0.2.2".parse().unwrap(),
            ttl: 64,
            tos: 0,
            dont_fragment: true,
            offload: false,
        };
        let packet = waiting_one.acknowledgment(at(5), &route, (1, 2));
        let said = Segment::parse(&ip::parse(packet).unwrap()).unwrap();
        assert_eq!((said.seq(), said.ack()), (SENT, TAKEN + 1));
        assert_eq!(said.header.window, 1000);
        assert_eq!(said.header.options.timestamp, Some((5009, STAMP + 3)));

        for (flags, past, data, reply) in [
            (Flags::ACK, 0, 0, Reply::Nothing),
            (Flags::ACK, 0, 10, Reply::Reset),
            (FIN, 0, 10, Reply::Reset),
            (Flags::SYN, 0, 0, Reply::Reset),
            (Flags::RST, 0, 0, Reply::End),
            (Flags::ACK, -10, 10, Reply::Acknowledge),
        ] {
            let segment = segment(flags, past, data, 0);
            assert_eq!(waiting(true).input(at(5), &segment, false), reply);
        }
    }

    #[test]
    fn a_program_gets_the_addresses_after_the_delay() {
        let second = Duration::from_secs(1);
        assert!(!waiting(false).may_be_replaced(at(1), second));
        assert!(waiting(false).may_be_replaced(at(2), second));
        assert!(!waiting(true).may_be_replaced(at(2), second));
        let mut bare = waiting(false);
        bare.timestamps = false;
        assert!(!bare.may_be_replaced(at(2), second));
    }
}
