//! What a TCP connection is doing, as its packets tell one who only looks on:
//! the states of RFC 9293 as both ends must be in, and the windows that say
//! which segments belong, after Guido van Rooij's "Real Stateful TCP Packet
//! Filtering in IP Filter".

use net::wire::tcp::{Flags, Header};

/// `TCP_CONNTRACK_*`
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum State {
    #[default]
    None = 0,
    SynSent = 1,
    SynReceived = 2,
    Established = 3,
    FinWait = 4,
    CloseWait = 5,
    LastAck = 6,
    TimeWait = 7,
    Close = 8,
    /// Both ends sent a SYN.
    SynSentBoth = 9,
}

impl State {
    pub const COUNT: usize = 10;

    pub fn from_number(number: u8) -> Option<State> {
        const ALL: [State; State::COUNT] = [
            State::None,
            State::SynSent,
            State::SynReceived,
            State::Established,
            State::FinWait,
            State::CloseWait,
            State::LastAck,
            State::TimeWait,
            State::Close,
            State::SynSentBoth,
        ];
        ALL.get(usize::from(number)).copied()
    }

    /// As `/proc/net/nf_conntrack` names it.
    pub fn name(self) -> &'static str {
        match self {
            State::None => "NONE",
            State::SynSent => "SYN_SENT",
            State::SynReceived => "SYN_RECV",
            State::Established => "ESTABLISHED",
            State::FinWait => "FIN_WAIT",
            State::CloseWait => "CLOSE_WAIT",
            State::LastAck => "LAST_ACK",
            State::TimeWait => "TIME_WAIT",
            State::Close => "CLOSE",
            State::SynSentBoth => "SYN_SENT2",
        }
    }
}

/// `IP_CT_TCP_FLAG_*`
pub mod flag {
    pub const WINDOW_SCALE: u8 = 1;
    pub const SACK: u8 = 2;
    /// It sent a FIN.
    pub const CLOSING: u8 = 4;
    /// Every segment of it is in the window.
    pub const LIBERAL: u8 = 8;
    /// Its ACK may be for data that nobody saw.
    pub const UNACKNOWLEDGED: u8 = 0x10;
    pub const MAX_ACK_SET: u8 = 0x20;
}

/// What one end sent and may send.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct End {
    /// The sequence number after the last byte it sent.
    pub(super) sent: u32,
    /// The last sequence number the other end lets it send.
    pub(super) allowed: u32,
    /// The largest window it offered.
    pub(super) window: u32,
    /// The largest acknowledgment it sent.
    pub(super) acknowledged: u32,
    pub scale: u8,
    pub flags: u8,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Tcp {
    pub state: State,
    pub ends: [End; 2],
    /// The last segment: several alike are retransmissions.
    pub(super) last: Last,
    pub(super) retransmitted: u8,
    /// Each end began the connection on its own.
    pub(super) simultaneous: bool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct Last {
    pub(super) reply: bool,
    pub(super) flags: u8,
    pub(super) seq: u32,
    pub(super) ack: u32,
    pub(super) end: u32,
    pub(super) window: u16,
    /// What a SYN says its sender can do.
    pub(super) scale: u8,
    pub(super) offers: u8,
}

/// How long a connection may be silent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Wait {
    /// As long as its state allows.
    Usual,
    /// Less, as one end repeats itself or takes nothing more.
    Retransmitted,
    /// Less, as one end has not answered yet.
    Unacknowledged,
    /// As long as one that was reset.
    Reset,
}

/// What to make of a reset.
enum Reset {
    /// It closes the connection, wherever its sequence number is.
    Closes,
    /// It closes the connection if it is in the window.
    InWindow,
    /// Its receiver may ask its sender to confirm it, and the connection
    /// stays until then.
    Doubtful,
    Invalid,
}

/// What a segment is to its connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Seen {
    /// It is part of it, which is now in this state.
    Good {
        state: State,
        /// The connection was in another state.
        changed: bool,
        /// Both ends have spoken and one acknowledged the other.
        assured: bool,
        wait: Wait,
    },
    /// It belongs to it, but says nothing.
    Ignored,
    /// It cannot be one of it.
    Invalid,
    /// It begins a new connection in the place of an old one.
    Reopens,
}

/// The least window that a peer who forgot much is given.
const LEAST_WINDOW: u32 = 66_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Segment {
    Syn,
    SynAck,
    Fin,
    Ack,
    Reset,
    /// Without a flag that any segment must have.
    Bare,
}

fn segment(flags: Flags) -> Segment {
    match flags {
        _ if flags.has(Flags::RST) => Segment::Reset,
        _ if flags.has(Flags::SYN | Flags::ACK) => Segment::SynAck,
        _ if flags.has(Flags::SYN) => Segment::Syn,
        _ if flags.has(Flags::FIN) => Segment::Fin,
        _ if flags.has(Flags::ACK) => Segment::Ack,
        _ => Segment::Bare,
    }
}

/// Whether no sane stack sends these flags together.
pub fn absurd(flags: Flags) -> bool {
    let core = flags.0 & !(Flags::PSH.0 | Flags::URG.0);
    let syn = Flags::SYN.0;
    let (fin, rst, ack) = (Flags::FIN.0, Flags::RST.0, Flags::ACK.0);
    !matches!(core, f if f == syn || f == syn | ack || f == rst || f == rst | ack
        || f == fin | ack || f == ack)
}

enum Move {
    To(State),
    Ignore,
    Invalid,
}

/// Where a segment takes a connection.
fn next(state: State, reply: bool, segment: Segment) -> Move {
    use Move::{Ignore, Invalid, To};
    use State::*;
    match (segment, reply, state) {
        (Segment::Reset, false, None) | (Segment::Bare, ..) => Invalid,
        (Segment::Reset, ..) => To(Close),

        (Segment::Syn, false, None | SynSent | TimeWait | Close) => To(SynSent),
        (Segment::Syn, _, SynSentBoth) => To(SynSentBoth),
        (Segment::Syn, false, _) => Ignore,
        (Segment::Syn, true, SynSent) => To(SynSentBoth),
        (Segment::Syn, true, TimeWait) => To(SynSent),
        (Segment::Syn, true, _) => Invalid,

        (Segment::SynAck, _, SynSentBoth) => To(SynReceived),
        (Segment::SynAck, false, SynReceived) => To(SynReceived),
        (Segment::SynAck, false, _) | (Segment::SynAck, true, None) => Invalid,
        (Segment::SynAck, true, SynSent) => To(SynReceived),
        (Segment::SynAck, true, _) => Ignore,

        (Segment::Fin, _, None | SynSent | SynSentBoth) => Invalid,
        (Segment::Fin, _, SynReceived | Established) => To(FinWait),
        (Segment::Fin, _, FinWait | CloseWait | LastAck) => To(LastAck),
        (Segment::Fin, _, state) => To(state),

        // Without a first packet, somebody picks up one that is there.
        (Segment::Ack, false, None) => To(Established),
        (Segment::Ack, true, None) => Invalid,
        (Segment::Ack, false, SynSent | SynSentBoth) => Invalid,
        (Segment::Ack, true, SynSent | SynSentBoth) => Ignore,
        (Segment::Ack, false, SynReceived) => To(Established),
        (Segment::Ack, true, SynReceived) => To(SynReceived),
        (Segment::Ack, _, FinWait) => To(CloseWait),
        (Segment::Ack, _, LastAck) => To(TimeWait),
        (Segment::Ack, _, state) => To(state),
    }
}

/// Whether `a` comes before `b` in sequence.
fn before(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) < 0
}

fn later(a: u32, b: u32) -> u32 {
    if before(a, b) {
        b
    } else {
        a
    }
}

/// What a connection keeps to of what a machine is told.
#[derive(Clone, Copy, Debug)]
pub struct Rules {
    /// Takes segments outside the window.
    pub liberal: bool,
    /// Picks up connections in their middle.
    pub loose: bool,
    pub ignore_invalid_reset: bool,
    pub retransmissions: u32,
}

impl Tcp {
    /// The state of a connection that begins with a segment, with `len`
    /// bytes of data; nothing when none begins so.
    pub fn begin(header: &Header, len: usize, rules: Rules) -> Option<Tcp> {
        let Move::To(state) = next(State::None, false, segment(header.flags)) else {
            return None;
        };
        let mut tcp = Tcp {
            state,
            ..Tcp::default()
        };
        let end = after(header, len);
        let [first, second] = &mut tcp.ends;
        first.sent = end;
        first.window = u32::from(header.window).max(1);
        first.allowed = end;
        if state == State::SynSent {
            first.offers(header);
        } else {
            if !rules.loose {
                return None;
            }
            // How windows are scaled was said before anyone looked.
            let room = LEAST_WINDOW.max(first.window);
            first.allowed = end.wrapping_add(room);
            first.window = room;
            first.flags = flag::SACK | flag::LIBERAL;
            second.flags = flag::SACK | flag::LIBERAL;
            tcp.remember(header, len, false);
        }
        Some(tcp)
    }

    /// How long the connection may be silent after the last segment.
    pub fn wait(&self, rules: Rules) -> Wait {
        // Nobody may be there on the other side of one picked up in its
        // middle.
        let alone = self.state == State::Established && !self.is_answered();
        let unacknowledged = |end: &End| end.flags & flag::UNACKNOWLEDGED != 0;
        if u32::from(self.retransmitted) >= rules.retransmissions {
            Wait::Retransmitted
        } else if segment(Flags(self.last.flags)) == Segment::Reset {
            Wait::Reset
        } else if alone || self.ends.iter().any(unacknowledged) {
            Wait::Unacknowledged
        } else if self.state == State::Established && self.last.window == 0 {
            Wait::Retransmitted
        } else {
            Wait::Usual
        }
    }

    /// Whether the other end has said anything.
    fn is_answered(&self) -> bool {
        self.ends[1].window != 0
    }

    /// Takes a segment with `len` bytes of data.
    pub fn take(&mut self, header: &Header, len: usize, reply: bool, rules: Rules) -> Seen {
        let kind = segment(header.flags);
        let mut state = match next(self.state, reply, kind) {
            Move::To(state) => state,
            Move::Invalid => return Seen::Invalid,
            Move::Ignore if kind == Segment::SynAck && self.accepts_anew(header) => {
                self.begin_anew();
                State::SynReceived
            }
            Move::Ignore => {
                self.remember(header, len, reply);
                return Seen::Ignored;
            }
        };
        let old = self.state;
        match state {
            State::SynSent if matches!(old, State::TimeWait | State::Close) => {
                return Seen::Reopens;
            }
            State::SynSentBoth => self.simultaneous = true,
            State::SynReceived if kind == Segment::Ack && self.simultaneous => {
                state = State::Established;
            }
            // It answers the SYN that came in between, not the last FIN.
            State::TimeWait
                if old == State::LastAck && kind == Segment::Ack && reply && self.ignored_syn() =>
            {
                self.last = Last::default();
                return Seen::Ignored;
            }
            _ => {}
        }
        let mut checked = true;
        if kind == Segment::Reset {
            match self.judge(header, reply, rules) {
                Reset::Closes => checked = false,
                Reset::InWindow => {}
                Reset::Doubtful => state = old,
                Reset::Invalid => return Seen::Invalid,
            }
        }
        let fits = match checked {
            true => self.in_window(header, len, reply),
            false => Ok(()),
        };
        match fits {
            Err(seen)
                if !rules.liberal && self.ends[usize::from(reply)].flags & flag::LIBERAL == 0 =>
            {
                return seen;
            }
            Ok(()) if kind == Segment::Ack => {
                self.retransmitted = if self.remember(header, len, reply) {
                    self.retransmitted.saturating_add(1)
                } else {
                    0
                };
            }
            _ => {
                self.last.reply = reply;
                self.last.flags = header.flags.0;
            }
        }
        if kind == Segment::Fin {
            self.ends[usize::from(reply)].flags |= flag::CLOSING;
        }
        self.state = state;
        Seen::Good {
            state,
            changed: old != state,
            assured: state == State::Established
                && matches!(old, State::SynReceived | State::Established),
            wait: self.wait(rules),
        }
    }

    /// Whether the last segment was a SYN of the end that began, which was
    /// let through although it fits nothing that is known.
    fn ignored_syn(&self) -> bool {
        !self.last.reply && segment(Flags(self.last.flags)) == Segment::Syn
    }

    /// Whether a SYN with ACK answers a SYN that was ignored: both ends have
    /// forgotten the connection that is followed here.
    fn accepts_anew(&self, header: &Header) -> bool {
        self.ignored_syn() && header.ack == self.last.end
    }

    /// Follows the connection that the ignored SYN began.
    fn begin_anew(&mut self) {
        self.state = State::SynSent;
        self.simultaneous = false;
        self.ends = [
            End {
                sent: self.last.end,
                allowed: self.last.end,
                window: u32::from(self.last.window).max(1),
                acknowledged: 0,
                scale: self.last.scale,
                flags: self.last.offers,
            },
            End {
                flags: self.ends[1].flags & flag::LIBERAL,
                ..End::default()
            },
        ];
    }

    /// What to make of a reset, which somebody else may have sent.
    fn judge(&self, header: &Header, reply: bool, rules: Rules) -> Reset {
        use State::*;
        if matches!(self.state, FinWait | CloseWait | LastAck | TimeWait | Close) {
            // The ends may be past what was seen of them.
            return Reset::Closes;
        }
        let last = segment(Flags(self.last.flags));
        let other = &self.ends[usize::from(!reply)];
        let established = self.state == Established && self.is_answered();
        if other.flags & flag::MAX_ACK_SET != 0 && last != Segment::Syn {
            let expected = other.acknowledged;
            if header.seq == 0 && !established {
                return Reset::InWindow;
            }
            if before(header.seq, expected) && !rules.ignore_invalid_reset {
                return Reset::Invalid;
            }
            let follows =
                last == Segment::Ack && self.last.reply == reply && header.seq == self.last.end;
            return match established && header.seq != expected && !follows {
                true => Reset::Doubtful,
                false => Reset::InWindow,
            };
        }
        // It refuses a segment that was ignored, or one that says something
        // of a connection that its receiver does not know.
        let refuses = header.ack == self.last.end
            && match last {
                Segment::Syn => self.is_answered(),
                Segment::Ack => !established,
                _ => false,
            };
        let denies = self.state == SynSent
            && last == Segment::Ack
            && self.last.reply
            && header.seq == self.last.ack;
        if refuses || denies {
            Reset::Closes
        } else if self.state == SynSent && reply && !header.flags.has(Flags::ACK) {
            // The end that sent the SYN takes no such reset either.
            Reset::Invalid
        } else {
            Reset::InWindow
        }
    }

    /// Keeps the segment as the last one; whether it is the same again.
    fn remember(&mut self, header: &Header, len: usize, reply: bool) -> bool {
        let mut offers = End::default();
        if header.flags.has(Flags::SYN) {
            offers.offers(header);
        }
        let last = Last {
            reply,
            flags: header.flags.0,
            seq: header.seq,
            ack: header.ack,
            end: after(header, len),
            window: header.window,
            scale: offers.scale,
            offers: offers.flags,
        };
        let same = self.last == last;
        self.last = last;
        same
    }

    /// Whether the segment may be sent at all; notes what it says.
    fn in_window(&mut self, header: &Header, len: usize, reply: bool) -> Result<(), Seen> {
        let (a, b) = self.ends.split_at_mut(1);
        let (sender, receiver) = match reply {
            false => (&mut a[0], &mut b[0]),
            true => (&mut b[0], &mut a[0]),
        };
        let mut seq = header.seq;
        let mut end = after(header, len);
        let mut ack = header.ack;
        let syn = header.flags.has(Flags::SYN);
        let mut sack = match receiver.flags & flag::SACK != 0 {
            true => header
                .options
                .sack_blocks()
                .iter()
                .fold(ack, |most, &(_, right)| later(most, right)),
            false => ack,
        };

        // A new SYN can replace the first attempt while the handshake is open.
        let restart =
            matches!(self.state, State::SynSent | State::SynReceived) && before(sender.sent, end);
        if syn && (sender.window == 0 || restart) {
            *sender = End {
                sent: end,
                allowed: end,
                window: u32::from(header.window).max(1),
                flags: sender.flags & flag::LIBERAL,
                ..End::default()
            };
            sender.offers(header);
            if reply
                && (sender.flags & flag::WINDOW_SCALE == 0
                    || receiver.flags & flag::WINDOW_SCALE == 0)
            {
                (sender.scale, receiver.scale) = (0, 0);
            }
            if !header.flags.has(Flags::ACK) {
                return Ok(());
            }
        } else if sender.window == 0 {
            sender.sent = end;
            let window = u32::from(header.window) << sender.scale;
            sender.window = window.max(1);
            sender.allowed = end.wrapping_add(sender.window);
            if receiver.window == 0 {
                (receiver.sent, receiver.allowed) = (sack, sack);
            } else if sack == receiver.sent.wrapping_add(1) {
                receiver.sent = receiver.sent.wrapping_add(1);
            }
        }

        let reset = header.flags.has(Flags::RST);
        if !header.flags.has(Flags::ACK) || reset && ack == 0 {
            ack = receiver.sent;
            sack = ack;
        }
        if reset && seq == 0 && self.state == State::SynSent {
            seq = sender.sent;
            end = seq;
        }

        let lower = sender.sent.wrapping_sub(receiver.window).wrapping_sub(1);
        let oldest = receiver
            .sent
            .wrapping_sub(LEAST_WINDOW.max(sender.window))
            .wrapping_sub(1);
        let fresh = before(lower, end);
        let recent = before(oldest, sack);
        let known = before(sack, receiver.sent.wrapping_add(1));
        if !before(seq, sender.allowed.wrapping_add(1)) {
            let excess = end.wrapping_sub(sender.allowed).wrapping_add(1);
            if receiver.window != 0 && fresh && recent && known && excess <= receiver.window {
                // The peer may acknowledge these bytes in its next segment.
                sender.sent = end;
                sender.flags |= flag::UNACKNOWLEDGED;
                return Err(Seen::Ignored);
            }
            return Err(Seen::Invalid);
        }
        if !known {
            return Err(Seen::Invalid);
        }
        if receiver.window != 0 && !fresh || !recent {
            return Err(Seen::Ignored);
        }

        let window = match syn {
            true => u32::from(header.window),
            false => u32::from(header.window) << sender.scale,
        };
        sender.window = sender
            .window
            .max(window.wrapping_add(sack.wrapping_sub(ack)));
        if before(sender.sent, end) {
            sender.sent = end;
            sender.flags |= flag::UNACKNOWLEDGED;
        }
        if header.flags.has(Flags::ACK)
            && (sender.flags & flag::MAX_ACK_SET == 0 || before(sender.acknowledged, ack))
        {
            sender.acknowledged = ack;
            sender.flags |= flag::MAX_ACK_SET;
        }
        if receiver.window != 0 && before(sender.allowed, end) {
            receiver.window = receiver
                .window
                .wrapping_add(end.wrapping_sub(sender.allowed));
        }
        let allowed = sack.wrapping_add(window);
        if before(receiver.allowed.wrapping_sub(1), allowed) {
            receiver.allowed = allowed.wrapping_add(u32::from(window == 0));
        }
        if ack == receiver.sent {
            receiver.flags &= !flag::UNACKNOWLEDGED;
        }
        Ok(())
    }

    /// The state a program gives a connection it makes or changes.
    pub fn set(&mut self, state: State, ends: [(u8, u8, u8); 2]) {
        self.state = state;
        for (end, (scale, flags, mask)) in self.ends.iter_mut().zip(ends) {
            if mask != 0 {
                end.flags = end.flags & !mask | flags & mask;
            }
            if flags & flag::WINDOW_SCALE != 0 {
                end.scale = scale.min(net::wire::tcp::MAX_WINDOW_SCALE);
            }
        }
    }
}

/// The sequence number after a segment.
fn after(header: &Header, len: usize) -> u32 {
    header
        .seq
        .wrapping_add(len as u32)
        .wrapping_add(u32::from(header.flags.has(Flags::SYN)))
        .wrapping_add(u32::from(header.flags.has(Flags::FIN)))
}

impl End {
    /// Notes what a SYN says it can do.
    fn offers(&mut self, header: &Header) {
        if let Some(scale) = header.options.window_scale {
            self.scale = scale;
            self.flags |= flag::WINDOW_SCALE;
        }
        if header.options.sack_permitted {
            self.flags |= flag::SACK;
        }
    }
}

#[cfg(test)]
mod tests {
    use net::wire::tcp::Options;

    use super::*;

    const RULES: Rules = Rules {
        liberal: false,
        loose: true,
        ignore_invalid_reset: false,
        retransmissions: 3,
    };
    const ACK: Flags = Flags::ACK;

    fn header(flags: Flags, seq: u32, ack: u32, window: u16) -> Header {
        Header {
            seq,
            ack,
            flags,
            window,
            ..Header::default()
        }
    }

    fn state(seen: Seen) -> State {
        match seen {
            Seen::Good { state, .. } => state,
            other => panic!("{other:?}"),
        }
    }

    fn open() -> Tcp {
        let mut syn = header(Flags::SYN, 100, 0, 65535);
        syn.options = Options {
            window_scale: Some(7),
            sack_permitted: true,
            ..Options::default()
        };
        let mut tcp = Tcp::begin(&syn, 0, RULES).unwrap();
        let mut answer = header(Flags::SYN | ACK, 500, 101, 65535);
        answer.options = syn.options;
        assert_eq!(state(tcp.take(&answer, 0, true, RULES)), State::SynReceived);
        let seen = tcp.take(&header(ACK, 101, 501, 512), 0, false, RULES);
        assert!(matches!(seen, Seen::Good { assured: true, .. }));
        assert_eq!(tcp.state, State::Established);
        tcp
    }

    #[test]
    fn a_connection_opens_and_closes() {
        let mut tcp = open();
        let mut go = |flags, seq, ack, len, reply| {
            state(tcp.take(&header(flags, seq, ack, 512), len, reply, RULES))
        };
        assert_eq!(go(ACK, 101, 501, 60_000, false), State::Established);
        assert_eq!(go(ACK, 501, 60_101, 0, true), State::Established);
        assert_eq!(go(Flags::FIN | ACK, 60_101, 501, 0, false), State::FinWait);
        assert_eq!(go(ACK, 501, 60_102, 0, true), State::CloseWait);
        assert_eq!(go(Flags::FIN | ACK, 501, 60_102, 0, true), State::LastAck);
        assert_eq!(go(ACK, 60_102, 502, 0, false), State::TimeWait);
        let syn = header(Flags::SYN, 900_000, 0, 512);
        assert_eq!(tcp.take(&syn, 0, false, RULES), Seen::Reopens);
    }

    #[test]
    fn segments_outside_the_window_are_no_part_of_it() {
        let mut tcp = open();
        let far = header(ACK, 101 + (65535 << 7) + 100_000, 501, 512);
        assert_eq!(tcp.take(&far, 10, false, RULES), Seen::Invalid);
        // An acknowledgment of what nobody sent.
        let ahead = header(ACK, 501, 5_000, 512);
        assert_eq!(tcp.take(&ahead, 0, true, RULES), Seen::Invalid);
        let liberal = Rules {
            liberal: true,
            ..RULES
        };
        assert!(matches!(
            tcp.take(&far, 10, false, liberal),
            Seen::Good { .. }
        ));
        let reset = header(Flags::RST, 400, 0, 0);
        assert_eq!(tcp.take(&reset, 0, true, RULES), Seen::Invalid);
        let reset = header(Flags::RST, 501, 0, 0);
        assert_eq!(state(tcp.take(&reset, 0, true, RULES)), State::Close);
    }

    #[test]
    fn window_bounds_in_both_directions() {
        use Seen::{Ignored, Invalid};
        let fin = Flags::FIN | ACK;
        // Each end has sent through 99,999 and may start at 101,000.
        let end = End {
            sent: 100_000,
            allowed: 101_000,
            window: 1000,
            ..End::default()
        };
        let mut connection = open();
        connection.ends = [end; 2];
        for reply in [false, true] {
            for (seq, ack, flags, length, expected, advances) in [
                (101_001, 100_000, ACK, 998, Ignored, true),
                (101_001, 100_000, ACK, 999, Invalid, false),
                (101_001, 100_001, ACK, 0, Invalid, false),
                (101_001, 33_999, ACK, 0, Invalid, false),
                (100_000, 100_001, ACK, 0, Invalid, false),
                (98_998, 100_000, fin, 0, Ignored, false),
                (98_990, 100_000, ACK, 9, Ignored, false),
                (100_000, 33_999, fin, 0, Ignored, false),
            ] {
                let packet = header(flags, seq, ack, 5000);
                let mut tcp = connection;
                let seen = tcp.take(&packet, length, reply, RULES);
                assert_eq!(seen, expected, "{seq} {ack} {length} {reply}");
                let mut wanted = connection;
                if advances {
                    wanted.ends[usize::from(reply)].sent = after(&packet, length);
                    wanted.ends[usize::from(reply)].flags |= flag::UNACKNOWLEDGED;
                }
                assert_eq!(tcp, wanted);
                if advances {
                    let answer = header(ACK, 100_000, after(&packet, length), 1000);
                    assert_eq!(
                        state(tcp.take(&answer, 0, !reply, RULES)),
                        State::Established
                    );
                    assert_eq!(tcp.ends[usize::from(reply)].flags & flag::UNACKNOWLEDGED, 0);
                }
                for liberal in [true, false] {
                    let mut tcp = connection;
                    if !liberal {
                        tcp.ends[usize::from(reply)].flags |= flag::LIBERAL;
                    }
                    let seen = tcp.take(&packet, length, reply, Rules { liberal, ..RULES });
                    assert!(matches!(seen, Seen::Good { .. }));
                }
            }
            for (seq, ack) in [(101_000, 100_000), (99_000, 34_000)] {
                let mut tcp = connection;
                let seen = tcp.take(&header(ACK, seq, ack, 1000), 0, reply, RULES);
                assert_eq!(state(seen), State::Established);
            }
        }
    }

    #[test]
    fn a_reset_must_acknowledge_the_syn_in_window() {
        let syn = header(Flags::SYN, 100, 0, 1000);
        let mut tcp = Tcp::begin(&syn, 0, RULES).unwrap();
        let reset = |ack| header(Flags::RST | ACK, 0, ack, 0);
        assert_eq!(tcp.take(&reset(5000), 0, true, RULES), Seen::Invalid);
        assert_eq!(tcp.state, State::SynSent);
        let mut accepted = tcp;
        let answer = header(Flags::SYN | ACK, 500, 101, 1000);
        assert_eq!(
            state(accepted.take(&answer, 0, true, RULES)),
            State::SynReceived
        );
        assert_eq!(state(tcp.take(&reset(101), 0, true, RULES)), State::Close);
    }

    #[test]
    fn retransmissions_are_counted() {
        let mut tcp = open();
        for count in 0..5 {
            let seen = tcp.take(&header(ACK, 101, 501, 512), 10, false, RULES);
            assert!(matches!(seen, Seen::Good { .. }));
            assert_eq!(
                tcp.wait(RULES) == Wait::Retransmitted,
                count >= 3,
                "{count}"
            );
        }
    }

    #[test]
    fn the_retransmission_limit_is_configurable() {
        use crate::conntrack::settings::{Setting, Settings};
        let settings = Settings::default();
        settings.set(Setting::TcpRetransmissions, 1);
        let mut tcp = open();
        let packet = header(ACK, 101, 501, 512);
        for expected in [false, true] {
            tcp.take(&packet, 10, false, settings.rules());
            let repeated = tcp.wait(settings.rules()) == Wait::Retransmitted;
            assert_eq!(repeated, expected);
        }
    }

    #[test]
    fn a_reset_below_the_last_ack_can_pass() {
        use crate::conntrack::settings::{Setting, Settings};
        let settings = Settings::default();
        let mut tcp = open();
        let reset = header(Flags::RST, 500, 0, 0);
        assert_eq!(tcp.take(&reset, 0, true, settings.rules()), Seen::Invalid);
        settings.set(Setting::TcpIgnoreInvalidReset, 1);
        assert_eq!(
            state(tcp.take(&reset, 0, true, settings.rules())),
            State::Established
        );
    }

    #[test]
    fn a_reset_of_another_byte_may_be_forged() {
        let mut tcp = open();
        let reset = |seq| header(Flags::RST, seq, 0, 0);
        assert_eq!(
            state(tcp.take(&reset(600), 0, true, RULES)),
            State::Established
        );
        assert_eq!(tcp.wait(RULES), Wait::Reset);
        // Its receiver asks whether it was meant, and the sender says so.
        let challenge = header(ACK, 101, 501, 512);
        tcp.take(&challenge, 0, false, RULES);
        assert_eq!(tcp.wait(RULES), Wait::Unacknowledged);
        let mut asked = tcp;
        assert_eq!(state(asked.take(&reset(501), 0, true, RULES)), State::Close);
        // One right after data that nobody acknowledged is as good.
        let data = header(ACK, 501, 101, 512);
        tcp.take(&data, 20, true, RULES);
        assert_eq!(state(tcp.take(&reset(521), 0, true, RULES)), State::Close);
    }

    #[test]
    fn both_ends_begin_anew_in_the_middle() {
        let mut syn = header(Flags::SYN, 900_000, 0, 1000);
        syn.options.window_scale = Some(3);
        let mut tcp = open();
        assert_eq!(tcp.take(&syn, 0, false, RULES), Seen::Ignored);
        let mut refused = tcp;
        let mut answer = header(Flags::SYN | ACK, 70_000_000, 900_001, 2000);
        answer.options.window_scale = Some(4);
        assert_eq!(state(tcp.take(&answer, 0, true, RULES)), State::SynReceived);
        assert_eq!([tcp.ends[0].scale, tcp.ends[1].scale], [3, 4]);
        let last = header(ACK, 900_001, 70_000_001, 1000);
        assert_eq!(state(tcp.take(&last, 5, false, RULES)), State::Established);

        let other = header(Flags::RST | ACK, 0, 900_002, 0);
        assert_eq!(refused.take(&other, 0, true, RULES), Seen::Invalid);
        let reset = header(Flags::RST | ACK, 0, 900_001, 0);
        assert_eq!(state(refused.take(&reset, 0, true, RULES)), State::Close);
    }

    #[test]
    fn a_syn_meets_a_peer_that_remembers_more() {
        let syn = header(Flags::SYN, 100, 0, 1000);
        let mut tcp = Tcp::begin(&syn, 0, RULES).unwrap();
        let challenge = header(ACK, 5_000_000, 7_000_000, 1000);
        assert_eq!(tcp.take(&challenge, 0, true, RULES), Seen::Ignored);
        let reset = header(Flags::RST, 7_000_000, 0, 0);
        assert_eq!(state(tcp.take(&reset, 0, false, RULES)), State::Close);

        // The answer to a SYN is no answer to the last FIN.
        let mut tcp = open();
        tcp.take(&header(Flags::FIN | ACK, 101, 501, 512), 0, false, RULES);
        tcp.take(&header(Flags::FIN | ACK, 501, 102, 512), 0, true, RULES);
        assert_eq!(tcp.state, State::LastAck);
        assert_eq!(tcp.take(&syn, 0, false, RULES), Seen::Ignored);
        let answer = header(ACK, 502, 102, 512);
        assert_eq!(tcp.take(&answer, 0, true, RULES), Seen::Ignored);
        assert_eq!(tcp.state, State::LastAck);
        assert_eq!(state(tcp.take(&answer, 0, true, RULES)), State::TimeWait);
    }

    #[test]
    fn both_ends_send_a_syn() {
        let mut tcp = Tcp::begin(&header(Flags::SYN, 100, 0, 1000), 0, RULES).unwrap();
        let other = header(Flags::SYN, 500, 0, 1000);
        assert_eq!(state(tcp.take(&other, 0, true, RULES)), State::SynSentBoth);
        let answer = header(Flags::SYN | ACK, 100, 501, 1000);
        assert_eq!(
            state(tcp.take(&answer, 0, false, RULES)),
            State::SynReceived
        );
        let done = header(ACK, 501, 101, 1000);
        assert_eq!(state(tcp.take(&done, 0, true, RULES)), State::Established);
    }

    #[test]
    fn a_shut_window_shortens_the_wait() {
        let mut tcp = open();
        assert_eq!(tcp.wait(RULES), Wait::Usual);
        tcp.take(&header(ACK, 501, 101, 0), 0, true, RULES);
        assert_eq!(tcp.wait(RULES), Wait::Retransmitted);
        tcp.take(&header(ACK, 501, 101, 9), 0, true, RULES);
        assert_eq!(tcp.wait(RULES), Wait::Usual);
    }

    #[test]
    fn one_is_picked_up_in_its_middle() {
        let middle = header(ACK, 7_000, 9_000, 100);
        let strict = Rules {
            loose: false,
            ..RULES
        };
        assert_eq!(Tcp::begin(&middle, 5, strict), None);
        let mut tcp = Tcp::begin(&middle, 5, RULES).unwrap();
        assert_eq!(tcp.wait(RULES), Wait::Unacknowledged);
        let answer = header(ACK, 9_000, 7_005, 60_000);
        assert_eq!(
            state(tcp.take(&answer, 1000, true, RULES)),
            State::Established
        );
        tcp.take(&header(ACK, 7_005, 10_000, 100), 0, false, RULES);
        assert_eq!(tcp.wait(RULES), Wait::Usual);
        assert_eq!(
            Tcp::begin(&header(Flags::SYN | ACK, 0, 1, 1), 0, RULES),
            None
        );
    }

    #[test]
    fn flags_that_nobody_sends() {
        assert!(absurd(Flags(0)));
        assert!(absurd(Flags::SYN | Flags::FIN));
        assert!(absurd(Flags::SYN | Flags::RST));
        assert!(absurd(Flags::FIN));
        assert!(!absurd(Flags::FIN | Flags::ACK | Flags::PSH));
        assert!(!absurd(Flags::SYN));
        assert!(!absurd(Flags::RST | Flags::ACK));
    }
}
