//! When data that came is acknowledged: the state Linux keeps in `icsk_ack`,
//! and its compressed acknowledgments.
//!
//! An acknowledgment waits for one that says more, or for data that takes it
//! along. It does not where the sender needs it to open its window, at the
//! start and after a pause, or to find what was lost.

use core::time::Duration;

use super::{
    parts::{check, is_past, is_within, Wrong},
    seq::Seq,
};
use crate::time::Instant;

/// Linux's `TCP_ATO_MIN`, also its `TCP_DELACK_MIN`, and `TCP_DELACK_MAX`, in
/// microseconds.
const LEAST: u32 = 40_000;
pub const MOST: u32 = 200_000;
/// Linux's `TCP_MAX_QUICKACKS`.
const QUICK: usize = 16;
/// How many acknowledgments of data past a gap go out at once, as many as let
/// the sender repeat what is missing.
const AT_ONCE: u8 = 3;
/// Linux's defaults of `tcp_comp_sack_nr`, `tcp_comp_sack_delay_ns` and
/// `tcp_comp_sack_rtt_percent`.
const HELD_BACK: u8 = 44;
const HOLD: Duration = Duration::from_millis(1);
const HOLD_PERCENT: u32 = 33;

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Acks {
    /// Data came since the last acknowledgment.
    pub owed: bool,
    /// How many microseconds one may wait, from the pace at which data comes.
    /// Zero before the first.
    pub patience: u32,
    /// When data came last.
    pub came: Instant,
    /// How many of the next go out at once.
    pub quick: u8,
    /// The two ends take turns, so that an answer takes the acknowledgment
    /// along.
    pub takes_turns: bool,
    /// Pieces that end a write of the peer came since the last
    /// acknowledgment: none, one, or more.
    pub ends: u8,
    /// The next byte when data past a gap came last, and how many times it did
    /// for that one.
    pub gap: (Seq, u8),
    /// Acknowledgments of data past a gap that did not go out, and when one
    /// for all of them does. Zero if there are none.
    pub held_back: u8,
    pub held_until: Instant,
}

impl Acks {
    pub fn new(quick: bool) -> Self {
        Self {
            owed: false,
            patience: 0,
            came: Instant(0),
            quick: 0,
            takes_turns: !quick,
            ends: 0,
            gap: (Seq(0), 0),
            held_back: 0,
            held_until: Instant(0),
        }
    }

    /// Fails if this cannot be so at `now`.
    pub fn check(&self, now: Instant) -> Result<(), Wrong> {
        let &Acks {
            owed: _,
            patience,
            came,
            quick,
            takes_turns: _,
            ends,
            gap: (_, times),
            held_back,
            held_until,
        } = self;
        let is_right = patience <= MOST
            && is_past(came, now)
            && usize::from(quick) <= QUICK
            && ends <= 2
            && times <= AT_ONCE
            && held_back <= HELD_BACK
            && is_within(held_until, now, HOLD);
        check(is_right, "state of its acknowledgments")
    }

    /// Data came: the next in order if `follows`, and maybe the end of a write.
    /// The peer may send `window` bytes, in segments of `mss`.
    pub fn came(
        &mut self,
        now: Instant,
        follows: bool,
        is_end: bool,
        (window, mss): (usize, usize),
        rto: Duration,
    ) {
        self.owed = true;
        if is_end {
            self.ends = (self.ends + 1).min(2);
        }
        if !follows {
            return;
        }
        let (pause, rto) = (micros(now.since(self.came)), micros(rto));
        self.came = now;
        if self.patience == 0 {
            self.patience = LEAST;
            self.quicken(window, mss);
        } else if pause <= LEAST / 2 {
            self.patience = self.patience / 2 + LEAST / 2;
        } else if pause < self.patience {
            self.patience = (self.patience / 2 + pause).min(rto).min(MOST);
        } else if pause > rto {
            // The sender begins with a small window again.
            self.quicken(window, mss);
        }
    }

    /// Has the next acknowledgments go out at once, for half the segments that
    /// the window has room for.
    fn quicken(&mut self, window: usize, mss: usize) {
        let segments = match window / (2 * mss.max(1)) {
            0 => 2,
            segments => segments.min(QUICK),
        };
        self.quick = self.quick.max(segments as u8);
    }

    /// Something came that was there already, or that there is no room for:
    /// the peer may miss an acknowledgment.
    pub fn missed(&mut self, window: usize, mss: usize) {
        self.quicken(window, mss);
        self.takes_turns = false;
        self.patience = LEAST;
        self.owed = true;
    }

    /// The program is behind with reading.
    pub fn calm(&mut self) {
        self.quick = 0;
    }

    pub fn is_quick(&self) -> bool {
        self.quick > 0 && !self.takes_turns
    }

    pub fn is_owed(&self) -> bool {
        self.owed
    }

    /// Whether the read that emptied the queue acknowledges what it took, as
    /// the peer may wait for that.
    pub fn follows_read(&self) -> bool {
        self.ends > 1 || self.ends == 1 && !self.takes_turns
    }

    /// `TCP_QUICKACK`.
    pub fn set_quick(&mut self, on: bool) {
        self.takes_turns = !on;
        if on && self.owed {
            self.ends = self.ends.max(1);
        }
    }

    /// Until when the acknowledgment may wait that would go out `at` the
    /// latest, or `None` if it is to go out now.
    pub fn delayed(
        &self,
        now: Instant,
        at: Option<Instant>,
        srtt: Option<Duration>,
    ) -> Option<Instant> {
        let mut wait = self.patience;
        if wait > LEAST {
            wait = wait.min(srtt.map_or(MOST, |srtt| micros(srtt).max(LEAST)));
        }
        let wait = Duration::from_micros(wait.min(MOST).into());
        match at {
            Some(at) if at <= now + wait / 4 => None,
            Some(at) => Some(at.min(now + wait)),
            None => Some(now + wait),
        }
    }

    /// Nothing took the acknowledgment along in time.
    pub fn waited(&mut self, rto: Duration) {
        if self.takes_turns {
            self.takes_turns = false;
            self.patience = LEAST;
        } else {
            self.patience = (self.patience * 2).min(micros(rto)).min(MOST);
        }
    }

    /// Whether data past a gap is acknowledged at once, while `next` is
    /// missing. Otherwise it is at [`Acks::held_until`], with what comes by
    /// then.
    pub fn tells_gap(&mut self, now: Instant, next: Seq, rtt: Duration) -> bool {
        if self.held_back >= HELD_BACK {
            return true;
        }
        if self.gap.0 != next {
            self.gap = (next, 0);
        }
        if self.gap.1 < AT_ONCE {
            self.gap.1 += 1;
            return true;
        }
        self.held_back += 1;
        if self.held_until == Instant(0) {
            self.held_until = now + (rtt * HOLD_PERCENT / 100).min(HOLD);
        }
        false
    }

    pub fn held_until(&self) -> Option<Instant> {
        (self.held_until != Instant(0)).then_some(self.held_until)
    }

    /// Those that were held back since the last one went out.
    pub fn held_back(&self) -> u32 {
        self.held_back.into()
    }

    /// An acknowledgment goes out, maybe with data.
    pub fn sent(&mut self, now: Instant, has_data: bool) {
        if self.owed && self.quick > 0 {
            self.quick -= 1;
            if self.quick == 0 {
                self.patience = LEAST;
            }
        }
        self.owed = false;
        self.ends = 0;
        self.held_back = 0;
        self.held_until = Instant(0);
        if has_data && micros(now.since(self.came)) < self.patience {
            self.takes_turns = true;
        }
    }

    /// Nothing waits any more to go out with the next one.
    pub fn let_go(&mut self) {
        self.held_back = 0;
        self.held_until = Instant(0);
    }

    /// In microseconds.
    pub fn patience(&self) -> u32 {
        self.patience.min(MOST)
    }

    pub fn takes_turns(&self) -> bool {
        self.takes_turns
    }
}

pub fn micros(time: Duration) -> u32 {
    u32::try_from(time.as_micros()).unwrap_or(u32::MAX)
}
