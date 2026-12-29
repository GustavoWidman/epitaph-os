//! What happens with a peer when nothing happens. None of it is seen on a
//! link without traffic, except for keepalives that were asked for.
//!
//! - An initiation without an answer is repeated, for about a minute and a
//!   half.
//! - Who received a packet and has none to send for a while sends an empty
//!   one, so that the peer knows that it arrived.
//! - Who sent a packet and hears nothing for longer than that shakes hands
//!   again: the peer may have lost the keys.
//! - Keys that were not replaced for long are wiped.
//! - A peer can be given a sign of life at an interval, for the sake of
//!   those in between that forget a flow without packets.

use core::time::Duration;

use net::Instant;

use crate::transport::REJECT_AFTER_TIME;

/// How long an initiation waits for its answer.
pub const REKEY_TIMEOUT: Duration = Duration::from_secs(5);
/// How long after a packet that got no packet back an empty one goes.
pub const KEEPALIVE: Duration = Duration::from_secs(10);
/// Repeated messages are spread over this time, so that two peers do not
/// keep starting at the same moment.
const JITTER: Duration = Duration::from_nanos(1_000_000_000 / 3);
/// How often an initiation is repeated.
const RETRIES: u32 = 18;
/// How long keys that are of no more use are kept.
const WIPE: Duration = Duration::from_secs(3 * REJECT_AFTER_TIME.as_secs());

/// A part of [`JITTER`], by a random number.
fn jitter(random: u32) -> Duration {
    Duration::from_nanos((JITTER.as_nanos() as u64 * u64::from(random)) >> 32)
}

/// What is due.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Due {
    /// Start a handshake.
    pub initiate: bool,
    /// Send an empty packet, unless there are others.
    pub keepalive: bool,
    /// Drop the packets that wait for a key: the peer does not answer.
    pub give_up: bool,
    /// Wipe the keys.
    pub wipe: bool,
    /// The address packets leave from may be the reason that none come
    /// back: choose it anew.
    pub forget_source: bool,
}

/// The timers of a peer.
#[derive(Default)]
pub struct Timers {
    /// Whether the interface is up. No timer starts when it is not.
    running: bool,
    /// The interval of keepalives that were asked for.
    interval: Option<Duration>,
    retry: Option<Instant>,
    keepalive: Option<Instant>,
    unanswered: Option<Instant>,
    wipe: Option<Instant>,
    persistent: Option<Instant>,
    /// How often the last initiation was repeated.
    retries: u32,
    /// When the last message of a handshake left.
    last_handshake: Option<Instant>,
    /// Whether this side asked for a new key because the last one ends.
    asked_late: bool,
}

/// What another kernel needs of the [`Timers`]: when each is due, and what they
/// count.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LeftTimers {
    pub interval: Option<Duration>,
    /// There is one while an initiation waits for its answer.
    pub retry: Option<Instant>,
    pub keepalive: Option<Instant>,
    pub unanswered: Option<Instant>,
    pub wipe: Option<Instant>,
    pub persistent: Option<Instant>,
    pub retries: u32,
    pub last_handshake: Option<Instant>,
    pub asked_late: bool,
}

/// Starts `timer`, unless it runs.
fn begin(timer: &mut Option<Instant>, end: Instant) {
    timer.get_or_insert(end);
}

impl Timers {
    /// What another kernel has to go on with.
    pub fn leave(&self) -> LeftTimers {
        let Timers {
            // The interface says it.
            running: _,
            interval,
            retry,
            keepalive,
            unanswered,
            wipe,
            persistent,
            retries,
            last_handshake,
            asked_late,
        } = *self;
        LeftTimers {
            interval,
            retry,
            keepalive,
            unanswered,
            wipe,
            persistent,
            retries,
            last_handshake,
            asked_late,
        }
    }

    /// Those that another kernel left, which go on when they are
    /// [started](Timers::start). A handshake that was under way ended with
    /// that kernel, so the next one is due at once.
    pub fn again(left: LeftTimers, now: Instant) -> Timers {
        let LeftTimers {
            interval,
            retry,
            keepalive,
            unanswered,
            wipe,
            persistent,
            retries,
            last_handshake,
            asked_late,
        } = left;
        Timers {
            running: false,
            interval: interval.filter(|interval| !interval.is_zero()),
            retry: retry.map(|_| now),
            keepalive,
            unanswered,
            wipe,
            persistent,
            retries,
            last_handshake: last_handshake.filter(|_| retry.is_none()),
            asked_late,
        }
    }

    pub fn start(&mut self) {
        self.running = true;
    }

    /// Stops them all. The next handshake need not wait for the last.
    pub fn stop(&mut self) {
        *self = Timers {
            interval: self.interval,
            ..Timers::default()
        };
    }

    pub fn interval(&self) -> Option<Duration> {
        self.interval
    }

    /// Has an empty packet sent whenever nothing went either way for
    /// `interval`. It counts from the next packet.
    pub fn set_interval(&mut self, interval: Option<Duration>) {
        self.interval = interval.filter(|interval| !interval.is_zero());
    }

    /// When to call [`Timers::expire`].
    pub fn next(&self) -> Option<Instant> {
        let all = [
            self.retry,
            self.keepalive,
            self.unanswered,
            self.wipe,
            self.persistent,
        ];
        all.into_iter().flatten().min()
    }

    /// Whether a handshake can start, and if so, that it does: not sooner
    /// than some time after the last. One that was not asked for by a timer
    /// has all its retries before it.
    ///
    /// As long as an initiation waits for its answer, only its own timer starts
    /// another, a random moment later than it could be. Otherwise two ends that
    /// always have packets would begin at the same time again and again, and
    /// each give up its own handshake for the other's.
    pub fn initiate(&mut self, now: Instant) -> bool {
        self.retries = 0;
        self.retry.is_none() && self.initiate_again(now)
    }

    fn initiate_again(&mut self, now: Instant) -> bool {
        let waits = |last| now < last + REKEY_TIMEOUT;
        if !self.running || self.last_handshake.is_some_and(waits) {
            return false;
        }
        self.last_handshake = Some(now);
        true
    }

    /// Lets the next handshake start at once.
    pub fn forget_handshake(&mut self) {
        self.last_handshake = None;
        self.retry = None;
    }

    /// An initiation left.
    pub fn initiated(&mut self, now: Instant, random: u32) {
        self.last_handshake = Some(now);
        self.sent(now);
        if self.running {
            self.retry = Some(now + REKEY_TIMEOUT + jitter(random));
        }
    }

    /// A response left.
    pub fn responded(&mut self, now: Instant) {
        self.last_handshake = Some(now);
        self.sent(now);
    }

    /// There are new keys.
    pub fn keyed(&mut self, now: Instant) {
        if self.running {
            self.wipe = Some(now + WIPE);
        }
    }

    /// Both sides are known to have the new keys.
    pub fn agreed(&mut self) {
        self.retry = None;
        self.retries = 0;
        self.asked_late = false;
    }

    /// A message of any kind left that the peer can check.
    pub fn sent(&mut self, now: Instant) {
        self.keepalive = None;
        self.passed(now);
    }

    /// A packet that was not empty left.
    pub fn sent_data(&mut self, now: Instant, random: u32) {
        if self.running {
            let end = now + KEEPALIVE + REKEY_TIMEOUT + jitter(random);
            begin(&mut self.unanswered, end);
        }
    }

    /// A message of any kind came from the peer.
    pub fn received(&mut self, now: Instant) {
        self.unanswered = None;
        self.passed(now);
    }

    /// A packet that was not empty came.
    pub fn received_data(&mut self, now: Instant) {
        if self.running {
            begin(&mut self.keepalive, now + KEEPALIVE);
        }
    }

    fn passed(&mut self, now: Instant) {
        if let Some(interval) = self.interval.filter(|_| self.running) {
            self.persistent = Some(now + interval);
        }
    }

    /// A key ends that this side only received with. Returns whether to
    /// start a handshake for that, which happens once a key.
    pub fn ask_late(&mut self, now: Instant) -> bool {
        !core::mem::replace(&mut self.asked_late, true) && self.initiate(now)
    }

    /// What is due at `now`.
    pub fn expire(&mut self, now: Instant) -> Due {
        let mut due = Due::default();
        let ends = |timer: &mut Option<Instant>| timer.take_if(|end| *end <= now).is_some();
        let retry = ends(&mut self.retry);
        due.keepalive = ends(&mut self.keepalive);
        let unanswered = ends(&mut self.unanswered);
        due.wipe = ends(&mut self.wipe);
        due.keepalive |= ends(&mut self.persistent) && self.interval.is_some();
        due.forget_source = unanswered;
        if unanswered {
            due.initiate = self.initiate(now);
        }
        if retry && self.retries > RETRIES {
            due.give_up = true;
            self.keepalive = None;
            begin(&mut self.wipe, now + WIPE);
        } else if retry {
            self.retries += 1;
            due.forget_source = true;
            due.initiate |= self.initiate_again(now);
        }
        due
    }
}
