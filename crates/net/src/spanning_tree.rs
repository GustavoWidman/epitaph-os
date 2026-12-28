//! The spanning tree protocol, IEEE 802.1D of 1998: bridges that are joined
//! in a ring agree on a root and block the ports that would close a loop.
//!
//! A [`Tree`] is what one bridge knows. Its caller tells it of the ports and
//! settings, of the messages that arrive and of the time, sends the messages
//! it leaves, and has the bridge do what the states of the ports say. It
//! sends nothing itself and reads no clock.
//!
//! The rules are those of Linux's `net/bridge/br_stp*.c`. Whoever is on the
//! wire can send messages, so one takes a step for each port of the bridge
//! at most, a port takes no more than [`MOST_IN_SECOND`] of them, and it
//! sends one configuration a second. None of that takes memory: only
//! [`Tree::align`] does, for a port that is new.

use alloc::vec::Vec;
use core::time::Duration;

pub use crate::bridge::State;
use crate::{time::Instant, wire::ethernet::Mac};

/// How long a port waits from one configuration message to the next.
const HOLD: Duration = Duration::from_secs(1);
/// The messages a port takes within a second. A neighbor sends one, or a few
/// while the tree changes.
pub const MOST_IN_SECOND: u16 = 64;
/// How many messages of a neighbor may get lost before it counts as silent.
const SPOKEN: u32 = 3;
/// Times are in 256ths of a second in messages.
const TICKS: u64 = 256;
/// What a bridge adds to the age of what it passes on.
const PASSED_ON: Duration = Duration::from_nanos(1_000_000_000 / TICKS);
/// The header of IEEE 802.2: spanning trees at both ends, no connection.
const LLC: [u8; 3] = [0x42, 0x42, 0x03];
const CONFIG: u8 = 0;
const NOTICE: u8 = 0x80;
const CHANGE: u8 = 1;
const ACKNOWLEDGED: u8 = 0x80;

/// A bridge: its priority and then its address. The lowest is the root.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct Id(pub [u8; 8]);

impl Id {
    pub fn new(priority: u16, mac: Mac) -> Id {
        let mut id = [0; 8];
        id[..2].copy_from_slice(&priority.to_be_bytes());
        id[2..].copy_from_slice(&mac.0);
        Id(id)
    }
}

/// The times of a tree, which are those of its root.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Times {
    /// How long what a neighbor said counts.
    pub max_age: Duration,
    /// How often the root speaks.
    pub hello: Duration,
    /// How long a port listens, and then learns, before it forwards.
    pub forward_delay: Duration,
}

/// What a bridge says of the tree by one of its ports.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Config {
    pub change: bool,
    pub acknowledged: bool,
    pub root: Id,
    /// What the way from the sender to the root costs.
    pub cost: u32,
    pub bridge: Id,
    pub port: u16,
    /// How old this is, counted from the root.
    pub age: Duration,
    pub times: Times,
}

/// A message of the protocol.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Message {
    Config(Config),
    /// The tree changed, for the bridge that is nearer to the root.
    Notice,
    /// Anything else of this version of the protocol. It says nothing, but
    /// some bridge sent it.
    Other,
}

fn ticks(time: Duration) -> [u8; 2] {
    let ticks = time.as_nanos() * u128::from(TICKS) / 1_000_000_000;
    u16::try_from(ticks).unwrap_or(u16::MAX).to_be_bytes()
}

fn duration(ticks: [u8; 2]) -> Duration {
    let ticks = u64::from(u16::from_be_bytes(ticks));
    Duration::from_nanos((ticks * 1_000_000_000).div_ceil(TICKS))
}

impl Message {
    /// The message in the payload of a frame of IEEE 802.3, which is as long
    /// as the frame says in place of an ethertype; `None` for anything else.
    pub fn parse(payload: &[u8]) -> Option<Message> {
        let [0, 0, 0, kind, body @ ..] = payload.strip_prefix(&LLC)? else {
            return None;
        };
        if *kind == NOTICE {
            return Some(Message::Notice);
        }
        let (CONFIG, Some(body)) = (*kind, body.first_chunk::<31>()) else {
            return Some(Message::Other);
        };
        let two = |at: usize| [body[at], body[at + 1]];
        let id = |at: usize| {
            let mut id = [0; 8];
            id.copy_from_slice(&body[at..at + 8]);
            Id(id)
        };
        let config = Config {
            change: body[0] & CHANGE != 0,
            acknowledged: body[0] & ACKNOWLEDGED != 0,
            root: id(1),
            cost: u32::from_be_bytes([body[9], body[10], body[11], body[12]]),
            bridge: id(13),
            port: u16::from_be_bytes(two(21)),
            age: duration(two(23)),
            times: Times {
                max_age: duration(two(25)),
                hello: duration(two(27)),
                forward_delay: duration(two(29)),
            },
        };
        Some(match config.age <= config.times.max_age {
            true => Message::Config(config),
            false => Message::Other,
        })
    }

    /// The payload of the frame that carries it, whose length goes in place
    /// of an ethertype.
    pub fn emit(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(38);
        out.extend(LLC);
        out.extend([0, 0, 0]);
        let config = match self {
            Message::Config(config) => config,
            Message::Notice | Message::Other => {
                out.push(NOTICE);
                return out;
            }
        };
        let flag = |on: bool, flag: u8| if on { flag } else { 0 };
        out.push(CONFIG);
        out.push(flag(config.change, CHANGE) | flag(config.acknowledged, ACKNOWLEDGED));
        out.extend(config.root.0);
        out.extend(config.cost.to_be_bytes());
        out.extend(config.bridge.0);
        out.extend(config.port.to_be_bytes());
        out.extend(ticks(config.age));
        out.extend(ticks(config.times.max_age));
        out.extend(ticks(config.times.hello));
        out.extend(ticks(config.times.forward_delay));
        out
    }
}

/// The best that was said on the link of a port: the root, what the way there
/// costs, and the bridge and its port that say so. The lowest is the best.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct Claim {
    pub root: Id,
    pub cost: u32,
    pub bridge: Id,
    pub port: u16,
}

/// A way to the root by a port, with what it costs in all: what its neighbor
/// says, and the id of the port. The lowest is the best.
type Way = (Id, u32, Id, u16, u16);

/// How a port is to be.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Wanted {
    pub number: u16,
    /// It is up and has a link, and so does the bridge.
    pub works: bool,
    /// The state it had before, if it worked then. It counts for a port that
    /// the tree does not know.
    pub before: Option<State>,
    pub cost: u32,
    /// Its priority and number.
    pub id: u16,
    /// A message closes it: no bridge is to be there.
    pub guard: bool,
    /// The way to the root is not to go there.
    pub root_block: bool,
}

/// How a bridge is to be.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Setup {
    pub id: Id,
    pub times: Times,
    /// Its interface is up.
    pub up: bool,
    /// It speaks the protocol.
    pub speaks: bool,
}

#[derive(Clone, Debug)]
pub struct Port {
    wanted: Wanted,
    pub state: State,
    /// What is said on its link, by this bridge if nobody does it better.
    pub claim: Claim,
    /// When the root said it.
    pub since: Instant,
    /// The next configuration acknowledges a notice.
    pub acknowledge: bool,
    /// A configuration waits for the hold time.
    pub pending: bool,
    /// When what a neighbor said is too old.
    pub aged: Option<Instant>,
    /// When it goes on towards forwarding.
    pub forward: Option<Instant>,
    /// When it may speak again.
    pub hold: Option<Instant>,
    /// The messages taken since then.
    taken: (Instant, u16),
    /// The configuration that is to be sent. A later one takes its place.
    said: Option<Config>,
}

impl Port {
    /// A port for [`Tree::again`] that is in `state`, with nothing under way.
    pub fn again(wanted: Wanted, state: State, claim: Claim, since: Instant) -> Port {
        Port {
            wanted,
            state,
            claim,
            since,
            acknowledge: false,
            pending: false,
            aged: None,
            forward: None,
            hold: None,
            taken: (since, 0),
            said: None,
        }
    }
}

/// What became of a message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Heard {
    Taken,
    Ignored,
    /// It closed the port, which is guarded.
    Guarded,
}

/// What a bridge knows of the tree.
#[derive(Clone, Debug)]
pub struct Tree {
    setup: Setup,
    /// The times in force.
    pub times: Times,
    pub root: Id,
    pub cost: u32,
    /// The number of the port that leads to the root, or zero on the root.
    pub root_port: u16,
    /// The root says that the tree changed.
    pub change: bool,
    /// This bridge saw it change.
    pub detected: bool,
    pub hello: Option<Instant>,
    pub notice: Option<Instant>,
    pub settled: Option<Instant>,
    /// By number.
    ports: Vec<Port>,
    /// The number of the port that a notice is to be sent by.
    noticed: Option<u16>,
}

impl Tree {
    /// The tree of a bridge that is down and has no ports.
    pub fn new(setup: Setup) -> Tree {
        Tree {
            setup: Setup {
                up: false,
                speaks: false,
                ..setup
            },
            times: setup.times,
            root: setup.id,
            cost: 0,
            root_port: 0,
            change: false,
            detected: false,
            hello: None,
            notice: None,
            settled: None,
            ports: Vec::new(),
            noticed: None,
        }
    }

    /// The tree that another kernel knew, whose bridge was as `setup` says and
    /// had `ports`, which come by number. The caller sets what is under way:
    /// the fields that anybody can read. Messages that were still to be sent
    /// are lost, as any may be.
    pub fn again(setup: Setup, ports: Vec<Port>) -> Tree {
        Tree {
            setup,
            ports,
            ..Tree::new(setup)
        }
    }

    /// Has what neighbors said count for as long at least as they take to say
    /// it [a few times](SPOKEN) more: nobody listened for a while before `now`.
    pub fn excuse_silence(&mut self, now: Instant) {
        let least = now + self.times.hello * SPOKEN;
        for aged in self.ports.iter_mut().filter_map(|port| port.aged.as_mut()) {
            *aged = (*aged).max(least);
        }
    }

    /// Finds the root anew if the port that led there is not among those that
    /// the tree was made [again](Tree::again) with.
    pub fn seek_lost_root(&mut self, now: Instant) {
        if self.root_port != 0 && self.port(self.root_port).is_none() {
            self.follow(false, now);
        }
    }

    pub fn setup(&self) -> &Setup {
        &self.setup
    }

    /// By number.
    pub fn ports(&self) -> &[Port] {
        &self.ports
    }

    pub fn is_root(&self) -> bool {
        self.root == self.setup.id
    }

    fn place(&self, number: u16) -> Option<usize> {
        let by = |port: &Port| port.wanted.number;
        self.ports.binary_search_by_key(&number, by).ok()
    }

    pub fn port(&self, number: u16) -> Option<&Port> {
        self.place(number).map(|at| &self.ports[at])
    }

    /// The messages to send, by the number of their port: one for each and a
    /// notice at most.
    pub fn take_messages(&mut self) -> impl Iterator<Item = (u16, Message)> + '_ {
        let notice = self.noticed.take();
        let notice = notice.map(|number| (number, Message::Notice));
        let said = self.ports.iter_mut().filter_map(|port| {
            let config = port.said.take()?;
            Some((port.wanted.number, Message::Config(config)))
        });
        notice.into_iter().chain(said)
    }

    /// How long a station counts that nobody hears, while the tree changes.
    pub fn ageing(&self) -> Option<Duration> {
        self.change.then_some(self.times.forward_delay)
    }

    /// Nothing is left to do for a bridge that does not speak: every port
    /// that works forwards.
    pub fn is_idle(&self) -> bool {
        let done = |port: &Port| matches!(port.state, State::Disabled | State::Forwarding);
        !self.setup.speaks && self.deadline().is_none() && self.ports.iter().all(done)
    }

    /// When [`Tree::expire`] has something to do.
    pub fn deadline(&self) -> Option<Instant> {
        let ports = self.ports.iter();
        let ports = ports.flat_map(|port| {
            let hold = port.hold.filter(|_| port.pending);
            [port.aged, port.forward, hold]
        });
        let own = [self.hello, self.notice, self.settled];
        ports.chain(own).flatten().min()
    }

    /// Makes the bridge as `setup` says, with the ports `wanted`, which come
    /// by number.
    pub fn align(&mut self, setup: Setup, wanted: &[Wanted], now: Instant) {
        let was_root = self.is_root();
        let starts = setup.speaks && !self.setup.speaks;
        if !setup.speaks && self.setup.speaks {
            self.fall_silent();
        }
        self.setup.speaks = setup.speaks;
        self.setup.times = setup.times;
        if was_root {
            self.times = setup.times;
        }
        // Another root or way there, or only another state of a port.
        let mut moved = setup.id != self.setup.id;
        if moved {
            self.rename(setup.id);
        }
        self.ports.retain(|port| {
            let number = port.wanted.number;
            let by = |port: &Wanted| port.number;
            let stays = wanted.binary_search_by_key(&number, by).is_ok();
            moved |= !stays && port.state != State::Disabled;
            stays
        });
        if setup.up && (starts || !self.setup.up) {
            self.hello = setup.speaks.then(|| now + self.times.hello);
        }
        self.setup.up |= setup.up;
        for port in wanted {
            moved |= self.align_port(*port, now);
        }
        match moved {
            true => self.follow(was_root, now),
            false => self.select_states(now),
        }
        if !setup.up && self.setup.up {
            self.setup.up = false;
            (self.change, self.detected) = (false, false);
            (self.hello, self.notice, self.settled) = (None, None, None);
        }
    }

    /// What neighbors said still counts until it is too old, and then every
    /// port opens.
    fn fall_silent(&mut self) {
        (self.change, self.detected) = (false, false);
        (self.hello, self.notice, self.settled) = (None, None, None);
        for port in &mut self.ports {
            (port.acknowledge, port.pending) = (false, false);
            port.hold = None;
        }
    }

    /// Makes a port as it is to be; whether the root may be another for it.
    fn align_port(&mut self, wanted: Wanted, now: Instant) -> bool {
        let by = |port: &Port| port.wanted.number;
        let at = match self.ports.binary_search_by_key(&wanted.number, by) {
            Ok(at) => at,
            Err(at) => {
                let works = wanted.before.is_some();
                let port = Port {
                    wanted: Wanted { works, ..wanted },
                    state: wanted.before.unwrap_or_default(),
                    claim: Claim::default(),
                    since: now,
                    acknowledge: false,
                    pending: false,
                    aged: None,
                    forward: None,
                    hold: None,
                    taken: (now, 0),
                    said: None,
                };
                self.ports.insert(at, port);
                self.claim(at);
                at
            }
        };
        let ours = self.is_ours(at);
        let old = core::mem::replace(&mut self.ports[at].wanted, wanted);
        if ours {
            self.ports[at].claim.port = wanted.id;
        }
        match (old.works, wanted.works) {
            (false, true) => {
                self.claim(at);
                self.ports[at].state = State::Blocking;
                false
            }
            (true, false) => self.disable(at),
            _ => {
                let way = |port: &Wanted| (port.id, port.cost, port.root_block);
                way(&old) != way(&wanted)
            }
        }
    }

    /// Takes a port out of the tree; whether it was in there.
    fn disable(&mut self, at: usize) -> bool {
        self.claim(at);
        let port = &mut self.ports[at];
        (port.acknowledge, port.pending) = (false, false);
        (port.aged, port.forward, port.hold) = (None, None, None);
        core::mem::replace(&mut port.state, State::Disabled) != State::Disabled
    }

    /// The bridge gets the id `id`, with what its ports say in its name.
    fn rename(&mut self, id: Id) {
        let old = core::mem::replace(&mut self.setup.id, id);
        let said = self.ports.iter_mut();
        let said = said.flat_map(|port| [&mut port.claim.bridge, &mut port.claim.root]);
        for name in said.chain([&mut self.root]).filter(|name| **name == old) {
            *name = id;
        }
    }

    /// Nobody on the link of a port says better than this bridge.
    fn is_ours(&self, at: usize) -> bool {
        let port = &self.ports[at];
        port.claim.bridge == self.setup.id && port.claim.port == port.wanted.id
    }

    /// Has this bridge speak on the link of a port.
    fn claim(&mut self, at: usize) {
        let port = &mut self.ports[at];
        port.claim = Claim {
            root: self.root,
            cost: self.cost,
            bridge: self.setup.id,
            port: port.wanted.id,
        };
    }

    /// Finds the root and the states anew.
    fn follow(&mut self, was_root: bool, now: Instant) {
        self.select_root(now);
        self.select_designated();
        self.select_states(now);
        if self.is_root() && !was_root {
            self.become_root(now);
        }
    }

    /// Takes the port with the best way to the root. A port that is not to
    /// have it listens for as long as it says that it has.
    fn select_root(&mut self, now: Instant) {
        let mut best: Option<(Way, usize)> = None;
        for at in 0..self.ports.len() {
            let port = &self.ports[at];
            let claim = &port.claim;
            if port.state == State::Disabled || self.is_ours(at) || self.setup.id <= claim.root {
                continue;
            }
            let cost = claim.cost.saturating_add(port.wanted.cost);
            let way = (claim.root, cost, claim.bridge, claim.port, port.wanted.id);
            if best.is_some_and(|(best, _)| best <= way) {
                continue;
            }
            if port.wanted.root_block {
                let delay = self.times.forward_delay;
                let port = &mut self.ports[at];
                port.state = State::Listening;
                if delay != Duration::ZERO {
                    port.forward = Some(now + delay);
                }
                continue;
            }
            best = Some((way, at));
        }
        (self.root, self.cost, self.root_port) = match best {
            Some(((root, cost, ..), at)) => (root, cost, self.ports[at].wanted.number),
            None => (self.setup.id, 0, 0),
        };
    }

    /// Speaks on every link where nobody says better.
    fn select_designated(&mut self) {
        for at in 0..self.ports.len() {
            let port = &self.ports[at];
            let claim = port.claim;
            let own = (self.cost, self.setup.id, port.wanted.id);
            let better = claim.root != self.root || own < (claim.cost, claim.bridge, claim.port);
            if port.state != State::Disabled && (self.is_ours(at) || better) {
                self.claim(at);
            }
        }
    }

    fn select_states(&mut self, now: Instant) {
        for at in 0..self.ports.len() {
            if self.ports[at].state == State::Disabled {
                continue;
            }
            let ours = self.is_ours(at);
            let port = &mut self.ports[at];
            if port.wanted.number == self.root_port {
                (port.acknowledge, port.pending) = (false, false);
                self.open(at, now);
            } else if ours {
                port.aged = None;
                self.open(at, now);
            } else {
                (port.acknowledge, port.pending) = (false, false);
                self.block(at, now);
            }
        }
    }

    /// Lets a port that is blocked start towards forwarding.
    fn open(&mut self, at: usize, now: Instant) {
        let delay = self.times.forward_delay;
        let port = &mut self.ports[at];
        if port.state != State::Blocking {
            return;
        }
        if !self.setup.speaks || delay == Duration::ZERO {
            port.state = State::Forwarding;
            port.forward = None;
            self.see_change(now);
        } else {
            port.state = State::Listening;
            port.forward = Some(now + delay);
        }
    }

    fn block(&mut self, at: usize, now: Instant) {
        let state = self.ports[at].state;
        if state == State::Blocking {
            return;
        }
        if matches!(state, State::Forwarding | State::Learning) {
            self.see_change(now);
        }
        let port = &mut self.ports[at];
        port.state = State::Blocking;
        port.forward = None;
    }

    fn become_root(&mut self, now: Instant) {
        self.times = self.setup.times;
        self.see_change(now);
        self.notice = None;
        if self.setup.up {
            self.speak(now);
            self.hello = self.setup.speaks.then(|| now + self.times.hello);
        }
    }

    /// The tree changed here: the root says so to all, and others tell the
    /// root.
    fn see_change(&mut self, now: Instant) {
        if !self.setup.speaks || !self.setup.up {
            return;
        }
        if self.is_root() {
            let own = &self.setup.times;
            self.change = true;
            self.settled = Some(now + own.forward_delay + own.max_age);
        } else if !self.detected {
            self.send_notice(now);
        }
        self.detected = true;
    }

    fn send_notice(&mut self, now: Instant) {
        self.noticed = Some(self.root_port);
        self.notice = Some(now + self.setup.times.hello);
    }

    /// Sends the configuration by every port where this bridge speaks.
    fn speak(&mut self, now: Instant) {
        for at in 0..self.ports.len() {
            if self.ports[at].state != State::Disabled && self.is_ours(at) {
                self.send_config(at, now);
            }
        }
    }

    fn send_config(&mut self, at: usize, now: Instant) {
        if !self.setup.speaks {
            return;
        }
        if self.ports[at].hold.is_some_and(|until| until > now) {
            self.ports[at].pending = true;
            return;
        }
        let age = match self.port(self.root_port) {
            Some(root) => now.since(root.since) + PASSED_ON,
            None => Duration::ZERO,
        };
        if age >= self.times.max_age {
            return;
        }
        let config = Config {
            change: self.change,
            acknowledged: self.ports[at].acknowledge,
            root: self.root,
            cost: self.cost,
            bridge: self.setup.id,
            port: self.ports[at].wanted.id,
            age,
            times: self.times,
        };
        let port = &mut self.ports[at];
        (port.acknowledge, port.pending) = (false, false);
        port.hold = Some(now + HOLD);
        port.said = Some(config);
    }

    /// A message that came by port `number`.
    pub fn receive(&mut self, number: u16, message: &Message, now: Instant) -> Heard {
        let Some(at) = self.place(number) else {
            return Heard::Ignored;
        };
        let port = &mut self.ports[at];
        if !self.setup.speaks || !self.setup.up || port.state == State::Disabled {
            return Heard::Ignored;
        }
        if port.wanted.guard {
            let was_root = self.is_root();
            self.disable(at);
            self.follow(was_root, now);
            return Heard::Guarded;
        }
        if now.since(port.taken.0) >= Duration::from_secs(1) {
            port.taken = (now, 0);
        }
        if port.taken.1 >= MOST_IN_SECOND {
            return Heard::Ignored;
        }
        port.taken.1 += 1;
        match message {
            Message::Config(config) => self.hear_config(at, config, now),
            Message::Notice if self.is_ours(at) => {
                self.see_change(now);
                self.ports[at].acknowledge = true;
                self.send_config(at, now);
            }
            Message::Notice | Message::Other => {}
        }
        Heard::Taken
    }

    fn hear_config(&mut self, at: usize, config: &Config, now: Instant) {
        let said = Claim {
            root: config.root,
            cost: config.cost,
            bridge: config.bridge,
            port: config.port,
        };
        let held = self.ports[at].claim;
        let parts = |claim: &Claim| (claim.root, claim.cost, claim.bridge);
        // Another bridge that repeats itself or speaks by another port since
        // is right about itself.
        let better = parts(&said) < parts(&held)
            || parts(&said) == parts(&held)
                && (said.bridge != self.setup.id || said.port <= held.port);
        if !better {
            if self.is_ours(at) {
                self.send_config(at, now);
            }
            return;
        }
        let was_root = self.is_root();
        let port = &mut self.ports[at];
        port.claim = said;
        port.since = Instant(now.0.saturating_sub(config.age.as_nanos() as u64));
        port.aged = Some(now + (config.times.max_age - config.age));
        self.select_root(now);
        self.select_designated();
        self.select_states(now);
        if was_root && !self.is_root() {
            self.hello = None;
            if self.detected {
                self.settled = None;
                self.send_notice(now);
            }
        }
        if self.ports[at].wanted.number == self.root_port {
            self.times = config.times;
            self.change = config.change;
            self.speak(now);
            if config.acknowledged {
                self.detected = false;
                self.notice = None;
            }
        }
    }

    /// Does what is due at `now`.
    pub fn expire(&mut self, now: Instant) {
        let due = |timer: &mut Option<Instant>| timer.take_if(|at| *at <= now).is_some();
        if due(&mut self.hello) && self.setup.up {
            self.speak(now);
            self.hello = Some(now + self.times.hello.max(HOLD));
        }
        if due(&mut self.notice) && !self.is_root() {
            self.send_notice(now);
        }
        if due(&mut self.settled) {
            (self.change, self.detected) = (false, false);
        }
        let (was_root, mut lost) = (self.is_root(), false);
        for at in 0..self.ports.len() {
            if due(&mut self.ports[at].aged) {
                self.claim(at);
                lost = true;
            }
        }
        if lost {
            self.follow(was_root, now);
        }
        for at in 0..self.ports.len() {
            if due(&mut self.ports[at].forward) {
                self.advance(at, now);
            }
            if due(&mut self.ports[at].hold) && self.ports[at].pending {
                self.send_config(at, now);
            }
        }
    }

    /// Takes a port a step on towards forwarding.
    fn advance(&mut self, at: usize, now: Instant) {
        let port = &mut self.ports[at];
        match port.state {
            State::Listening => {
                port.state = State::Learning;
                port.forward = Some(now + self.times.forward_delay);
            }
            State::Learning => {
                port.state = State::Forwarding;
                let id = self.setup.id;
                let speaks = |port: &Port| port.state != State::Disabled && port.claim.bridge == id;
                if self.ports.iter().any(speaks) {
                    self.see_change(now);
                }
            }
            _ => {}
        }
    }
}
