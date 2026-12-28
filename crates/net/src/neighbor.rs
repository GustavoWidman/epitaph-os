//! The neighbor cache of RFC 4861 section 7.3, for ARP and NDP alike, as
//! Linux runs both: an entry per (interface, address), in one of the
//! states `INCOMPLETE`, `REACHABLE`, `STALE`, `DELAY`, `PROBE` and
//! `FAILED`.
//!
//! The cache sends nothing and reads no clock. Each call takes the time
//! and returns what to do: transmit a packet to a MAC, send a solicitation,
//! or drop the packets held for a neighbor that never answered. Every
//! entry has one timer; [`Cache::next_deadline`] is the earliest and
//! [`Cache::poll`] runs the ones that are due.
//!
//! The defaults are Linux's, with two departures: the reachable time is a
//! fixed 30 s unless the caller draws one (Linux draws it from
//! [0.5, 1.5) × 30 s), and the pending queue counts packet bytes where
//! Linux counts buffer sizes, so it holds a little more.

use alloc::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    vec::Vec,
};
use core::{
    net::{IpAddr, Ipv4Addr},
    ops::Bound,
    time::Duration,
};

use crate::{time::Instant, wire::ethernet::Mac};

/// A neighbor: an address on an interface.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Key {
    pub ifindex: u32,
    pub addr: IpAddr,
}

#[derive(Clone, Copy, Debug)]
pub struct Config {
    /// The most entries, Linux's `gc_thresh3`. A full cache evicts failed
    /// and stale entries down to half of this, its `gc_thresh2`.
    pub capacity: usize,
    /// Solicitations to the group before resolution fails,
    /// `mcast_solicit`.
    pub multicast_probes: u32,
    /// Unicast solicitations before a known neighbor fails,
    /// `ucast_solicit`.
    pub unicast_probes: u32,
    /// Between solicitations, `retrans_time`.
    pub retrans_time: Duration,
    /// How long a confirmation keeps a neighbor reachable.
    pub reachable_time: Duration,
    /// How long a stale neighbor in use waits for a confirmation before it
    /// is probed, `delay_first_probe_time`.
    pub delay: Duration,
    /// How long an unused stale entry lives, `gc_stale_time`.
    pub stale_time: Duration,
    /// How long a failed entry stays before it is removed: until the next
    /// run of Linux's periodic collection, at most half its base
    /// reachable time.
    pub failed_time: Duration,
    /// How often a failed router is asked again while packets go by another in
    /// its place, `router_probe_interval`.
    pub ask_again: Duration,
    /// How long a failed router stays after a packet last went by another.
    pub passed_over_time: Duration,
    /// The most packets and bytes held for one neighbor while it
    /// resolves, Linux's `unres_qlen` and `unres_qlen_bytes`. The oldest go
    /// first; the newest packet is always held.
    pub queue_packets: usize,
    pub queue_bytes: usize,
    /// The most bytes held for all neighbors together. A neighbor whose
    /// packets have no room is resolved without them.
    pub held_bytes: usize,
}

impl Default for Config {
    fn default() -> Config {
        Config {
            capacity: 1024,
            multicast_probes: 3,
            unicast_probes: 3,
            retrans_time: Duration::from_secs(1),
            reachable_time: Duration::from_secs(30),
            delay: Duration::from_secs(5),
            stale_time: Duration::from_secs(60),
            failed_time: Duration::from_secs(15),
            ask_again: Duration::from_secs(60),
            passed_over_time: Duration::from_secs(3600),
            queue_packets: 101,
            queue_bytes: 212_992,
            held_bytes: usize::MAX,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Incomplete,
    Reachable,
    Stale,
    Delay,
    Probe,
    Failed,
    /// Set by hand for a network that resolves nothing, and for good.
    NoArp,
    Permanent,
}

impl State {
    /// The `NUD_*` value Linux reports in `ndm_state`.
    pub fn nud(self) -> u16 {
        match self {
            State::Incomplete => 0x01,
            State::Reachable => 0x02,
            State::Stale => 0x04,
            State::Delay => 0x08,
            State::Probe => 0x10,
            State::Failed => 0x20,
            State::NoArp => 0x40,
            State::Permanent => 0x80,
        }
    }

    /// The state an `ndm_state` asks for: the first it has a bit of, from
    /// the one that says most.
    pub fn from_nud(value: u16) -> Option<State> {
        use State::*;
        [
            Permanent, NoArp, Reachable, Probe, Stale, Delay, Incomplete, Failed,
        ]
        .into_iter()
        .find(|state| value & state.nud() != 0)
    }
}

/// What to do with a packet for a neighbor.
#[derive(Debug, PartialEq, Eq)]
pub enum Resolve<P> {
    /// Transmit it to this MAC now.
    Send(Mac, P),
    /// Held until the neighbor resolves; `dropped` older packets made room.
    Held { dropped: usize },
    /// Resolution starts: send a solicitation to the group. The packet is
    /// held, unless it is the one that `dropped` counts.
    Solicit { dropped: usize },
    /// Refused: the cache is full of entries it may not evict.
    Dropped(P),
}

/// What a due timer asks for.
#[derive(Debug, PartialEq, Eq)]
pub enum Action<P> {
    /// Send a solicitation for `key`: to the group (ARP broadcast, NDP
    /// solicited-node multicast) when `to` is `None`, else to that MAC.
    Solicit { key: Key, to: Option<Mac> },
    /// The neighbor did not answer. The packets held for it are dropped;
    /// the caller may answer them with destination unreachable.
    Failed { key: Key, held: Vec<P> },
}

/// What a message says about a neighbor, for [`Cache::update`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Update {
    /// It answers a solicitation of ours, so the neighbor is reachable: an
    /// ARP reply to this host, a neighbor advertisement with S set.
    pub solicited: bool,
    /// Its MAC replaces a different cached one: every ARP message, a
    /// neighbor advertisement with O set, solicitations.
    pub override_: bool,
    /// It creates an entry when none exists: an ARP request for one of
    /// this host's addresses, a neighbor or router solicitation or a
    /// router advertisement with a source MAC. Gratuitous ARP and
    /// unsolicited advertisements only update, as Linux's default
    /// `arp_accept=0`.
    pub create: bool,
    /// The router flag of a neighbor advertisement.
    pub router: Option<bool>,
}

impl Update {
    /// A solicitation, or an ARP request for this host: creates or
    /// refreshes a stale entry.
    pub const SOLICITATION: Update = Update {
        solicited: false,
        override_: true,
        create: true,
        router: None,
    };
    /// ARP that is neither for this host nor a reply to it, gratuitous
    /// ARP among it.
    pub const GRATUITOUS: Update = Update {
        solicited: false,
        override_: true,
        create: false,
        router: None,
    };
    /// An ARP reply to this host.
    pub const ARP_REPLY: Update = Update {
        solicited: true,
        override_: true,
        create: false,
        router: None,
    };

    /// A neighbor advertisement with its flags.
    pub fn advertisement(solicited: bool, override_: bool, router: bool) -> Update {
        Update {
            solicited,
            override_,
            create: false,
            router: Some(router),
        }
    }
}

/// An entry as dumps report it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Neighbor {
    pub key: Key,
    pub state: State,
    pub mac: Option<Mac>,
    pub router: bool,
}

enum Phase<P> {
    Incomplete {
        /// Solicitations sent.
        probes: u32,
        queue: VecDeque<(P, usize)>,
        bytes: usize,
    },
    Reachable(Mac),
    Stale(Mac),
    Delay(Mac),
    Probe {
        mac: Mac,
        probes: u32,
    },
    Failed {
        /// When it was asked last, or gave no answer.
        since: Instant,
        /// A packet went by another in its place since then.
        wanted: bool,
    },
    /// An administrator's, which no message changes.
    Fixed(Mac, State),
}

impl<P> Phase<P> {
    fn state(&self) -> State {
        match self {
            Phase::Incomplete { .. } => State::Incomplete,
            Phase::Reachable(_) => State::Reachable,
            Phase::Stale(_) => State::Stale,
            Phase::Delay(_) => State::Delay,
            Phase::Probe { .. } => State::Probe,
            Phase::Failed { .. } => State::Failed,
            Phase::Fixed(_, state) => *state,
        }
    }

    fn mac(&self) -> Option<Mac> {
        match *self {
            Phase::Reachable(mac)
            | Phase::Stale(mac)
            | Phase::Delay(mac)
            | Phase::Fixed(mac, _)
            | Phase::Probe { mac, .. } => Some(mac),
            Phase::Incomplete { .. } | Phase::Failed { .. } => None,
        }
    }

    /// The packets and bytes that wait for the neighbor.
    fn held(&self) -> (usize, usize) {
        match self {
            Phase::Incomplete { queue, bytes, .. } => (queue.len(), *bytes),
            _ => (0, 0),
        }
    }
}

struct Entry<P> {
    phase: Phase<P>,
    /// When the entry's one timer fires; its key in `Cache::timers`.
    timer: Instant,
    /// When a packet last went to the neighbor.
    used: Instant,
    router: bool,
}

pub struct Cache<P> {
    pub config: Config,
    entries: BTreeMap<Key, Entry<P>>,
    timers: BTreeSet<(Instant, Key)>,
    /// How many entries are an administrator's.
    fixed: usize,
    /// The packets and bytes held for neighbors that are resolving.
    held: Held,
}

#[derive(Clone, Copy, Default)]
struct Held {
    packets: usize,
    bytes: usize,
}

impl Held {
    /// The first phase of a neighbor for which `packet` waits, if that has
    /// room, and how many packets had none.
    fn begin<P>(&mut self, packet: P, bytes: usize, most: usize) -> (Phase<P>, usize) {
        let mut queue = VecDeque::new();
        let fits = self.bytes + bytes <= most;
        if fits {
            queue.push_back((packet, bytes));
            self.packets += 1;
            self.bytes += bytes;
        }
        let bytes = if fits { bytes } else { 0 };
        let phase = Phase::Incomplete {
            probes: 1,
            queue,
            bytes,
        };
        (phase, usize::from(!fits))
    }

    /// Counts what waited in `phase` no more.
    fn let_go<P>(&mut self, phase: &Phase<P>) {
        let (packets, bytes) = phase.held();
        self.packets -= packets;
        self.bytes -= bytes;
    }
}

/// The timer of an entry that stays.
const NEVER: Instant = Instant(u64::MAX);

impl<P> Cache<P> {
    pub fn new(config: Config) -> Cache<P> {
        Cache {
            config,
            entries: BTreeMap::new(),
            timers: BTreeSet::new(),
            fixed: 0,
            held: Held::default(),
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// The packets and bytes held for neighbors that are resolving.
    pub fn held(&self) -> (usize, usize) {
        (self.held.packets, self.held.bytes)
    }

    pub fn get(&self, key: Key) -> Option<Neighbor> {
        self.entries.get(&key).map(|entry| view(key, entry))
    }

    /// Every entry, by interface and then address.
    pub fn iter(&self) -> impl Iterator<Item = Neighbor> + '_ {
        self.from(Bound::Unbounded)
    }

    /// Those from `first` on.
    pub fn from(&self, first: Bound<Key>) -> impl Iterator<Item = Neighbor> + '_ {
        let entries = self.entries.range((first, Bound::Unbounded));
        entries.map(|(&key, entry)| view(key, entry))
    }

    /// The earliest timer.
    pub fn next_deadline(&self) -> Option<Instant> {
        let first = self.timers.first().map(|&(at, _)| at);
        first.filter(|&at| at != NEVER)
    }

    /// Sends `packet`, of `bytes` bytes, to `key`: at once when its MAC is
    /// known, else after resolution.
    pub fn resolve(&mut self, now: Instant, key: Key, packet: P, bytes: usize) -> Resolve<P> {
        let config = self.config;
        let Some(entry) = self.entries.get_mut(&key) else {
            if !self.make_room() {
                return Resolve::Dropped(packet);
            }
            let (phase, dropped) = self.held.begin(packet, bytes, config.held_bytes);
            self.insert(key, phase, now + config.retrans_time, now);
            return Resolve::Solicit { dropped };
        };
        entry.used = now;
        match &mut entry.phase {
            Phase::Reachable(mac)
            | Phase::Delay(mac)
            | Phase::Fixed(mac, _)
            | Phase::Probe { mac, .. } => Resolve::Send(*mac, packet),
            Phase::Stale(mac) => {
                let mac = *mac;
                entry.phase = Phase::Delay(mac);
                arm(&mut self.timers, key, entry, now + config.delay);
                Resolve::Send(mac, packet)
            }
            Phase::Incomplete {
                queue,
                bytes: total,
                ..
            } => {
                queue.push_back((packet, bytes));
                *total += bytes;
                let all = &mut self.held;
                all.packets += 1;
                all.bytes += bytes;
                let mut dropped = 0;
                while all.bytes > config.held_bytes
                    || queue.len() > 1
                        && (queue.len() > config.queue_packets || *total > config.queue_bytes)
                {
                    let Some((_, size)) = queue.pop_front() else {
                        break;
                    };
                    *total -= size;
                    all.packets -= 1;
                    all.bytes -= size;
                    dropped += 1;
                }
                Resolve::Held { dropped }
            }
            Phase::Failed { .. } => {
                let (phase, dropped) = self.held.begin(packet, bytes, config.held_bytes);
                entry.phase = phase;
                arm(&mut self.timers, key, entry, now + config.retrans_time);
                Resolve::Solicit { dropped }
            }
        }
    }

    /// Whether the router `key` gave no answer, so that a packet goes by another
    /// that leads there too. It is asked again then, though not often, and stays
    /// what it is until it answers.
    pub fn has_failed(&mut self, now: Instant, key: Key) -> bool {
        let Some(entry) = self.entries.get_mut(&key) else {
            return false;
        };
        let Phase::Failed { since, wanted } = &mut entry.phase else {
            return false;
        };
        entry.used = now;
        if !*wanted {
            *wanted = true;
            let at = now.max(*since + self.config.ask_again);
            arm(&mut self.timers, key, entry, at);
        }
        true
    }

    /// Takes what an ARP or NDP message says about `key`: its MAC, if the
    /// message carries one, and how far to trust it (RFC 4861 sections
    /// 7.2.3 and 7.2.5). Returns the packets that were waiting for the MAC.
    pub fn update(
        &mut self,
        now: Instant,
        key: Key,
        mac: Option<Mac>,
        update: Update,
    ) -> Vec<(Mac, P)> {
        let config = self.config;
        let Some(entry) = self.entries.get_mut(&key) else {
            if let (true, Some(mac)) = (update.create, mac) {
                if self.make_room() {
                    self.insert(key, Phase::Stale(mac), now + config.stale_time, now);
                    let entry = self.entries.get_mut(&key).expect("inserted");
                    entry.router = update.router.unwrap_or(false);
                }
            }
            return Vec::new();
        };
        if let Phase::Fixed(..) = entry.phase {
            return Vec::new();
        }
        let Some(old) = entry.phase.mac() else {
            // Resolving or failed: only a MAC helps.
            let Some(mac) = mac else {
                return Vec::new();
            };
            entry.router = update.router.unwrap_or(entry.router);
            let (phase, timer) = if update.solicited {
                (Phase::Reachable(mac), now + config.reachable_time)
            } else {
                (Phase::Stale(mac), now + config.stale_time)
            };
            let previous = core::mem::replace(&mut entry.phase, phase);
            self.held.let_go(&previous);
            arm(&mut self.timers, key, entry, timer);
            return match previous {
                Phase::Incomplete { queue, .. } => {
                    queue.into_iter().map(|(packet, _)| (mac, packet)).collect()
                }
                _ => Vec::new(),
            };
        };
        let changed = mac.is_some_and(|mac| mac != old);
        if changed && !update.override_ {
            // A different MAC without the override flag only casts doubt.
            if let Phase::Reachable(old) = entry.phase {
                entry.phase = Phase::Stale(old);
                arm(&mut self.timers, key, entry, now + config.stale_time);
            }
            return Vec::new();
        }
        entry.router = update.router.unwrap_or(entry.router);
        let mac = mac.unwrap_or(old);
        if update.solicited {
            entry.phase = Phase::Reachable(mac);
            arm(&mut self.timers, key, entry, now + config.reachable_time);
        } else if changed {
            entry.phase = Phase::Stale(mac);
            arm(&mut self.timers, key, entry, now + config.stale_time);
        }
        Vec::new()
    }

    /// An upper layer saw the neighbor make progress, as TCP does when new
    /// data is acknowledged: a known neighbor is reachable again.
    pub fn confirm(&mut self, now: Instant, key: Key) {
        let at = now + self.config.reachable_time;
        let Some(entry) = self.entries.get_mut(&key) else {
            return;
        };
        if let Phase::Fixed(..) = entry.phase {
            return;
        }
        if let Some(mac) = entry.phase.mac() {
            entry.phase = Phase::Reachable(mac);
            arm(&mut self.timers, key, entry, at);
        }
    }

    /// Runs the timers due by `now`.
    pub fn poll(&mut self, now: Instant) -> Vec<Action<P>> {
        let config = self.config;
        let mut actions = Vec::new();
        while let Some(&(at, key)) = self.timers.first() {
            if at > now {
                break;
            }
            let entry = self.entries.get_mut(&key).expect("a timer has an entry");
            let next = match &mut entry.phase {
                Phase::Incomplete { probes, .. } if *probes < config.multicast_probes => {
                    *probes += 1;
                    actions.push(Action::Solicit { key, to: None });
                    Some(now + config.retrans_time)
                }
                Phase::Probe { mac, probes } if *probes < config.unicast_probes => {
                    *probes += 1;
                    actions.push(Action::Solicit {
                        key,
                        to: Some(*mac),
                    });
                    Some(now + config.retrans_time)
                }
                Phase::Incomplete { .. } | Phase::Probe { .. } => {
                    self.held.let_go(&entry.phase);
                    let failed = Phase::Failed {
                        since: now,
                        wanted: false,
                    };
                    let held = match core::mem::replace(&mut entry.phase, failed) {
                        Phase::Incomplete { queue, .. } => {
                            queue.into_iter().map(|(packet, _)| packet).collect()
                        }
                        _ => Vec::new(),
                    };
                    actions.push(Action::Failed { key, held });
                    Some(now + config.failed_time)
                }
                Phase::Reachable(mac) => {
                    let mac = *mac;
                    if now < entry.used + config.delay {
                        // In use: confirm it before it goes stale.
                        entry.phase = Phase::Delay(mac);
                        Some(now + config.delay)
                    } else {
                        entry.phase = Phase::Stale(mac);
                        Some(now + config.stale_time)
                    }
                }
                Phase::Delay(mac) => {
                    let mac = *mac;
                    entry.phase = Phase::Probe { mac, probes: 1 };
                    actions.push(Action::Solicit { key, to: Some(mac) });
                    Some(now + config.retrans_time)
                }
                Phase::Failed { since, wanted } if *wanted => {
                    (*since, *wanted) = (now, false);
                    actions.push(Action::Solicit { key, to: None });
                    Some(now + config.passed_over_time)
                }
                Phase::Stale(_) | Phase::Failed { .. } | Phase::Fixed(..) => None,
            };
            match next {
                Some(at) => arm(&mut self.timers, key, entry, at),
                None => {
                    self.remove(key);
                }
            }
        }
        actions
    }

    /// Forgets `key`, dropping what it held.
    pub fn remove(&mut self, key: Key) -> bool {
        let Some(entry) = self.entries.remove(&key) else {
            return false;
        };
        self.timers.remove(&(entry.timer, key));
        self.fixed -= usize::from(entry.timer == NEVER);
        self.held.let_go(&entry.phase);
        true
    }

    /// Makes `key` what an administrator says it is, `mac` in `state`, and
    /// returns the packets that were waiting for that. False when there is
    /// no room for it.
    pub fn set(&mut self, now: Instant, key: Key, mac: Mac, state: State) -> (Vec<(Mac, P)>, bool) {
        let config = self.config;
        let (phase, timer) = match state {
            State::Reachable => (Phase::Reachable(mac), now + config.reachable_time),
            State::Stale => (Phase::Stale(mac), now + config.stale_time),
            State::Delay => (Phase::Delay(mac), now + config.delay),
            State::Probe => (Phase::Probe { mac, probes: 0 }, now + config.retrans_time),
            State::Incomplete | State::Failed => {
                let failed = Phase::Failed {
                    since: now,
                    wanted: false,
                };
                (failed, now + config.failed_time)
            }
            State::NoArp | State::Permanent => (Phase::Fixed(mac, state), NEVER),
        };
        let resolved = phase.mac().is_some();
        let old = match self.entries.remove(&key) {
            Some(old) => {
                self.timers.remove(&(old.timer, key));
                self.fixed -= usize::from(old.timer == NEVER);
                self.held.let_go(&old.phase);
                Some(old.phase)
            }
            None if timer != NEVER && !self.make_room() => return (Vec::new(), false),
            None => None,
        };
        self.fixed += usize::from(timer == NEVER);
        self.insert(key, phase, timer, now);
        let waiting = match old {
            Some(Phase::Incomplete { queue, .. }) if resolved => {
                queue.into_iter().map(|(packet, _)| (mac, packet)).collect()
            }
            _ => Vec::new(),
        };
        (waiting, true)
    }

    /// Forgets `most` neighbors on an interface behind `last`, or from the
    /// first on, as when it goes down: an administrator may have set any number
    /// of them. Returns the last that it forgot, unless there are no more.
    pub fn flush(&mut self, ifindex: u32, mut last: Option<Key>, most: usize) -> Option<Key> {
        let addr = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
        for _ in 0..most {
            let first = match last {
                Some(key) => Bound::Excluded(key),
                None => Bound::Included(Key { ifindex, addr }),
            };
            let mut rest = self.entries.range((first, Bound::Unbounded));
            let (&key, _) = rest.next().filter(|(key, _)| key.ifindex == ifindex)?;
            self.remove(key);
            last = Some(key);
        }
        last
    }

    fn insert(&mut self, key: Key, phase: Phase<P>, timer: Instant, now: Instant) {
        self.timers.insert((timer, key));
        self.entries.insert(
            key,
            Entry {
                phase,
                timer,
                used: now,
                router: false,
            },
        );
    }

    /// Whether a new entry fits, evicting failed entries and then the
    /// least recently used stale ones down to half the capacity when the
    /// cache is full, as Linux's forced collection does.
    fn make_room(&mut self) -> bool {
        // What an administrator set stays, and takes nobody's place.
        if self.entries.len() - self.fixed < self.config.capacity {
            return true;
        }
        let mut victims: Vec<(bool, Instant, Key)> = self
            .entries
            .iter()
            .filter_map(|(&key, entry)| match entry.phase {
                Phase::Failed { .. } => Some((false, entry.used, key)),
                Phase::Stale(_) => Some((true, entry.used, key)),
                _ => None,
            })
            .collect();
        victims.sort_unstable();
        let excess = self.entries.len() - self.fixed - self.config.capacity / 2;
        for (_, _, key) in victims.into_iter().take(excess) {
            self.remove(key);
        }
        self.entries.len() - self.fixed < self.config.capacity
    }
}

fn arm<P>(timers: &mut BTreeSet<(Instant, Key)>, key: Key, entry: &mut Entry<P>, at: Instant) {
    timers.remove(&(entry.timer, key));
    entry.timer = at;
    timers.insert((at, key));
}

fn view<P>(key: Key, entry: &Entry<P>) -> Neighbor {
    Neighbor {
        key,
        state: entry.phase.state(),
        mac: entry.phase.mac(),
        router: entry.router,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    const GATEWAY: Mac = Mac([0x52, 0x55, 0x0a, 0x00, 0x02, 0x02]);
    const OTHER: Mac = Mac([0x52, 0x55, 0x0a, 0x00, 0x02, 0x03]);

    fn key(last: u8) -> Key {
        Key {
            ifindex: 2,
            addr: IpAddr::V4(Ipv4Addr::new(10, 0, 2, last)),
        }
    }

    fn at(seconds: f64) -> Instant {
        Instant::from_nanos((seconds * 1e9) as u64)
    }

    fn state(cache: &Cache<u32>, key: Key) -> Option<State> {
        cache.get(key).map(|neighbor| neighbor.state)
    }

    #[test]
    fn a_walk_goes_on_behind_an_entry_that_is_gone() {
        let mut cache: Cache<u32> = Cache::new(Config::default());
        for last in 1..=6 {
            cache.set(at(0.0), key(last), GATEWAY, State::Permanent);
        }
        cache.remove(key(3));
        let from = |first| cache.from(first).map(|neighbor| neighbor.key);
        assert!(from(Bound::Excluded(key(3))).eq([4, 5, 6].map(key)));
        assert!(from(Bound::Included(key(4))).eq([4, 5, 6].map(key)));
        assert!(from(Bound::Unbounded).eq([1, 2, 4, 5, 6].map(key)));
    }

    #[test]
    fn resolution_holds_then_releases_in_order() {
        let mut cache: Cache<u32> = Cache::new(Config::default());
        let gw = key(2);
        assert_eq!(
            cache.resolve(at(0.0), gw, 1, 100),
            Resolve::Solicit { dropped: 0 }
        );
        assert_eq!(
            cache.resolve(at(0.1), gw, 2, 100),
            Resolve::Held { dropped: 0 }
        );
        assert_eq!(state(&cache, gw), Some(State::Incomplete));
        assert_eq!(cache.held(), (2, 200));
        let released = cache.update(at(0.2), gw, Some(GATEWAY), Update::ARP_REPLY);
        assert_eq!(released, vec![(GATEWAY, 1), (GATEWAY, 2)]);
        assert_eq!(state(&cache, gw), Some(State::Reachable));
        assert_eq!(cache.held(), (0, 0));
        assert_eq!(
            cache.resolve(at(0.3), gw, 3, 100),
            Resolve::Send(GATEWAY, 3)
        );
    }

    #[test]
    fn three_solicitations_a_second_apart_then_failure() {
        let mut cache: Cache<u32> = Cache::new(Config::default());
        let gw = key(2);
        assert_eq!(
            cache.resolve(at(0.0), gw, 1, 100),
            Resolve::Solicit { dropped: 0 }
        );
        assert_eq!(cache.next_deadline(), Some(at(1.0)));
        assert_eq!(cache.poll(at(0.999)), vec![]);
        let solicit = Action::Solicit { key: gw, to: None };
        assert_eq!(cache.poll(at(1.0)), vec![solicit]);
        let solicit = Action::Solicit { key: gw, to: None };
        assert_eq!(cache.poll(at(2.0)), vec![solicit]);
        assert_eq!(
            cache.poll(at(3.0)),
            vec![Action::Failed {
                key: gw,
                held: vec![1]
            }]
        );
        assert_eq!(state(&cache, gw), Some(State::Failed));
        // A packet for a failed neighbor starts resolution again.
        assert_eq!(
            cache.resolve(at(4.0), gw, 2, 100),
            Resolve::Solicit { dropped: 0 }
        );
        assert_eq!(cache.poll(at(5.0)).len(), 1);
        assert_eq!(cache.poll(at(6.0)).len(), 1);
        assert!(matches!(cache.poll(at(7.0))[..], [Action::Failed { .. }]));
        // Failed entries go away after a while.
        assert_eq!(cache.next_deadline(), Some(at(22.0)));
        assert_eq!(cache.poll(at(22.0)), vec![]);
        assert_eq!(state(&cache, gw), None);
        assert_eq!(cache.next_deadline(), None);
    }

    #[test]
    fn a_failed_router_is_asked_again_while_others_take_its_packets() {
        let mut cache: Cache<u32> = Cache::new(Config::default());
        let router = key(2);
        assert!(!cache.has_failed(at(0.0), router));
        cache.resolve(at(0.0), router, 1, 100);
        assert!(!cache.has_failed(at(0.0), router));
        for second in 1..=3 {
            cache.poll(at(second.into()));
        }
        let solicit = || {
            vec![Action::Solicit {
                key: router,
                to: None,
            }]
        };
        for second in 4..63 {
            assert!(cache.has_failed(at(second.into()), router));
            assert_eq!(cache.poll(at(second.into())), vec![]);
        }
        assert_eq!(cache.poll(at(63.0)), solicit());
        // It stays for a while without a packet, and is asked for the next one.
        assert_eq!(cache.poll(at(3600.0)), vec![]);
        assert!(cache.has_failed(at(3600.0), router));
        assert_eq!(cache.next_deadline(), Some(at(3600.0)));
        assert_eq!(cache.poll(at(3600.0)), solicit());
        let answer = Update::advertisement(true, true, true);
        cache.update(at(3601.0), router, Some(GATEWAY), answer);
        assert!(!cache.has_failed(at(3601.0), router));
        assert_eq!(state(&cache, router), Some(State::Reachable));
    }

    #[test]
    fn stale_neighbor_in_use_is_probed_by_unicast() {
        let mut cache: Cache<u32> = Cache::new(Config::default());
        let gw = key(2);
        cache.resolve(at(0.0), gw, 1, 100);
        cache.update(at(0.0), gw, Some(GATEWAY), Update::ARP_REPLY);
        // Unused for its reachable time: stale.
        assert_eq!(cache.poll(at(30.0)), vec![]);
        assert_eq!(state(&cache, gw), Some(State::Stale));
        // Used while stale: sent at once, and a probe follows the delay.
        assert_eq!(
            cache.resolve(at(40.0), gw, 2, 100),
            Resolve::Send(GATEWAY, 2)
        );
        assert_eq!(state(&cache, gw), Some(State::Delay));
        let probe = || Action::Solicit {
            key: gw,
            to: Some(GATEWAY),
        };
        assert_eq!(cache.poll(at(45.0)), vec![probe()]);
        assert_eq!(state(&cache, gw), Some(State::Probe));
        assert_eq!(
            cache.resolve(at(45.5), gw, 3, 100),
            Resolve::Send(GATEWAY, 3)
        );
        assert_eq!(cache.poll(at(46.0)), vec![probe()]);
        assert_eq!(cache.poll(at(47.0)), vec![probe()]);
        assert_eq!(
            cache.poll(at(48.0)),
            vec![Action::Failed {
                key: gw,
                held: vec![]
            }]
        );
    }

    #[test]
    fn confirmation_ends_the_delay() {
        let mut cache: Cache<u32> = Cache::new(Config::default());
        let gw = key(2);
        cache.update(at(0.0), gw, Some(GATEWAY), Update::SOLICITATION);
        assert_eq!(state(&cache, gw), Some(State::Stale));
        cache.resolve(at(1.0), gw, 1, 100);
        assert_eq!(state(&cache, gw), Some(State::Delay));
        cache.confirm(at(2.0), gw);
        assert_eq!(state(&cache, gw), Some(State::Reachable));
        assert_eq!(cache.poll(at(6.0)), vec![]);
        // In use when its reachable time ends: delay, not stale.
        cache.resolve(at(31.0), gw, 2, 100);
        assert_eq!(cache.poll(at(32.0)), vec![]);
        assert_eq!(state(&cache, gw), Some(State::Delay));
    }

    #[test]
    fn unused_stale_entries_expire() {
        let mut cache: Cache<u32> = Cache::new(Config::default());
        cache.update(at(0.0), key(9), Some(OTHER), Update::SOLICITATION);
        assert_eq!(cache.poll(at(59.0)), vec![]);
        assert_eq!(cache.len(), 1);
        assert_eq!(cache.poll(at(60.0)), vec![]);
        assert!(cache.is_empty());
    }

    #[test]
    fn a_neighbor_resolves_though_others_fill_the_room() {
        let config = Config {
            held_bytes: 1000,
            ..Config::default()
        };
        let mut cache: Cache<u32> = Cache::new(config);
        let silent = key(3);
        cache.resolve(at(0.0), silent, 1, 500);
        cache.resolve(at(0.0), silent, 2, 500);
        assert_eq!(cache.held(), (2, 1000));
        let gw = key(2);
        let started = Resolve::Solicit { dropped: 1 };
        assert_eq!(cache.resolve(at(0.1), gw, 3, 100), started);
        assert_eq!(
            cache.resolve(at(0.2), gw, 4, 100),
            Resolve::Held { dropped: 1 }
        );
        assert_eq!(cache.held(), (2, 1000));
        let released = cache.update(at(0.3), gw, Some(GATEWAY), Update::ARP_REPLY);
        assert_eq!(released, vec![]);
        assert_eq!(state(&cache, gw), Some(State::Reachable));
        // A packet for the silent one takes the room of its oldest.
        assert_eq!(
            cache.resolve(at(0.4), silent, 5, 400),
            Resolve::Held { dropped: 1 }
        );
        assert_eq!(cache.held(), (2, 900));
        for (seconds, held) in [(1.0, 2), (2.0, 2), (3.0, 0)] {
            cache.poll(at(seconds));
            assert_eq!(cache.held().0, held);
        }
        // What waits goes with its neighbor.
        cache.resolve(at(4.0), silent, 6, 300);
        cache.resolve(at(4.0), key(4), 7, 300);
        cache.remove(silent);
        assert_eq!(cache.held(), (1, 300));
        cache.set(at(4.0), key(4), OTHER, State::Permanent);
        assert_eq!(cache.held(), (0, 0));
    }

    #[test]
    fn the_pending_queue_is_bounded() {
        let mut cache: Cache<u32> = Cache::new(Config::default());
        let gw = key(2);
        cache.resolve(at(0.0), gw, 0, 100);
        let mut dropped = 0;
        for packet in 1..200 {
            if let Resolve::Held { dropped: count } = cache.resolve(at(0.0), gw, packet, 100) {
                dropped += count;
            }
        }
        assert_eq!(cache.held(), (101, 10_100));
        assert_eq!(dropped, 99);
        let released = cache.update(at(0.1), gw, Some(GATEWAY), Update::ARP_REPLY);
        // The newest are kept.
        assert_eq!(released.first(), Some(&(GATEWAY, 99)));
        assert_eq!(released.last(), Some(&(GATEWAY, 199)));

        let big = key(3);
        cache.resolve(at(0.0), big, 0, 300_000);
        assert_eq!(cache.held(), (1, 300_000));
        assert_eq!(
            cache.resolve(at(0.0), big, 1, 65_536),
            Resolve::Held { dropped: 1 }
        );
        for packet in 2..10 {
            cache.resolve(at(0.0), big, packet, 65_536);
        }
        assert_eq!(cache.held(), (3, 3 * 65_536));
        // The newest is held even when it alone passes the bound.
        assert_eq!(
            cache.resolve(at(0.0), big, 10, 300_000),
            Resolve::Held { dropped: 3 }
        );
        assert_eq!(cache.held(), (1, 300_000));
    }

    #[test]
    fn gratuitous_arp_updates_but_does_not_create() {
        let mut cache: Cache<u32> = Cache::new(Config::default());
        let gw = key(2);
        cache.update(at(0.0), gw, Some(GATEWAY), Update::GRATUITOUS);
        assert_eq!(cache.get(gw), None);
        cache.resolve(at(0.0), gw, 1, 100);
        cache.update(at(0.1), gw, Some(GATEWAY), Update::ARP_REPLY);
        cache.update(at(1.0), gw, Some(OTHER), Update::GRATUITOUS);
        let neighbor = cache.get(gw).unwrap();
        assert_eq!((neighbor.state, neighbor.mac), (State::Stale, Some(OTHER)));
        // The same MAC again changes nothing.
        cache.update(at(2.0), gw, Some(OTHER), Update::GRATUITOUS);
        assert_eq!(state(&cache, gw), Some(State::Stale));
    }

    #[test]
    fn advertisements_follow_rfc4861_7_2_5() {
        let mut cache: Cache<u32> = Cache::new(Config::default());
        let gw = key(2);
        // Unsolicited, for an unknown neighbor: ignored.
        cache.update(
            at(0.0),
            gw,
            Some(GATEWAY),
            Update::advertisement(false, true, true),
        );
        assert_eq!(cache.get(gw), None);
        // Without a MAC, an incomplete entry stays incomplete.
        cache.resolve(at(0.0), gw, 1, 100);
        assert_eq!(
            cache.update(at(0.1), gw, None, Update::advertisement(true, true, true)),
            vec![]
        );
        assert_eq!(state(&cache, gw), Some(State::Incomplete));
        // Unsolicited with a MAC: stale, and the queue goes out.
        let released = cache.update(
            at(0.2),
            gw,
            Some(GATEWAY),
            Update::advertisement(false, false, true),
        );
        assert_eq!(released, vec![(GATEWAY, 1)]);
        let neighbor = cache.get(gw).unwrap();
        assert_eq!((neighbor.state, neighbor.router), (State::Stale, true));
        // Solicited without a MAC: reachable with the cached one.
        cache.update(at(0.3), gw, None, Update::advertisement(true, false, true));
        assert_eq!(state(&cache, gw), Some(State::Reachable));
        // A different MAC without override: reachable becomes stale, the
        // MAC is kept; a stale entry ignores it.
        let no_override = Update::advertisement(true, false, false);
        cache.update(at(0.4), gw, Some(OTHER), no_override);
        let neighbor = cache.get(gw).unwrap();
        assert_eq!(
            (neighbor.state, neighbor.mac),
            (State::Stale, Some(GATEWAY))
        );
        assert!(neighbor.router);
        cache.update(at(0.5), gw, Some(OTHER), no_override);
        assert_eq!(cache.get(gw).unwrap().mac, Some(GATEWAY));
        // With override, solicited: the new MAC, reachable.
        cache.update(
            at(0.6),
            gw,
            Some(OTHER),
            Update::advertisement(true, true, false),
        );
        let neighbor = cache.get(gw).unwrap();
        assert_eq!(
            (neighbor.state, neighbor.mac, neighbor.router),
            (State::Reachable, Some(OTHER), false)
        );
    }

    #[test]
    fn a_full_cache_evicts_failed_then_oldest_stale() {
        let config = Config {
            capacity: 8,
            ..Config::default()
        };
        let mut cache: Cache<u32> = Cache::new(config);
        // Two reachable, five stale of different ages, and one failed
        // that was used after all of them.
        for last in 0..2 {
            cache.resolve(at(0.0), key(last), 0, 100);
            cache.update(at(0.0), key(last), Some(GATEWAY), Update::ARP_REPLY);
        }
        for (index, last) in (3..8).enumerate() {
            cache.update(
                at(index as f64 / 10.0),
                key(last),
                Some(OTHER),
                Update::SOLICITATION,
            );
        }
        cache.resolve(at(0.5), key(2), 0, 100);
        for second in [1.5, 2.5, 3.5] {
            cache.poll(at(second));
        }
        assert_eq!(state(&cache, key(2)), Some(State::Failed));
        assert_eq!(cache.len(), 8);
        // Full: down to half, the failed one and the three oldest stale.
        cache.update(at(6.0), key(8), Some(OTHER), Update::SOLICITATION);
        let left: Vec<u8> = cache
            .iter()
            .map(|n| match n.key.addr {
                IpAddr::V4(v4) => v4.octets()[3],
                IpAddr::V6(_) => unreachable!(),
            })
            .collect();
        assert_eq!(left, vec![0, 1, 6, 7, 8]);

        // Nothing evictable: a new neighbor is refused.
        let mut cache: Cache<u32> = Cache::new(config);
        for last in 0..8 {
            cache.resolve(at(0.0), key(last), 0, 100);
        }
        assert_eq!(cache.resolve(at(0.0), key(8), 7, 100), Resolve::Dropped(7));
        assert_eq!(cache.len(), 8);
    }

    #[test]
    fn flush_and_dump_order() {
        let mut cache: Cache<u32> = Cache::new(Config::default());
        let v6 = Key {
            ifindex: 2,
            addr: IpAddr::V6("fe80::2".parse().unwrap()),
        };
        let lo = Key {
            ifindex: 1,
            addr: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        };
        for k in [v6, key(9), lo, key(2)] {
            cache.update(at(0.0), k, Some(GATEWAY), Update::SOLICITATION);
        }
        let keys: Vec<Key> = cache.iter().map(|n| n.key).collect();
        assert_eq!(keys, vec![lo, key(2), key(9), v6]);
        assert_eq!(State::Stale.nud(), 0x04);
        let some = cache.flush(2, None, 2);
        assert_eq!(some, Some(key(9)));
        assert_eq!(
            cache.iter().map(|n| n.key).collect::<Vec<_>>(),
            vec![lo, v6]
        );
        assert_eq!(cache.flush(2, some, 2), None);
        assert_eq!(cache.iter().map(|n| n.key).collect::<Vec<_>>(), vec![lo]);
        assert_eq!(cache.next_deadline(), Some(at(60.0)));
    }
}
