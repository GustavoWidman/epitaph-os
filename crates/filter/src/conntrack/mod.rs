//! Connection tracking: which connection a packet is part of, from the
//! first one to the last, and what address translation makes of it.
//!
//! The connections of a network namespace are in a hash table by the tuples
//! of both directions, in parts that each have a lock. A packet takes the
//! lock of one part for a moment to find its connection, and one of TCP that
//! of the connection to follow its windows.

use alloc::{boxed::Box, collections::VecDeque, sync::Arc, vec::Vec};
use core::{
    iter,
    ops::Bound,
    sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering::Relaxed},
    time::Duration,
};

use abi::Errno;
use net::{
    hash::Secret,
    map::{Map, Place, Room},
    wire::{icmp, ipv4, ipv6, protocol, tcp::Header},
    Instant,
};
use spin::Once;

use crate::{
    context::{Context, Host, State, Track},
    lock::{Lock, PerCpu},
};

mod conn;
mod list;
pub mod nat;
pub mod netlink;
pub mod record;
pub mod settings;
mod show;
pub mod tcp;
pub mod tuple;
pub mod zone;

pub use conn::{status, Conn, Counter};
pub use list::{Counted, Counts, List, Whose};
use settings::{Setting, Settings};
use tcp::{Seen, Tcp};
use tuple::Tuple;
use zone::{change, Zone};

/// The parts of the table, each with a lock.
pub const PARTS: usize = 256;
/// Of how many shares of the table [`Space::sweep`] looks at one.
const SHARES: usize = 16;
/// A full table that has no more than so many is looked at as a whole by a packet that
/// finds no room.
const FEW: usize = 1024;
/// The events that wait for the kernel to tell them, at most.
const MOST_EVENTS: usize = 4096;
/// After this time of packets both ways UDP counts as a stream.
const STREAM: Duration = Duration::from_secs(2);

/// What `conntrack -S` shows of one CPU in a namespace.
#[derive(Default)]
pub struct Statistics {
    pub found: AtomicU32,
    pub invalid: AtomicU32,
    pub insert: AtomicU32,
    pub insert_failed: AtomicU32,
    pub dropped: AtomicU32,
    pub early_drop: AtomicU32,
    pub errors: AtomicU32,
    pub clash: AtomicU32,
}

#[derive(Clone)]
struct Entry {
    conn: Arc<Conn>,
    reply: bool,
}

impl Entry {
    /// Whether it is that of packets with `tuple` when their connection is in
    /// `zone`.
    fn is(&self, tuple: &Tuple, zone: Zone) -> bool {
        self.conn.tuple(self.reply) == tuple && self.conn.zone.of(self.reply) == zone.of(self.reply)
    }
}

struct Table {
    secret: Secret,
    parts: Box<[Lock<Map<Entry>>]>,
}

/// Gives a part an array of the `size` that it wants, if any. Nobody waits for
/// it while that is made.
fn grow(part: &Lock<Map<Entry>>, size: Option<usize>) {
    if let Some(room) = size.and_then(Room::new) {
        let spent = part.lock().grow(room);
        drop(spent);
    }
}

/// What happened to a connection, as `conntrack -E` tells it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    New,
    Update,
    Destroy,
}

impl Event {
    /// `NFNLGRP_CONNTRACK_*`
    pub fn group(self) -> u32 {
        match self {
            Event::New => 1,
            Event::Update => 2,
            Event::Destroy => 3,
        }
    }
}

/// The connections of one network namespace.
#[derive(Default)]
pub struct Space {
    table: Once<Table>,
    pub settings: Settings,
    pub statistics: PerCpu<Statistics>,
    count: AtomicUsize,
    next: AtomicU32,
    /// The groups that somebody listens to, a bit each.
    listening: AtomicU32,
    events: Lock<VecDeque<(Event, Vec<u8>)>>,
    waiting: AtomicBool,
    /// When the table was last full in the log.
    complained: AtomicU64,
    /// When a packet last had all of a full table looked at.
    looked: AtomicU64,
}

impl Space {
    /// Makes the table, before the first packet is tracked.
    pub fn open(&self, host: &dyn Host) {
        let half = || u64::from(host.random()) << 32 | u64::from(host.random());
        self.make(0, || Secret([half(), half()]));
        let _ = self
            .next
            .compare_exchange(0, host.random() | 1, Relaxed, Relaxed);
    }

    /// The same for about so many connections.
    fn make(&self, count: usize, secret: impl FnOnce() -> Secret) {
        // Each is there twice.
        let of_part = 2 * count / PARTS;
        let part = |_| Lock::new(Map::for_as_many(of_part));
        self.table.call_once(|| Table {
            secret: secret(),
            parts: (0..PARTS).map(part).collect(),
        });
    }

    pub fn count(&self) -> usize {
        self.count.load(Relaxed)
    }

    /// The lists the table counts as having, which `nf_conntrack_buckets`
    /// shows.
    pub fn buckets(&self) -> u32 {
        self.settings.get(Setting::Max)
    }

    fn hash(&self, tuple: &Tuple, zone: u16) -> u64 {
        self.table
            .get()
            .map_or(0, |table| tuple.hash(zone, &table.secret))
    }

    fn part(&self, hash: u64) -> Option<(usize, &Lock<Map<Entry>>)> {
        let index = (hash >> 32) as usize % PARTS;
        Some((index, &self.table.get()?.parts[index]))
    }

    /// The connection with packets of `tuple` in `zone`, and whether they are
    /// its answers.
    pub fn find(&self, tuple: &Tuple, zone: Zone, now: Instant) -> Option<(Arc<Conn>, bool)> {
        let (first, second) = (zone.of(false), zone.of(true));
        let found = self.find_numbered(tuple, zone, first, now);
        if found.is_some() || first == second {
            return found;
        }
        self.find_numbered(tuple, zone, second, now)
    }

    /// The same for packets that are in the zone with that number.
    fn find_numbered(
        &self,
        tuple: &Tuple,
        zone: Zone,
        number: u16,
        now: Instant,
    ) -> Option<(Arc<Conn>, bool)> {
        let hash = self.hash(tuple, number);
        let (_, part) = self.part(hash)?;
        let entry = part
            .lock()
            .get(hash, |entry| entry.is(tuple, zone))?
            .clone();
        if entry.conn.is_expired(now) {
            self.kill(&entry.conn, now);
            return None;
        }
        Some((entry.conn, entry.reply))
    }

    /// Takes a connection out of the table; whether it was this call that
    /// did.
    pub fn kill(&self, conn: &Arc<Conn>, now: Instant) -> bool {
        if !conn.has(status::CONFIRMED) || !conn.mark_status(status::DYING) {
            return false;
        }
        for reply in [false, true] {
            let hash = self.hash(conn.tuple(reply), conn.zone.of(reply));
            if let Some((_, part)) = self.part(hash) {
                let mut places = part.lock();
                places.remove(hash, |entry| {
                    entry.reply == reply && Arc::ptr_eq(&entry.conn, conn)
                });
                let wanted = places.wants();
                drop(places);
                grow(part, wanted);
            }
        }
        self.count.fetch_sub(1, Relaxed);
        let lived = now.since(conn.start).as_nanos() as u64;
        conn.died.store(conn.born.saturating_add(lived), Relaxed);
        self.tell(Event::Destroy, change::DESTROY, conn, now);
        true
    }

    /// Some connections of one part of the table, from a place on: `most` and
    /// those in the place of the last, or fewer if there are no more. They
    /// keep their places, whatever comes and goes.
    pub fn some(&self, index: usize, from: Bound<u64>, most: usize) -> Vec<(u64, Arc<Conn>)> {
        let Some(table) = self.table.get() else {
            return Vec::new();
        };
        let part = table.parts[index].lock();
        part.some(from, most, |entry| {
            (!entry.reply).then(|| entry.conn.clone())
        })
    }

    /// The connections, a few of them at a time.
    pub fn all(&self) -> impl Iterator<Item = Arc<Conn>> + '_ {
        const SOME: usize = 32;
        let of_part = move |index| {
            let mut from = Bound::Unbounded;
            iter::from_fn(move || {
                let some = self.some(index, from, SOME);
                from = Bound::Excluded(some.last()?.0);
                Some(some)
            })
        };
        let all = (0..PARTS).flat_map(of_part).flatten();
        all.map(|(_, conn)| conn)
    }

    /// Forgets the connections `which` says.
    pub fn forget(&self, now: Instant, which: impl Fn(&Conn) -> bool) {
        for conn in self.all().filter(|conn| which(conn)) {
            self.kill(&conn, now);
        }
    }

    /// Forgets those that are past their time, in one of 16 shares of the
    /// table at a call.
    pub fn sweep(&self, now: Instant, share: usize) {
        if self.count() == 0 {
            return;
        }
        for index in (share % SHARES..PARTS).step_by(SHARES) {
            let Some((_, part)) = self.part((index as u64) << 32) else {
                return;
            };
            let expired: Vec<Arc<Conn>> = part
                .lock()
                .iter()
                .filter(|entry| entry.conn.is_expired(now))
                .map(|entry| entry.conn.clone())
                .collect();
            for conn in expired {
                self.kill(&conn, now);
            }
        }
    }

    /// Who listens to which groups, a bit each.
    pub fn listen(&self, groups: u32) {
        self.listening.store(groups, Relaxed);
    }

    /// Tells of the new mark that a rule gave a connection.
    pub fn changed(&self, conn: &Arc<Conn>, now: Instant) {
        if conn.has(status::CONFIRMED) {
            self.tell(Event::Update, change::MARK, conn, now);
        }
    }

    /// Puts an event with those to tell, when somebody listens and may hear
    /// of one of the `changes`.
    fn tell(&self, event: Event, changes: u16, conn: &Arc<Conn>, now: Instant) {
        let heard = self.listening.load(Relaxed) & 1 << event.group() != 0;
        if !heard || changes & conn.events == 0 {
            return;
        }
        let message = netlink::event(self, conn, event, now);
        let mut events = self.events.lock();
        if events.len() < MOST_EVENTS {
            events.push_back((event, message));
            self.waiting.store(true, Relaxed);
        }
    }

    /// Whether [`Space::events`] has any.
    #[inline]
    pub fn has_events(&self) -> bool {
        self.waiting.load(Relaxed)
    }

    /// The events since the last call, with the group of each.
    pub fn events(&self) -> VecDeque<(Event, Vec<u8>)> {
        self.waiting.store(false, Relaxed);
        core::mem::take(&mut *self.events.lock())
    }

    /// Finds the connection of a packet that comes to the machine or leaves
    /// it, or begins one.
    pub fn track(&self, context: &mut Context) {
        if context.meta.track.state != State::Unknown {
            return;
        }
        let now = context.host.now();
        context.meta.track = self.look(context, now).unwrap_or_else(|| {
            self.statistics.own().invalid.fetch_add(1, Relaxed);
            Track {
                state: State::Invalid,
                ..Track::default()
            }
        });
    }

    fn look(&self, context: &mut Context, now: Instant) -> Option<Track> {
        if context.datagram.fragment || !context.is_ip() {
            return None;
        }
        let checked = self.settings.is_on(Setting::Checksum)
            && context.hook == crate::context::Hook::Prerouting;
        let proto = context.datagram.protocol;
        let upper = context.datagram.upper_front();
        if matches!(proto, protocol::ICMP | protocol::ICMPV6) {
            let Some(&kind) = upper.first() else {
                self.statistics.own().errors.fetch_add(1, Relaxed);
                return None;
            };
            if proto == protocol::ICMPV6 && is_link_message(kind) {
                return Some(Track {
                    state: State::Untracked,
                    ..Track::default()
                });
            }
            let v6 = context.is_v6();
            if checked && !context.datagram.verify() {
                self.statistics.own().errors.fetch_add(1, Relaxed);
                return None;
            }
            if is_error(kind, v6) {
                let related = self.look_for_error(context, now);
                if related.is_none() {
                    self.statistics.own().errors.fetch_add(1, Relaxed);
                }
                return related;
            }
        } else if checked && !context.datagram.verify() {
            return None;
        }
        let datagram = &*context.datagram;
        let upper = datagram.upper_front();
        let tuple = Tuple::read(datagram.src, datagram.dst, proto, upper)?;
        let segment = match proto {
            protocol::TCP => {
                let header = Header::parse(upper, datagram.upper_len()).ok()?;
                if tcp::absurd(header.flags) {
                    return None;
                }
                Some((header, datagram.upper_len() - header.header_len))
            }
            protocol::UDP if upper.len() < net::wire::udp::HEADER => return None,
            _ => None,
        };
        let bytes = datagram.end;
        let zone = zone_of(context);
        // Once more when the connection there is makes way for another one.
        for _ in 0..2 {
            let track = match self.find(&tuple, zone, now) {
                Some((conn, reply)) => {
                    if !self.follow(&conn, reply, segment.as_ref(), now)? {
                        self.kill(&conn, now);
                        continue;
                    }
                    let state = match reply || conn.has(status::SEEN_REPLY) {
                        true => State::Established,
                        false => State::New,
                    };
                    Track {
                        conn: Some(conn),
                        state,
                        reply,
                        template: None,
                    }
                }
                None => Track {
                    conn: Some(self.begin(&tuple, segment.as_ref(), context, now)?),
                    state: State::New,
                    reply: false,
                    template: None,
                },
            };
            if self.settings.is_on(Setting::Accounting) {
                if let Some(conn) = &track.conn {
                    conn.count(track.reply, bytes);
                }
            }
            return Some(track);
        }
        None
    }

    /// Takes a packet of a connection that is there; false when it begins
    /// another one in its place, and nothing when it cannot be.
    fn follow(
        &self,
        conn: &Arc<Conn>,
        reply: bool,
        segment: Option<&(Header, usize)>,
        now: Instant,
    ) -> Option<bool> {
        let settings = &self.settings;
        let mut changes = 0;
        let mut mark = |bit: u32, change: u16| {
            if conn.mark_status(bit) {
                changes |= change;
            }
        };
        let mut moves = false;
        if let Some((header, len)) = segment {
            let seen = conn.tcp.lock().take(header, *len, reply, settings.rules());
            match seen {
                Seen::Invalid => return None,
                Seen::Reopens => return Some(false),
                Seen::Ignored => return Some(true),
                Seen::Good {
                    state,
                    changed: moved,
                    assured,
                    wait,
                } => {
                    moves = moved;
                    let reset = state == tcp::State::Close && !conn.has(status::SEEN_REPLY);
                    if reset && reply {
                        // Refused: nothing more comes of it.
                        self.kill(conn, now);
                        return Some(true);
                    }
                    if assured && (reply || conn.has(status::SEEN_REPLY)) {
                        mark(status::ASSURED, change::ASSURED);
                    }
                    conn.keep(now, settings.of_tcp(state, wait));
                }
            }
        } else {
            let replied = conn.has(status::SEEN_REPLY);
            let is_udp = matches!(conn.original.protocol, protocol::UDP | tuple::UDP_LITE);
            let stream = match is_udp {
                true => replied && now.since(conn.start) > STREAM,
                false => replied || reply,
            };
            let time = settings.idle(conn.original.protocol, stream);
            conn.keep(now, time);
            if stream && !conn.original.is_icmp() {
                mark(status::ASSURED, change::ASSURED);
            }
        }
        if reply {
            mark(status::SEEN_REPLY, change::REPLY);
        }
        if moves {
            changes |= change::PROTOCOL;
        }
        if changes != 0 {
            self.tell(Event::Update, changes, conn, now);
        }
        Some(true)
    }

    /// Begins a connection with the first packet of it, or nothing when none
    /// begins so.
    fn begin(
        &self,
        tuple: &Tuple,
        segment: Option<&(Header, usize)>,
        context: &Context,
        now: Instant,
    ) -> Option<Arc<Conn>> {
        let reply = tuple.invert()?;
        if tuple.is_icmp() && !tuple::asks(tuple.dport.to_be_bytes()[0], tuple.v6) {
            return None;
        }
        let state = match segment {
            Some((header, len)) => Some(Tcp::begin(header, *len, self.settings.rules())?),
            None => None,
        };
        if !self.make_room(tuple, context.host, now) {
            return None;
        }
        let id = self.next.fetch_add(1, Relaxed);
        let mut conn = Conn::new(*tuple, reply, id, now, context.host.clock());
        conn.zone = zone_of(context);
        let events = context.meta.track.template.and_then(|one| one.events);
        conn.events = events.unwrap_or(match self.settings.is_on(Setting::Events) {
            true => change::ALL,
            false => 0,
        });
        let time = match state {
            Some(state) => {
                *conn.tcp.lock() = state;
                let wait = state.wait(self.settings.rules());
                self.settings.of_tcp(state.state, wait)
            }
            None => self.settings.idle(tuple.protocol, false),
        };
        conn.keep(now, time);
        Some(Arc::new(conn))
    }

    /// Sees to it that another connection fits: one that nobody answered
    /// goes when there are too many. The timer may come to those past their time
    /// only after many seconds, so in a table of few a packet looks for them.
    fn make_room(&self, tuple: &Tuple, host: &dyn Host, now: Instant) -> bool {
        const TRIED: usize = 8;
        let max = self.settings.get(Setting::Max) as usize;
        if self.count() < max {
            return true;
        }
        let start = self.hash(tuple, 0) as usize % PARTS;
        let tries = if max == 0 { 0 } else { TRIED };
        for index in 0..tries {
            let Some(table) = self.table.get() else {
                break;
            };
            let is_loose = |conn: &Conn| !conn.has(status::ASSURED) || conn.is_expired(now);
            let loose = {
                let part = table.parts[(start + index) % PARTS].lock();
                let mut entries = part.iter();
                let loose = entries.find(|entry| !entry.reply && is_loose(&entry.conn));
                loose.map(|entry| entry.conn.clone())
            };
            if loose.is_some_and(|conn| self.kill(&conn, now)) {
                self.statistics.own().early_drop.fetch_add(1, Relaxed);
                return true;
            }
        }
        if self.count() <= FEW && self.looks_at_all(now) && self.count() < max {
            return true;
        }
        self.statistics.own().dropped.fetch_add(1, Relaxed);
        let last = self.complained.load(Relaxed);
        if now.nanos().saturating_sub(last) > 5_000_000_000 || last == 0 {
            self.complained.store(now.nanos(), Relaxed);
            host.log(
                4,
                b"nf_conntrack: nf_conntrack: table full, dropping packet",
            );
        }
        false
    }

    /// Forgets all that are past their time, once a second at most. Returns
    /// whether it did.
    fn looks_at_all(&self, now: Instant) -> bool {
        const PAUSE: u64 = 1_000_000_000;
        let last = self.looked.load(Relaxed);
        let is_soon = last != 0 && now.nanos().saturating_sub(last) < PAUSE;
        let looks = !is_soon
            && self
                .looked
                .compare_exchange(last, now.nanos(), Relaxed, Relaxed)
                .is_ok();
        if looks {
            (0..SHARES).for_each(|share| self.sweep(now, share));
        }
        looks
    }

    /// The connection that an error of ICMP is about.
    fn look_for_error(&self, context: &Context, now: Instant) -> Option<Track> {
        let quote = Quote::read(context, context.datagram.upper + icmp::HEADER)?;
        let (conn, reply) = self.find(&quote.tuple.invert()?, zone_of(context), now)?;
        Some(Track {
            conn: Some(conn),
            state: State::Related,
            reply,
            template: None,
        })
    }

    /// Puts the connection of a packet in the table, once the packet is past
    /// everything that may drop it; false when it has to go because another
    /// one has taken its place.
    pub fn confirm(&self, context: &mut Context) -> bool {
        let track = &mut context.meta.track;
        let Some(conn) = &track.conn else {
            return true;
        };
        if conn.has(status::CONFIRMED) || track.state == State::Related {
            return true;
        }
        let now = context.host.now();
        match self.insert(conn, now) {
            Ok(is_first) => {
                if is_first {
                    context.host.must_sweep();
                }
                true
            }
            Err(taken) => self.clash(context, taken),
        }
    }

    /// Puts a connection in the table under both its tuples, unless another
    /// one has either, which comes back. Returns whether it is the only one there.
    fn insert(&self, conn: &Arc<Conn>, now: Instant) -> Result<bool, Entry> {
        let hashes = [false, true].map(|reply| self.hash(conn.tuple(reply), conn.zone.of(reply)));
        let (Some((first, a)), Some((second, b))) = (self.part(hashes[0]), self.part(hashes[1]))
        else {
            return Ok(false);
        };
        let place = |reply: bool| {
            let conn = conn.clone();
            Place::new(hashes[usize::from(reply)], Entry { conn, reply })
        };
        let places = [place(false), place(true)];
        let (wanted, before) = loop {
            // The part with the lower number comes first, so that two CPUs never
            // wait for each other.
            let mut low = if first <= second { a } else { b }.lock();
            let mut high = (first != second).then(|| if first <= second { b } else { a }.lock());
            let mut taken = None;
            for (reply, index) in [(false, first), (true, second)] {
                let part = match &high {
                    Some(high) if index == first.max(second) => &**high,
                    _ => &*low,
                };
                let tuple = conn.tuple(reply);
                let found = part.get(hashes[usize::from(reply)], |entry| {
                    entry.is(tuple, conn.zone)
                });
                taken = taken.or(found.cloned());
            }
            if let Some(taken) = taken {
                drop((low, high));
                if taken.conn.is_expired(now) {
                    self.kill(&taken.conn, now);
                    continue;
                }
                return Err(taken);
            }
            conn.mark_status(status::CONFIRMED);
            let mut wanted = [None; 2];
            for (place, index) in places.into_iter().zip([first, second]) {
                let part = match &mut high {
                    Some(high) if index == first.max(second) => &mut **high,
                    _ => &mut *low,
                };
                part.put(place);
                wanted[usize::from(index != first)] = part.wants();
            }
            break (wanted, self.count.fetch_add(1, Relaxed));
        };
        for (part, size) in [a, b].into_iter().zip(wanted) {
            grow(part, size);
        }
        let mut changes = change::NEW;
        if conn.original.protocol == protocol::TCP {
            changes |= change::PROTOCOL;
        }
        if conn.mark.load(Relaxed) != 0 {
            changes |= change::MARK;
        }
        self.tell(Event::New, changes, conn, now);
        Ok(before == 0)
    }

    /// Puts a connection that the kernel before had in the table there again,
    /// under both its tuples. Nobody hears of it.
    ///
    /// Whether another one has either is no question: with zones of one direction
    /// the answer is up to which of the two came first, and the table does not
    /// tell that. Fails without a table.
    fn put_again(&self, conn: &Arc<Conn>) -> Result<(), Errno> {
        for reply in [false, true] {
            let hash = self.hash(conn.tuple(reply), conn.zone.of(reply));
            let (_, part) = self.part(hash).ok_or(Errno::EINVAL)?;
            let conn = conn.clone();
            let place = Place::new(hash, Entry { conn, reply });
            let wanted = {
                let mut part = part.lock();
                part.put(place);
                part.wants()
            };
            grow(part, wanted);
        }
        self.count.fetch_add(1, Relaxed);
        Ok(())
    }

    /// Two packets of one connection were both the first. Where nothing
    /// depends on their order, the later one joins the connection.
    fn clash(&self, context: &mut Context, taken: Entry) -> bool {
        let track = &mut context.meta.track;
        let same = track.conn.as_ref().is_some_and(|conn| {
            let zones = [conn.zone, taken.conn.zone].map(|zone| [zone.of(false), zone.of(true)]);
            conn.original == taken.conn.original
                && conn.reply == taken.conn.reply
                && zones[0] == zones[1]
        });
        if same && taken.conn.original.protocol != protocol::TCP {
            self.statistics.own().clash.fetch_add(1, Relaxed);
            track.conn = Some(taken.conn);
            return true;
        }
        self.statistics.own().insert_failed.fetch_add(1, Relaxed);
        self.statistics.own().dropped.fetch_add(1, Relaxed);
        false
    }

    /// Adds a connection that a program describes.
    fn add(&self, conn: Arc<Conn>, now: Instant) -> bool {
        let added = self.insert(&conn, now).is_ok();
        if added {
            self.statistics.own().insert.fetch_add(1, Relaxed);
        }
        added
    }
}

/// The zone that a rule put the packet in.
fn zone_of(context: &Context) -> Zone {
    let template = context.meta.track.template;
    template.map_or(Zone::default(), |one| one.zone(context.meta.mark))
}

/// A packet that an error of ICMP quotes.
pub(crate) struct Quote {
    pub tuple: Tuple,
    /// Where its upper-layer header starts in the packet that quotes it.
    pub upper: usize,
}

impl Quote {
    /// The packet quoted from `at` on.
    pub fn read(context: &Context, at: usize) -> Option<Quote> {
        /// An IPv6 header with a few extension headers, and the ports.
        const MOST: usize = 128;
        let mut bytes = [0; MOST];
        let there = context.datagram.end.checked_sub(at)?.min(MOST);
        let bytes = &mut bytes[..there];
        if !context.load(at, bytes) {
            return None;
        }
        let (src, dst, proto, upper) = if context.is_v6() {
            let header = ipv6::Header::parse(bytes, usize::MAX).ok()?;
            let (src, dst) = (header.src.into(), header.dst.into());
            (src, dst, header.protocol, header.upper_offset)
        } else {
            let header = ipv4::Header::parse_unchecked(bytes, usize::MAX).ok()?;
            if header.fragment_offset != 0 {
                return None;
            }
            let (src, dst) = (header.src.into(), header.dst.into());
            (src, dst, header.protocol, header.header_len)
        };
        Some(Quote {
            tuple: Tuple::read(src, dst, proto, bytes.get(upper..)?)?,
            upper: at + upper,
        })
    }
}

/// Whether a message of ICMP of type `kind` is an error about a packet.
pub(crate) fn is_error(kind: u8, v6: bool) -> bool {
    const SOURCE_QUENCH: u8 = 4;
    match v6 {
        true => kind < 128,
        false => matches!(
            kind,
            icmp::v4::DEST_UNREACHABLE
                | SOURCE_QUENCH
                | icmp::v4::REDIRECT
                | icmp::v4::TIME_EXCEEDED
                | icmp::v4::PARAMETER_PROBLEM
        ),
    }
}

/// Messages of Neighbor Discovery and of groups, which are part of no
/// connection.
fn is_link_message(kind: u8) -> bool {
    matches!(kind, 130..=136 | 143)
}

#[cfg(test)]
mod tests {
    use std::{sync::Barrier, thread};

    use super::*;

    #[test]
    fn a_connection_is_added_once() {
        let space = Space::default();
        space.table.call_once(|| Table {
            secret: Secret([1, 2]),
            parts: (0..PARTS).map(|_| Lock::default()).collect(),
        });
        const THREADS: usize = 4;
        const CONNECTIONS: u16 = 2000;
        let barrier = Barrier::new(THREADS);
        let now = Instant(1);
        let add = || {
            let mut added = 0;
            for port in 0..CONNECTIONS {
                let original = Tuple {
                    src: 1,
                    dst: 2,
                    sport: port,
                    dport: 80,
                    protocol: protocol::UDP,
                    v6: false,
                };
                let reply = original.invert().unwrap();
                let conn = Arc::new(Conn::new(original, reply, 1, now, 0));
                conn.keep(now, core::time::Duration::from_secs(9));
                barrier.wait();
                added += usize::from(space.add(conn, now));
            }
            added
        };
        let added: usize = thread::scope(|scope| {
            let threads: Vec<_> = (0..THREADS).map(|_| scope.spawn(add)).collect();
            threads.into_iter().map(|one| one.join().unwrap()).sum()
        });
        assert_eq!(added, usize::from(CONNECTIONS));
        assert_eq!(space.count(), usize::from(CONNECTIONS));
    }
}
