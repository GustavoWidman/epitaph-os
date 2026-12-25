//! The connections of a network namespace by their addresses.
//!
//! One that is over but for late segments has no socket here any more but a
//! [`Closed`] in its place, as a busy machine has very many of those. How many
//! there may be is limited in each namespace, `net.ipv4.tcp_max_tw_buckets`,
//! and in all together but the first, as a user can have namespaces and make
//! them there without having one file open. The first one has a limit of its own
//! alone, so that nobody takes the room of the machine's connections. Past a
//! limit a connection ends at once, as on Linux.

use alloc::{boxed::Box, collections::BTreeSet, sync::Arc, vec::Vec};
use core::{
    mem,
    net::SocketAddr,
    ops::Bound,
    sync::atomic::{AtomicUsize, Ordering},
    time::Duration,
};

use abi::Errno;
use net::{
    bytes::Transmit,
    ip::Route,
    map::{Map, Place, Room},
    tcp::{
        waiting::{Reply, Waiting},
        Segment, Seq,
    },
};
use spin::Once;

use super::TcpSocket;
use crate::{
    inet::{
        flow_hash, kernel_instant, now,
        ports::{self, Ports},
        proc::SocketLine,
        Family, Queue, Seen, Sender, Table,
    },
    mm,
    namespace::{Net, NetTimer as Timer},
    sched::timer::{Slot, TimerKey},
    sync::IrqSpinLock,
};

/// The addresses of a connection, its own first. That of the peer has the
/// interface it is on as its scope, if it is one of a link.
pub type Key = (SocketAddr, SocketAddr);

pub const PARTS: usize = 256;

/// The share of memory that closed connections of all namespaces but the first
/// may take, and what one takes at most, its places in the tables included.
const SHARE: u64 = 64;
const COST: u64 = 512;

/// How many closed connections one timer interrupt ends in a part, and how many
/// at a time under its lock.
const ROUND: usize = 64;
const STEP: usize = 16;
/// How far apart the rounds are that a part needs for its closed connections,
/// unless one did not do.
const SPACING: Duration = Duration::from_secs(1);
const SOON: Duration = Duration::from_millis(1);

/// The closed connections of all network namespaces but the first.
static SHARED: AtomicUsize = AtomicUsize::new(0);

fn most_closed() -> usize {
    static MOST: Once<usize> = Once::new();
    *MOST.call_once(|| (mm::stats().total_bytes / SHARE / COST) as usize)
}

/// Half as many as Linux's table has places, one for each 128 KiB of memory.
pub fn half_the_places() -> i32 {
    const MOST: u64 = 512 << 10;
    let places = (mm::stats().total_bytes / (128 << 10)).next_power_of_two();
    (places.min(MOST) / 2) as i32
}

/// The limit that a network namespace starts with, which is Linux's. No
/// namespace has more than half of what all may have unless it is told to.
pub fn default_limit() -> i32 {
    half_the_places().min((most_closed() / 2) as i32)
}

/// A connection without its socket, and what the answers to late segments need
/// of that.
pub struct Closed {
    waiting: Waiting,
    family: Family,
    /// What it holds of its port.
    port: Option<ports::Rights>,
    device: u32,
    mark: u32,
    priority: u32,
    ttl: u8,
    tos: u8,
    transparent: bool,
}

/// What one of the heap's sizes takes.
const _: () = assert!(size_of::<Closed>() <= 128);

impl Closed {
    pub fn new(
        waiting: Waiting,
        family: Family,
        options: &crate::inet::Common,
        port: Option<ports::Rights>,
        ttl: u8,
    ) -> Closed {
        Closed {
            waiting,
            family,
            port,
            device: options.device,
            mark: options.mark,
            priority: options.transmit.priority,
            ttl,
            tos: options.tos,
            transparent: options.transparent,
        }
    }

    pub fn next_iss(&self) -> Seq {
        self.waiting.next_iss()
    }

    /// What rules see of it.
    pub fn seen(&self) -> Seen {
        Seen {
            transparent: self.transparent,
            whole: None,
        }
    }

    fn acknowledge(&self, (local, remote): Key) -> Acknowledgment {
        let route = Route {
            src: local.ip(),
            dst: remote.ip(),
            ttl: self.ttl,
            tos: self.tos,
            dont_fragment: true,
            offload: true,
        };
        let ports = (local.port(), remote.port());
        let packet = self.waiting.acknowledgment(now(), &route, ports);
        let sender = Sender {
            device: self.device,
            mark: self.mark,
            transmit: Transmit {
                priority: self.priority,
                ..Transmit::default()
            },
            socket: Some(self.seen()),
            ..Sender::default()
        };
        Acknowledgment { packet, sender }
    }

    /// Its line in `/proc/net/tcp`, its interface, and the time it has left.
    fn line(&self, (local, remote): Key) -> Line {
        const FIN_WAIT_2: u8 = 5;
        const TIME_WAIT: u8 = 6;
        Line {
            line: SocketLine {
                local,
                remote,
                state: match self.waiting.is_half_open() {
                    true => FIN_WAIT_2,
                    false => TIME_WAIT,
                },
                send_queue: 0,
                receive_queue: 0,
                uid: 0,
                inode: 0,
                v6: self.family == Family::V6,
            },
            device: self.device,
            mark: self.mark,
            left: self.waiting.until().since(now()),
        }
    }
}

/// What tells the peer of a closed connection how far that got.
struct Acknowledgment {
    packet: net::Packet,
    sender: Sender,
}

impl Acknowledgment {
    fn send(self, out: &mut Queue) {
        out.send_from(self.packet, self.sender);
    }
}

/// What programs see of a closed connection.
pub struct Line {
    pub line: SocketLine,
    pub device: u32,
    pub mark: u32,
    pub left: Duration,
}

/// A connection as those see it that list all.
pub enum Row {
    Open(Arc<TcpSocket>),
    Closed(Line),
}

impl Row {
    pub fn line(self) -> SocketLine {
        match self {
            Row::Open(socket) => socket.proc_entry(),
            Row::Closed(closed) => closed.line,
        }
    }
}

enum Held {
    Open(Arc<TcpSocket>),
    Closed(Box<Closed>),
}

impl Held {
    fn row(&self, key: Key) -> Row {
        match self {
            Held::Open(socket) => Row::Open(socket.clone()),
            Held::Closed(closed) => Row::Closed(closed.line(key)),
        }
    }
}

/// What a segment found at its addresses.
pub enum Found {
    Open(Arc<TcpSocket>),
    /// It was for a closed connection, which has dealt with it.
    Done,
    /// It asks for a connection in place of a closed one, to begin at this
    /// sequence number.
    Begin(Seq),
    /// It was for a closed connection, which it ended and which refuses it.
    Refused,
    Nobody,
}

/// How a program came by the addresses that it connects with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Choice {
    /// The system picked the port.
    Automatic,
    /// The program did.
    Asked,
}

impl Held {
    fn closed(&mut self) -> Option<&mut Closed> {
        match self {
            Held::Closed(closed) => Some(closed),
            Held::Open(_) => None,
        }
    }
}

fn has(key: Key) -> impl Fn(&(Key, Held)) -> bool {
    move |(held, _)| *held == key
}

/// The connections whose hashes choose this part, for which one CPU at a time
/// works. The lock and what it guards have their cache lines to themselves.
#[derive(Default)]
#[repr(align(128))]
struct Part(IrqSpinLock<Inner>);

#[derive(Default)]
struct Inner {
    map: Map<(Key, Held)>,
    /// When the wait of each closed connection is over, with its hash.
    ends: BTreeSet<(net::Instant, u64)>,
    /// Runs at the first of those, or earlier.
    timer: Option<TimerKey>,
}

impl Inner {
    fn arm(&mut self, net: &Net, index: usize, at: net::Instant) {
        let at = kernel_instant(at);
        if let Some(key) = self.timer {
            if key.deadline() <= at {
                return;
            }
        }
        self.timer = Some(net.arm(at, Timer::Closed(index)));
    }
}

/// How many closed connections a network namespace has.
pub struct Count {
    own: AtomicUsize,
    /// Those of all namespaces that share a limit with it.
    shared: Option<&'static AtomicUsize>,
}

impl Count {
    pub const fn new(shared: Option<&'static AtomicUsize>) -> Count {
        Count {
            own: AtomicUsize::new(0),
            shared,
        }
    }

    /// Counts one more, unless there are `most` in the namespace or `most_shared`
    /// in all that share a limit with it.
    pub fn add(&self, most: usize, most_shared: usize) -> bool {
        let one_more = |count: &AtomicUsize, most: usize| {
            let more = |count| (count < most).then(|| count + 1);
            let counted = count.try_update(Ordering::Relaxed, Ordering::Relaxed, more);
            counted.is_ok()
        };
        if !one_more(&self.own, most) {
            return false;
        }
        let is_room = self.shared.is_none_or(|all| one_more(all, most_shared));
        if !is_room {
            self.own.fetch_sub(1, Ordering::Relaxed);
        }
        is_room
    }

    pub fn remove(&self) {
        self.own.fetch_sub(1, Ordering::Relaxed);
        if let Some(all) = self.shared {
            all.fetch_sub(1, Ordering::Relaxed);
        }
    }

    pub fn get(&self) -> usize {
        self.own.load(Ordering::Relaxed)
    }
}

impl Drop for Count {
    fn drop(&mut self) {
        if let Some(all) = self.shared {
            all.fetch_sub(*self.own.get_mut(), Ordering::Relaxed);
        }
    }
}

pub struct Connections {
    parts: Box<[Part]>,
    /// For the timer of each.
    slots: Box<[Slot]>,
    closed: Count,
}

impl Default for Connections {
    fn default() -> Connections {
        Connections {
            parts: (0..PARTS).map(|_| Part::default()).collect(),
            slots: (0..PARTS).map(|_| Slot::new()).collect(),
            closed: Count::new(Some(&SHARED)),
        }
    }
}

impl Connections {
    /// Those of the first network namespace.
    pub fn of_first() -> Connections {
        Connections {
            closed: Count::new(None),
            ..Connections::default()
        }
    }

    pub fn slot(&self, part: usize) -> &Slot {
        &self.slots[part]
    }

    fn hash(key: Key) -> u64 {
        flow_hash(key.0, key.1, Table::Connections)
    }

    /// The number of the part for `hash`, whose first bits choose the chain
    /// there.
    fn index(hash: u64) -> usize {
        hash as usize % PARTS
    }

    #[inline]
    fn part(&self, hash: u64) -> &IrqSpinLock<Inner> {
        &self.parts[Connections::index(hash)].0
    }

    /// Gives a part the array of chains that it `wants`, which nobody waits for
    /// while it is made. Without memory for it the part stays as it is.
    fn fit(part: &IrqSpinLock<Inner>, wants: Option<usize>) {
        if let Some(room) = wants.and_then(Room::new) {
            let spent = part.lock().map.grow(room);
            drop(spent);
        }
    }

    pub fn find(&self, key: Key) -> Option<Arc<TcpSocket>> {
        self.see(key)?.ok()
    }

    /// Looks at the connection, open or closed.
    pub fn see(&self, key: Key) -> Option<Result<Arc<TcpSocket>, Seen>> {
        let hash = Connections::hash(key);
        let part = self.part(hash).lock();
        Some(match &part.map.get(hash, has(key))?.1 {
            Held::Open(socket) => Ok(socket.clone()),
            Held::Closed(closed) => Err(closed.seen()),
        })
    }

    /// Finds whom `segment` is for. A closed connection deals with it here,
    /// except that the caller has to look for a listener that begins another.
    pub fn receive(&self, key: Key, segment: &Segment, resists: bool, out: &mut Queue) -> Found {
        let hash = Connections::hash(key);
        let mut guard = self.part(hash).lock();
        let part = &mut *guard;
        let Some((_, held)) = part.map.get_mut(hash, has(key)) else {
            return Found::Nobody;
        };
        let closed = match held {
            Held::Open(socket) => return Found::Open(socket.clone()),
            Held::Closed(closed) => closed,
        };
        let before = closed.waiting.until();
        let reply = closed.waiting.input(now(), segment, resists);
        let until = closed.waiting.until();
        if until != before {
            // Never earlier, so the timer can stay.
            part.ends.remove(&(before, hash));
            part.ends.insert((until, hash));
        }
        match reply {
            Reply::Nothing => return Found::Done,
            Reply::Begin(iss) => return Found::Begin(iss),
            Reply::Acknowledge => {
                let acknowledgment = closed.acknowledge(key);
                drop(guard);
                acknowledgment.send(out);
                return Found::Done;
            }
            Reply::End | Reply::Reset => {}
        }
        drop(guard);
        self.end(&out.net.inet.tcp, key);
        match reply {
            Reply::Reset => Found::Refused,
            _ => Found::Done,
        }
    }

    /// Has a closed connection answer a segment that no listener took.
    pub fn acknowledge(&self, key: Key, out: &mut Queue) {
        let hash = Connections::hash(key);
        let acknowledgment = {
            let mut part = self.part(hash).lock();
            let held = part.map.get_mut(hash, has(key));
            held.and_then(|(_, held)| held.closed())
                .map(|closed| closed.acknowledge(key))
        };
        if let Some(acknowledgment) = acknowledgment {
            acknowledgment.send(out);
        }
    }

    /// Whether a new connection may have the addresses `key`.
    pub fn is_free(&self, net: &Net, key: Key, choice: Choice) -> bool {
        let hash = Connections::hash(key);
        match self.part(hash).lock().map.get(hash, has(key)) {
            None => true,
            Some((_, Held::Open(_))) => false,
            Some((_, Held::Closed(closed))) => closed.gives_way(net, key, choice),
        }
    }

    /// Puts `socket` in the table under `key`. A closed connection there that
    /// gives way comes back, for [`Connections::replaced`].
    pub fn add(
        &self,
        net: &Net,
        key: Key,
        socket: Arc<TcpSocket>,
        choice: Choice,
    ) -> Result<Option<Closed>, Errno> {
        let hash = Connections::hash(key);
        let place = Place::new(hash, (key, Held::Open(socket)));
        let mut guard = self.part(hash).lock();
        let part = &mut *guard;
        let Some((_, held)) = part.map.get_mut(hash, has(key)) else {
            part.map.put(place);
            let wants = part.map.wants();
            drop(guard);
            Connections::fit(self.part(hash), wants);
            return Ok(None);
        };
        match held {
            Held::Closed(closed) if closed.gives_way(net, key, choice) => {}
            _ => return Err(Errno::EADDRNOTAVAIL),
        }
        match mem::replace(held, place.into_value().1) {
            Held::Closed(closed) => {
                part.ends.remove(&(closed.waiting.until(), hash));
                Ok(Some(*closed))
            }
            Held::Open(_) => unreachable!("only a closed one gives way"),
        }
    }

    pub fn remove(&self, key: Key, socket: *const TcpSocket) {
        self.take(
            key,
            |held| matches!(held, Held::Open(open) if Arc::as_ptr(open) == socket),
        );
    }

    /// Takes the connection out if it `is` the one that is meant.
    fn take(&self, key: Key, is: impl Fn(&Held) -> bool) -> Option<Held> {
        let hash = Connections::hash(key);
        let (held, wants) = {
            let mut guard = self.part(hash).lock();
            let part = &mut *guard;
            let (_, held) = part
                .map
                .remove(hash, |(other, held)| *other == key && is(held))?;
            if let Held::Closed(closed) = &held {
                part.ends.remove(&(closed.waiting.until(), hash));
            }
            (held, part.map.wants())
        };
        Connections::fit(self.part(hash), wants);
        Some(held)
    }

    /// Makes room for one more closed connection, unless there are `most` in
    /// this namespace or too many in all.
    pub fn reserve(&self, most: i32) -> bool {
        // As on Linux, a negative limit is none.
        self.closed.add(most as u32 as usize, most_closed())
    }

    /// How many closed connections there are.
    pub fn closed(&self) -> usize {
        self.closed.get()
    }

    /// Puts `closed`, for which there is room, in the place of the socket that
    /// has the addresses `key`.
    pub fn close(&self, net: &Net, key: Key, closed: Box<Closed>) {
        let hash = Connections::hash(key);
        let until = closed.waiting.until();
        let mut guard = self.part(hash).lock();
        let part = &mut *guard;
        let (_, held) = part
            .map
            .get_mut(hash, has(key))
            .expect("the socket is there");
        let socket = mem::replace(held, Held::Closed(closed));
        part.ends.insert((until, hash));
        part.arm(net, Connections::index(hash), until);
        drop(guard);
        drop(socket);
    }

    /// Ends the wait of a closed connection.
    pub fn end(&self, ports: &Ports<TcpSocket>, key: Key) {
        if let Some(Held::Closed(closed)) = self.take(key, |held| matches!(held, Held::Closed(_))) {
            self.replaced(ports, key, *closed);
        }
    }

    /// Gives back what a closed connection held that left the table.
    pub fn replaced(&self, ports: &Ports<TcpSocket>, key: Key, closed: Closed) {
        self.closed.remove();
        if let Some(rights) = closed.port {
            ports.let_go(key.0, rights);
        }
    }

    /// Connections of a part with their hashes, from the hash `from` on in the
    /// order of those: `most` or a few more, as those with one hash come
    /// together. If they are fewer there are no more.
    pub fn some(&self, part: usize, from: Bound<u64>, most: usize) -> Vec<(u64, Row)> {
        let part = self.parts[part].0.lock();
        part.map
            .some(from, most, |(key, held)| Some(held.row(*key)))
    }

    /// The connection, open or closed, as a list shows it.
    pub fn row(&self, key: Key) -> Option<Row> {
        let hash = Connections::hash(key);
        let part = self.part(hash).lock();
        part.map.get(hash, has(key)).map(|(_, held)| held.row(key))
    }

    /// Ends up to `most` connections of a network namespace that is over, and
    /// reports whether there are more. The ports are nobody's any more.
    pub fn end_some(&self, most: usize) -> bool {
        let mut left = most;
        for (part, slot) in self.parts.iter().zip(&self.slots) {
            let (mut from, mut is_last) = (0, false);
            while !is_last {
                if left == 0 {
                    return true;
                }
                let mut some = Vec::with_capacity(left);
                let mut inner = part.0.lock();
                slot.cancel();
                inner.timer = None;
                is_last = inner.map.page(&mut from, &mut left, |_, (key, held)| {
                    let socket = match held {
                        Held::Open(socket) => Some(socket.clone()),
                        Held::Closed(_) => None,
                    };
                    some.push((*key, socket));
                });
                drop(inner);
                for (key, socket) in some {
                    if let Some(socket) = socket {
                        socket.abort();
                    }
                    if let Some(Held::Closed(_)) = self.take(key, |_| true) {
                        self.closed.remove();
                    }
                }
            }
        }
        false
    }
}

impl Closed {
    /// Whether a new connection of this machine may have the addresses.
    fn gives_way(&self, net: &Net, (local, remote): Key, choice: Choice) -> bool {
        if choice == Choice::Asked {
            return self.waiting.has_timestamps();
        }
        let settings = &net.inet.settings;
        let is_loopback = |end: SocketAddr| end.ip().is_loopback();
        let reuses = match settings.tcp_tw_reuse.load(Ordering::Relaxed) {
            0 => false,
            1 => true,
            _ => {
                self.device == crate::netdev::LOOPBACK || is_loopback(local) || is_loopback(remote)
            }
        };
        let delay = settings.tcp_tw_reuse_delay.load(Ordering::Relaxed);
        reuses
            && self
                .waiting
                .may_be_replaced(now(), Duration::from_millis(delay as u64))
    }
}

/// Ends the closed connections of a part whose time is up.
struct Round<'a> {
    net: &'a Net,
    part: usize,
}

impl Round<'_> {
    /// Takes up to [`STEP`] of them out of the part, and says whether others may
    /// be over too.
    fn step(&self) -> bool {
        let inet = &self.net.inet;
        let part = &inet.connections.parts[self.part].0;
        let (mut over, mut count) = ([const { None }; STEP], 0);
        let now = now();
        let mut guard = part.lock();
        let inner = &mut *guard;
        while count < STEP {
            let Some(&(until, hash)) = inner.ends.first().filter(|(until, _)| *until <= now) else {
                break;
            };
            inner.ends.pop_first();
            over[count] = inner.map.remove(
                hash,
                |(_, held)| matches!(held, Held::Closed(closed) if closed.waiting.until() == until),
            );
            count += 1;
        }
        let wants = inner.map.wants();
        drop(guard);
        Connections::fit(part, wants);
        for (key, held) in over.into_iter().flatten() {
            if let Held::Closed(closed) = held {
                inet.connections.replaced(&inet.tcp, key, *closed);
            }
        }
        count == STEP
    }
}

/// The timer of a part of the connections of `net`.
pub fn expire(net: &Net, part: usize, key: TimerKey) {
    let round = Round { net, part };
    let are_more = (0..ROUND / STEP).all(|_| round.step());
    let mut inner = net.inet.connections.parts[part].0.lock();
    if inner.timer != Some(key) {
        // Another is armed, or the namespace is over.
        return;
    }
    inner.timer = None;
    if let Some(&(next, _)) = inner.ends.first() {
        let next = match are_more {
            true => now() + SOON,
            false => next.max(now() + SPACING),
        };
        inner.arm(net, part, next);
    }
}
