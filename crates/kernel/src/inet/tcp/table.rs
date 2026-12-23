//! The connections of a network namespace by their addresses.
//!
//! One that is over but for late segments has no socket here any more but a
//! [`Closed`] in its place, as a busy machine has very many of those. How many
//! there may be is limited in each namespace, `net.ipv4.tcp_max_tw_buckets`,
//! and in all together but the first, as a user can have namespaces and make
//! them there without having one file open. The first one has a limit of its own
//! alone, so that nobody takes the room of the machine's connections. Past a
//! limit a connection ends at once, as on Linux.

use alloc::{boxed::Box, sync::Arc, vec::Vec};
use core::{
    mem,
    net::SocketAddr,
    sync::atomic::{AtomicUsize, Ordering},
    time::Duration,
};

use abi::Errno;
use net::{
    bytes::Transmit,
    ip::Route,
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
    mm::{self, asked},
    namespace::Net,
    sched::timer::{self, Expiry, TimerKey},
    sync::IrqSpinLock,
};

/// The addresses of a connection, its own first. That of the peer has the
/// interface it is on as its scope, if it is one of a link.
pub type Key = (SocketAddr, SocketAddr);

pub const BUCKETS: usize = 256;

/// The share of memory that closed connections of all namespaces but the first
/// may take, and what one takes at most, its places in the tables included.
const SHARE: u64 = 64;
const COST: u64 = 512;

/// How many closed connections one timer interrupt ends in a bucket, and how
/// many at a time under its lock.
const ROUND: usize = 64;
const STEP: usize = 16;
/// How far apart the rounds are that a bucket needs for its closed connections,
/// unless one did not do.
const SPACING: Duration = Duration::from_secs(1);
const SOON: Duration = Duration::from_millis(1);

/// The closed connections of all network namespaces but the first.
static SHARED: AtomicUsize = AtomicUsize::new(0);

fn most_closed() -> usize {
    static MOST: Once<usize> = Once::new();
    *MOST.call_once(|| (mm::stats().total_bytes / SHARE / COST) as usize)
}

/// The limit that a network namespace starts with: Linux's, which is half as
/// many as its table has places, one for each 128 KiB of memory. No namespace
/// has more than half of what all may have unless it is told to.
pub fn default_limit() -> i32 {
    const MOST: u64 = 512 << 10;
    let places = (mm::stats().total_bytes / (128 << 10)).next_power_of_two();
    (places.min(MOST) as usize / 2).min(most_closed() / 2) as i32
}

/// A connection without its socket, and what the answers to late segments need
/// of that.
pub struct Closed {
    waiting: Waiting,
    family: Family,
    /// What it holds of its port.
    port: Option<ports::Closed>,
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
        port: Option<ports::Closed>,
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

#[derive(Default)]
struct Bucket {
    held: Vec<(Key, Held)>,
    /// Runs when the first of its closed connections is over, or earlier.
    timer: Option<TimerKey>,
}

impl Bucket {
    fn place(&self, key: Key) -> Option<usize> {
        self.held.iter().position(|(held, _)| *held == key)
    }

    fn get(&self, key: Key) -> Option<&Held> {
        self.held
            .iter()
            .find(|(held, _)| *held == key)
            .map(|(_, held)| held)
    }

    fn closed(&mut self, key: Key) -> Option<&mut Closed> {
        let place = self.place(key)?;
        match &mut self.held[place].1 {
            Held::Closed(closed) => Some(closed),
            Held::Open(_) => None,
        }
    }

    fn arm(&mut self, net: &Net, index: usize, at: net::Instant) {
        let at = kernel_instant(at);
        if let Some(key) = self.timer {
            if key.deadline() <= at {
                return;
            }
            timer::cancel(key);
        }
        let round = Round {
            net: net.clone(),
            bucket: index,
        };
        self.timer = Some(timer::arm(at, Arc::new(round)));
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
    buckets: Box<[IrqSpinLock<Bucket>]>,
    closed: Count,
}

impl Default for Connections {
    fn default() -> Connections {
        Connections {
            buckets: (0..BUCKETS).map(|_| IrqSpinLock::default()).collect(),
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

    fn index(&self, key: Key) -> usize {
        flow_hash(key.0, key.1, Table::Connections) as usize % BUCKETS
    }

    fn bucket(&self, key: Key) -> &IrqSpinLock<Bucket> {
        &self.buckets[self.index(key)]
    }

    pub fn find(&self, key: Key) -> Option<Arc<TcpSocket>> {
        match self.bucket(key).lock().get(key)? {
            Held::Open(socket) => Some(socket.clone()),
            Held::Closed(_) => None,
        }
    }

    /// Looks at the connection, open or closed.
    pub fn see(&self, key: Key) -> Option<Result<Arc<TcpSocket>, Seen>> {
        Some(match self.bucket(key).lock().get(key)? {
            Held::Open(socket) => Ok(socket.clone()),
            Held::Closed(closed) => Err(closed.seen()),
        })
    }

    /// Finds whom `segment` is for. A closed connection deals with it here,
    /// except that the caller has to look for a listener that begins another.
    pub fn receive(&self, key: Key, segment: &Segment, resists: bool, out: &mut Queue) -> Found {
        let mut bucket = self.bucket(key).lock();
        let Some(place) = bucket.place(key) else {
            return Found::Nobody;
        };
        let closed = match &mut bucket.held[place].1 {
            Held::Open(socket) => return Found::Open(socket.clone()),
            Held::Closed(closed) => closed,
        };
        let reply = closed.waiting.input(now(), segment, resists);
        match reply {
            Reply::Nothing => return Found::Done,
            Reply::Begin(iss) => return Found::Begin(iss),
            Reply::Acknowledge => {
                let acknowledgment = closed.acknowledge(key);
                drop(bucket);
                acknowledgment.send(out);
                return Found::Done;
            }
            Reply::End | Reply::Reset => {}
        }
        drop(bucket);
        self.end(&out.net.inet.tcp, key);
        match reply {
            Reply::Reset => Found::Refused,
            _ => Found::Done,
        }
    }

    /// Has a closed connection answer a segment that no listener took.
    pub fn acknowledge(&self, key: Key, out: &mut Queue) {
        let acknowledgment = {
            let mut bucket = self.bucket(key).lock();
            bucket.closed(key).map(|closed| closed.acknowledge(key))
        };
        if let Some(acknowledgment) = acknowledgment {
            acknowledgment.send(out);
        }
    }

    /// Whether a new connection may have the addresses `key`.
    pub fn is_free(&self, net: &Net, key: Key, choice: Choice) -> bool {
        match self.bucket(key).lock().get(key) {
            None => true,
            Some(Held::Open(_)) => false,
            Some(Held::Closed(closed)) => closed.gives_way(net, key, choice),
        }
    }

    /// Puts `socket` in the table under `key`. A closed connection there that
    /// gives way comes back, for [`Connections::replaced`]. `ENOMEM` if there is
    /// no memory for one more.
    pub fn add(
        &self,
        net: &Net,
        key: Key,
        socket: Arc<TcpSocket>,
        choice: Choice,
    ) -> Result<Option<Closed>, Errno> {
        let mut bucket = self.bucket(key).lock();
        let Some(place) = bucket.place(key) else {
            asked::grow(&mut bucket.held, 1)?;
            bucket.held.push((key, Held::Open(socket)));
            return Ok(None);
        };
        match &bucket.held[place].1 {
            Held::Closed(closed) if closed.gives_way(net, key, choice) => {}
            _ => return Err(Errno::EADDRNOTAVAIL),
        }
        match mem::replace(&mut bucket.held[place].1, Held::Open(socket)) {
            Held::Closed(closed) => Ok(Some(*closed)),
            Held::Open(_) => unreachable!("only a closed one gives way"),
        }
    }

    pub fn remove(&self, key: Key, socket: *const TcpSocket) {
        let mut bucket = self.bucket(key).lock();
        let is_it = |(held, connection): &(Key, Held)| {
            matches!(connection, Held::Open(open) if Arc::as_ptr(open) == socket) && *held == key
        };
        // Those that end a namespace take the last ones first.
        if let Some(place) = bucket.held.iter().rposition(is_it) {
            bucket.held.swap_remove(place);
        }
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
        let index = self.index(key);
        let until = closed.waiting.until();
        let mut bucket = self.buckets[index].lock();
        let place = bucket.place(key).expect("the socket is there");
        let socket = mem::replace(&mut bucket.held[place].1, Held::Closed(closed));
        bucket.arm(net, index, until);
        drop(bucket);
        drop(socket);
    }

    /// Ends the wait of a closed connection.
    pub fn end(&self, ports: &Ports<TcpSocket>, key: Key) {
        let over = {
            let mut bucket = self.bucket(key).lock();
            let place = bucket.place(key);
            place
                .filter(|&place| matches!(bucket.held[place].1, Held::Closed(_)))
                .map(|place| bucket.held.swap_remove(place).1)
        };
        if let Some(Held::Closed(closed)) = over {
            self.replaced(ports, key, *closed);
        }
    }

    /// Gives back what a closed connection held that left the table.
    pub fn replaced(&self, ports: &Ports<TcpSocket>, key: Key, closed: Closed) {
        self.closed.remove();
        if let Some(rights) = closed.port {
            ports.let_go(key.0.port(), key.0.ip(), rights);
        }
    }

    /// The connections in `bucket` from place `from` on, at most `most`.
    pub fn some(&self, bucket: usize, from: usize, most: usize) -> Vec<Option<Row>> {
        let bucket = self.buckets[bucket].lock();
        let some = bucket.held.iter().skip(from).take(most);
        some.map(|(key, held)| Some(held.row(*key))).collect()
    }

    /// The connection, open or closed, as a list shows it.
    pub fn row(&self, key: Key) -> Option<Row> {
        self.bucket(key).lock().get(key).map(|held| held.row(key))
    }

    /// Ends up to `most` connections of a network namespace that is over, and
    /// reports whether there are more. The ports are nobody's any more.
    pub fn end_some(&self, most: usize) -> bool {
        let mut left = most;
        for bucket in self.buckets.iter() {
            loop {
                if left == 0 {
                    return true;
                }
                let mut locked = bucket.lock();
                if let Some(key) = locked.timer.take() {
                    timer::cancel(key);
                }
                let Some((key, held)) = locked.held.last() else {
                    break;
                };
                left -= 1;
                if let Held::Open(socket) = held {
                    let (key, socket) = (*key, socket.clone());
                    drop(locked);
                    socket.abort();
                    self.remove(key, Arc::as_ptr(&socket));
                    continue;
                }
                let closed = locked.held.pop();
                drop(locked);
                drop(closed);
                self.closed.remove();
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

/// A closed connection that left the table.
type Over = (Key, Box<Closed>);

/// Ends the closed connections of a bucket whose time is up.
struct Round {
    net: Net,
    bucket: usize,
}

impl Round {
    /// Takes up to [`STEP`] of them out of the bucket, from place `from` on.
    fn step(&self, from: &mut usize) -> ([Option<Over>; STEP], usize) {
        let (mut over, mut count) = ([const { None }; STEP], 0);
        let now = now();
        let mut bucket = self.net.inet.connections.buckets[self.bucket].lock();
        while count < STEP && *from < bucket.held.len() {
            let is_over = matches!(&bucket.held[*from].1, Held::Closed(closed)
                if closed.waiting.until() <= now);
            if !is_over {
                *from += 1;
                continue;
            }
            if let (key, Held::Closed(closed)) = bucket.held.swap_remove(*from) {
                over[count] = Some((key, closed));
                count += 1;
            }
        }
        (over, count)
    }
}

impl Expiry for Round {
    fn expire(self: Arc<Self>, key: TimerKey) {
        let connections = &self.net.inet.connections;
        let mut from = 0;
        let mut is_done = false;
        for _ in 0..ROUND / STEP {
            let (over, count) = self.step(&mut from);
            for (key, closed) in over.into_iter().flatten() {
                connections.replaced(&self.net.inet.tcp, key, *closed);
            }
            if count < STEP {
                is_done = true;
                break;
            }
        }
        let mut bucket = connections.buckets[self.bucket].lock();
        if bucket.timer != Some(key) {
            // Another is armed, or the namespace is over.
            return;
        }
        bucket.timer = None;
        let ends = bucket.held.iter().filter_map(|(_, held)| match held {
            Held::Closed(closed) => Some(closed.waiting.until()),
            Held::Open(_) => None,
        });
        if let Some(next) = ends.min() {
            let next = match is_done {
                true => next.max(now() + SPACING),
                false => now() + SOON,
            };
            bucket.arm(&self.net, self.bucket, next);
        }
    }
}
