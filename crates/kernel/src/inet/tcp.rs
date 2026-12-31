//! TCP sockets: listeners with their queues, connections with their
//! timer, and the table that finds a connection by its addresses.
//!
//! A socket's state sits under its own lock. The connection table and the
//! port table are sharded, each shard under a lock of its own, and a
//! socket's lock may be held while taking a shard's but never the other
//! way round. No path holds two sockets' locks at once: a connection that
//! completes its handshake is handed to its listener after its own lock
//! is let go.

use alloc::{
    boxed::Box,
    collections::VecDeque,
    format,
    sync::{Arc, Weak},
    vec::Vec,
};
use core::{
    net::{IpAddr, SocketAddr},
    ops::{Deref, DerefMut, Range},
    sync::atomic::{AtomicBool, AtomicI32, AtomicU16, AtomicU8, Ordering},
    time::Duration,
};

use abi::{Errno, Ioctl};
use net::{
    charge::{self, SendMemory},
    ip::{self, Datagram},
    route::scope,
    tcp::{self, Config, Connection, Events, Segment, Seq, State as TcpState},
    wire::{tcp::Flags, Malformed},
    Bytes,
};
use spin::Once;
use vfs::{FileOps, Gather, OpenFile, OwnedInode, PollEvents, PollHead};

use super::{
    diag::Shown,
    errno,
    filter::Filter,
    memory::{self, Share},
    needs_scope, now,
    pair::{self, End, Given, Pair, Wish},
    ports::{Held, Hold, Holder, ReuseportGroup, Taker},
    scoped,
    settings::Settings,
    starts,
    stats::Stat,
    Common, Family, Origin, Owner, Path, Queue, Seen, Sender, SEGMENT_LIMIT,
};
use crate::{
    cgroup,
    fs::nameless::socket_inode,
    namespace::{Net, NetNs},
    netdev::{config::scope_of, ioctl, LOOPBACK},
    percpu,
    poll::Head,
    process::signal::{self, Restart},
    sched::timer::{self, Expiry, TimerKey},
    sigio::Notice,
    stamp,
    sync::{IrqSpinLock, IrqSpinLockGuard},
    time, uaccess,
};

mod order;
pub mod orphans;
pub mod packets;
pub mod record;
mod table;
mod turns;

pub use order::{Ordered, Turn};
use orphans::Orphan;
#[cfg(feature = "ktest")]
pub use table::Count;
pub use table::{default_limit, Connections, Line, Row, PARTS};
use table::{Choice, Closed, Found, Key};
pub use turns::{Take, PIECES};

/// Linux's `somaxconn`, the longest accept queue.
pub const MAX_BACKLOG: usize = 4096;
/// The most connections a listener keeps half open, Linux's
/// `tcp_max_syn_backlog`.
const MAX_HALF_OPEN: usize = 4096;
/// Writes up to this size are copied into the send queue, where small
/// writes share buffers; larger ones keep the buffer they arrived in.
const COPY_LIMIT: usize = 4096;
/// How much a send puts where the other end reads it before it says so. One
/// that reads already finds it without that.
const TELL_EVERY: usize = 256 << 10;

/// The TCP options of a socket besides the common ones.
#[derive(Clone, Copy, Debug)]
pub struct Options {
    pub common: Common,
    pub nodelay: bool,
    pub cork: bool,
    /// When keepalive probes go, each as the network namespace says unless the
    /// program does.
    pub keep_idle: Option<Duration>,
    pub keep_interval: Option<Duration>,
    pub keep_count: Option<u8>,
    pub defer_accept: u32,
    pub syn_count: u32,
    pub max_segment: u32,
    pub user_timeout: u32,
    /// Maximum pending Fast Open requests on a listener.
    pub fastopen: u32,
    /// Seconds an orphan may stay in FIN_WAIT_2, -1 for a reset.
    pub linger2: i32,
    /// Explicit limit on the advertised receive window, zero for automatic.
    pub window_clamp: u32,
    pub quickack: bool,
    /// `TCP_NOTSENT_LOWAT`: the socket takes no more once this much of what
    /// it has was not sent, unless zero.
    pub notsent_lowat: u32,
    /// The type of service or class of the SYN that made an accepted
    /// connection.
    pub arrived_tos: u8,
}

impl Default for Options {
    fn default() -> Options {
        let config = Config::default();
        Options {
            common: Common::default(),
            nodelay: false,
            cork: false,
            keep_idle: None,
            keep_interval: None,
            keep_count: None,
            defer_accept: 0,
            syn_count: config.syn_retries,
            max_segment: 0,
            user_timeout: 0,
            fastopen: 0,
            linger2: 60,
            window_clamp: 0,
            quickack: true,
            notsent_lowat: 0,
            arrived_tos: 0,
        }
    }
}

impl Options {
    fn receive_space(&self) -> usize {
        let room = self
            .common
            .receive_buffer
            .unwrap_or(tcp::DEFAULT_RECEIVE_BUFFER);
        match self.window_clamp {
            0 => room,
            limit => room.min(limit as usize),
        }
    }

    /// After how long without a word from the peer a keepalive probe goes, how
    /// long after it the next one, and how many without an answer.
    pub fn keep(&self, settings: &Settings) -> (Duration, Duration, u32) {
        let number = |value: &AtomicI32| value.load(Ordering::Relaxed) as u32;
        let time = |value| Duration::from_secs(number(value).into());
        (
            self.keep_idle
                .unwrap_or_else(|| time(&settings.tcp_keepalive_time)),
            self.keep_interval
                .unwrap_or_else(|| time(&settings.tcp_keepalive_intvl)),
            self.keep_count
                .map_or_else(|| number(&settings.tcp_keepalive_probes), u32::from),
        )
    }

    /// [`Self::keep`] as a connection goes by it. A setting can be 0, and with
    /// a peer that answers the timer would go off again at once for ever.
    fn keep_times(&self, settings: &Settings) -> (Duration, Duration, u32) {
        let (idle, interval, count) = self.keep(settings);
        (idle.max(LEAST_KEEP), interval.max(LEAST_KEEP), count)
    }

    /// The connection's configuration for packets that take `path`.
    fn config(&self, path: Path, settings: &Settings) -> Config {
        let (keep_idle, keep_interval, keep_count) = self.keep_times(settings);
        Config {
            mtu: path.mtu,
            advmss: path.advmss as u32,
            max_segment: (self.max_segment != 0).then_some(self.max_segment),
            send_buffer: self.common.send_buffer.unwrap_or(tcp::DEFAULT_SEND_BUFFER),
            receive_buffer: self.receive_space(),
            linger2: u64::try_from(self.linger2).ok().map(Duration::from_secs),
            nodelay: self.nodelay,
            cork: self.cork,
            keepalive: self.common.keepalive,
            keep_idle,
            keep_interval,
            keep_count,
            syn_retries: self.syn_count,
            // Each run of the timer looks at the setting.
            orphan_retries: 0,
            user_timeout: Duration::from_millis(self.user_timeout.into()),
            quick_ack: self.quickack,
            low_water: self.common.low_water,
            ttl: self.common.unicast_ttl(&path),
            tos: self.common.tos,
            offload: true,
            segment_limit: if path.local.is_some() {
                0
            } else {
                SEGMENT_LIMIT as u32
            },
        }
    }
}

// Where a listening session is, as the connections it took a SYN for see it,
// also after `close()` dropped the listener.
/// The listener takes connections.
const LISTENING: u8 = 0;
/// The listener has as many connections for `accept` as it may.
const FULL: u8 = 3;
/// The listener stopped, and its connections end with it.
const STOPPED_NO_MIGRATE: u8 = 1;
/// The listener stopped, and its connections go to another of its group.
const STOPPED_MIGRATE: u8 = 2;

struct Listen {
    backlog: usize,
    /// Connections that finished their handshake, for `accept`.
    queue: VecDeque<Arc<TcpSocket>>,
    /// Connections still in their handshake.
    half_open: usize,
    /// [`LISTENING`] or [`FULL`] until the listener closes or shuts down.
    gate: Arc<AtomicU8>,
}

impl Listen {
    fn new(backlog: usize) -> Listen {
        Listen {
            backlog,
            queue: VecDeque::new(),
            half_open: 0,
            gate: Arc::new(AtomicU8::new(LISTENING)),
        }
    }

    fn is_full(&self) -> bool {
        self.queue.len() > self.backlog
    }

    /// Lets the connections in their handshake know whether there is room.
    fn tell(&self) {
        let status = if self.is_full() { FULL } else { LISTENING };
        self.gate.store(status, Ordering::Release);
    }

    fn limit(&mut self, backlog: usize) {
        self.backlog = backlog;
        self.tell();
    }

    fn push(&mut self, child: Arc<TcpSocket>) {
        self.queue.push_back(child);
        self.tell();
    }

    fn pop(&mut self) -> Option<Arc<TcpSocket>> {
        let child = self.queue.pop_front();
        self.tell();
        child
    }
}

/// How often a deferred connection finds the accept queue full before it ends:
/// as often as a SYN-ACK is sent again.
const MAX_DEFERRALS: u8 = 5;

/// The shortest time between two keepalive probes, and the shortest that a
/// socket can ask for.
const LEAST_KEEP: Duration = Duration::from_secs(1);

/// How long the timer of a connection waits if there is more to do right after
/// it ran.
const TIMER_PAUSE: Duration = Duration::from_millis(1);

/// The listener of a connection not yet in an accept queue.
struct Parent {
    listener: Weak<TcpSocket>,
    gate: Arc<AtomicU8>,
    /// The listener's `SO_REUSEPORT` group, if any.
    group: Option<ReuseportGroup>,
}

impl Parent {
    fn status(&self) -> u8 {
        self.gate.load(Ordering::Acquire)
    }

    fn listens(&self) -> bool {
        matches!(self.status(), LISTENING | FULL)
    }
}

/// Discards packets when dropping a half-open connection silently.
struct DropOutput;

impl tcp::Output for DropOutput {
    fn send(&mut self, _packet: net::Packet) {}
}

// Most sockets are connections, which keep their state inline rather
// than behind one more pointer on every packet.
#[allow(clippy::large_enum_variant)]
enum Phase {
    /// Not listening and never connected.
    Idle,
    Listening(Listen),
    Connected(Connection),
}

impl Phase {
    fn may_connect(&self) -> Result<(), Errno> {
        match self {
            Phase::Listening(_) => Err(Errno::EISCONN),
            Phase::Connected(connection) => match connection.state() {
                TcpState::SynSent | TcpState::SynReceived => Err(Errno::EALREADY),
                // A socket that was connected once stays so, only a handshake
                // that failed can be tried again.
                TcpState::Closed => match connection.ended() {
                    TcpState::SynSent | TcpState::SynReceived | TcpState::Closed => Ok(()),
                    _ => Err(Errno::EISCONN),
                },
                _ => Err(Errno::EISCONN),
            },
            Phase::Idle => Ok(()),
        }
    }
}

struct State {
    group: Arc<crate::cgroup::PacketFilters>,
    /// The supplementary groups of the owner in `options`: whoever made the
    /// socket or accepted it, or for a connection that waits for `accept`
    /// whoever made the listener.
    groups: Option<Arc<[u32]>>,
    phase: Phase,
    /// The bound address, in its own family: an IPv6 socket bound to an
    /// IPv4-mapped address holds the IPv4 one.
    local: Option<SocketAddr>,
    /// What the socket holds of the port of `local`.
    port: Option<Held>,
    /// The program picked the port, which is the socket's until it is closed.
    /// Any other port is free once the connection is over.
    chosen: bool,
    /// No `connect` has told yet what became of the handshake that one began.
    is_connecting: bool,
    /// The connection counts as one that is established.
    counted: bool,
    /// It counts as one that no program has any more.
    orphan: Option<Orphan>,
    /// The socket is in the connection table under this key.
    hashed: Option<Key>,
    options: Options,
    /// As in [`Sender::local`].
    local_path: Option<u64>,
    read_shut: bool,
    /// A writer found no room: the next room made is announced.
    no_space: bool,
    timer: Option<TimerKey>,
    /// A passive open waiting for its first data before it goes to accept.
    defer_until: Option<net::Instant>,
    /// How often it waited long enough and found the accept queue full.
    deferrals: u8,
    /// The open file owns the notice and its choice of signal recipient.
    notice: Weak<Notice>,
    /// The listener of a connection not accepted yet.
    parent: Option<Parent>,
    /// The program's last descriptor is gone.
    released: bool,
    /// The network namespace's, while a program has the socket.
    hold: Option<NetNs>,
    /// A listener's is also that of the connections it accepts.
    filter: Filter,
    /// The connection is with another socket of this machine.
    pair: Option<Arc<End>>,
    direct: Option<Box<crate::cgroup::Direct>>,
    waiting: order::Waiting,
    /// The CPU whose queue of a card its packets take.
    cpu: u16,
    /// What the queues have of the memory of all TCP sockets.
    share: Share,
}

/// From where a connection goes.
struct Start {
    remote: SocketAddr,
    /// What the socket was bound to.
    bound: Option<SocketAddr>,
    /// What it has of its port, with the address it goes from.
    hold: Hold,
    path: Path,
}

impl State {
    /// The address with which the socket has its port: that of the connection, as
    /// `local` can be a wildcard.
    fn address(&self) -> Option<SocketAddr> {
        self.hashed.map(|(local, _)| local).or(self.local)
    }

    /// Whether the socket has its port even without a connection.
    fn keeps_port(&self) -> bool {
        self.chosen && !self.released
    }

    /// The connection, and where its packets wait while others deliver.
    #[inline]
    fn connected(&mut self) -> Option<(&mut Connection, &mut order::Waiting)> {
        match &mut self.phase {
            Phase::Connected(connection) => Some((connection, &mut self.waiting)),
            _ => None,
        }
    }

    /// Whether something came without segments that is not taken in.
    #[inline]
    fn has_mail(&self) -> bool {
        self.pair.as_ref().is_some_and(|pair| pair.has_mail())
    }

    /// Takes in what came without segments.
    #[inline(never)]
    fn take_in(&mut self) {
        let (Some(pair), Phase::Connected(connection)) = (&self.pair, &mut self.phase) else {
            return;
        };
        if connection.state().synchronized() {
            let at = now();
            pair.take(|bytes| connection.take_over(at, bytes));
        }
    }

    /// Has the connection know what its path takes. What a router said of that
    /// ends after a while, and routes change.
    #[cold]
    fn ask_path(&mut self, net: &Net) {
        if let Phase::Connected(connection) = &mut self.phase {
            let (local, remote) = (connection.local(), connection.remote());
            let flow = self.options.common.flow(ip::TCP, local, remote);
            if let Ok(path) = super::path(net, flow) {
                connection.path_takes(path.mtu);
            }
        }
    }

    /// Has the connection know whether there is memory for more in its queues.
    /// Comes before whatever may add to them.
    #[inline]
    fn look_for_memory(&mut self) {
        if let Phase::Connected(connection) = &mut self.phase {
            connection.is_short = memory::tcp_is_full();
        }
    }

    #[inline]
    fn count_memory(&mut self) {
        self.share.settle(match &self.phase {
            Phase::Connected(connection) => connection.memory(),
            Phase::Idle | Phase::Listening(_) => 0,
        });
    }

    /// Lets the other end of a pair know how far the program has read. That
    /// end, if it waits for it.
    #[inline]
    fn tell_read(&mut self) -> Option<Arc<End>> {
        let (Some(pair), Phase::Connected(connection)) = (&self.pair, &mut self.phase) else {
            return None;
        };
        match pair.read_to(connection.read_to(), connection.readable()) {
            Wish::Nothing => None,
            Wish::Call => Some(pair.clone()),
            Wish::Window => {
                connection.show_window();
                None
            }
        }
    }

    /// The receive buffer and the filter, as the other end of a pair has to
    /// know them.
    fn tell_pair(&self) {
        if let Some(pair) = &self.pair {
            pair.changed(self.room(), self.wants_segments());
        }
    }

    /// Whether the other end of a pair may not give its bytes directly. In the
    /// handshake it may not, as a full accept queue can still refuse them. Nor
    /// while a deferred listener waits for the first of them, which it hears of
    /// only by a segment, or when they would reset the connection.
    fn wants_segments(&self) -> bool {
        let is_open = matches!(&self.phase, Phase::Connected(connection)
            if connection.state() != TcpState::SynReceived);
        let is_deferred = self.parent.is_some() && self.options.defer_accept != 0;
        self.filter.is_set() || !is_open || is_deferred || self.is_shut()
    }

    /// Whether the program shut both ways, so that data that comes resets the
    /// connection.
    fn is_shut(&self) -> bool {
        let is_unsent = matches!(&self.phase, Phase::Connected(connection)
            if !connection.can_send());
        self.read_shut && is_unsent
    }

    /// Whether the connection would go to an accept queue that is full.
    fn is_refused(&self) -> bool {
        self.parent
            .as_ref()
            .is_some_and(|parent| parent.status() == FULL)
    }

    /// Whether `segment` makes the connection one for `accept`.
    fn is_opened_by(&self, segment: &Segment) -> bool {
        match (&self.phase, self.defer_until) {
            (Phase::Connected(_), Some(until)) => {
                let flags = segment.header.flags;
                let is_handshake = flags.has(Flags::SYN) || flags.has(Flags::RST);
                !is_handshake && (!segment.is_empty() || now() >= until)
            }
            (Phase::Connected(connection), None) => connection.is_opened_by(segment),
            _ => false,
        }
    }

    /// Whether nothing is left to read of a connection that failed.
    fn has_only_failed(&self) -> bool {
        self.has_failed()
            && matches!(&self.phase, Phase::Connected(connection) if connection.readable() == 0)
    }

    /// Whether there is an error that the next call tells.
    fn has_failed(&self) -> bool {
        matches!(&self.phase, Phase::Connected(connection) if connection.error().is_some())
    }

    /// Whether the next byte to read is the urgent one.
    fn at_mark(&self) -> bool {
        matches!(&self.phase, Phase::Connected(connection) if connection.urgent_offset() == Some(0))
    }

    /// How many bytes of `connection`, its own, a read finds past `start`. An
    /// urgent byte there is not one of them, unless it stays in the stream.
    fn unread(&self, connection: &Connection, start: usize) -> usize {
        let skips = !self.options.common.oob_inline && connection.urgent_offset() == Some(start);
        let start = start + usize::from(skips);
        connection.readable().saturating_sub(start)
    }

    /// Whether a program that waits for as much as `SO_RCVLOWAT` says has
    /// something to read, be it the end.
    fn is_worth_reading(&self, connection: &Connection) -> bool {
        let least = self.options.common.low_water as usize;
        connection.is_worth_reading(self.unread(connection, 0), least)
            || connection.fin_received()
            || self.read_shut
    }

    fn room(&self) -> usize {
        self.options.receive_space()
    }

    /// What rules see of the socket.
    fn seen(&self) -> Seen {
        let seen = self
            .options
            .common
            .seen(self.address().map(|local| local.ip()));
        let is_whole = !matches!(&self.phase, Phase::Connected(connection)
            if matches!(connection.state(), TcpState::SynReceived | TcpState::TimeWait));
        Seen {
            whole: seen.whole.filter(|_| is_whole),
            ..seen
        }
    }

    /// Whose the connection's packets are: the listener's in the handshake, then
    /// nobody's until a program has the connection open, and nobody's again
    /// once it closed it.
    fn origin(&self) -> Origin {
        let state = match &self.phase {
            Phase::Connected(connection) => connection.state(),
            _ => TcpState::Closed,
        };
        match (state, self.released) {
            (TcpState::TimeWait, _) => Origin::Nobody,
            (TcpState::SynReceived, _) | (_, false) => self.options.common.owner.origin(),
            (_, true) => Origin::Nobody,
        }
    }

    /// What sends the connection's packets.
    ///
    /// They take a card's queue of the CPU that sends when nothing is under way,
    /// and stay with it until all is acknowledged: a card sends what is on two
    /// queues in any order.
    fn sender(&mut self) -> Sender {
        let is_under_way = match &self.phase {
            Phase::Connected(connection) => connection.is_under_way(),
            _ => false,
        };
        if !is_under_way {
            self.cpu = percpu::this().id as u16;
        }
        let transmit = net::bytes::Transmit {
            cpu: Some(self.cpu),
            ..self.options.common.transmit
        };
        Sender {
            group: self.group.for_sending(),
            local: self.local_path,
            device: self.options.common.device,
            mark: self.options.common.mark,
            transmit,
            uid: self.options.common.owner.uid,
            origin: self.origin(),
            groups: super::asked(&self.groups),
            socket: Some(self.seen()),
            own_mtu: false,
            ..Sender::default()
        }
    }
}

fn paced_info(connection: &Connection, rate: u64) -> tcp::Info {
    let mut info = connection.info(now());
    info.pacing_rate = rate;
    info.max_pacing_rate = rate;
    info
}

/// The lock of a socket's [`State`].
struct StateLock(IrqSpinLock<State>);

impl StateLock {
    fn new(state: State) -> StateLock {
        StateLock(IrqSpinLock::new(state))
    }

    #[inline(always)]
    fn lock(&self) -> Locked<'_> {
        Locked {
            state: self.0.lock(),
            may_differ: false,
        }
    }
}

/// The state of a socket whose lock is held. If something could change it, its
/// share of the memory of all TCP sockets follows what the queues keep, right
/// before the lock goes. So no way out can miss that, and who only looks pays
/// nothing.
struct Locked<'a> {
    state: IrqSpinLockGuard<'a, State>,
    may_differ: bool,
}

impl Deref for Locked<'_> {
    type Target = State;

    #[inline(always)]
    fn deref(&self) -> &State {
        &self.state
    }
}

impl DerefMut for Locked<'_> {
    #[inline(always)]
    fn deref_mut(&mut self) -> &mut State {
        self.may_differ = true;
        &mut self.state
    }
}

impl Drop for Locked<'_> {
    #[inline(always)]
    fn drop(&mut self) {
        if self.may_differ {
            self.state.count_memory();
        }
    }
}

/// A TCP socket.
///
/// `order` lies on the cache line with the counts of the socket's `Arc`. Who
/// ends a turn changes both, after the other end may have answered on another
/// CPU, and so fetches one line back and not two.
#[repr(C)]
pub struct TcpSocket {
    order: order::Order,
    /// A queue of a native program serves the connection.
    is_served: AtomicBool,
    /// Calls that wait for data. Each may want less than `SO_RCVLOWAT` says.
    reads: AtomicU16,
    pub family: Family,
    me: Weak<TcpSocket>,
    pub net: Net,
    state: StateLock,
    head: Arc<Head>,
    /// The pair that a connection from this machine made here, until the other
    /// end takes it.
    offer: IrqSpinLock<Option<Arc<Pair>>>,
    /// What data takes on its way out, once some is sent that may wait there.
    memory: Once<Arc<SendMemory>>,
    inode: OwnedInode,
    /// Where the other end wants what is written here.
    destination: turns::Destination,
}

/// With the two counts of its `Arc`, a socket just fits one of the heap's sizes.
const _: () = assert!(size_of::<TcpSocket>() + 2 * size_of::<usize>() <= 1792);

/// What a send copies from.
pub enum Data<'a> {
    Slice(&'a [u8]),
    Owned(Bytes),
}

impl Data<'_> {
    fn len(&self) -> usize {
        match self {
            Data::Slice(data) => data.len(),
            Data::Owned(data) => data.len(),
        }
    }
}

pub(super) const READABLE: PollEvents = PollEvents(PollEvents::IN.0 | PollEvents::RDNORM.0);
const WRITABLE: PollEvents = PollEvents(PollEvents::OUT.0 | PollEvents::WRNORM.0);

/// What a change of the connection may have made ready.
fn poll_events(events: Events) -> PollEvents {
    let mut ready = PollEvents(0);
    if events.has(Events::URGENT) {
        ready = ready | PollEvents::PRI;
    }
    if events.has(Events::READABLE) {
        ready = ready | READABLE | PollEvents::RDHUP;
    }
    if events.has(Events::WRITABLE) || events.has(Events::ESTABLISHED) {
        ready = ready | WRITABLE;
    }
    if events.has(Events::ERROR) || events.has(Events::CLOSED) {
        ready = ready | READABLE | WRITABLE | PollEvents::ERR | PollEvents::HUP;
    }
    ready
}

/// Work left for after a socket's lock is let go.
#[derive(Default)]
struct After {
    notify: PollEvents,
    urgent: Option<Arc<Notice>>,
    /// The handshake completed: hand the connection to its listener, or
    /// migrate it if that listener stopped with `tcp_migrate_req` enabled.
    to_parent: Option<Parent>,
    /// The handshake failed: the listener has one fewer half open.
    parent_lost: Option<(Arc<TcpSocket>, Arc<AtomicU8>)>,
}

impl Family {
    /// What a socket's inode calls TCP over it.
    fn protocol_name(self) -> &'static core::ffi::CStr {
        match self {
            Family::V4 => c"TCP",
            Family::V6 => c"TCPv6",
        }
    }
}

impl TcpSocket {
    pub fn new(family: Family, owner: Owner, net: NetNs) -> Arc<TcpSocket> {
        let group = crate::cgroup::PacketFilters::current();
        TcpSocket::opened(family, owner, net, group, super::supplementary_groups())
    }

    /// A socket whose opener is in `group` and has the supplementary `groups`.
    pub fn opened(
        family: Family,
        owner: Owner,
        net: NetNs,
        group: Arc<crate::cgroup::PacketFilters>,
        groups: Option<Arc<[u32]>>,
    ) -> Arc<TcpSocket> {
        let options = Options {
            common: Common::new(family, owner),
            ..Options::default()
        };
        let socket = TcpSocket::with(family, &net, options, group, groups);
        socket.state.lock().hold = Some(net);
        socket
    }

    fn with(
        family: Family,
        net: &Net,
        options: Options,
        group: Arc<crate::cgroup::PacketFilters>,
        groups: Option<Arc<[u32]>>,
    ) -> Arc<TcpSocket> {
        let inode = socket_inode(family.protocol_name());
        TcpSocket::with_inode(family, net, options, group, groups, inode)
    }

    fn with_inode(
        family: Family,
        net: &Net,
        options: Options,
        group: Arc<crate::cgroup::PacketFilters>,
        groups: Option<Arc<[u32]>>,
        inode: OwnedInode,
    ) -> Arc<TcpSocket> {
        Arc::new_cyclic(|me| TcpSocket {
            me: me.clone(),
            family,
            net: net.clone(),
            state: StateLock::new(State {
                group,
                groups,
                phase: Phase::Idle,
                local: None,
                port: None,
                chosen: false,
                is_connecting: false,
                counted: false,
                orphan: None,
                hashed: None,
                options,
                local_path: None,
                read_shut: false,
                no_space: false,
                timer: None,
                defer_until: None,
                deferrals: 0,
                notice: Weak::new(),
                parent: None,
                released: false,
                hold: None,
                filter: Filter::default(),
                pair: None,
                direct: None,
                waiting: None,
                cpu: 0,
                share: Share::default(),
            }),
            head: Arc::new(Head::new()),
            offer: IrqSpinLock::new(None),
            memory: Once::new(),
            inode,
            destination: turns::Destination::default(),
            is_served: AtomicBool::new(false),
            reads: AtomicU16::new(0),
            order: order::Order::default(),
        })
    }

    /// The state, with what came without segments taken in.
    #[inline]
    fn look(&self) -> Locked<'_> {
        let mut state = self.state.lock();
        if state.has_mail() {
            state.take_in();
        }
        state
    }

    pub(super) fn settle(&self) {
        drop(self.look());
    }

    /// What the other end of a pair has to know of this one.
    fn as_end<'a>(&'a self, state: &'a State) -> pair::Socket<'a> {
        pair::Socket {
            socket: self.me.clone(),
            group: &state.group,
            head: &self.head,
            room: state.room(),
            wants_segments: state.wants_segments(),
        }
    }

    /// The socket of this machine that `connection` is with, which is that of
    /// `state`.
    fn other_end(&self, state: &State, connection: &Connection) -> Option<Arc<TcpSocket>> {
        let device = state.options.common.device;
        let key = (connection.remote(), scoped(connection.local(), device));
        self.net.inet.connections.find(key)
    }

    /// Joins the pair of the connection that was made with `state`'s, if that
    /// is another socket of this machine.
    fn join(&self, state: &mut State) {
        let Phase::Connected(connection) = &state.phase else {
            return;
        };
        let other = self.other_end(state, connection);
        if let Some(pair) = other.and_then(|other| other.offer.lock().take()) {
            state.pair = pair.join(self.as_end(state), connection.begins());
        }
    }

    /// Whether what the program sends next may go to the other end without
    /// segments, and nothing has to see it on the way.
    #[inline]
    fn goes_straight(&self, state: &State) -> bool {
        let Phase::Connected(connection) = &state.phase else {
            return false;
        };
        let Some(pair) = &state.pair else {
            return false;
        };
        // Direct delivery acknowledges even the bytes that fill the
        // sender's buffer. A user timeout needs the peer's actual window.
        connection.config.user_timeout.is_zero()
            && connection.is_up_to_date()
            && pair.is_open()
            && !self.net.watches_lo()
            && state.local_path >= Some(self.net.generation())
    }

    /// Whether `poll` reports the socket writable. One that has no room is
    /// called once it has some.
    fn is_writable(&self, state: &mut State) -> bool {
        // The configuration may change once more meanwhile.
        let is_straight = loop {
            if self.goes_straight(state) {
                break true;
            }
            if state.pair.is_none() || !self.renew_path(state) {
                break false;
            }
        };
        let Phase::Connected(connection) = &state.phase else {
            return true;
        };
        if !connection.can_send() {
            return true;
        }
        let Some(pair) = state.pair.as_ref().filter(|_| is_straight) else {
            let limit = state.options.notsent_lowat;
            return connection.writable()
                && (limit == 0 || connection.unsent().saturating_mul(2) < limit as usize);
        };
        let below = writable_below(pair, connection);
        let is_ready = || pair.unread(connection.written_to()) < below;
        is_ready() || {
            pair.call_below(below);
            is_ready()
        }
    }

    /// The bytes a program may write now.
    fn send_space(&self, state: &State) -> usize {
        let Phase::Connected(connection) = &state.phase else {
            return 0;
        };
        match &state.pair {
            Some(pair) if self.goes_straight(state) => {
                pair_room(pair, connection).saturating_sub(pair.unread(connection.written_to()))
            }
            _ if state.options.notsent_lowat != 0
                && connection.unsent() >= state.options.notsent_lowat as usize =>
            {
                0
            }
            _ => connection.send_space(),
        }
    }

    /// Whether the program may write now. Otherwise a wait for room hears of
    /// the next.
    fn has_space(&self, state: &State) -> bool {
        if self.send_space(state) > 0 {
            return true;
        }
        if let (Some(pair), Phase::Connected(connection)) = (&state.pair, &state.phase) {
            if self.goes_straight(state) {
                pair.call_below(writable_below(pair, connection));
            }
        }
        self.send_space(state) > 0
    }

    fn this(&self) -> Arc<TcpSocket> {
        self.me.upgrade().expect("a socket is alive while in use")
    }

    /// `out` for the data of the connection, which counts it if it may wait
    /// on its way.
    fn through<'a, 'net>(
        &'a self,
        out: &'a mut Queue<'net>,
        sender: Sender,
    ) -> super::From<'a, 'net> {
        let may_wait = sender.local.is_none() || self.net.inet.shaped.load(Ordering::Acquire);
        let new = || {
            let me: Weak<TcpSocket> = self.me.clone();
            SendMemory::new(me)
        };
        let memory = may_wait.then(|| self.memory.call_once(new));
        out.from(sender).counted(memory)
    }

    /// What the socket has of a port with the address `addr`.
    fn hold(&self, state: &State, addr: IpAddr) -> Hold {
        state.options.common.hold(self.family, addr)
    }

    /// The same of a connection.
    fn counted(&self, state: &State) -> Held {
        let options = &state.options.common;
        Held::Counted(options.rights(self.family), options.owner.uid)
    }

    pub fn bind(&self, addr: SocketAddr) -> Result<(), Errno> {
        let may = |state: &State| match state.phase {
            Phase::Idle if state.local.is_none() => Ok(Some(addr)),
            _ => Err(Errno::EINVAL),
        };
        {
            let mut state = self.state.lock();
            if state.options.common.no_port && addr.port() == 0 {
                may(&state)?;
                state.local = Some(addr);
                return Ok(());
            }
        }
        self.with_port(may).map(drop)
    }

    /// Takes a port for the address that `wants` says, an ephemeral one for port
    /// 0. The search for that can take long, so the socket is not locked
    /// meanwhile. If another thread changes it, that thread was first and `wants`
    /// is asked again.
    fn with_port(
        &self,
        wants: impl Fn(&State) -> Result<Option<SocketAddr>, Errno>,
    ) -> Result<Locked<'_>, Errno> {
        let tables = &self.net.inet;
        loop {
            let state = self.state.lock();
            let Some(addr) = wants(&state)? else {
                return Ok(state);
            };
            let hold = self.hold(&state, addr.ip());
            let own = state.options.common.port_range;
            let is_named = addr.port() != 0;
            let locked = is_named.then_some(state);
            let holder = Holder {
                hold,
                remote: None,
                socket: self.me.clone(),
            };
            let range = &tables.range;
            let port = (tables.tcp).bind(addr.port(), holder, own, range, Taker::Stream);
            let mut state = locked.unwrap_or_else(|| self.state.lock());
            if is_named || wants(&state) == Ok(Some(addr)) && self.hold(&state, addr.ip()) == hold {
                state.local = Some(SocketAddr::new(addr.ip(), port?));
                state.port = Some(Held::Own);
                state.chosen = is_named;
                return Ok(state);
            }
            drop(state);
            if let Ok(port) = port {
                (tables.tcp).remove(SocketAddr::new(addr.ip(), port), self, Held::Own);
            }
        }
    }

    pub fn listen(&self, backlog: usize) -> Result<(), Errno> {
        // Once it listens, only the length of the queue changes.
        let mut state = self.with_port(|state| match state.phase {
            Phase::Idle if state.port.is_none() => {
                let any = SocketAddr::new(self.family.any(), 0);
                Ok(Some(state.local.unwrap_or(any)))
            }
            _ => Ok(None),
        })?;
        match &mut state.phase {
            Phase::Listening(listen) => {
                listen.limit(backlog);
                return Ok(());
            }
            Phase::Connected(_) => return Err(Errno::EINVAL),
            Phase::Idle => {}
        }
        let local = state.local.expect("bound");
        let reuseport = state.options.common.reuseport;
        let ports = &self.net.inet.tcp;
        ports.update(local.port(), self, |held| {
            held.hold.listening = true;
            held.hold.reuseport = reuseport;
        })?;
        state.phase = Phase::Listening(Listen::new(backlog));
        Ok(())
    }

    /// `connect` to `remote`, an address of the socket's own family after
    /// unmapping; `ENETUNREACH` without a route to it.
    pub fn connect(&self, remote: SocketAddr, nonblocking: bool) -> Result<(), Errno> {
        let mut out = Queue::new(&self.net);
        let result = self.start_connect(remote, &mut out);
        // TCP retries a SYN that the egress program discards.
        out.flush();
        result?;
        if nonblocking {
            return Err(Errno::EINPROGRESS);
        }
        self.wait_connected()
    }

    /// `connect` on a socket whose handshake another `connect` began that has not
    /// told how it ended, or was interrupted. `None` if there is no such.
    pub fn go_on_connecting(&self, nonblocking: bool) -> Option<Result<(), Errno>> {
        {
            let state = self.state.lock();
            if !state.is_connecting {
                return None;
            }
            if nonblocking && state.phase.may_connect() == Err(Errno::EALREADY) {
                return Some(Err(Errno::EALREADY));
            }
        }
        Some(self.wait_connected())
    }

    /// `connect` to `AF_UNSPEC`: ends what the socket does, a connection by a
    /// reset, and leaves it as it was before. `tcp_disconnect` of Linux.
    pub fn disconnect(&self) -> Result<(), Errno> {
        {
            let mut state = self.state.lock();
            if let Phase::Listening(_) = state.phase {
                drop(state);
                return self.shutdown(abi::socket::SHUT_RD);
            }
            // A `connect` that waits hears of this rather than of the next.
            let is_connecting = matches!(&state.phase,
                Phase::Connected(connection) if connection.state() == TcpState::SynSent);
            if is_connecting {
                state.is_connecting = false;
                drop(state);
                return self.shutdown(abi::socket::SHUT_RDWR);
            }
        }
        let mut out = Queue::new(&self.net);
        let after = {
            let mut state = self.look();
            let sender = state.sender();
            let Some((connection, waiting)) = state.connected() else {
                return Ok(());
            };
            let events = connection.abort(&mut self.ordered(waiting, &mut out, sender));
            let after = self.after(&mut state, events | Events::CLOSED);
            state.phase = Phase::Idle;
            state.is_connecting = false;
            state.read_shut = false;
            if !state.chosen {
                let bound = state.local.filter(|local| !local.ip().is_unspecified());
                state.local = bound.map(|local| SocketAddr::new(local.ip(), 0));
            }
            after
        };
        out.flush();
        self.finish(after);
        Ok(())
    }

    /// Whether the socket is free to connect. If not, that is the error of
    /// `connect`.
    pub fn may_connect(&self) -> Result<(), Errno> {
        self.state.lock().phase.may_connect()
    }

    /// Sends the SYN.
    fn start_connect(&self, remote: SocketAddr, out: &mut Queue) -> Result<(), Errno> {
        let tables = &self.net.inet;
        loop {
            let mut state = self.state.lock();
            let start = self.start_of(&mut state, remote)?;
            if let Some(local) = state.local.filter(|_| state.port.is_some()) {
                return self.connect_from(&mut state, &start, local.port(), Choice::Asked, out);
            }
            let own = state.options.common.port_range;
            let peer = scoped(remote, state.options.common.device);
            drop(state);
            // As in `with_port`.
            let is_free = |port| {
                let key = (SocketAddr::new(start.hold.addr, port), peer);
                let connections = &tables.connections;
                connections.is_free(&self.net, key, Choice::Automatic)
            };
            let port = (tables.tcp).connect(start.hold, remote, own, &tables.range, is_free);
            // Linux reports running out of ports to connect from so.
            let port = port.ok_or(Errno::EADDRNOTAVAIL)?;
            let mut state = self.state.lock();
            let is_same = state.phase.may_connect().is_ok()
                && state.port.is_none()
                && state.local == start.bound
                && self.hold(&state, start.hold.addr) == start.hold;
            if is_same {
                let connected = self.connect_from(&mut state, &start, port, Choice::Automatic, out);
                // Only another connection that just took the addresses has them.
                if connected != Err(Errno::EADDRNOTAVAIL) {
                    return connected;
                }
            }
            drop(state);
            tables.tcp.discount(port, &start.hold);
        }
    }

    /// Finds out from where a connection to `remote` would go.
    fn start_of(&self, state: &mut State, remote: SocketAddr) -> Result<Start, Errno> {
        state.phase.may_connect()?;
        let bound = state.local.unwrap_or(SocketAddr::new(self.family.any(), 0));
        let flow = state.options.common.flow(ip::TCP, bound, remote);
        let path = state.options.common.path(&self.net, flow)?;
        state.local_path = path.local;
        state.pair = None;
        state.direct = None;
        let tables = &self.net.inet;
        if let Some(key) = state.hashed.take() {
            tables.connections.remove(key, self);
        }
        let src = match state.local {
            Some(local) if !local.ip().is_unspecified() => {
                if local.is_ipv4() != remote.is_ipv4() {
                    return Err(Errno::ENETUNREACH);
                }
                local.ip()
            }
            _ => path.source()?,
        };
        Ok(Start {
            remote,
            bound: state.local,
            hold: self.hold(state, src),
            path,
        })
    }

    /// Begins a connection from `port`, which the socket has, or with
    /// [`Choice::Automatic`] gets if this succeeds.
    fn connect_from(
        &self,
        state: &mut State,
        start: &Start,
        port: u16,
        choice: Choice,
        out: &mut Queue,
    ) -> Result<(), Errno> {
        let tables = &self.net.inet;
        let (remote, path) = (start.remote, start.path);
        let local = SocketAddr::new(start.hold.addr, port);
        let key = (local, scoped(remote, state.options.common.device));
        let (mut iss, ts_offset) = starts(local, remote);
        match tables.connections.add(&self.net, key, self.this(), choice) {
            Ok(None) => {}
            Ok(Some(old)) => {
                iss = old.next_iss();
                tables.connections.replaced(&tables.tcp, key, old);
                tables.stats.count(false, Stat::TimeWaitRecycled);
            }
            Err(err) => return Err(err),
        }
        // The address stays open unless the program bound one: if this fails,
        // the next `connect` may go another way.
        let bound = state.local.map_or(self.family.any(), |bound| bound.ip());
        state.local = Some(SocketAddr::new(bound, port));
        state.hashed = Some(key);
        match choice {
            Choice::Automatic => state.port = Some(self.counted(state)),
            Choice::Asked => {
                (tables.tcp).update(port, self, |held| {
                    held.remote = Some(remote);
                    held.hold.addr = local.ip();
                })?;
            }
        }
        let config = state.options.config(path, &self.net.inet.settings);
        let sender = state.sender();
        let start = now();
        let connection = Connection::connect(config, local, remote, iss, ts_offset, start);
        state.phase = Phase::Connected(connection);
        state.is_connecting = true;
        if let Some((connection, waiting)) = state.connected() {
            connection.output(start, &mut self.ordered(waiting, out, sender));
        }
        tables.stats.count(false, Stat::TcpActiveOpens);
        self.arm(state);
        Ok(())
    }

    /// Waits until a connection that was begun is there or has failed.
    pub fn wait_connected(&self) -> Result<(), Errno> {
        let check = || -> Option<Result<(), Errno>> {
            let mut state = self.state.lock();
            let result = match &mut state.phase {
                Phase::Connected(connection) => match connection.state() {
                    TcpState::SynSent | TcpState::SynReceived => return None,
                    // `SO_ERROR` may have told the error already.
                    TcpState::Closed => {
                        Err(connection.take_error().map_or(Errno::ECONNABORTED, errno))
                    }
                    _ => Ok(()),
                },
                Phase::Idle | Phase::Listening(_) => Err(Errno::ECONNREFUSED),
            };
            state.is_connecting = false;
            Some(result)
        };
        // A local handshake can finish while flushing the SYN.
        if let Some(result) = check() {
            return result;
        }
        let deadline = self.timeout(true);
        self.head
            .wait(WRITABLE, deadline, Restart::unless_timed(deadline), check)?
            .ok_or(Errno::EINPROGRESS)?
    }

    pub fn accept(&self, nonblocking: bool) -> Result<Arc<TcpSocket>, Errno> {
        let child = self.next_accepted(nonblocking)?;
        self.set_owner(&child, Owner::current(), super::supplementary_groups());
        Ok(child)
    }

    /// Accepts a connection for the kernel, whose sockets belong to nobody,
    /// if there is one.
    pub fn accept_for_kernel(&self) -> Result<Arc<TcpSocket>, Errno> {
        let child = self.next_accepted(true)?;
        self.set_owner(&child, Owner::default(), None);
        Ok(child)
    }

    fn next_accepted(&self, nonblocking: bool) -> Result<Arc<TcpSocket>, Errno> {
        let take = || -> Option<Result<Arc<TcpSocket>, Errno>> {
            let mut state = self.state.lock();
            let Phase::Listening(listen) = &mut state.phase else {
                return Some(Err(Errno::EINVAL));
            };
            listen.pop().map(Ok)
        };
        match take() {
            Some(result) => result,
            None if nonblocking => Err(Errno::EAGAIN),
            None => {
                let deadline = self.timeout(false);
                self.head
                    .wait(READABLE, deadline, Restart::unless_timed(deadline), take)?
                    .ok_or(Errno::EAGAIN)?
            }
        }
    }

    /// Gives `child`, which this one accepted, to its owner.
    fn set_owner(&self, child: &TcpSocket, owner: Owner, groups: Option<Arc<[u32]>>) {
        let mut state = child.state.lock();
        state.options.common.owner = owner;
        state.groups = groups;
        state.released = false;
        state.hold = Some(self.net.hold());
    }

    fn timeout(&self, send: bool) -> Option<crate::time::Instant> {
        let state = self.state.lock();
        let timeout = if send {
            state.options.common.send_timeout
        } else {
            state.options.common.receive_timeout
        };
        timeout.map(|timeout| crate::time::now() + timeout)
    }

    /// Sends `length` bytes like [`Self::send`], which `gather` copies to where
    /// they are sent from, or straight to where the other end reads them.
    pub fn send_with(
        &self,
        length: usize,
        gather: Gather,
        mut flags: SendFlags,
        nonblocking: bool,
    ) -> Result<usize, Errno> {
        let (mut sent, mut told) = (0, 0);
        let mut given: Option<Given> = None;
        let result = loop {
            let left = length - sent;
            let room = self.room(left).map_or_else(
                || {
                    // Who reads may be who gives memory back.
                    told = sent;
                    if let Some(given) = given.take() {
                        given.tell();
                    }
                    cgroup::memory::with_room(|| self.room(left))
                },
                Ok,
            );
            let mut room = match room {
                Ok(room) => room,
                Err(error) => break Err(error),
            };
            let count = room.room().min(left);
            if gather(&mut room, count) < count {
                break Err(Errno::EFAULT);
            }
            match self.send_some(Data::Owned(room.freeze()), flags, nonblocking, &mut given) {
                Ok(taken) => {
                    sent += taken;
                    flags.after = true;
                    if sent == length || taken < count {
                        break Ok(sent);
                    }
                }
                Err(error) => break Err(error),
            }
            if sent - told >= TELL_EVERY {
                told = sent;
                if let Some(given) = given.take() {
                    given.tell();
                }
            }
        };
        if let Some(given) = given {
            given.tell();
        }
        match result {
            Err(_) if sent > 0 => Ok(sent),
            result => result,
        }
    }

    /// Queues `data`, waiting for room unless `nonblocking`, and returns
    /// the bytes queued. A large buffer the call owns is queued as it is.
    pub fn send(
        &self,
        data: Data<'_>,
        flags: SendFlags,
        nonblocking: bool,
    ) -> Result<usize, Errno> {
        let mut given = None;
        let result = self.send_some(data, flags, nonblocking, &mut given);
        if let Some(given) = given {
            given.tell();
        }
        result
    }

    /// [`Self::send`] for who has more to send before it tells the other end
    /// of what it was `given`.
    fn send_some(
        &self,
        data: Data<'_>,
        flags: SendFlags,
        nonblocking: bool,
        given: &mut Option<Given>,
    ) -> Result<usize, Errno> {
        let total = data.len();
        let source = match data {
            Data::Owned(bytes) => Source::Shared(bytes),
            Data::Slice(slice) => Source::Copied(slice),
        };
        let nonblocking = nonblocking || flags.dont_wait;
        let mut deadline = None;
        let mut sent = 0;
        loop {
            let mut out = Queue::new(&self.net);
            let has_sent = sent > 0 || flags.after;
            let step = {
                let mut state = self.state.lock();
                if has_sent && state.has_failed() {
                    return Ok(sent);
                }
                state.look_for_memory();
                let left = source.slice(sent..total);
                let direct = if flags.urgent {
                    None
                } else {
                    self.give_some(&mut state, &left, flags.more, given)
                };
                let step = match direct {
                    Some(taken) => Ok(taken),
                    None => self.queue_some(&mut state, &left, flags, &mut out),
                };
                if step.is_ok_and(|taken| sent + taken < total) {
                    // The queue is full: the room acknowledgments make is
                    // announced to this writer.
                    state.no_space = true;
                }
                step
            };
            out.flush();
            match step {
                Ok(taken) => {
                    sent += taken;
                    if sent == total {
                        return Ok(sent);
                    }
                }
                Err(err) => return if has_sent { Ok(sent) } else { Err(err) },
            }
            if nonblocking {
                return if sent > 0 {
                    Ok(sent)
                } else {
                    Err(Errno::EAGAIN)
                };
            }
            // Who reads makes the room.
            if let Some(given) = given.take() {
                given.tell();
            }
            let ready = || {
                let mut state = self.state.lock();
                let Phase::Connected(connection) = &state.phase else {
                    return Some(());
                };
                let can_send = connection.can_send();
                match connection.state() {
                    // Nothing is queued before the handshake is over.
                    TcpState::SynSent | TcpState::SynReceived => None,
                    TcpState::Closed => Some(()),
                    // An acknowledgment may have announced less than it takes.
                    _ => (self.has_room(&mut state) || !can_send).then_some(()),
                }
            };
            let deadline = *deadline.get_or_insert_with(|| self.timeout(true));
            let restart = Restart::unless_timed(deadline);
            match self.head.wait(WRITABLE, deadline, restart, ready) {
                Ok(Some(())) => {}
                Ok(None) => {
                    return if sent > 0 {
                        Ok(sent)
                    } else {
                        Err(Errno::EAGAIN)
                    }
                }
                Err(err) => return if sent > 0 { Ok(sent) } else { Err(err) },
            }
        }
    }

    /// `write`, which signals a program that nobody reads any more.
    fn write_data(&self, file: &OpenFile, data: Data<'_>) -> Result<usize, Errno> {
        self.signalled(self.send(data, SendFlags::default(), file.nonblocking()))
    }

    fn signalled(&self, result: Result<usize, Errno>) -> Result<usize, Errno> {
        if result == Err(Errno::EPIPE) {
            crate::unix::raise_sigpipe();
        }
        result
    }

    /// Gives the other end of a pair what it has room for of `source`; `None`
    /// when it does not go there without segments.
    fn give_some(
        &self,
        state: &mut State,
        source: &Source<'_>,
        more: bool,
        given: &mut Option<Given>,
    ) -> Option<usize> {
        let taken = self.give_room(state, source.len(), more)?;
        if taken == 0 {
            return Some(0);
        }
        let bytes = source.slice(0..taken).into_bytes();
        self.hand_over(state, bytes, given).ok().map(|()| taken)
    }

    /// How many of `len` bytes the other end of a pair has room for; `None`
    /// when they do not go there without segments.
    fn give_room(&self, state: &mut State, len: usize, more: bool) -> Option<usize> {
        state.pair.as_ref()?;
        self.renew_path(state);
        if more || !self.goes_straight(state) {
            return None;
        }
        let mut space = self.send_space(state);
        let (Some(pair), Phase::Connected(connection)) = (&state.pair, &mut state.phase) else {
            return None;
        };
        if connection.error().is_some() {
            return None;
        }
        if space < len {
            pair.call_below(writable_below(pair, connection));
            let unread = pair.unread(connection.written_to());
            space = pair_room(pair, connection).saturating_sub(unread);
        }
        Some(space.min(len))
    }

    /// Gives the other end of a pair `bytes`, for which [`Self::give_room`]
    /// found room. Gives them back if it takes no more.
    fn hand_over(
        &self,
        state: &mut State,
        bytes: Bytes,
        given: &mut Option<Given>,
    ) -> Result<(), Bytes> {
        let (Some(pair), Phase::Connected(connection)) = (&state.pair, &mut state.phase) else {
            return Err(bytes);
        };
        let taken = bytes.len();
        let Some(peer) = pair.peer_group() else {
            return Err(bytes);
        };
        let Ok(direct) = state.group.direct(
            peer,
            &mut state.direct,
            connection.local().ip(),
            connection.remote().ip(),
        ) else {
            return Err(bytes);
        };
        if let Some(tell) = pair.give(bytes)? {
            *given = Some(tell.after(given.take()));
        }
        connection.handed_over(now(), taken);
        let (packets, bytes) =
            self.net
                .count_straight(connection.remote(), taken, connection.mss());
        if let Some(direct) = direct {
            let first = connection.begins().1 + 1;
            let header = (bytes - taken) / packets;
            direct.count(packets, bytes, header, first, connection.read_to());
        }
        Ok(())
    }

    /// Looks again whether the connection stays on this machine once the
    /// configuration is a newer one. Returns whether it does under that one.
    #[inline]
    fn renew_path(&self, state: &mut State) -> bool {
        let is_old = |held| held < self.net.generation();
        state.local_path.is_some_and(is_old) && self.find_path(state)
    }

    #[cold]
    fn find_path(&self, state: &mut State) -> bool {
        let Phase::Connected(connection) = &state.phase else {
            return false;
        };
        let flow = state
            .options
            .common
            .flow(ip::TCP, connection.local(), connection.remote());
        let path = super::path(&self.net, flow);
        let found = path.ok().and_then(|path| path.local);
        if found.is_some() {
            state.local_path = found;
        }
        found.is_some()
    }

    /// Queues what fits of `source`; 0 when nothing fits yet.
    fn queue_some(
        &self,
        state: &mut State,
        source: &Source<'_>,
        flags: SendFlags,
        out: &mut Queue,
    ) -> Result<usize, Errno> {
        let Phase::Connected(connection) = &mut state.phase else {
            return Err(Errno::EPIPE);
        };
        if let Some(error) = connection.take_error() {
            return Err(errno(error));
        }
        match connection.state() {
            TcpState::SynSent | TcpState::SynReceived => return Ok(0),
            _ if !connection.can_send() => return Err(Errno::EPIPE),
            _ => {}
        }
        if state.options.notsent_lowat != 0
            && connection.unsent() >= state.options.notsent_lowat as usize
        {
            return Ok(0);
        }
        let take = match connection.send_space() {
            1.. if flags.whole && !connection.is_short => source.len(),
            space => space.min(source.len()),
        };
        if take > 0 || source.len() == 0 {
            self.queue(
                state,
                source.slice(0..take),
                flags.more,
                flags.urgent && take > 0,
                out,
            );
        }
        Ok(take)
    }

    /// Queues all of `source` on a connection that can send.
    fn queue(
        &self,
        state: &mut State,
        source: Source<'_>,
        more: bool,
        urgent: bool,
        out: &mut Queue,
    ) {
        let sender = state.sender();
        let Phase::Connected(connection) = &mut state.phase else {
            return;
        };
        if let Some(pair) = state.pair.as_ref().filter(|_| connection.is_up_to_date()) {
            pair.goes_by_segments();
            let unread = pair.unread(connection.written_to());
            connection.saw_window(pair.room().saturating_sub(unread));
        }
        match source {
            Source::Shared(bytes) if bytes.len() > COPY_LIMIT => {
                connection.write_bytes(bytes, more);
            }
            Source::Shared(bytes) => {
                connection.write_copy(bytes.as_slice(), more);
            }
            Source::Copied(slice) => {
                connection.write_copy(slice, more);
            }
        }
        if urgent {
            connection.mark_urgent();
        }
        connection.output(now(), &mut self.ordered(&mut state.waiting, out, sender));
        self.arm(state);
    }

    /// `MSG_OOB`: hands the urgent byte to `sink`.
    pub fn recv_urgent(
        &self,
        peek: bool,
        sink: &mut dyn FnMut(&[u8]) -> Result<usize, Errno>,
    ) -> Result<usize, Errno> {
        let byte = {
            let mut state = self.look();
            if matches!(state.phase, Phase::Listening(_)) {
                return Err(Errno::ENOTCONN);
            }
            if state.options.common.oob_inline {
                return Err(Errno::EINVAL);
            }
            let Phase::Connected(connection) = &mut state.phase else {
                return Err(Errno::EINVAL);
            };
            // An urgent pointer can precede the segment carrying its byte.
            if connection
                .urgent_offset()
                .is_some_and(|at| at >= connection.readable())
            {
                return Err(Errno::EAGAIN);
            }
            connection.urgent_byte(peek).ok_or(Errno::EINVAL)?
        };
        sink(byte.as_slice())
    }

    /// Hands up to `most` bytes that have arrived to `sink`, in the buffers that
    /// they are in, and returns how many: none at the end of all. Waits for
    /// nothing, and fails with `EAGAIN` if there is nothing yet.
    pub fn take_arrived(&self, most: usize, sink: &mut dyn FnMut(Bytes)) -> Result<usize, Errno> {
        let mut out = Queue::new(&self.net);
        let mut pieces: [Bytes; PIECES] = Default::default();
        let mut waiting = None;
        let taken = {
            let mut state = self.look();
            self.take(&mut state, most, false, &mut pieces, &mut waiting, &mut out)
        };
        out.flush();
        if let Some(head) = waiting.as_ref().and_then(|pair| pair.other_head()) {
            head.notify(WRITABLE);
        }
        match taken? {
            Take::Data(count) => {
                let pieces = pieces.into_iter().take(count);
                Ok(pieces.map(|piece| (piece.len(), sink(piece)).0).sum())
            }
            Take::End => Ok(0),
            Take::Empty => Err(Errno::EAGAIN),
        }
    }

    /// Receives up to `length` bytes into `sink`.
    pub fn recv(
        &self,
        length: usize,
        flags: RecvFlags,
        nonblocking: bool,
        sink: &mut dyn FnMut(&[u8]) -> Result<usize, Errno>,
    ) -> Result<usize, Errno> {
        let nonblocking = nonblocking || flags.dont_wait;
        let mut deadline = None;
        let mut copied = 0;
        let before = signal::has_moved() as usize;
        let is_enough = |copied: usize, low_water: u32| {
            let copied = before + copied;
            copied > 0 && copied >= low_water as usize && !flags.wait_all
        };
        loop {
            let mut out = Queue::new(&self.net);
            let mut pieces: [Bytes; PIECES] = Default::default();
            let (taken, waiting, low_water) = {
                let mut state = self.look();
                if before + copied > 0 && (state.has_only_failed() || state.at_mark()) {
                    // The next call says so.
                    return Ok(copied);
                }
                let mut waiting = None;
                let taken = self.take(
                    &mut state,
                    length - copied,
                    flags.peek,
                    &mut pieces,
                    &mut waiting,
                    &mut out,
                );
                (taken, waiting, state.options.common.low_water)
            };
            out.flush();
            if let Some(head) = waiting.as_ref().and_then(|pair| pair.other_head()) {
                head.notify(WRITABLE);
            }
            match taken {
                Ok(Take::Data(count)) => {
                    for piece in &pieces[..count] {
                        match sink(piece.as_slice()) {
                            Ok(written) => {
                                copied += written;
                                if written < piece.len() {
                                    return Ok(copied);
                                }
                            }
                            Err(err) => return if copied > 0 { Ok(copied) } else { Err(err) },
                        }
                    }
                    if copied == length || flags.peek {
                        return Ok(copied);
                    }
                    continue;
                }
                Ok(Take::End) => return Ok(copied),
                Ok(Take::Empty) if length == 0 => return Ok(0),
                Ok(Take::Empty) if is_enough(copied, low_water) => return Ok(copied),
                Ok(Take::Empty) => {}
                Err(err) => return if copied > 0 { Ok(copied) } else { Err(err) },
            }
            if nonblocking {
                return if copied > 0 {
                    Ok(copied)
                } else {
                    Err(Errno::EAGAIN)
                };
            }
            let ready = || {
                let state = self.look();
                let start = state.options.common.peek_start(flags.peek);
                match &state.phase {
                    Phase::Connected(connection) => (state.unread(connection, start) > 0
                        || connection.fin_received()
                        || connection.state() == TcpState::Closed
                        || state.read_shut)
                        .then_some(()),
                    _ => Some(()),
                }
            };
            let deadline = *deadline.get_or_insert_with(|| self.timeout(false));
            let restart = Restart::unless_timed(deadline);
            // Before it looks once more: from there on, any byte wakes it.
            self.reads.fetch_add(1, Ordering::Relaxed);
            let woken = self.head.wait(READABLE, deadline, restart, ready);
            self.reads.fetch_sub(1, Ordering::Relaxed);
            match woken {
                Ok(Some(())) => {}
                Ok(None) => {
                    return if copied > 0 {
                        Ok(copied)
                    } else {
                        Err(Errno::EAGAIN)
                    }
                }
                Err(err) => return if copied > 0 { Ok(copied) } else { Err(err) },
            }
        }
    }

    fn take(
        &self,
        state: &mut State,
        length: usize,
        peek: bool,
        pieces: &mut [Bytes; PIECES],
        waiting: &mut Option<Arc<End>>,
        out: &mut Queue,
    ) -> Result<Take, Errno> {
        let read_shut = state.read_shut;
        let Phase::Connected(connection) = &mut state.phase else {
            return Err(Errno::ENOTCONN);
        };
        let mut offset = state.options.common.peek_start(peek);
        let mut length = length;
        if let Some(mark) = connection.urgent_offset() {
            if mark > offset {
                length = length.min(mark - offset);
            } else if mark == offset
                && !state.options.common.oob_inline
                && length > 0
                && connection.readable() > offset
            {
                if peek {
                    offset += 1;
                } else {
                    connection.read(1);
                    state.options.common.read_bytes(false, 1);
                }
            }
        }
        if connection.readable() > offset && length > 0 {
            let mut count = 0;
            let mut taken = 0;
            while count < PIECES && taken < length {
                let piece = if peek {
                    connection.peek(offset + taken, length - taken)
                } else {
                    connection.read(length - taken)
                };
                let Some(piece) = piece else {
                    break;
                };
                taken += piece.len();
                pieces[count] = piece;
                count += 1;
            }
            state.options.common.read_bytes(peek, taken);
            if !peek {
                *waiting = state.tell_read();
                // A read that needs no answer changes no deadline. One that
                // goes on answers at its end.
                if let Phase::Connected(connection) = &mut state.phase {
                    let goes_on = taken < length && connection.readable() > 0;
                    if !goes_on && connection.answer_read() {
                        // Only for a segment: the sender takes a share of the
                        // group, which all its sockets on every CPU have.
                        let sender = state.sender();
                        if let Some((connection, waiting)) = state.connected() {
                            connection.output(now(), &mut self.ordered(waiting, out, sender));
                        }
                        self.arm(state);
                    }
                }
            }
            return Ok(Take::Data(count));
        }
        if connection.read_closed() {
            return Ok(Take::End);
        }
        if let Some(error) = connection.take_error() {
            return Err(errno(error));
        }
        let is_over = read_shut || connection.state() == TcpState::Closed;
        Ok(if is_over { Take::End } else { Take::Empty })
    }

    pub fn shutdown(&self, how: u32) -> Result<(), Errno> {
        use abi::socket::{SHUT_RD, SHUT_RDWR, SHUT_WR};
        if how > SHUT_RDWR {
            return Err(Errno::EINVAL);
        }
        let mut out = Queue::new(&self.net);
        let mut children = VecDeque::new();
        let mut migration = None;
        let mut after = After::default();
        let result = {
            let mut state = self.look();
            let state = &mut *state;
            let sender = state.sender();
            match &mut state.phase {
                Phase::Idle => Err(Errno::ENOTCONN),
                Phase::Connected(connection) if connection.state() == TcpState::SynSent => {
                    // Whichever half it is, and the socket may connect anew.
                    let events = connection.give_up();
                    state.is_connecting = false;
                    after = self.after(state, events);
                    Ok(())
                }
                Phase::Listening(_) => {
                    if how != SHUT_WR {
                        migration = self
                            .reuseport_group(state)
                            .filter(|_| self.net.inet.settings.migrate_req());
                        let stopped = if migration.is_some() {
                            STOPPED_MIGRATE
                        } else {
                            STOPPED_NO_MIGRATE
                        };
                        let gate = match core::mem::replace(&mut state.phase, Phase::Idle) {
                            Phase::Listening(listen) => {
                                children = listen.queue;
                                Some(listen.gate)
                            }
                            _ => None,
                        };
                        let port = state.local.map_or(0, |local| local.port());
                        let ports = &self.net.inet.tcp;
                        let _ = ports.update(port, self, |held| held.hold.listening = false);
                        if let Some(gate) = gate {
                            gate.store(stopped, Ordering::Release);
                        }
                    }
                    Ok(())
                }
                Phase::Connected(connection) => {
                    if connection.state() == TcpState::Closed {
                        Err(Errno::ENOTCONN)
                    } else {
                        if how != SHUT_RD {
                            connection.shutdown();
                            let waiting = &mut state.waiting;
                            connection.output(now(), &mut self.ordered(waiting, &mut out, sender));
                        }
                        if how != SHUT_WR {
                            state.read_shut = true;
                        }
                        state.tell_pair();
                        self.arm(state);
                        Ok(())
                    }
                }
            }
        };
        out.flush();
        self.finish(after);
        for child in children {
            self.migrate_or_abort(migration, child);
        }
        self.head
            .notify(READABLE | WRITABLE | PollEvents::RDHUP | PollEvents::HUP);
        result
    }

    /// The address `getsockname` reports.
    pub fn local_address(&self) -> SocketAddr {
        let state = self.state.lock();
        if let Phase::Connected(connection) = &state.phase {
            return connection.local();
        }
        state
            .local
            .unwrap_or_else(|| SocketAddr::new(self.family.any(), 0))
    }

    pub fn group(&self) -> Arc<crate::cgroup::PacketFilters> {
        self.state.lock().group.clone()
    }

    /// What programs see of the socket.
    pub fn seen(&self) -> bpf::socket::Socket {
        let local = self.local_address();
        let state = self.look();
        let (remote, number) = match &state.phase {
            // `TCP_CLOSE` and `TCP_LISTEN`
            Phase::Idle => (None, 7),
            Phase::Listening(_) => (None, 10),
            Phase::Connected(connection) => (Some(connection.remote()), connection.state().linux()),
        };
        let common = &state.options.common;
        bpf::socket::Socket {
            kind: abi::socket::SOCK_STREAM,
            state: number.into(),
            ..super::seen(self.family, ip::TCP, common, local, remote)
        }
    }

    /// The address `getpeername` reports.
    pub fn peer_address(&self) -> Result<SocketAddr, Errno> {
        let state = self.state.lock();
        match &state.phase {
            Phase::Connected(connection)
                if !matches!(connection.state(), TcpState::SynSent | TcpState::Closed) =>
            {
                Ok(connection.remote())
            }
            _ => Err(Errno::ENOTCONN),
        }
    }

    pub fn filter(&self) -> Filter {
        self.state.lock().filter.clone()
    }

    pub fn change_filter(
        &self,
        change: &mut dyn FnMut(&mut Filter) -> Result<(), Errno>,
    ) -> Result<(), Errno> {
        let mut state = self.state.lock();
        let changed = change(&mut state.filter);
        state.tell_pair();
        changed
    }

    pub(crate) fn set_notice(&self, notice: Weak<Notice>) {
        self.state.lock().notice = notice;
    }

    pub fn options(&self) -> Options {
        self.state.lock().options
    }

    /// [`Options::keep`] in the network namespace of the socket.
    pub fn keep(&self) -> (Duration, Duration, u32) {
        self.options().keep(&self.net.inet.settings)
    }

    /// TCP_FASTOPEN controls a listener's queue, including before listen.
    pub fn set_fastopen(&self, backlog: i32) -> Result<(), Errno> {
        let mut state = self.state.lock();
        if backlog < 0 || matches!(state.phase, Phase::Connected(_)) {
            return Err(Errno::EINVAL);
        }
        state.options.fastopen = (backlog as u32).min(MAX_BACKLOG as u32);
        Ok(())
    }

    pub fn window_clamp(&self) -> u32 {
        let state = self.state.lock();
        match (&state.phase, state.options.window_clamp) {
            // Linux starts with half its initial 128 KiB receive buffer.
            (Phase::Connected(_), 0) => {
                state.options.common.receive_buffer.unwrap_or(128 << 10) as u32 / 2
            }
            (_, limit) => limit,
        }
    }

    pub fn set_window_clamp(&self, value: i32) -> Result<(), Errno> {
        if value == 0 {
            let mut state = self.state.lock();
            if !matches!(state.phase, Phase::Idle) {
                return Err(Errno::EINVAL);
            }
            state.options.window_clamp = 0;
        } else {
            let limit = value.max(tcp::MIN_RECEIVE_BUFFER as i32 / 2);
            self.set_options(|options| options.window_clamp = limit as u32);
        }
        Ok(())
    }

    /// `SO_BINDTODEVICE`
    pub fn bind_device(&self, device: u32) -> Result<(), Errno> {
        let mut state = self.state.lock();
        state.options.common.device = device;
        let ports = &self.net.inet.tcp;
        let (Some(held), Some(local)) = (state.port, state.address()) else {
            return Ok(());
        };
        match held {
            Held::Own => ports.update(local.port(), self, |held| held.hold.device = device),
            Held::Counted(rights, uid) => {
                let old = rights.hold(local.ip(), Some(uid));
                ports.recount(local.port(), &old, self.hold(&state, local.ip()));
                state.port = Some(self.counted(&state));
                Ok(())
            }
        }
    }

    /// Changes the options and hands the ones a connection uses to it.
    pub fn set_options(&self, change: impl FnOnce(&mut Options)) {
        self.update_options(change, false);
    }

    /// `TCP_QUICKACK`, which also answers what came and is not answered yet
    /// each time it is set.
    pub fn quick_ack(&self, on: bool) {
        self.update_options(|options| options.quickack = on, true);
    }

    /// What `TCP_QUICKACK` says, which changes as the ends take turns.
    pub fn acks_quickly(&self) -> bool {
        let state = self.state.lock();
        match &state.phase {
            Phase::Connected(connection) => connection.acks_quickly(),
            _ => state.options.quickack,
        }
    }

    fn update_options(&self, change: impl FnOnce(&mut Options), quick_ack: bool) {
        let mut out = Queue::new(&self.net);
        {
            let mut state = self.state.lock();
            let state = &mut *state;
            let sender = state.sender();
            let before = state.options;
            change(&mut state.options);
            let options = state.options;
            if let Phase::Connected(connection) = &mut state.phase {
                let path = Path {
                    v6: connection.remote().ip().is_ipv6(),
                    gateway: false,
                    hop_limit: connection
                        .remote()
                        .ip()
                        .is_ipv6()
                        .then_some(connection.config.ttl),
                    own_mtu: connection.config.mtu,
                    mtu: connection.config.mtu,
                    advmss: connection.config.advmss as usize,
                    local: sender.local,
                    broadcast: false,
                    device: 0,
                    source: None,
                    oif: 0,
                };
                let config = options.config(path, &self.net.inet.settings);
                connection.config.nodelay = config.nodelay;
                connection.config.user_timeout = config.user_timeout;
                if quick_ack {
                    connection.quick_ack(options.quickack);
                }
                connection.config.cork = config.cork;
                connection.config.keepalive = config.keepalive;
                connection.config.keep_idle = config.keep_idle;
                connection.config.keep_interval = config.keep_interval;
                connection.config.keep_count = config.keep_count;
                connection.config.ttl = config.ttl;
                connection.config.tos = config.tos;
                if options.common.send_buffer.is_set() {
                    connection.config.send_buffer = config.send_buffer;
                }
                connection.config.receive_buffer = config.receive_buffer;
                connection.config.low_water = config.low_water;
                connection.config.linger2 = config.linger2;
                if before.common.keepalive != options.common.keepalive
                    || before.keep_idle != options.keep_idle
                {
                    connection.keepalive_changed(now());
                }
                let waiting = &mut state.waiting;
                connection.output(now(), &mut self.ordered(waiting, &mut out, sender));
                self.arm(state);
            }
            state.tell_pair();
        }
        out.flush();
    }

    /// `SO_RCVLOWAT`: programs hear of data once there are so many `bytes`, but
    /// no more than half of what there is room for.
    pub fn set_low_water(&self, bytes: usize) {
        let is_enough = {
            let state = &mut *self.state.lock();
            let common = &mut state.options.common;
            let room = common.receive_buffer.unwrap_or(tcp::DEFAULT_RECEIVE_BUFFER);
            let mark = bytes.min(room / 2).max(1) as u32;
            let before = core::mem::replace(&mut common.low_water, mark);
            if let Phase::Connected(connection) = &mut state.phase {
                connection.config.low_water = mark;
            }
            mark < before && self.is_awaited(state)
        };
        if is_enough {
            self.head.notify(READABLE);
        }
    }

    /// Takes the pending error, for `SO_ERROR`.
    pub fn take_error(&self) -> Option<Errno> {
        match &mut self.state.lock().phase {
            Phase::Connected(connection) => connection.take_any_error().map(errno),
            _ => None,
        }
    }

    pub fn listening(&self) -> bool {
        matches!(self.state.lock().phase, Phase::Listening(_))
    }

    /// Whether it neither listens nor has a connection.
    pub fn is_closed(&self) -> bool {
        match &self.look().phase {
            Phase::Idle => true,
            Phase::Listening(_) => false,
            Phase::Connected(connection) => connection.state() == TcpState::Closed,
        }
    }

    /// What `TCP_INFO` reports.
    pub fn info(&self) -> tcp::Info {
        let state = self.look();
        match &state.phase {
            Phase::Connected(connection) => {
                paced_info(connection, state.options.common.transmit.rate)
            }
            Phase::Listening(listen) => tcp::Info {
                state: 10,
                unacked: listen.queue.len() as u32,
                sacked: listen.backlog as u32,
                ..tcp::Info::default()
            },
            Phase::Idle => tcp::Info {
                state: TcpState::Closed.linux(),
                ..tcp::Info::default()
            },
        }
    }

    /// TCP_INQ counts the FIN as a byte so readers also see EOF.
    pub fn inq(&self) -> Option<u32> {
        let state = self.look();
        if !state.options.common.tells.has(super::Tells::TCP_INQ) {
            return None;
        }
        let Phase::Connected(connection) = &state.phase else {
            return None;
        };
        Some((connection.readable() + usize::from(connection.fin_received())) as u32)
    }

    /// How much is in `queue`; `EINVAL` for one that listens.
    pub fn queued(&self, queue: super::Held) -> Result<i32, Errno> {
        if self.listening() {
            return Err(Errno::EINVAL);
        }
        Ok(match queue {
            super::Held::Received => self.readable_bytes() as i32,
            super::Held::Sent => self.info().send_queue as i32,
        })
    }

    /// The bytes ready to read, for `FIONREAD`.
    pub fn readable_bytes(&self) -> usize {
        let state = self.look();
        let Phase::Connected(connection) = &state.phase else {
            return 0;
        };
        let unread = state.unread(connection, 0);
        match connection.urgent_offset() {
            Some(mark @ 1..) if !state.options.common.oob_inline => unread.min(mark),
            _ => unread,
        }
    }

    fn poll_events(&self) -> PollEvents {
        let mut state = self.look();
        let is_writable = self.is_writable(&mut state);
        let read_shut = state.read_shut;
        let mut ready = PollEvents(0);
        let mut no_space = false;
        match &state.phase {
            Phase::Idle => ready = WRITABLE | PollEvents::HUP,
            Phase::Listening(listen) => {
                if !listen.queue.is_empty() {
                    ready = READABLE;
                }
            }
            Phase::Connected(connection) => {
                let closed = connection.state() == TcpState::Closed;
                if connection.error().is_some() {
                    ready = ready | PollEvents::ERR;
                }
                if closed {
                    ready = ready | READABLE | WRITABLE | PollEvents::HUP | PollEvents::RDHUP;
                } else if connection.state().synchronized() {
                    if connection.urgent_pending() {
                        ready = ready | PollEvents::PRI;
                    }
                    if state.is_worth_reading(connection) {
                        ready = ready | READABLE;
                    }
                    if connection.fin_received() || read_shut {
                        ready = ready | PollEvents::RDHUP;
                    }
                    if is_writable {
                        ready = ready | WRITABLE;
                    } else {
                        no_space = true;
                    }
                    if (connection.fin_received() || read_shut) && !connection.can_send() {
                        ready = ready | PollEvents::HUP;
                    }
                }
            }
        }
        if no_space {
            state.no_space = true;
        }
        ready
    }

    /// Counts the connection once it is established, and once it is not so any
    /// more. As on Linux it is until this end closes it.
    fn tally(&self, state: &mut State) {
        let is_there = matches!(&state.phase, Phase::Connected(connection)
            if matches!(connection.state(), TcpState::Established | TcpState::CloseWait));
        if is_there != state.counted {
            state.counted = is_there;
            let stat = match is_there {
                true => Stat::TcpEstablished,
                false => Stat::TcpEstablishedOver,
            };
            self.net.inet.stats.count(false, stat);
        }
    }

    /// Arms the timer for the connection's next deadline, unless one at
    /// or before it is armed already; an early expiry re-arms. Whatever changes
    /// the state of the connection comes through here or [`TcpSocket::forget`].
    fn arm(&self, state: &mut State) {
        self.arm_after(state, None);
    }

    /// [`TcpSocket::arm`], for the timer that ran at `ran`. What is still due
    /// then waits for a moment, so that no connection keeps the CPU in its
    /// timers.
    fn arm_after(&self, state: &mut State, ran: Option<net::Instant>) {
        self.tally(state);
        let Phase::Connected(connection) = &state.phase else {
            return;
        };
        if connection.is_over() {
            // It leaves its socket at once.
            return;
        }
        let Some(deadline) = connection
            .wakes_at()
            .into_iter()
            .chain(state.defer_until)
            .min()
        else {
            return;
        };
        let deadline = match ran {
            Some(at) if deadline <= at => at + TIMER_PAUSE,
            _ => deadline,
        };
        let deadline = super::kernel_instant(deadline);
        if let Some(key) = state.timer {
            if key.deadline() <= deadline {
                return;
            }
            timer::cancel(key);
        }
        state.timer = Some(timer::arm(deadline, self.this()));
    }

    /// Whether somebody may wait for no more than what there is to read.
    fn is_awaited(&self, state: &State) -> bool {
        let Phase::Connected(connection) = &state.phase else {
            return true;
        };
        state.is_worth_reading(connection) || self.reads.load(Ordering::Relaxed) > 0
    }

    /// What a change of the connection leaves to do outside the lock.
    fn after(&self, state: &mut State, mut events: Events) -> After {
        events |= self.close_if_over(state);
        let mut after = After {
            notify: poll_events(events),
            ..After::default()
        };
        let is_over = events.has(Events::ERROR) || events.has(Events::CLOSED);
        if events.has(Events::READABLE) && !is_over && !self.is_awaited(state) {
            let readable = READABLE | PollEvents::RDHUP;
            after.notify = PollEvents(after.notify.0 & !readable.0);
        }
        if events.has(Events::URGENT_POINTER) {
            after.urgent = state.notice.upgrade();
        }
        if events.has(Events::WRITABLE) && !events.has(Events::ESTABLISHED) {
            // Room is announced only to a writer that ran out of it.
            if state.no_space {
                state.no_space = false;
            } else {
                after.notify = PollEvents(after.notify.0 & !WRITABLE.0);
            }
        }
        if events.has(Events::ESTABLISHED) {
            if state.local_path.is_some() && state.pair.is_none() {
                self.join(state);
            }
            if state.parent.is_some() {
                state.tell_pair();
            }
            if state.parent.is_some()
                && state.options.defer_accept != 0
                && !events.has(Events::READABLE)
            {
                state.defer_until =
                    Some(now() + Duration::from_secs(state.options.defer_accept.into()));
                self.arm(state);
            }
        }
        let ready = match state.defer_until {
            Some(until) => events.has(Events::READABLE) || now() >= until,
            None => events.has(Events::ESTABLISHED),
        };
        if ready && !events.has(Events::CLOSED) {
            state.defer_until = None;
            if let Some(parent) = state.parent.take() {
                state.tell_pair();
                self.net.inet.stats.count(false, Stat::TcpPassiveOpens);
                after.to_parent = Some(parent);
            }
        }
        if events.has(Events::CLOSED) {
            state.defer_until = None;
            if let Phase::Connected(connection) = &state.phase {
                let stat = match connection.ended() {
                    TcpState::SynSent | TcpState::SynReceived => Some(Stat::TcpAttemptFails),
                    TcpState::Established | TcpState::CloseWait => Some(Stat::TcpEstablishedResets),
                    _ => None,
                };
                // Once for a connection, which leaves the tables only once.
                if let Some(stat) = stat.filter(|_| state.hashed.is_some()) {
                    self.net.inet.stats.count(false, stat);
                }
            }
            if let Some(parent) = state.parent.take() {
                if !events.has(Events::ESTABLISHED) {
                    if let Some(listener) = parent.listener.upgrade() {
                        after.parent_lost = Some((listener, parent.gate));
                    }
                }
            }
            self.forget(state);
        }
        after
    }

    /// Once the connection only has to answer late segments, leaves it to a
    /// [`Closed`] in the table. The socket has none any more, whether a program
    /// has it open or not.
    fn close_if_over(&self, state: &mut State) -> Events {
        let Phase::Connected(connection) = &mut state.phase else {
            return Events::NONE;
        };
        let Some(key) = state.hashed.filter(|_| connection.is_over()) else {
            return Events::NONE;
        };
        let ttl = connection.config.ttl;
        let (waiting, events) = connection.retire(now());
        let inet = &self.net.inet;
        if !inet
            .connections
            .reserve(inet.settings.tcp_max_tw_buckets.load(Ordering::Relaxed))
        {
            inet.stats.count(false, Stat::TimeWaitOverflow);
            return events;
        }
        let (local, _) = key;
        let rights = state.options.common.rights(self.family);
        let port = state.port.is_some().then_some(rights);
        if port.is_some() {
            let held = match state.keeps_port() {
                true => None,
                false => state.port.take(),
            };
            inet.tcp.close(local, self, held, rights);
        }
        let closed = Closed::new(waiting, self.family, &state.options.common, port, ttl);
        inet.connections.close(&self.net, key, Box::new(closed));
        state.hashed = None;
        inet.stats.count(false, Stat::TimeWaited);
        events
    }

    /// Leaves the tables once the connection is over.
    fn forget(&self, state: &mut State) {
        self.tally(state);
        state.orphan = None;
        if let Some(pair) = &state.pair {
            pair.close();
        }
        let address = state.address();
        let ports = &self.net.inet.tcp;
        let was_connected = state.hashed.is_some();
        if let Some(key) = state.hashed.take() {
            self.net.inet.connections.remove(key, self);
        }
        if !state.keeps_port() {
            if let (Some(held), Some(local)) = (state.port.take(), address) {
                ports.remove(local, self, held);
            }
        } else if let Some(bound) = state.local.filter(|_| was_connected) {
            // It has the port as it was bound again.
            let _ = ports.update(bound.port(), self, |held| held.hold.addr = bound.ip());
        }
        if let Some(key) = state.timer.take() {
            timer::cancel(key);
        }
    }

    fn finish(&self, after: After) {
        if let Some(notice) = after.urgent {
            notice.urgent();
        }
        if after.notify.0 != 0 {
            self.head.notify(after.notify);
        }
        if let Some(parent) = after.to_parent {
            let mut child = Some(self.this());
            if parent.listens() {
                if let Some(listener) = parent.listener.upgrade() {
                    child = listener.enqueue(&parent.gate, child.unwrap());
                }
            }
            if let Some(child) = child {
                let mut migrated = false;
                if parent.status() == STOPPED_MIGRATE {
                    let target = parent
                        .group
                        .filter(|_| self.net.inet.settings.migrate_req())
                        .and_then(|group| {
                            let (local, remote) = child.connection_addresses()?;
                            self.net.inet.tcp.migrate(
                                group,
                                local,
                                remote,
                                parent.listener.as_ptr(),
                            )
                        });
                    if let Some(target) = target {
                        if target.enqueue_migrated(child.clone(), true) {
                            self.net.inet.stats.count(false, Stat::TcpMigrateReqSuccess);
                            migrated = true;
                        }
                    }
                    if !migrated {
                        self.net.inet.stats.count(false, Stat::TcpMigrateReqFailure);
                    }
                }
                if !migrated {
                    child.abort();
                }
            }
        }
        if let Some((parent, gate)) = after.parent_lost {
            if let Phase::Listening(listen) = &mut parent.state.lock().phase {
                if Arc::ptr_eq(&listen.gate, &gate) {
                    listen.half_open = listen.half_open.saturating_sub(1);
                }
            }
        }
    }

    /// The `SO_REUSEPORT` group this listener belongs to, if any.
    fn reuseport_group(&self, state: &State) -> Option<ReuseportGroup> {
        if !state.options.common.reuseport {
            return None;
        }
        let local = state.local?;
        Some(ReuseportGroup {
            addr: local.ip(),
            port: local.port(),
            family: self.family,
            v6only: state.options.common.v6only,
            device: state.options.common.device,
            uid: state.options.common.owner.uid,
        })
    }

    /// The local and remote addresses of a connection, also after its end.
    pub fn connection_addresses(&self) -> Option<(SocketAddr, SocketAddr)> {
        match &self.state.lock().phase {
            Phase::Connected(connection) => Some((connection.local(), connection.remote())),
            _ => None,
        }
    }

    /// Migrates `child` from this stopping listener to a live peer in `group`,
    /// or resets it if migration is disabled or no live peer remains.
    fn migrate_or_abort(&self, group: Option<ReuseportGroup>, child: Arc<TcpSocket>) {
        if let Some(group) = group {
            let target = child
                .connection_addresses()
                .and_then(|(local, remote)| self.net.inet.tcp.migrate(group, local, remote, self));
            if let Some(target) = target {
                if target.enqueue_migrated(child.clone(), false) {
                    self.net.inet.stats.count(false, Stat::TcpMigrateReqSuccess);
                    return;
                }
            }
            self.net.inet.stats.count(false, Stat::TcpMigrateReqFailure);
        }
        child.abort();
    }

    /// A connection of this listener finished its handshake. Returns `Some(child)`
    /// if this listener stopped listening since accepting the SYN.
    fn enqueue(&self, gate: &Arc<AtomicU8>, child: Arc<TcpSocket>) -> Option<Arc<TcpSocket>> {
        let queued = {
            let mut state = self.state.lock();
            match &mut state.phase {
                Phase::Listening(listen) if Arc::ptr_eq(&listen.gate, gate) => {
                    listen.half_open = listen.half_open.saturating_sub(1);
                    listen.push(child.clone());
                    true
                }
                _ => false,
            }
        };
        if queued {
            self.head.notify(READABLE);
            None
        } else {
            Some(child)
        }
    }

    /// Adds a migrated connection to this listener's accept queue. Half-open
    /// completions respect the backlog limit; already-queued connections from a
    /// closing listener are accepted unconditionally as in Linux's
    /// `inet_csk_listen_stop`.
    fn enqueue_migrated(&self, child: Arc<TcpSocket>, check_backlog: bool) -> bool {
        let queued = {
            let mut state = self.state.lock();
            match &mut state.phase {
                Phase::Listening(listen) => {
                    if check_backlog && listen.is_full() {
                        let stats = &self.net.inet.stats;
                        stats.count(false, Stat::ListenOverflows);
                        stats.count(false, Stat::ListenDrops);
                        false
                    } else {
                        listen.push(child);
                        true
                    }
                }
                _ => false,
            }
        };
        if queued {
            self.head.notify(READABLE);
        }
        queued
    }

    /// When the timer of a half-open connection whose listener stopped fires,
    /// hands the connection to a live peer in the same `SO_REUSEPORT` group,
    /// or drops it silently when migration is off or no peer remains.
    /// Returns false if it dropped the connection, which leaves the timer
    /// nothing to do.
    fn migrate_half_open_on_timer(&self, key: TimerKey) -> bool {
        let (group, local, remote, old_ptr, old_gate) = {
            let mut state = self.state.lock();
            let Phase::Connected(connection) = &state.phase else {
                return true;
            };
            if connection.state() != TcpState::SynReceived {
                return true;
            }
            let Some(parent) = &state.parent else {
                return true;
            };
            if parent.listens() {
                return true;
            }
            let status = parent.status();
            if status != STOPPED_MIGRATE || !self.net.inet.settings.migrate_req() {
                if status == STOPPED_MIGRATE && parent.group.is_some() {
                    self.net.inet.stats.count(false, Stat::TcpMigrateReqFailure);
                }
                if state.timer == Some(key) {
                    state.timer = None;
                }
                let events = match &mut state.phase {
                    Phase::Connected(connection) => connection.abort(&mut DropOutput),
                    _ => Events::NONE,
                };
                let mut after = self.after(&mut state, events | Events::CLOSED);
                after.to_parent = None;
                drop(state);
                self.finish(after);
                return false;
            }
            let Some(group) = parent.group else {
                return true;
            };
            (
                group,
                connection.local(),
                connection.remote(),
                parent.listener.as_ptr(),
                parent.gate.clone(),
            )
        };
        let target = self.net.inet.tcp.migrate(group, local, remote, old_ptr);
        if let Some(target) = target {
            let claimed = {
                let mut state = target.state.lock();
                let new_group = target.reuseport_group(&state);
                match &mut state.phase {
                    Phase::Listening(listen) if listen.half_open < MAX_HALF_OPEN => {
                        listen.half_open += 1;
                        Some((listen.gate.clone(), new_group))
                    }
                    _ => None,
                }
            };
            if let Some((new_gate, new_group)) = claimed {
                let attached = {
                    let mut state = self.state.lock();
                    let still_same = matches!(
                        &state.phase,
                        Phase::Connected(connection) if connection.state() == TcpState::SynReceived
                    ) && state
                        .parent
                        .as_ref()
                        .is_some_and(|parent| Arc::ptr_eq(&parent.gate, &old_gate));
                    if still_same {
                        state.parent = Some(Parent {
                            listener: target.me.clone(),
                            gate: new_gate.clone(),
                            group: new_group,
                        });
                        true
                    } else {
                        false
                    }
                };
                if attached {
                    self.net.inet.stats.count(false, Stat::TcpMigrateReqSuccess);
                    return true;
                }
                if let Phase::Listening(listen) = &mut target.state.lock().phase {
                    if Arc::ptr_eq(&listen.gate, &new_gate) {
                        listen.half_open = listen.half_open.saturating_sub(1);
                    }
                }
                // The handshake moved on meanwhile, and the timer is the
                // connection's to handle as any other.
                return true;
            }
        }
        self.net.inet.stats.count(false, Stat::TcpMigrateReqFailure);
        let after = {
            let mut state = self.state.lock();
            let still_same = matches!(
                &state.phase,
                Phase::Connected(connection) if connection.state() == TcpState::SynReceived
            ) && state
                .parent
                .as_ref()
                .is_some_and(|parent| Arc::ptr_eq(&parent.gate, &old_gate));
            if !still_same {
                return true;
            }
            if state.timer == Some(key) {
                state.timer = None;
            }
            let events = match &mut state.phase {
                Phase::Connected(connection) => connection.abort(&mut DropOutput),
                _ => Events::NONE,
            };
            let mut after = self.after(&mut state, events | Events::CLOSED);
            after.to_parent = None;
            after
        };
        self.finish(after);
        false
    }

    /// Resets the connection, as closing a listener does to the ones it
    /// had not handed out.
    pub(super) fn abort(&self) {
        let mut out = Queue::new(&self.net);
        let after = {
            let mut state = self.look();
            let sender = state.sender();
            state.released = true;
            let events = match state.connected() {
                Some((connection, waiting)) => {
                    connection.abort(&mut self.ordered(waiting, &mut out, sender))
                }
                None => Events::NONE,
            };
            let mut after = self.after(&mut state, events | Events::CLOSED);
            after.to_parent = None;
            after
        };
        out.flush();
        self.finish(after);
    }

    /// A segment for this connection, which `arrived` brought; false if there
    /// is none any more.
    fn segment(&self, segment: &mut Segment, arrived: Arrived, out: &mut Queue) -> bool {
        let after = {
            let mut state = self.look();
            let sender = state.sender();
            if !state.group.receive(arrived.datagram, arrived.came_by) {
                return true;
            }
            let keep = arrived.kept(&state.filter);
            if !matches!(state.phase, Phase::Connected(_)) {
                return false;
            }
            if keep == 0 {
                return true;
            }
            // What is cut off is not acknowledged and comes again.
            if keep != usize::MAX {
                let data = keep.saturating_sub(segment.header.header_len);
                segment.payload.truncate(data);
            }
            if !segment.payload.is_empty() {
                state.look_for_memory();
            }
            if state.is_refused() && state.is_opened_by(segment) {
                // What is dropped comes again, with the data that it had.
                self.refuse(&mut state, out)
            } else {
                if matches!(&state.phase, Phase::Connected(own) if own.asks_path(segment)) {
                    state.ask_path(&self.net);
                }
                let read_shut = state.read_shut;
                let Some((connection, waiting)) = state.connected() else {
                    return false;
                };
                let mut out = self.ordered(waiting, out, sender);
                let events = match read_shut {
                    true => connection.input_unread(now(), segment, &mut out),
                    false => connection.input(now(), segment, &mut out),
                };
                drop(out);
                self.arm(&mut state);
                self.after(&mut state, events)
            }
        };
        self.finish(after);
        true
    }

    /// Does not hand the connection to a listener with a full accept queue:
    /// it stays as it is, or is reset if `tcp_abort_on_overflow` says so.
    fn refuse(&self, state: &mut State, out: &mut Queue) -> After {
        let inet = &self.net.inet;
        inet.stats.count(false, Stat::ListenOverflows);
        inet.stats.count(false, Stat::ListenDrops);
        if inet.settings.tcp_abort_on_overflow.load(Ordering::Relaxed) == 0 {
            return After::default();
        }
        inet.stats.count(false, Stat::EmbryonicResets);
        self.end(state, Some(out))
    }

    /// Ends a connection that no program has had, and tells the peer through
    /// `out`.
    fn end(&self, state: &mut State, out: Option<&mut Queue>) -> After {
        let sender = state.sender();
        let events = match (state.connected(), out) {
            (Some((connection, waiting)), Some(out)) => {
                connection.abort(&mut self.ordered(waiting, out, sender))
            }
            (Some((connection, _)), None) => connection.abort(&mut DropOutput),
            (None, _) => Events::NONE,
        };
        self.after(state, events | Events::CLOSED)
    }

    /// The connection waited for data as long as it had to, and the accept
    /// queue is full: waits on, twice as long each time, until it gives up.
    fn defer_again(&self, state: &mut State, out: &mut Queue) -> After {
        let after = self.refuse(state, out);
        if state.parent.is_none() {
            return after;
        }
        if state.deferrals == MAX_DEFERRALS {
            return self.end(state, None);
        }
        state.defer_until = Some(now() + Duration::from_secs(1 << state.deferrals));
        state.deferrals += 1;
        self.arm(state);
        after
    }

    /// A SYN for this listener: a new connection, unless the queues are
    /// full. It starts at `begin` if it follows one with the same addresses.
    fn syn(
        &self,
        segment: &Segment,
        arrived: Arrived,
        local: SocketAddr,
        remote: SocketAddr,
        begin: Option<Seq>,
        out: &mut Queue,
    ) {
        let (options, filter, path, group, groups, gate, reuseport) = {
            let mut state = self.state.lock();
            if !state.group.receive(arrived.datagram, arrived.came_by)
                || arrived.kept(&state.filter) == 0
            {
                return;
            }
            let filter = state.filter.clone();
            let mut options = state.options;
            // A connection with a machine on a link stays on it.
            if options.common.device == 0 && scope_of(remote.ip()) == scope::LINK {
                options.common.device = arrived.reached();
            }
            let reuseport = self.reuseport_group(&state);
            let Phase::Listening(listen) = &mut state.phase else {
                return;
            };
            if listen.is_full() || listen.half_open >= MAX_HALF_OPEN {
                let stats = &self.net.inet.stats;
                if listen.half_open >= MAX_HALF_OPEN {
                    stats.count(false, Stat::RequestQueueFull);
                } else {
                    stats.count(false, Stat::ListenOverflows);
                }
                stats.count(false, Stat::ListenDrops);
                return;
            }
            let flow = options.common.flow(ip::TCP, local, remote);
            let Ok(path) = super::path(&self.net, flow) else {
                return;
            };
            listen.half_open += 1;
            let gate = listen.gate.clone();
            (
                options,
                filter,
                path,
                state.group.clone(),
                state.groups.clone(),
                gate,
                reuseport,
            )
        };
        let tables = &self.net.inet;
        // As on Linux, how a SYN came is where multicast has its options.
        let mut common = options.common;
        let datagram = arrived.datagram;
        let v4 = datagram.dst.is_ipv4();
        let of_v4 = v4.then_some(&mut common.multicast);
        let reached = arrived.reached();
        for multicast in of_v4.into_iter().chain([&mut common.multicast6]) {
            multicast.index = reached;
            multicast.hops = datagram.ttl;
        }
        let child = TcpSocket::with(
            self.family,
            &self.net,
            Options {
                common,
                fastopen: 0,
                arrived_tos: datagram.tos,
                ..options
            },
            group,
            groups,
        );
        let mut state = child.state.lock();
        let config = options.config(path, &self.net.inet.settings);
        let (iss, ts_offset) = starts(local, remote);
        let iss = begin.unwrap_or(iss);
        let connection = Connection::accept(config, local, remote, segment, iss, ts_offset, now());
        let begins = connection.begins();
        state.phase = Phase::Connected(connection);
        state.local = Some(local);
        state.released = true;
        let key = arrived.key(local, remote);
        state.hashed = Some(key);
        state.parent = Some(Parent {
            listener: self.me.clone(),
            gate: gate.clone(),
            group: reuseport,
        });
        state.filter = filter;
        state.local_path = path.local;
        if path.local.is_some() && arrived.index == LOOPBACK {
            let (pair, end) = Pair::new(child.as_end(&state), begins);
            state.pair = Some(end);
            *child.offer.lock() = Some(pair);
        }
        let added = tables
            .connections
            .add(&self.net, key, child.clone(), Choice::Automatic);
        let Ok(replaced) = added else {
            drop(state);
            if let Phase::Listening(listen) = &mut self.state.lock().phase {
                if Arc::ptr_eq(&listen.gate, &gate) {
                    listen.half_open = listen.half_open.saturating_sub(1);
                }
            }
            return;
        };
        (tables.tcp).count(local.port(), child.hold(&state, local.ip()));
        state.port = Some(child.counted(&state));
        let sender = state.sender();
        if let Some((connection, waiting)) = state.connected() {
            connection.output(now(), &mut child.ordered(waiting, out, sender));
        }
        child.arm(&mut state);
        drop(state);
        if let Some(old) = replaced {
            tables.connections.replaced(&tables.tcp, key, old);
        }
    }

    /// The last descriptor closed, or an accepted connection dropped.
    pub fn release(&self) {
        let mut out = Queue::new(&self.net);
        let mut children = VecDeque::new();
        let mut migration = None;
        let hold;
        let after = {
            let mut state = self.state.lock();
            let state = &mut *state;
            if let Some(pair) = &state.pair {
                pair.close();
            }
            if state.has_mail() {
                state.take_in();
            }
            let sender = state.sender();
            state.released = true;
            hold = state.hold.take();
            let linger_reset = state.options.common.linger == Some(0);
            match &mut state.phase {
                Phase::Idle => {
                    self.forget(state);
                    After::default()
                }
                Phase::Listening(_) => {
                    migration = self
                        .reuseport_group(state)
                        .filter(|_| self.net.inet.settings.migrate_req());
                    let stopped = if migration.is_some() {
                        STOPPED_MIGRATE
                    } else {
                        STOPPED_NO_MIGRATE
                    };
                    let gate = match core::mem::replace(&mut state.phase, Phase::Idle) {
                        Phase::Listening(listen) => {
                            children = listen.queue;
                            Some(listen.gate)
                        }
                        _ => None,
                    };
                    self.forget(state);
                    if let Some(gate) = gate {
                        gate.store(stopped, Ordering::Release);
                    }
                    After::default()
                }
                Phase::Connected(connection) => {
                    let at = now();
                    let (events, is_orphan) = {
                        let wire = &mut self.ordered(&mut state.waiting, &mut out, sender);
                        let mut events = match linger_reset {
                            true => connection.abort(wire),
                            false => connection.close(at, wire),
                        };
                        let is_done =
                            connection.state() == TcpState::Closed || connection.is_over();
                        let is_refused = !is_done && orphans::are_too_many(1, at);
                        if is_refused {
                            self.net.inet.stats.count(false, Stat::TcpAbortOnMemory);
                            events |= connection.abort(wire);
                        }
                        (events, !is_done && !is_refused)
                    };
                    let closed = connection.state() == TcpState::Closed;
                    state.orphan = is_orphan.then(Orphan::begin);
                    self.arm(state);
                    let mut after = self.after(state, events);
                    if closed {
                        self.forget(state);
                    }
                    after.to_parent = None;
                    after
                }
            }
        };
        out.flush();
        self.finish(after);
        for child in children {
            self.migrate_or_abort(migration, child);
        }
        drop(hold);
    }

    /// A line of `/proc/net/tcp`: the addresses, state, queues, timer and
    /// inode.
    /// What `ss` shows of the socket.
    pub fn shown(&self) -> Shown {
        const TIME_WAIT: u8 = 6;
        let mut line = self.proc_entry();
        let info = self.info();
        let state = self.state.lock();
        let common = state.options.common;
        let mut timer = None;
        if let Phase::Listening(listen) = &state.phase {
            line.send_queue = listen.backlog as u32;
        }
        if let Phase::Connected(connection) = &state.phase {
            timer = connection
                .timer(now())
                .map(|(timer, tries, left)| (timer, tries, left.as_millis() as u32));
        }
        if line.state == TIME_WAIT {
            line.uid = 0;
            line.inode = 0;
        }
        Shown {
            shutdown: match line.state {
                _ if matches!(state.phase, Phase::Idle) => 0,
                // FIN_WAIT1 and 2, CLOSE_WAIT, and those with both ends
                // closed.
                4 | 5 => 2,
                8 => 1,
                6 | 7 | 9 | 11 => 3,
                _ => 0,
            },
            buffers: (
                common.receive_buffer.unwrap_or(tcp::DEFAULT_RECEIVE_BUFFER),
                common.send_buffer.unwrap_or(tcp::DEFAULT_SEND_BUFFER),
            ),
            drops: 0,
            timer,
            info: Some(info),
            options: common,
            line,
        }
    }

    pub fn proc_entry(&self) -> super::proc::SocketLine {
        let state = self.look();
        let (local, remote, linux_state, send_queue, receive_queue) = match &state.phase {
            Phase::Connected(connection) => {
                let info = paced_info(connection, state.options.common.transmit.rate);
                (
                    connection.local(),
                    connection.remote(),
                    info.state,
                    info.send_queue,
                    info.receive_queue,
                )
            }
            Phase::Listening(listen) => (
                state
                    .local
                    .unwrap_or_else(|| SocketAddr::new(self.family.any(), 0)),
                SocketAddr::new(self.family.any(), 0),
                10,
                0,
                listen.queue.len() as u32,
            ),
            Phase::Idle => (
                state
                    .local
                    .unwrap_or_else(|| SocketAddr::new(self.family.any(), 0)),
                SocketAddr::new(self.family.any(), 0),
                TcpState::Closed.linux(),
                0,
                0,
            ),
        };
        super::proc::SocketLine {
            local,
            remote,
            state: linux_state,
            send_queue,
            receive_queue,
            uid: state.options.common.owner.uid,
            inode: if state.released { 0 } else { self.inode.ino },
            v6: self.family == Family::V6,
        }
    }
}

/// How few bytes the other end of a pair has not read when `poll` reports the
/// socket writable: those past its receive buffer take at most two thirds of
/// the send buffer, as Linux's `sk_stream_is_writeable` has it.
fn writable_below(pair: &End, connection: &Connection) -> usize {
    match connection.is_short {
        true => pair_room(pair, connection),
        false => pair.room() + connection.config.send_buffer / 3 * 2 + 1,
    }
}

/// How many bytes the program at the other end of a pair may leave unread: what
/// both buffers hold, or a little if there is no memory for more. Its next read
/// then makes room.
fn pair_room(pair: &End, connection: &Connection) -> usize {
    let room = connection.config.send_buffer + pair.room();
    match connection.is_short {
        true => room.min(tcp::LEAST_SEND),
        false => room,
    }
}

/// What a send takes its bytes from.
enum Source<'a> {
    /// A buffer of its own, queued in slices without a copy unless those are
    /// short.
    Shared(Bytes),
    /// Bytes copied into the send queue.
    Copied(&'a [u8]),
}

impl<'a> Source<'a> {
    fn len(&self) -> usize {
        match self {
            Source::Shared(bytes) => bytes.len(),
            Source::Copied(slice) => slice.len(),
        }
    }

    fn slice(&self, range: Range<usize>) -> Source<'a> {
        match self {
            Source::Shared(bytes) => Source::Shared(bytes.slice(range)),
            Source::Copied(slice) => Source::Copied(&slice[range]),
        }
    }

    fn into_bytes(self) -> Bytes {
        match self {
            Source::Shared(bytes) => bytes,
            Source::Copied(slice) => Bytes::copy_from(slice),
        }
    }
}

/// `send` flags TCP acts on.
#[derive(Clone, Copy, Debug, Default)]
pub struct SendFlags {
    pub urgent: bool,
    pub dont_wait: bool,
    pub more: bool,
    /// The queue takes all or nothing: as on Linux, whose queue is full once
    /// it is past its limit, what fills a packet is not cut to the last bytes
    /// of room.
    pub whole: bool,
    /// The call has sent something before. It says how much, and what goes wrong
    /// waits for the next one.
    pub after: bool,
}

/// `recv` flags TCP acts on.
#[derive(Clone, Copy, Debug, Default)]
pub struct RecvFlags {
    pub peek: bool,
    pub dont_wait: bool,
    pub wait_all: bool,
}

impl charge::Sender for TcpSocket {
    /// Packets are dropped under all kinds of locks, so a timer that is due at
    /// once goes on.
    fn has_room(self: Arc<Self>) {
        timer::arm(time::now(), self);
    }
}

impl Expiry for TcpSocket {
    /// A deadline of the connection, or room for data that waited for it.
    fn expire(self: Arc<Self>, key: TimerKey) {
        let mut out = Queue::new(&self.net);
        let after = {
            let mut state = self.look();
            let stopped = |state: &State| {
                let parent = state.parent.as_ref();
                parent.is_some_and(|parent| !parent.listens())
            };
            if stopped(&state) {
                drop(state);
                if !self.migrate_half_open_on_timer(key) {
                    return;
                }
                state = self.look();
            }
            let sender = state.sender();
            if state.timer == Some(key) {
                state.timer = None;
            }
            let is_orphan = state.orphan.is_some();
            let settings = &self.net.inet.settings;
            let keep = state.options.keep_times(settings);
            let Some((connection, waiting)) = state.connected() else {
                return;
            };
            let config = &mut connection.config;
            config.orphan_retries = settings.tcp_orphan_retries.load(Ordering::Relaxed) as u32;
            (config.keep_idle, config.keep_interval, config.keep_count) = keep;
            let at = now();
            let is_silent = is_orphan && connection.tries_again(at);
            let events = if is_silent && orphans::are_too_many(connection.weight(at), at) {
                self.net.inet.stats.count(false, Stat::TcpAbortOnMemory);
                connection.abort(&mut self.ordered(waiting, &mut out, sender))
            } else {
                connection.on_timer(at, &mut self.ordered(waiting, &mut out, sender))
            };
            let waited = state.defer_until.is_some_and(|until| now() >= until);
            if waited && state.is_refused() && !events.has(Events::CLOSED) {
                self.defer_again(&mut state, &mut out)
            } else {
                let after = self.after(&mut state, events);
                self.arm_after(&mut state, Some(at));
                after
            }
        };
        out.flush();
        self.finish(after);
    }
}

/// The datagram that brought a segment.
#[derive(Clone, Copy)]
struct Arrived<'a> {
    net: &'a Net,
    datagram: &'a Datagram,
    /// The interface it is of.
    index: u32,
    /// The one it ran over, which filters see.
    came_by: u32,
}

impl Arrived<'_> {
    /// The interface that it came to, for the sockets it may be for.
    fn reached(&self) -> u32 {
        self.net.interface_reached(self.datagram.dst, self.index)
    }

    /// The key of the connection that it may be of.
    #[inline]
    fn key(&self, local: SocketAddr, remote: SocketAddr) -> Key {
        key_of(self.net, local, remote, self.index)
    }

    /// How much of the segment `filter` keeps, its header included.
    fn kept(&self, filter: &Filter) -> usize {
        let range = self.datagram.upper..self.datagram.end;
        filter.keep_datagram(self.net, self.datagram, range, self.came_by)
    }
}

/// The key of the connection that a segment from `remote` to `local` may be
/// of, which came by interface `index`: an address of a link has the interface
/// that the segment reached as its scope.
#[inline]
fn key_of(net: &Net, local: SocketAddr, remote: SocketAddr, index: u32) -> Key {
    if needs_scope(remote.ip()) {
        let reached = net.interface_reached(local.ip(), index);
        return (local, scoped(remote, reached));
    }
    (local, scoped(remote, 0))
}

/// Hands an ICMP error about the segment a connection of `net` sent to it.
fn told(
    key: Key,
    out: &mut Queue,
    tell: impl FnOnce(&mut Connection, &mut Ordered) -> Events,
) -> bool {
    let Some(socket) = out.net.inet.connections.find(key) else {
        return false;
    };
    let after = {
        let mut state = socket.look();
        let sender = state.sender();
        let Some((connection, waiting)) = state.connected() else {
            return false;
        };
        let events = tell(connection, &mut socket.ordered(waiting, out, sender));
        socket.arm(&mut state);
        socket.after(&mut state, events)
    };
    socket.finish(after);
    true
}

/// The segment at `sequence` from `local` to `remote` did not get there,
/// maybe as a router `has_no_way` for it.
pub fn failed(key: Key, sequence: u32, error: Errno, has_no_way: bool, out: &mut Queue) {
    let error = match error {
        Errno::ECONNREFUSED | Errno::ENOPROTOOPT => tcp::Error::Refused,
        Errno::ENETUNREACH => tcp::Error::NoRoute,
        Errno::EACCES => tcp::Error::Forbidden,
        _ => tcp::Error::NoHost,
    };
    told(key, out, |connection, _| {
        if has_no_way {
            connection.try_sooner(Seq(sequence));
        }
        connection.unreachable(Seq(sequence), error)
    });
}

/// The segment at `sequence` is too big for a path that takes `mtu` bytes.
/// Whether the connection can have sent it.
pub fn too_big(key: Key, sequence: u32, mtu: usize, out: &mut Queue) -> bool {
    let mut sent = false;
    told(key, out, |connection, out| {
        let seq = Seq(sequence);
        sent = connection.has_sent(seq);
        if connection.path_mtu(seq, mtu) {
            connection.output(now(), out);
        }
        Events::NONE
    });
    sent
}

/// The options and the own address of the socket that a segment from
/// `remote` to `local` on interface `index` is for.
pub fn socket_for(net: &Net, local: SocketAddr, remote: SocketAddr, index: u32) -> Option<Seen> {
    let listening = |hold: &Hold| hold.listening;
    let lookup = || {
        let ports = &net.inet.tcp;
        ports.lookup(local.port(), local.ip(), remote, Some(index), listening)
    };
    let socket = match net.inet.connections.see(key_of(net, local, remote, index)) {
        Some(Err(closed)) => return Some(closed),
        Some(Ok(socket)) => socket,
        None => lookup()?,
    };
    let state = socket.state.lock();
    Some(state.seen())
}

/// A segment arriving for TCP on interface `index`, for filters on `came_by`.
pub fn input(datagram: &Datagram, index: u32, came_by: u32, out: &mut Queue) {
    let net = out.net;
    let stats = &net.inet.stats;
    stats.count(datagram.dst.is_ipv6(), Stat::TcpIn);
    let mut segment = match Segment::parse(datagram) {
        Ok(segment) => segment,
        Err(error) => {
            stats.count(false, Stat::TcpInErrors);
            if error == Malformed::Checksum {
                stats.count(false, Stat::TcpInChecksumErrors);
            }
            return;
        }
    };
    let arrived = Arrived {
        net,
        datagram,
        index,
        came_by,
    };
    let local = SocketAddr::new(datagram.dst, segment.header.dst_port);
    let remote = SocketAddr::new(datagram.src, segment.header.src_port);
    let syn = segment.has(Flags::SYN) && !segment.has(Flags::ACK) && !segment.has(Flags::RST);
    let key = arrived.key(local, remote);
    let connections = &net.inet.connections;
    let resists = net.inet.settings.tcp_rfc1337.load(Ordering::Relaxed) != 0;
    let (mut begin, mut is_refused) = (None, false);
    match connections.receive(key, &segment, resists, out) {
        Found::Done => return,
        Found::Begin(iss) => begin = Some(iss),
        Found::Open(socket) => {
            if socket.segment(&mut segment, arrived, out) {
                return;
            }
        }
        Found::Refused => is_refused = true,
        Found::Nobody => {}
    }
    // Nobody is there to answer. What does come from that port is the refusal
    // of a connection to it.
    if remote.port() == 0 {
        return;
    }
    if syn && !is_refused {
        let listening = |hold: &Hold| hold.listening;
        let ports = &net.inet.tcp;
        let reached = Some(arrived.reached());
        let listener = ports.lookup(local.port(), local.ip(), remote, reached, listening);
        if let Some(listener) = listener {
            // No host sends from such an address, which programs take for one
            // of IPv4.
            if matches!(remote.ip(), IpAddr::V6(from) if from.to_ipv4_mapped().is_some()) {
                stats.count(true, Stat::InHeaderErrors);
                return;
            }
            if begin.is_some() {
                connections.end(ports, key);
            }
            listener.syn(&segment, arrived, local, remote, begin, out);
            return;
        }
    }
    if begin.is_some() {
        return connections.acknowledge(key, out);
    }
    if let Some(reset) = tcp::reset_for(&segment, local, remote, true) {
        use net::tcp::Output;
        // Linux sends those of IPv6 without a socket.
        let sender = match local {
            SocketAddr::V4(_) => Sender::machine(),
            SocketAddr::V6(_) => Sender {
                device: match scope_of(remote.ip()) {
                    scope::LINK => arrived.reached(),
                    _ => 0,
                },
                ..Sender::default()
            },
        };
        out.from(sender).send(reset);
    }
}

impl FileOps for TcpSocket {
    fn read(&self, file: &OpenFile, buf: &mut [u8]) -> vfs::Result<usize> {
        let mut at = 0;
        self.recv(
            buf.len(),
            RecvFlags::default(),
            file.nonblocking(),
            &mut |bytes| {
                buf[at..at + bytes.len()].copy_from_slice(bytes);
                at += bytes.len();
                Ok(bytes.len())
            },
        )
    }

    fn read_to(
        &self,
        file: &OpenFile,
        len: usize,
        sink: &mut dyn FnMut(&[u8]) -> vfs::Result<usize>,
    ) -> vfs::Result<usize> {
        self.recv(len, RecvFlags::default(), file.nonblocking(), sink)
    }

    fn write(&self, file: &OpenFile, buf: &[u8]) -> vfs::Result<usize> {
        self.write_data(file, Data::Slice(buf))
    }

    fn write_owned(&self, file: &OpenFile, buf: Bytes) -> vfs::Result<usize> {
        self.write_data(file, Data::Owned(buf))
    }

    fn write_with(&self, file: &OpenFile, len: usize, gather: Gather) -> vfs::Result<usize> {
        self.signalled(self.send_with(len, gather, SendFlags::default(), file.nonblocking()))
    }

    fn write_more(&self, file: &OpenFile, len: usize, gather: Gather) -> vfs::Result<usize> {
        let flags = SendFlags {
            after: true,
            ..SendFlags::default()
        };
        self.send_with(len, gather, flags, file.nonblocking())
    }

    fn poll(&self, _file: &OpenFile) -> PollEvents {
        self.poll_events()
    }

    fn ioctl(&self, _file: &OpenFile, cmd: u32, arg: u64) -> vfs::Result<u64> {
        match Ioctl(cmd) {
            // The bytes of a stream come at no time of their own.
            _ if stamp::is_ioctl(cmd) => Err(Errno::ENOENT),
            Ioctl::SIOCATMARK => {
                uaccess::write(arg, &i32::from(self.look().at_mark()))?;
                Ok(0)
            }
            Ioctl::SIOCOUTQNSD if self.listening() => Err(Errno::EINVAL),
            Ioctl::TIOCOUTQ => {
                uaccess::write(arg, &self.queued(super::Held::Sent)?)?;
                Ok(0)
            }
            Ioctl::SIOCOUTQNSD => {
                uaccess::write(arg, &self.info().notsent_bytes)?;
                Ok(0)
            }
            Ioctl::FIONREAD => {
                uaccess::write(arg, &self.queued(super::Held::Received)?)?;
                Ok(0)
            }
            _ => ioctl::ioctl(&self.net, cmd, arg, ioctl::Scope::Inet),
        }
    }

    fn poll_head(&self) -> Option<Arc<dyn PollHead>> {
        Some(self.head.clone())
    }

    fn release(&self, _file: &OpenFile) {
        if crate::cgroup::watches_sockets() {
            super::close_seen(&self.group(), || self.seen());
        }
        TcpSocket::release(self);
    }

    fn name(&self) -> Vec<u8> {
        format!("socket:[{}]", self.inode.ino).into_bytes()
    }

    fn owned(&self) -> Option<&OwnedInode> {
        Some(&self.inode)
    }
}
