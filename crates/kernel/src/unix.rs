//! `AF_UNIX` sockets: stream, datagram and sequenced-packet sockets on
//! one machine, named by a socket inode in the filesystem or by a name in
//! the abstract namespace.
//!
//! Every socket owns a receive queue of messages. A sender puts a message
//! on its peer's queue, or on the queue of the socket a datagram is
//! addressed to, and announces `IN` there; a reader takes from its own
//! queue and announces `OUT` to itself and its peer, whose writability the
//! queue's room decides. A message carries its bytes, the open files of
//! `SCM_RIGHTS`, which it holds by reference until they are received, and,
//! if either end asked to be told, who sent it.
//!
//! A queue holds at most the sender's send buffer, counting a fixed
//! overhead per message, so no process pins more kernel memory than that
//! per socket it can reach. A stream reader joins messages, but stops
//! after one that carried descriptors, so they arrive with their bytes,
//! and before one of another sender if it is told who sent them.
//!
//! A connected socket and its peer hold each other; closing either breaks
//! the pair. A socket in flight inside its own queue is not collected;
//! instead, as on Linux, a user other than root may not send more files
//! once it has more in flight than its descriptor limit, which bounds what
//! such cycles can pin.

pub mod record;

use alloc::{
    collections::{btree_map::Entry, BTreeMap, VecDeque},
    format,
    sync::{Arc, Weak},
    vec::Vec,
};
use core::{
    borrow::Borrow,
    cell::Cell,
    ffi::CStr,
    fmt::Write,
    ptr,
    sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    time::Duration,
};

use abi::{Errno, Ioctl, Signal, Ucred};
use buffer::Bytes;
use cred::{Capability, UserNs};
use landlock::{Domain, Scope};
use spin::Once;
use vfs::{FileOps, Gather, OpenFile, OwnedInode, Path, PollEvents, PollHead};

use crate::{
    fs::nameless::socket_inode,
    inet::{
        buffers::{RECEIVE_BUFFER, SEND_BUFFER},
        filter::Filter,
    },
    mm::shared_size,
    namespace::{Net, NetNs},
    netdev::{
        ioctl,
        socket::{Control, Kept},
    },
    pidfd::Known,
    poll::Head,
    process::{
        self, current,
        signal::{self, Restart, SI_USER},
    },
    procfs::{Lines, Piece},
    sched,
    stamp::Stamps,
    sync::IrqSpinLock,
    time::{self, Instant},
    uaccess,
    walk::MOST,
};

/// What a message costs in a queue besides its bytes.
const MESSAGE_OVERHEAD: usize = 256;

/// Files in flight in `SCM_RIGHTS` messages, per sending user.
static IN_FLIGHT: IrqSpinLock<BTreeMap<u32, usize>> = IrqSpinLock::new(BTreeMap::new());

/// One message's share of its sender's files in flight, given back when
/// the message leaves its queue.
#[derive(Default)]
pub struct InFlight {
    uid: u32,
    count: usize,
}

impl InFlight {
    /// Counts `count` more files in flight for the calling user. A user
    /// that already has more in flight than its descriptor limit gets
    /// `ETOOMANYREFS` unless it has `CAP_SYS_RESOURCE` or `CAP_SYS_ADMIN`.
    fn charge(count: usize) -> Result<InFlight, Errno> {
        if count == 0 {
            return Ok(InFlight::default());
        }
        let current = current();
        let cred = process::cred();
        let unlimited = cred.capable(Capability::SysResource) || cred.capable(Capability::SysAdmin);
        let limit = current.thread().files().limit() as usize;
        let uid = cred.uid;
        let mut in_flight = IN_FLIGHT.lock();
        let held = in_flight.entry(uid).or_insert(0);
        if *held > limit && !unlimited {
            return Err(Errno::ETOOMANYREFS);
        }
        *held += count;
        Ok(InFlight { uid, count })
    }
}

impl Drop for InFlight {
    fn drop(&mut self) {
        if self.count == 0 {
            return;
        }
        let mut in_flight = IN_FLIGHT.lock();
        if let Some(held) = in_flight.get_mut(&self.uid) {
            *held -= self.count;
            if *held == 0 {
                in_flight.remove(&self.uid);
            }
        }
    }
}
/// The most bytes one stream message carries.
const STREAM_CHUNK: usize = 64 * 1024;
/// The most bytes a receive moves through a kernel buffer at a time.
const RECEIVE_CHUNK: usize = 1 << 20;

const READABLE: PollEvents = PollEvents(PollEvents::IN.0 | PollEvents::RDNORM.0);
const WRITABLE: PollEvents = PollEvents(PollEvents::OUT.0 | PollEvents::WRNORM.0);
const HANGUP: PollEvents = PollEvents(
    PollEvents::IN.0
        | PollEvents::RDNORM.0
        | PollEvents::OUT.0
        | PollEvents::WRNORM.0
        | PollEvents::RDHUP.0
        | PollEvents::HUP.0,
);

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Kind {
    Stream,
    Datagram,
    SeqPacket,
}

impl Kind {
    pub fn from_raw(raw: u32) -> Option<Kind> {
        match raw {
            abi::socket::SOCK_STREAM => Some(Kind::Stream),
            abi::socket::SOCK_DGRAM => Some(Kind::Datagram),
            abi::socket::SOCK_SEQPACKET => Some(Kind::SeqPacket),
            _ => None,
        }
    }

    pub fn raw(self) -> u32 {
        match self {
            Kind::Stream => abi::socket::SOCK_STREAM,
            Kind::Datagram => abi::socket::SOCK_DGRAM,
            Kind::SeqPacket => abi::socket::SOCK_SEQPACKET,
        }
    }

    fn connected(self) -> bool {
        self != Kind::Datagram
    }

    /// What its file calls it.
    fn protocol(self) -> &'static CStr {
        match self {
            Kind::Stream => c"UNIX-STREAM",
            Kind::Datagram | Kind::SeqPacket => c"UNIX",
        }
    }
}

/// A socket name as a program spells it. Messages share that of their sender.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum Address<T = Arc<[u8]>> {
    #[default]
    Unnamed,
    /// A filesystem path, without its NUL.
    Path(T),
    /// A name in the abstract namespace, without the leading NUL.
    Abstract(T),
}

impl Address<&[u8]> {
    /// Only binding keeps the address beyond the call.
    pub fn owned(self) -> Address {
        match self {
            Self::Unnamed => Address::Unnamed,
            Self::Path(path) => Address::Path(path.into()),
            Self::Abstract(name) => Address::Abstract(name.into()),
        }
    }
}

/// The sockets bound to something, by that.
type Bound<K> = IrqSpinLock<BTreeMap<K, Weak<Socket>>>;

/// Those bound to a path, by the address of the socket inode, which the bound
/// socket keeps alive.
static INODES: Bound<usize> = IrqSpinLock::new(BTreeMap::new());

/// The sockets of a network namespace.
#[derive(Default)]
pub struct Sockets {
    /// All of them by their inode numbers.
    all: Bound<u64>,
    /// Those with an abstract name, of which each [`Kind`] has its own.
    names: [Bound<Arc<[u8]>>; 3],
}

/// How many names there are for sockets bound without one: five hex digits,
/// as Linux picks.
const UNUSED_NAMES: u64 = 1 << 20;

/// The first of `count` such names that `claim` gets, starting where the last
/// search ended. `ENOSPC` if it gets none.
pub(crate) fn unused_name(count: u64, claim: impl Fn(&[u8]) -> bool) -> Result<Vec<u8>, Errno> {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    for _ in 0..count {
        let number = NEXT.fetch_add(1, Ordering::Relaxed) % count;
        let name = format!("{number:05x}").into_bytes();
        if claim(&name) {
            return Ok(name);
        }
        sched::reschedule_if_needed();
    }
    Err(Errno::ENOSPC)
}

fn inode_key(path: &Path) -> usize {
    Arc::as_ptr(path.inode()) as *const () as usize
}

/// Announces `events` on `head` for a message that came or went, which most
/// often nobody waits for.
fn tell(head: &Head, events: PollEvents) {
    if head.is_watched() {
        head.notify(events);
    }
}

/// What a datagram adds to the bytes its sender has outstanding, at however
/// many destinations, until it leaves its queue.
struct Charge {
    total: Arc<AtomicUsize>,
    bytes: usize,
}

impl Drop for Charge {
    fn drop(&mut self) {
        self.total.fetch_sub(self.bytes, Ordering::Relaxed);
    }
}

/// One message in a receive queue.
struct Message {
    data: Bytes,
    /// How much of `data` a stream reader has taken.
    taken: usize,
    /// Somebody has peeked at it, so that the next peek at an offset goes
    /// past it even if it is empty.
    peeked: bool,
    rights: Vec<Arc<OpenFile>>,
    /// Gives back the sender's count of files in flight when dropped.
    _in_flight: InFlight,
    _charge: Option<Charge>,
    /// Who sent it, if the sender said so or one of the ends asked.
    sender: Option<Sender>,
    /// The name of who sent it. All of a stream is from the peer.
    from: Address,
    /// When it came, if its socket was to tell so.
    at: Option<Duration>,
}

impl Message {
    fn left(&self) -> &[u8] {
        &self.data[self.taken..]
    }

    /// What it takes of its queue's room.
    fn cost(&self) -> usize {
        self.data.len() + MESSAGE_OVERHEAD
    }
}

/// How long a call waits.
#[derive(Clone, Copy)]
enum Patience {
    None,
    Until(Instant),
    Endless,
}

impl Patience {
    fn new(nonblocking: bool, timeout: Option<Duration>) -> Patience {
        match timeout {
            _ if nonblocking => Patience::None,
            Some(timeout) => Patience::Until(time::now() + timeout),
            None => Patience::Endless,
        }
    }

    /// Waits until `ready` gives a value or fails, and has it look again
    /// whenever `head` tells of `events`. `EAGAIN` once it has waited enough.
    fn wait<T>(
        self,
        head: &Head,
        events: PollEvents,
        mut ready: impl FnMut() -> Result<Option<T>, Errno>,
    ) -> Result<T, Errno> {
        if let Some(value) = ready()? {
            return Ok(value);
        }
        let deadline = match self {
            Patience::None => return Err(Errno::EAGAIN),
            Patience::Until(deadline) => Some(deadline),
            Patience::Endless => None,
        };
        let restart = Restart::unless_timed(deadline);
        head.wait(events, deadline, restart, || ready().transpose())?
            .ok_or(Errno::EAGAIN)?
    }
}

enum Role {
    /// Not connected: a new socket, or a datagram socket without a default
    /// peer.
    Unconnected,
    Listening {
        backlog: usize,
        /// Server ends of connections, waiting for `accept`.
        pending: VecDeque<Arc<Socket>>,
    },
    /// A stream or sequenced-packet socket's peer, or a datagram socket's
    /// default destination.
    Connected(Arc<Socket>),
    /// A connection whose peer has gone.
    Disconnected(Address),
}

/// Who was at the other end of a connection when it was made.
struct Peer {
    cred: Sender,
    /// The supplementary groups it had.
    groups: Arc<[u32]>,
}

impl Peer {
    fn caller() -> Arc<Peer> {
        let cred = process::cred();
        Arc::new(Peer {
            cred: Sender {
                process: Known::Process(current().process().clone()),
                uid: cred.euid,
                gid: cred.egid,
            },
            groups: cred.groups.clone(),
        })
    }
}

/// What a socket's messages come with. One made for a connection has those
/// of the listener.
#[derive(Clone, Copy)]
pub struct Passes {
    /// `SO_PASSCRED`: who sent them, as a process, user and group id.
    pub cred: bool,
    /// `SO_PASSPIDFD`: a descriptor of the process that sent them.
    pub pidfd: bool,
    /// `SO_PASSRIGHTS`: open files. A message that has some is refused
    /// without it.
    pub rights: bool,
}

impl Passes {
    /// Whether they tell who sent them.
    fn sender(self) -> bool {
        self.cred || self.pidfd
    }
}

impl Default for Passes {
    fn default() -> Passes {
        Passes {
            cred: false,
            pidfd: false,
            rights: true,
        }
    }
}

/// What `setsockopt` sets.
#[derive(Clone, Copy)]
pub struct Settings {
    pub send_buffer: u32,
    pub receive_buffer: u32,
    pub passes: Passes,
    pub kept: Kept,
    pub stamps: Stamps,
    /// `SO_PEEK_OFF`: how far into the queue the next `MSG_PEEK` looks.
    /// Below 0 each looks at the front.
    pub peek_offset: i32,
    /// `SO_INQ`: a receive from a stream tells how many bytes it left.
    pub inq: bool,
    /// `SO_RCVLOWAT`: how many bytes a read of a stream waits for.
    pub low_water: i32,
    /// `SO_RCVTIMEO` and `SO_SNDTIMEO`: how long calls wait, if not forever.
    pub receive_timeout: Option<Duration>,
    pub send_timeout: Option<Duration>,
}

impl Settings {
    /// How many bytes a receive of up to `limit` waits for on a stream.
    fn enough(&self, limit: usize, flags: Flags) -> usize {
        let low_water = (self.low_water as usize).saturating_sub(signal::has_moved() as usize);
        match flags.wait_all {
            true => limit,
            false => limit.min(low_water.max(1)),
        }
    }

    /// Where a peek starts.
    fn peek_start(&self) -> usize {
        self.peek_offset.max(0) as usize
    }

    /// Moves the offset past the `count` bytes that a peek got.
    fn peeked(&mut self, count: usize) {
        if self.peek_offset >= 0 {
            self.peek_offset = self.peek_offset.saturating_add(count as i32);
        }
    }

    /// Moves the offset back with the bytes behind the `count` that a read
    /// took off the front.
    fn consumed(&mut self, count: usize) {
        if self.peek_offset >= 0 {
            self.peek_offset = (self.peek_offset - count as i32).max(0);
        }
    }
}

impl Default for Settings {
    fn default() -> Settings {
        Settings {
            send_buffer: SEND_BUFFER.of_new(),
            receive_buffer: RECEIVE_BUFFER.of_new(),
            passes: Passes::default(),
            kept: Kept::default(),
            stamps: Stamps::default(),
            peek_offset: -1,
            inq: false,
            low_water: 1,
            receive_timeout: None,
            send_timeout: None,
        }
    }
}

struct State {
    role: Role,
    /// The socket inode of a path the socket is bound to.
    bound: Option<Path>,
    queue: VecDeque<Message>,
    /// What the queue's messages cost.
    queued: usize,
    /// Datagram sockets connected to this one, which it is not to, whose
    /// poll found no room in the queue, by the numbers of their inodes. They
    /// hear of the next message that is taken.
    shut_out: BTreeMap<u64, Weak<Socket>>,
    settings: Settings,
    /// What it takes of messages, but not of a stream.
    filter: Filter,
    /// No more to read: `SHUT_RD`, or the peer's `SHUT_WR` or close.
    read_shut: bool,
    /// No more to write: `SHUT_WR`, or the peer's `SHUT_RD` or close.
    write_shut: bool,
    peer: Option<Arc<Peer>>,
    /// What `SO_ERROR` takes.
    error: Option<Errno>,
    /// The server end of a connection that nobody has accepted.
    waiting: bool,
    closed: bool,
}

impl State {
    /// The peer a connected socket sends to; `EPIPE` once it has gone or
    /// writing is shut down.
    fn connected_peer(&self) -> Result<Arc<Socket>, Errno> {
        if self.write_shut {
            return Err(Errno::EPIPE);
        }
        match &self.role {
            Role::Connected(peer) => Ok(peer.clone()),
            Role::Disconnected(_) => Err(Errno::EPIPE),
            _ => Err(Errno::ENOTCONN),
        }
    }

    /// Whether its messages are to tell who sent them. `EPIPE` once writing
    /// is shut down.
    fn writer(&self) -> Result<bool, Errno> {
        match self.write_shut {
            true => Err(Errno::EPIPE),
            false => Ok(self.settings.passes.sender()),
        }
    }

    /// The connections that wait for `accept`, if there is room for one
    /// more. `ECONNREFUSED` of a socket that does not listen.
    fn pending(&mut self) -> Result<Option<&mut VecDeque<Arc<Socket>>>, Errno> {
        match &mut self.role {
            Role::Listening { backlog, pending } if !self.closed && !self.read_shut => {
                Ok((pending.len() <= *backlog).then_some(pending))
            }
            _ => Err(Errno::ECONNREFUSED),
        }
    }

    /// Whether `connect` may give it a peer.
    fn may_connect(&self) -> Result<(), Errno> {
        match self.role {
            Role::Unconnected => Ok(()),
            Role::Listening { .. } => Err(Errno::EINVAL),
            Role::Connected(_) | Role::Disconnected(_) => Err(Errno::EISCONN),
        }
    }

    /// Whether it is connected to a socket other than `sender`, so that a
    /// datagram socket takes nothing from that.
    fn is_for_another(&self, sender: &Socket) -> bool {
        match &self.role {
            Role::Connected(peer) => !ptr::eq(&**peer, sender),
            _ => false,
        }
    }

    /// `EPERM` if a message with `rights` does not pass.
    fn admit(&self, rights: &[Arc<OpenFile>]) -> Result<(), Errno> {
        match rights.is_empty() || self.settings.passes.rights {
            true => Ok(()),
            false => Err(Errno::EPERM),
        }
    }

    /// Puts `message` on the queue. It tells who sent it if this end wants
    /// that or, with `named`, the other.
    fn push(&mut self, mut message: Message, named: bool) {
        if named || self.waiting || self.settings.passes.sender() {
            message.sender.get_or_insert_with(Sender::sending);
        }
        self.queued += message.cost();
        self.queue.push_back(message);
    }

    /// Takes the front message off the queue.
    fn pop(&mut self) -> Option<Message> {
        let message = self.queue.pop_front()?;
        self.queued -= message.cost();
        Some(message)
    }

    /// Takes stream bytes into `buf` from the front of the queue, after what
    /// `received` has. `false` if there are none.
    fn read_stream(&mut self, buf: &mut [u8], received: &mut Received) -> bool {
        let found = !self.queue.is_empty();
        while let Some(message) = self.queue.front_mut() {
            if !received.joins(message, self.settings.passes) {
                break;
            }
            let count = received.copy(message.left(), buf);
            message.taken += count;
            self.settings.consumed(count);
            received.rights.append(&mut message.rights);
            if message.left().is_empty() {
                let message = self.pop().expect("the message is at the front");
                received.spent.extend(message.sender);
            }
            if received.fills(buf) || !received.rights.is_empty() {
                break;
            }
        }
        found
    }

    /// [`State::read_stream`] that leaves the bytes where they are.
    fn peek_stream(&mut self, buf: &mut [u8], received: &mut Received) -> bool {
        let mut skip = self.settings.peek_start();
        let mut found = false;
        for message in &self.queue {
            let Some(left) = message.left().get(skip..).filter(|left| !left.is_empty()) else {
                skip -= message.left().len();
                continue;
            };
            skip = 0;
            found = true;
            if !received.joins(message, self.settings.passes) {
                break;
            }
            received.copy(left, buf);
            received.rights = message.rights.clone();
            if received.fills(buf) || !received.rights.is_empty() {
                break;
            }
        }
        self.settings.peeked(received.copied);
        found
    }

    /// A consumed packet can give up its storage. A read directly into
    /// the caller's slice copies just the part that fits instead.
    fn read_message(
        &mut self,
        buf: &mut [u8],
        received: &mut Received,
        packet: Option<&mut Bytes>,
    ) -> bool {
        let Some(message) = self.pop() else {
            return false;
        };
        self.settings.consumed(message.data.len());
        received.describe(&message, &self.settings);
        received.length = message.data.len();
        if let Some(packet) = packet {
            *packet = message.data;
        } else {
            received.copy(&message.data, buf);
        }
        received.rights = message.rights;
        received.sender = message.sender;
        received.from = message.from;
        true
    }

    /// [`State::read_message`] that leaves the message where it is. At an
    /// offset it passes over the messages that end before.
    fn peek_message(&mut self, buf: &mut [u8], received: &mut Received) -> bool {
        let mut skip = self.settings.peek_start();
        let is_offset = self.settings.peek_offset >= 0;
        let message = self.queue.iter_mut().find(|message| {
            let length = message.data.len();
            let is_past = is_offset && skip >= length && (skip > 0 || message.peeked);
            if is_past {
                skip -= length;
            }
            !is_past
        });
        let Some(message) = message else {
            return false;
        };
        message.peeked = true;
        received.describe(message, &self.settings);
        received.length = message.data.len() - skip;
        received.copy(&message.data[skip..], buf);
        received.rights = message.rights.clone();
        received.sender = message.sender.clone();
        received.from = message.from.clone();
        self.settings.peeked(received.copied);
        true
    }
}

pub struct Socket {
    me: Weak<Socket>,
    kind: Kind,
    net: NetNs,
    /// The Landlock domain of the thread that made it.
    domain: Option<Domain>,
    /// Set as the socket is bound, under the lock of its state. Nothing takes
    /// it back: not the unlink of its path, nor the close, after which only
    /// messages and the peer show it.
    address: Once<Address>,
    state: IrqSpinLock<State>,
    /// Whether the state has a filter with a program, for senders.
    is_filtered: AtomicBool,
    /// What the datagrams it sent that nobody has read take of their queues.
    outstanding: Arc<AtomicUsize>,
    head: Arc<Head>,
    inode: OwnedInode,
}

const _: () = assert!(shared_size::<Socket>() <= 448);

/// What a sender attaches to its bytes.
#[derive(Default)]
pub struct Ancillary {
    pub rights: Vec<Arc<OpenFile>>,
    /// `SCM_CREDENTIALS`, checked by the caller.
    pub cred: Option<Sender>,
    /// The count `rights` holds against the sender.
    in_flight: InFlight,
}

/// What a receive got.
#[derive(Default)]
pub struct Received {
    /// Bytes copied to the buffer.
    pub copied: usize,
    /// Those of them that were in the buffer before and left it.
    gone: usize,
    /// The whole message's length, larger than `copied` when it was cut.
    pub length: usize,
    pub rights: Vec<Arc<OpenFile>>,
    /// Who sent it, unless nobody wanted to know when it was sent.
    pub sender: Option<Sender>,
    /// What the socket passed at the time, of which `sender` is for the
    /// receiver.
    pub passes: Passes,
    /// The sender's name; see [`Socket::sender_name`].
    from: Address,
    /// When the message came, when the socket tells so. A stream has none.
    at: Option<Duration>,
    stamps: Stamps,
    /// Who sent the messages of a stream that are used up. The last of a
    /// process may go with them, which is not for under the queue's lock.
    spent: Vec<Sender>,
}

impl Received {
    /// Only recvmsg needs control messages. Build them after leaving the
    /// receive queue, from the options in force when the message was read.
    pub fn timestamps(&self) -> impl Iterator<Item = Control> {
        self.stamps
            .told(self.at)
            .into_iter()
            .chain(self.stamps.software(self.at))
    }

    /// Whether `buf` has no room left.
    fn fills(&self, buf: &[u8]) -> bool {
        self.copied - self.gone == buf.len()
    }

    /// Copies what `buf` has room for after what it has, and returns how
    /// much.
    fn copy(&mut self, bytes: &[u8], buf: &mut [u8]) -> usize {
        let room = &mut buf[self.copied - self.gone..];
        let count = bytes.len().min(room.len());
        room[..count].copy_from_slice(&bytes[..count]);
        self.copied += count;
        count
    }

    fn describe(&mut self, message: &Message, settings: &Settings) {
        self.passes = settings.passes;
        self.at = message.at;
        self.stamps = settings.stamps;
    }

    /// Whether the bytes of `message` may follow what it has of a stream.
    /// Those of another sender may not if the receiver is told who it is.
    fn joins(&mut self, message: &Message, passes: Passes) -> bool {
        if self.copied == 0 {
            self.sender = message.sender.clone();
            self.passes = passes;
        }
        !passes.sender() || self.sender == message.sender
    }
}

/// What became of a look at the queue.
enum Taken {
    /// What there was went to the buffer, or nothing more comes.
    All,
    /// The buffer should have room for `wanted` bytes.
    Nothing { wanted: usize },
}

/// `send` and `recv` flags the sockets act on.
#[derive(Clone, Copy, Debug, Default)]
pub struct Flags {
    pub peek: bool,
    pub dont_wait: bool,
    pub no_signal: bool,
    pub wait_all: bool,
}

/// Who sent a message or made a connection: a process, and the user and
/// group it acted as, with ids as the kernel has them.
#[derive(Clone, PartialEq)]
pub struct Sender {
    pub process: Known,
    pub uid: u32,
    pub gid: u32,
}

impl Sender {
    /// The calling process, as a message says.
    pub fn sending() -> Sender {
        let cred = process::cred();
        Sender {
            process: Known::Process(current().process().clone()),
            uid: cred.uid,
            gid: cred.gid,
        }
    }

    /// The sender as the calling thread knows it.
    pub fn shown(&self) -> Ucred {
        let names = process::user_ns();
        Ucred {
            pid: self.process.shown(current().process().pid_ns()),
            uid: names.shown_uid(self.uid),
            gid: names.shown_gid(self.gid),
        }
    }
}

impl Socket {
    pub fn new(kind: Kind, net: NetNs) -> Arc<Socket> {
        let domain = process::cred().domain.clone();
        Self::made(kind, net, domain, socket_inode(kind.protocol()))
    }

    fn made(kind: Kind, net: NetNs, domain: Option<Domain>, inode: OwnedInode) -> Arc<Socket> {
        let socket = Arc::new_cyclic(|me| Socket {
            me: me.clone(),
            kind,
            net,
            domain,
            address: Once::new(),
            is_filtered: AtomicBool::new(false),
            outstanding: Arc::new(AtomicUsize::new(0)),
            state: IrqSpinLock::new(State {
                role: Role::Unconnected,
                bound: None,
                queue: VecDeque::new(),
                queued: 0,
                shut_out: BTreeMap::new(),
                settings: Settings::default(),
                filter: Filter::default(),
                read_shut: false,
                write_shut: false,
                peer: None,
                error: None,
                waiting: false,
                closed: false,
            }),
            head: Arc::new(Head::new()),
            inode,
        });
        let mut all = socket.net.unix.all.lock();
        all.insert(socket.inode.ino, Arc::downgrade(&socket));
        drop(all);
        socket
    }

    pub fn net(&self) -> &Net {
        &self.net
    }

    /// Two sockets connected to each other, as `socketpair` makes.
    pub fn pair(kind: Kind) -> (Arc<Socket>, Arc<Socket>) {
        let net = Net::current();
        let (a, b) = (Socket::new(kind, net.clone()), Socket::new(kind, net));
        let caller = Peer::caller();
        {
            let mut state = a.state.lock();
            state.role = Role::Connected(b.clone());
            state.peer = Some(caller.clone());
        }
        {
            let mut state = b.state.lock();
            state.role = Role::Connected(a.clone());
            state.peer = Some(caller);
        }
        (a, b)
    }

    /// The abstract names that sockets of its kind have in its namespace.
    fn names(&self) -> &Bound<Arc<[u8]>> {
        &self.net.unix.names[self.kind as usize]
    }

    /// Takes it from where it is found, by the socket inode `bound` or by its
    /// abstract name.
    fn forget(&self, bound: Option<&Path>) {
        fn remove<K: Ord + Borrow<Q>, Q: Ord + ?Sized>(from: &Bound<K>, key: &Q, socket: &Socket) {
            let mut bound = from.lock();
            let is_its = |found: &Weak<Socket>| ptr::eq(found.as_ptr(), socket);
            if bound.get(key).is_some_and(is_its) {
                bound.remove(key);
            }
        }
        match (bound, self.address.get()) {
            (Some(path), _) => remove(&INODES, &inode_key(path), self),
            (None, Some(Address::Abstract(name))) => remove(self.names(), &**name, self),
            _ => {}
        }
    }

    /// `EPERM` if the Landlock domain of the caller keeps it from `other` for
    /// its abstract name, which no rule on files could allow. One that is the
    /// peer already was in reach when it became that.
    fn may_reach(&self, other: &Arc<Socket>) -> Result<(), Errno> {
        let scope = Scope::LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET;
        let kept = process::with_cred(|cred| match &cred.domain {
            Some(domain) => {
                matches!(other.address.get(), Some(Address::Abstract(_)))
                    && domain.keeps_from(other.domain.as_ref(), scope)
            }
            None => false,
        });
        if kept && !self.peer().is_some_and(|peer| Arc::ptr_eq(&peer, other)) {
            return Err(Errno::EPERM);
        }
        Ok(())
    }

    fn this(&self) -> Arc<Socket> {
        self.me.upgrade().expect("a socket is alive while in use")
    }

    /// Binds it to `address`, whose socket inode is `bound`, so that `key` of
    /// `names` stands for it. `EADDRINUSE` if that stands for another, and
    /// `EINVAL` if it has an address, which another thread may have given it.
    ///
    /// It has the address before the lock of the names goes, so that who finds
    /// it by `key` sees that: it says who may reach the socket.
    fn claim<K: Ord>(
        &self,
        names: &Bound<K>,
        key: K,
        address: Address,
        bound: Option<Path>,
    ) -> Result<(), Errno> {
        let mut state = self.state.lock();
        if self.is_named() {
            return Err(Errno::EINVAL);
        }
        let mut names = names.lock();
        match names.entry(key) {
            Entry::Occupied(taken) if taken.get().strong_count() > 0 => {
                return Err(Errno::EADDRINUSE);
            }
            entry => entry.insert_entry(self.me.clone()),
        };
        self.address.call_once(|| address);
        state.bound = bound;
        Ok(())
    }

    /// The permissions its file gets from `bind`, before the umask.
    pub fn perm(&self) -> u32 {
        self.inode.perm()
    }

    pub fn kind(&self) -> Kind {
        self.kind
    }

    fn peer(&self) -> Option<Arc<Socket>> {
        match &self.state.lock().role {
            Role::Connected(peer) => Some(peer.clone()),
            _ => None,
        }
    }

    /// `bind`. A path makes a socket inode through `make_node`, which
    /// fails with `EEXIST` when the name is taken.
    pub fn bind(
        &self,
        address: Address,
        make_node: impl FnOnce(&[u8]) -> Result<Path, Errno>,
    ) -> Result<(), Errno> {
        if self.is_named() {
            return Err(Errno::EINVAL);
        }
        match address {
            Address::Unnamed => {
                let bound = Cell::new(Ok(()));
                unused_name(UNUSED_NAMES, |name| {
                    let name: Arc<[u8]> = name.into();
                    let address = Address::Abstract(name.clone());
                    bound.set(self.claim(self.names(), name, address, None));
                    bound.get() != Err(Errno::EADDRINUSE)
                })?;
                bound.get()
            }
            Address::Path(path) => {
                let node = make_node(&path).map_err(|err| match err {
                    Errno::EEXIST => Errno::EADDRINUSE,
                    other => other,
                })?;
                self.claim(&INODES, inode_key(&node), Address::Path(path), Some(node))
            }
            Address::Abstract(name) => {
                self.claim(self.names(), name.clone(), Address::Abstract(name), None)
            }
        }
    }

    /// Gives a socket without a name one if it is to be told who sends to
    /// it: such a socket expects answers.
    fn autobind(&self) -> Result<(), Errno> {
        if self.is_named() || !self.state.lock().settings.passes.sender() {
            return Ok(());
        }
        match self.bind(Address::Unnamed, |_| Err(Errno::EINVAL)) {
            // Another thread has given it a name.
            Err(Errno::EINVAL) => Ok(()),
            bound => bound,
        }
    }

    pub fn address(&self) -> Address {
        self.address.get().cloned().unwrap_or_default()
    }

    fn is_named(&self) -> bool {
        self.address.get().is_some()
    }

    pub fn peer_address(&self) -> Result<Address, Errno> {
        let peer = match &self.state.lock().role {
            Role::Connected(peer) => peer.clone(),
            Role::Disconnected(address) => return Ok(address.clone()),
            _ => return Err(Errno::ENOTCONN),
        };
        Ok(peer.address())
    }

    pub fn listen(&self, backlog: usize) -> Result<(), Errno> {
        if !self.kind.connected() {
            return Err(Errno::EOPNOTSUPP);
        }
        if !self.is_named() {
            return Err(Errno::EINVAL);
        }
        let mut state = self.state.lock();
        match &mut state.role {
            Role::Unconnected => {
                state.role = Role::Listening {
                    backlog,
                    pending: VecDeque::new(),
                };
                // A client that connects sees the listener's credentials.
                state.peer = Some(Peer::caller());
            }
            Role::Listening { backlog: old, .. } => *old = backlog,
            _ => return Err(Errno::EINVAL),
        }
        Ok(())
    }

    /// `connect`: to the socket bound at `target`, found by `find`.
    pub fn connect(&self, target: Arc<Socket>, nonblocking: bool) -> Result<(), Errno> {
        self.autobind()?;
        if !self.kind.connected() {
            {
                let state = target.state.lock();
                if state.closed {
                    return Err(Errno::ECONNREFUSED);
                }
                if state.is_for_another(self) {
                    return Err(Errno::EPERM);
                }
            }
            self.may_reach(&target)?;
            self.send_to(Some(target), None);
            return Ok(());
        }
        let client = Peer::caller();
        // It is in the namespace of who connects, as on Linux.
        let server = Socket::new(self.kind, self.net.clone());
        let passes = target.settings().passes;
        if let Some(address) = target.address.get() {
            server.address.call_once(|| address.clone());
        }
        {
            let mut state = server.state.lock();
            state.settings.passes = passes;
            state.waiting = true;
            state.role = Role::Connected(self.this());
            state.peer = Some(client.clone());
        }
        let connected = || -> Result<Option<()>, Errno> {
            if target.state.lock().pending()?.is_none() {
                return Ok(None);
            }
            self.state.lock().may_connect()?;
            self.may_reach(&target)?;
            // The target listens, which it does to its end, and this one does
            // not. So nobody who has the second lock waits for the first.
            let mut own = self.state.lock();
            own.may_connect()?;
            let mut state = target.state.lock();
            let listener = state.peer.clone();
            let Some(pending) = state.pending()? else {
                return Ok(None);
            };
            // Once it is there, another CPU may accept, write to and close
            // it: both ends are connected by then.
            pending.push_back(server.clone());
            own.role = Role::Connected(server.clone());
            own.peer = Some(listener.unwrap_or_else(|| client.clone()));
            Ok(Some(()))
        };
        let patience = Patience::new(nonblocking, self.settings().send_timeout);
        patience.wait(&target.head, WRITABLE, connected)?;
        target.head.notify(READABLE);
        Ok(())
    }

    /// `connect` of a datagram socket to no family: it has no peer then.
    pub fn disconnect(&self) {
        self.send_to(None, None);
    }

    /// Makes `peer` the default destination of a datagram socket. What came
    /// from the one before and was not read is lost, and that one hears so.
    fn send_to(&self, peer: Option<Arc<Socket>>, failed: Option<&Arc<Socket>>) {
        let (old, lost) = {
            let mut state = self.state.lock();
            if let Some(failed) = failed {
                if !matches!(&state.role, Role::Connected(old) if Arc::ptr_eq(old, failed)) {
                    return;
                }
            }
            let same = match (&state.role, &peer) {
                (Role::Connected(old), Some(peer)) => Arc::ptr_eq(old, peer),
                _ => false,
            };
            if same {
                return;
            }
            let role = peer.map_or(Role::Unconnected, Role::Connected);
            let Role::Connected(old) = core::mem::replace(&mut state.role, role) else {
                return;
            };
            state.queued = 0;
            (old, core::mem::take(&mut state.queue))
        };
        let was_shut_out = old.state.lock().shut_out.remove(&self.inode.ino).is_some();
        if was_shut_out {
            self.head.notify(WRITABLE);
        }
        if lost.is_empty() {
            return;
        }
        // Files in the messages close here, outside every lock.
        drop(lost);
        self.head.notify(WRITABLE);
        self.let_in();
        let told = {
            let mut state = old.state.lock();
            let is_mutual = matches!(&state.role, Role::Connected(peer) if ptr::eq(&**peer, self));
            let told = is_mutual && !state.closed;
            if told {
                state.error = Some(Errno::ECONNRESET);
            }
            told
        };
        if told {
            old.head.notify(HANGUP);
        }
    }

    /// `accept`: the server end of the next connection.
    pub fn accept(&self, nonblocking: bool) -> Result<Arc<Socket>, Errno> {
        let next = || -> Result<Option<Arc<Socket>>, Errno> {
            let state = &mut *self.state.lock();
            let Role::Listening { pending, .. } = &mut state.role else {
                return Err(Errno::EINVAL);
            };
            match pending.pop_front() {
                // Nobody connects any more. Linux says so only to who would
                // have waited.
                None if state.read_shut && !nonblocking => Err(Errno::EINVAL),
                next => Ok(next),
            }
        };
        let patience = Patience::new(nonblocking, self.settings().receive_timeout);
        let server = patience.wait(&self.head, READABLE, next)?;
        server.state.lock().waiting = false;
        self.head.notify(WRITABLE);
        Ok(server)
    }

    /// `shutdown`, which a socket without a peer, or with one that has gone,
    /// takes too.
    pub fn shutdown(&self, how: u32) -> Result<(), Errno> {
        let (read, write) = match how {
            abi::socket::SHUT_RD => (true, false),
            abi::socket::SHUT_WR => (false, true),
            abi::socket::SHUT_RDWR => (true, true),
            _ => return Err(Errno::EINVAL),
        };
        let peer = {
            let mut state = self.state.lock();
            state.read_shut |= read;
            state.write_shut |= write;
            match &state.role {
                Role::Connected(peer) => Some(peer.clone()),
                _ => None,
            }
        };
        if let Some(peer) = peer.filter(|_| self.kind.connected()) {
            {
                let mut state = peer.state.lock();
                state.read_shut |= write;
                state.write_shut |= read;
            }
            peer.head.notify(HANGUP);
        }
        self.head.notify(HANGUP);
        Ok(())
    }

    /// `send`: `data` to the peer, or to `to` for a datagram socket.
    pub fn send(
        &self,
        data: &[u8],
        ancillary: Ancillary,
        to: Option<Arc<Socket>>,
        flags: Flags,
        nonblocking: bool,
    ) -> Result<usize, Errno> {
        self.send_owned(Bytes::copy_from(data), ancillary, to, flags, nonblocking)
    }

    /// The system call already gathered the payload into a private buffer.
    /// Pass that buffer on to the queue when it fits in one message.
    pub fn send_owned(
        &self,
        data: Bytes,
        ancillary: Ancillary,
        to: Option<Arc<Socket>>,
        flags: Flags,
        nonblocking: bool,
    ) -> Result<usize, Errno> {
        if self.kind != Kind::Stream {
            self.autobind()?;
        }
        let nonblocking = nonblocking || flags.dont_wait;
        let mut ancillary = ancillary;
        ancillary.in_flight = InFlight::charge(ancillary.rights.len())?;
        let result = match self.kind {
            Kind::Stream => self.send_stream(data, ancillary, nonblocking),
            Kind::SeqPacket | Kind::Datagram => self.send_message(to, data, ancillary, nonblocking),
        };
        let signals = self.kind == Kind::Stream && !flags.no_signal;
        if result == Err(Errno::EPIPE) && signals && signal::has_moved() == 0 {
            raise_sigpipe();
        }
        result
    }

    fn message(data: Bytes, ancillary: Ancillary, from: Address) -> Message {
        Message {
            data,
            taken: 0,
            peeked: false,
            rights: ancillary.rights,
            _in_flight: ancillary.in_flight,
            _charge: None,
            sender: ancillary.cred,
            from,
            at: None,
        }
    }

    fn send_stream(
        &self,
        mut data: Bytes,
        mut ancillary: Ancillary,
        nonblocking: bool,
    ) -> Result<usize, Errno> {
        let (peer, settings) = {
            let mut state = self.state.lock();
            // Made again after a rest, it waits for room and hears of a reset.
            // One that is new finds the connection closed.
            if signal::left().is_some() {
                if let Some(error) = state.error.take() {
                    return Err(error);
                }
            }
            (state.connected_peer()?, state.settings)
        };
        if data.is_empty() {
            return Ok(0);
        }
        let limit = settings.send_buffer as usize;
        let patience = Patience::new(nonblocking, settings.send_timeout);
        let length = data.len();
        let mut sent = 0;
        while sent < length {
            // Takes as much of the rest as the peer's queue has room for.
            let push = || -> Result<Option<usize>, Errno> {
                let named = {
                    let mut state = self.state.lock();
                    // Whoever waits for room hears of a reset.
                    if let Some(error) = state.error.take() {
                        return Err(error);
                    }
                    state.writer()?
                };
                let mut state = peer.state.lock();
                if state.closed || state.read_shut {
                    return Err(Errno::EPIPE);
                }
                let room = limit.saturating_sub(state.queued + MESSAGE_OVERHEAD);
                state.admit(&ancillary.rights)?;
                let chunk = (length - sent).min(STREAM_CHUNK).min(room);
                if chunk == 0 {
                    return Ok(None);
                }
                // The files go with the first bytes, the credentials with all.
                let rest = Ancillary {
                    cred: ancillary.cred.clone(),
                    ..Ancillary::default()
                };
                let ancillary = core::mem::replace(&mut ancillary, rest);
                // A short prefix must not pin a larger allocation than
                // the queue charges. Only transfer a whole write.
                let part = if chunk == length {
                    core::mem::take(&mut data)
                } else {
                    Bytes::copy_from(&data[sent..sent + chunk])
                };
                state.push(Self::message(part, ancillary, Address::Unnamed), named);
                Ok(Some(chunk))
            };
            match patience.wait(&self.head, WRITABLE, push) {
                Ok(chunk) => {
                    sent += chunk;
                    tell(&peer.head, READABLE);
                }
                Err(err) if sent == 0 => {
                    // It marks a call that is made again after a rest, which is
                    // what `signal::left` tells at the top.
                    let began = signal::began();
                    signal::keep(|left| left.began = Some(began));
                    return Err(err);
                }
                Err(_) => break,
            }
        }
        Ok(sent)
    }

    /// Sends one whole message to `target`, waiting for room for all of it.
    fn send_message(
        &self,
        to: Option<Arc<Socket>>,
        mut data: Bytes,
        ancillary: Ancillary,
        nonblocking: bool,
    ) -> Result<usize, Errno> {
        if let (Kind::Datagram, Some(target)) = (self.kind, &to) {
            self.may_reach(target)?;
        }
        // Snapshot the destination, the limits and what the first try needs
        // together. Never hold both sockets' locks. Each retry checks again
        // for shutdown and changes to the sender's credential options.
        let (target, settings, writer) = {
            let mut state = self.state.lock();
            let target = if self.kind == Kind::SeqPacket {
                if let Some(error) = state.error.take() {
                    return Err(error);
                }
                state.connected_peer()?
            } else if let Some(target) = to {
                target
            } else if let Role::Connected(peer) = &state.role {
                peer.clone()
            } else {
                return Err(Errno::ENOTCONN);
            };
            (target, state.settings, state.writer())
        };
        let limit = settings.send_buffer as usize;
        let length = data.len();
        if length > limit.saturating_sub(32) {
            return Err(Errno::EMSGSIZE);
        }
        if target.is_filtered.load(Ordering::Relaxed) {
            let keep = target.filter().keep(&data[..]);
            if keep == 0 {
                // The sender does not hear of it.
                return Ok(length);
            }
            data.truncate(keep);
        }
        let mut message = Self::message(data, ancillary, self.address());
        let charge = message.cost();
        if !self.kind.connected() {
            self.outstanding.fetch_add(charge, Ordering::Relaxed);
            message._charge = Some(Charge {
                total: self.outstanding.clone(),
                bytes: charge,
            });
        }
        let mut message = Some(message);
        let mut writer = Some(writer);
        let push = || -> Result<Option<()>, Errno> {
            let named = writer
                .take()
                .unwrap_or_else(|| self.state.lock().writer())?;
            let mut state = target.state.lock();
            if state.closed {
                return Err(if self.kind.connected() {
                    Errno::EPIPE
                } else {
                    Errno::ECONNREFUSED
                });
            }
            if state.read_shut {
                return Err(Errno::EPIPE);
            }
            if !self.kind.connected() && state.is_for_another(self) {
                return Err(Errno::EPERM);
            }
            state.admit(&message.as_ref().expect("a message is sent once").rights)?;
            if state.queued + charge > limit && !state.queue.is_empty() {
                return Ok(None);
            }
            let mut message = message.take().expect("a message is sent once");
            message.at = state.settings.stamps.now();
            state.push(message, named);
            Ok(Some(()))
        };
        // Room in `target`'s queue is announced on its head.
        let patience = Patience::new(nonblocking, settings.send_timeout);
        let result = patience.wait(&target.head, WRITABLE, push);
        if self.kind == Kind::Datagram && result == Err(Errno::ECONNREFUSED) {
            self.send_to(None, Some(&target));
        }
        result?;
        tell(&target.head, READABLE);
        Ok(length)
    }

    /// `recv` into `buf`, which waits for a message even without room for a
    /// byte of it. On a stream it goes on until there are as many bytes as
    /// `SO_RCVLOWAT` says, or with `MSG_WAITALL` until the buffer is full.
    pub fn recv(&self, buf: &mut [u8], flags: Flags, nonblocking: bool) -> Result<Received, Errno> {
        self.receive(buf, flags, nonblocking, None)
    }

    /// [`Socket::recv`] of up to `limit` bytes, which go to `copy` with where
    /// they belong once the queue's lock is released. A consumed packet can
    /// supply its own storage even for a large limit. The rest goes through a
    /// buffer that is no larger than what is there to read.
    pub fn recv_to(
        &self,
        limit: usize,
        flags: Flags,
        nonblocking: bool,
        mut copy: impl FnMut(usize, &[u8]) -> Result<(), Errno>,
    ) -> Result<Received, Errno> {
        if self.kind != Kind::Stream && !flags.peek {
            let mut data = Bytes::default();
            let mut received = self.receive(&mut [], flags, nonblocking, Some(&mut data))?;
            received.copied = limit.min(received.length);
            copy(0, &data[..received.copied])?;
            return Ok(received);
        }
        let nonblocking = nonblocking || flags.dont_wait;
        let settings = self.settings();
        let patience = Patience::new(nonblocking, settings.receive_timeout);
        let enough = settings.enough(limit, flags);
        let mut buf = Vec::new();
        let mut received = Received::default();
        loop {
            let before = received.copied;
            received.gone = before;
            let most = (limit - before).min(RECEIVE_CHUNK);
            let taken = loop {
                let room = buf.len().min(most);
                let take = || {
                    self.take(
                        &mut buf[..room],
                        most,
                        flags,
                        nonblocking,
                        &mut received,
                        None,
                    )
                };
                match patience.wait(&self.head, READABLE, take) {
                    Ok(Taken::Nothing { wanted }) => buf.resize(wanted, 0),
                    taken => break taken,
                }
            };
            let taken = taken.and_then(|_| {
                if !flags.peek {
                    self.drained();
                }
                copy(before, &buf[..received.copied - before])
            });
            if let Err(err) = taken {
                if before == 0 {
                    return Err(err);
                }
                received.copied = before;
                break;
            }
            let goes_on = self.kind == Kind::Stream && !flags.peek && received.rights.is_empty();
            if !goes_on || received.copied == before || received.copied >= enough {
                break;
            }
        }
        if self.kind == Kind::Stream {
            received.length = received.copied;
        }
        Ok(received)
    }

    fn receive(
        &self,
        buf: &mut [u8],
        flags: Flags,
        nonblocking: bool,
        mut packet: Option<&mut Bytes>,
    ) -> Result<Received, Errno> {
        let nonblocking = nonblocking || flags.dont_wait;
        let is_stream = self.kind == Kind::Stream;
        let settings = self.settings();
        let patience = Patience::new(nonblocking, settings.receive_timeout);
        let enough = settings.enough(buf.len(), flags);
        let mut received = Received::default();
        loop {
            let before = received.copied;
            let take = || {
                self.take(
                    buf,
                    0,
                    flags,
                    nonblocking,
                    &mut received,
                    packet.as_deref_mut(),
                )
            };
            match patience.wait(&self.head, READABLE, take) {
                Err(err) if received.copied == 0 => return Err(err),
                Err(_) => break,
                Ok(_) if flags.peek => break,
                Ok(_) => self.drained(),
            }
            let goes_on = is_stream && received.rights.is_empty();
            if !goes_on || received.copied == before || received.copied >= enough {
                break;
            }
        }
        if is_stream {
            received.length = received.copied;
        }
        Ok(received)
    }

    /// Receives what there is into `buf`, after what `received` has. `None`
    /// if there is nothing but may be later. Takes nothing if there may be more
    /// than `buf` has room for, up to `most` bytes.
    fn take(
        &self,
        buf: &mut [u8],
        most: usize,
        flags: Flags,
        nonblocking: bool,
        received: &mut Received,
        packet: Option<&mut Bytes>,
    ) -> Result<Option<Taken>, Errno> {
        let mut state = self.state.lock();
        let wanted = most.min(state.queued);
        if wanted > buf.len() {
            return Ok(Some(Taken::Nothing { wanted }));
        }
        if matches!(state.role, Role::Unconnected | Role::Listening { .. }) {
            match self.kind {
                Kind::Stream => return Err(Errno::EINVAL),
                Kind::SeqPacket => return Err(Errno::ENOTCONN),
                Kind::Datagram => {}
            }
        }
        // An error comes before the messages, but after a stream's bytes.
        if let Some(err) = state.error.take_if(|_| self.kind != Kind::Stream) {
            return Err(err);
        }
        let found = match (self.kind, flags.peek) {
            (Kind::Stream, false) => state.read_stream(buf, received),
            (Kind::Stream, true) => state.peek_stream(buf, received),
            (_, false) => state.read_message(buf, received, packet),
            (_, true) => state.peek_message(buf, received),
        };
        if found {
            return Ok(Some(Taken::All));
        }
        if let Some(err) = state.error.take() {
            return Err(err);
        }
        let ended = state.read_shut && (self.kind.connected() || !nonblocking);
        Ok(ended.then_some(Taken::All))
    }

    /// The name of who sent what was received.
    pub fn sender_name(&self, received: &Received) -> Address {
        match self.kind {
            Kind::Stream if received.copied > 0 => self.peer_address().unwrap_or_default(),
            _ => received.from.clone(),
        }
    }

    /// The queue shrank: senders waiting for room in it may go on. Those of a
    /// stream wait at their own end.
    fn drained(&self) {
        if self.kind != Kind::Stream {
            tell(&self.head, WRITABLE);
            self.let_in();
        }
        if let Some(peer) = self.peer() {
            tell(&peer.head, WRITABLE);
        }
    }

    /// Tells the senders that wait for room here at their own end.
    fn let_in(&self) {
        let senders = {
            let mut state = self.state.lock();
            // Most queues have never shut out a sender. Leave an empty
            // map in place and skip the draining iterator.
            if state.shut_out.is_empty() {
                return;
            }
            core::mem::take(&mut state.shut_out)
        };
        for sender in senders.values().filter_map(Weak::upgrade) {
            sender.head.notify(WRITABLE);
        }
    }

    /// Bytes waiting to be read, as `FIONREAD` reports them: the whole
    /// stream or sequenced queue, or the next datagram.
    pub fn readable_bytes(&self) -> usize {
        let state = self.state.lock();
        match self.kind {
            Kind::Datagram => state.queue.front().map_or(0, |message| message.data.len()),
            Kind::Stream | Kind::SeqPacket => {
                state.queue.iter().map(|message| message.left().len()).sum()
            }
        }
    }

    /// What was sent and not read yet takes of its queues, as `SIOCOUTQ`
    /// reports it.
    fn outstanding(&self) -> usize {
        match self.peer() {
            Some(peer) if self.kind.connected() => peer.state.lock().queued,
            _ => self.outstanding.load(Ordering::Relaxed),
        }
    }

    pub fn take_error(&self) -> Option<Errno> {
        self.state.lock().error.take()
    }

    pub fn settings(&self) -> Settings {
        self.state.lock().settings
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
        let is_filtered = state.filter.is_set();
        self.is_filtered.store(is_filtered, Ordering::Relaxed);
        changed
    }

    pub fn set(&self, change: impl FnOnce(&mut Settings)) {
        let resized = {
            let settings = &mut self.state.lock().settings;
            let before = settings.send_buffer;
            change(settings);
            settings.send_buffer != before
        };
        if resized {
            self.head.notify(WRITABLE);
        }
    }

    /// `SO_PEERCRED`: the peer's credentials when it connected, or the
    /// creator's for a socket pair.
    pub fn peer_cred(&self) -> Option<Sender> {
        let state = self.state.lock();
        state.peer.as_ref().map(|peer| peer.cred.clone())
    }

    /// `SO_PEERGROUPS`: the supplementary groups of who
    /// [`Socket::peer_cred`] is about.
    pub fn peer_groups(&self) -> Option<Arc<[u32]>> {
        let state = self.state.lock();
        state.peer.as_ref().map(|peer| peer.groups.clone())
    }

    pub fn listening(&self) -> bool {
        matches!(self.state.lock().role, Role::Listening { .. })
    }

    fn poll_events(&self) -> PollEvents {
        let state = self.state.lock();
        let mut events = PollEvents(0);
        if state.error.is_some() {
            events = events | PollEvents::ERR;
        }
        if state.read_shut && state.write_shut {
            events = events | PollEvents::HUP;
        }
        if state.read_shut {
            events = events | PollEvents::RDHUP | READABLE;
        }
        let peer = match &state.role {
            Role::Listening { pending, .. } => {
                if !pending.is_empty() {
                    events = events | READABLE;
                }
                return events;
            }
            Role::Connected(peer) => Some(peer.clone()),
            Role::Disconnected(_) => {
                return events | PollEvents::HUP | READABLE | WRITABLE;
            }
            Role::Unconnected if self.kind.connected() => {
                return events | PollEvents::HUP | WRITABLE;
            }
            Role::Unconnected => None,
        };
        if !state.queue.is_empty() {
            events = events | READABLE;
        }
        let limit = state.settings.send_buffer as usize;
        drop(state);
        let writable = peer.is_none_or(|peer| {
            let mut peer = peer.state.lock();
            let writable = peer.closed || peer.queued + MESSAGE_OVERHEAD <= limit;
            // The peer tells the one it is connected to without being asked.
            let is_mutual = matches!(&peer.role, Role::Connected(other) if ptr::eq(&**other, self));
            if !writable && !is_mutual {
                peer.shut_out.insert(self.inode.ino, self.me.clone());
            }
            writable
        });
        if writable {
            events = events | WRITABLE;
        }
        events
    }

    /// The socket's file is closed: it leaves its name, its peer sees the
    /// connection end, and pending connections are reset. `reset` resets
    /// the peer's connection too, as for a connection never accepted.
    pub(crate) fn close(&self, reset: bool) {
        let (role, mut queue, bound) = {
            let mut state = self.state.lock();
            state.closed = true;
            state.read_shut = true;
            state.write_shut = true;
            state.queued = 0;
            (
                core::mem::replace(&mut state.role, Role::Unconnected),
                core::mem::take(&mut state.queue),
                state.bound.clone(),
            )
        };
        self.forget(bound.as_ref());
        // Unread data resets the connection, as on Linux.
        let reset = reset || !queue.is_empty();
        let rights = queue
            .iter_mut()
            .flat_map(|message| message.rights.drain(..));
        sched::current().close_all(rights.collect());
        drop(queue);
        match role {
            Role::Connected(peer) if self.kind.connected() => {
                peer.disconnected(reset, self.address())
            }
            Role::Connected(peer) => {
                peer.state.lock().shut_out.remove(&self.inode.ino);
            }
            Role::Unconnected | Role::Disconnected(_) => {}
            Role::Listening { pending, .. } => {
                for server in pending {
                    server.close(true);
                }
            }
        }
        self.head.notify(HANGUP);
        self.let_in();
    }

    /// The peer closed: no more to read once the queue is empty, and
    /// nothing more to write. `reset` makes the next read fail with
    /// `ECONNRESET` before queued packets or after queued stream bytes.
    fn disconnected(&self, reset: bool, address: Address) {
        {
            let mut state = self.state.lock();
            if matches!(state.role, Role::Connected(_)) {
                state.role = Role::Disconnected(address);
            }
            state.read_shut = true;
            state.write_shut = true;
            if reset {
                state.error = Some(Errno::ECONNRESET);
            }
        }
        self.head.notify(HANGUP);
    }
}

/// The socket bound at `address`, for `connect` and `sendto` on `from`.
pub fn find(
    from: &Socket,
    address: Address<&[u8]>,
    lookup: impl FnOnce(&[u8]) -> Result<Path, Errno>,
) -> Result<Arc<Socket>, Errno> {
    match address {
        Address::Unnamed => Err(Errno::EINVAL),
        Address::Path(path) => {
            let node = lookup(path)?;
            if node.file_type() != vfs::FileType::Socket {
                return Err(Errno::ECONNREFUSED);
            }
            let found = bound_to(from.kind, &node)?;
            process::with_cred(|cred| node.resolve_unix(cred, found.domain.as_ref()))?;
            Ok(found)
        }
        Address::Abstract(name) => {
            let found = from.names().lock().get(name).and_then(Weak::upgrade);
            found.ok_or(Errno::ECONNREFUSED)
        }
    }
}

/// The socket bound to `path`, which is to be of `kind`. It may be closed by
/// the time that somebody sends or connects to it, which looks for that.
fn bound_to(kind: Kind, path: &Path) -> Result<Arc<Socket>, Errno> {
    let found = INODES.lock().get(&inode_key(path)).and_then(Weak::upgrade);
    let found = found.ok_or(Errno::ECONNREFUSED)?;
    match found.kind == kind {
        true => Ok(found),
        false => Err(Errno::EPROTOTYPE),
    }
}

/// A connection of the calling process to the server at `path`, which the
/// kernel makes for it: nothing that confines the process counts.
pub fn reach(path: &Path) -> Result<Arc<Socket>, Errno> {
    if path.file_type() != vfs::FileType::Socket {
        return Err(Errno::ECONNREFUSED);
    }
    let socket = Socket::new(Kind::Stream, NetNs::INITIAL);
    let server = bound_to(Kind::Stream, path)?;
    socket.connect(server, true)?;
    Ok(socket)
}

pub(crate) fn raise_sigpipe() {
    let current = current();
    let process = current.process();
    let info = signal::info_from(Signal::SIGPIPE, SI_USER, process.pid(), process::cred().uid);
    let _ = signal::send_thread(current.task(), info);
}

/// What tells of a socket to who lists them.
pub struct Shown {
    pub kind: Kind,
    /// As TCP numbers its states: established, closed or listening.
    pub state: u8,
    pub ino: u64,
    pub uid: u32,
    pub address: Address,
    /// The inode of the path it is bound to, and the device, its major number
    /// above 20 bits of the minor.
    pub file: Option<(u64, u32)>,
    pub peer: Option<u64>,
    /// The clients that wait to be accepted.
    pub pending: Vec<u64>,
    pub receive_queue: usize,
    pub send_queue: usize,
    /// `SHUT_RD` and `SHUT_WR`, a bit each.
    pub shutdown: u8,
    /// What the queue takes of memory, and the buffers' sizes.
    pub memory: [usize; 3],
}

impl Shown {
    pub const ESTABLISHED: u8 = 1;
    pub const CLOSED: u8 = 7;
    pub const LISTENING: u8 = 10;
}

/// The sockets of `net` with their inode numbers, from `first` on, at most
/// [`MOST`].
fn sockets_from(net: &Net, first: u64) -> Vec<(u64, Option<Arc<Socket>>)> {
    let all = net.unix.all.lock();
    let some = all.range(first..).take(MOST);
    some.map(|(&ino, socket)| (ino, socket.upgrade())).collect()
}

/// Goes through the open sockets of `net` in the order they were made, from
/// inode number `next` on, until `visit` is false for one, whose number `next`
/// then is. True at the end.
pub fn visit(net: &Net, next: &mut u64, mut visit: impl FnMut(&Socket) -> bool) -> bool {
    loop {
        let sockets = sockets_from(net, *next);
        if sockets.is_empty() {
            return true;
        }
        for (ino, socket) in sockets {
            *next = ino;
            let open = socket.filter(|socket| !socket.state.lock().closed);
            if open.is_some_and(|socket| !visit(&socket)) {
                return false;
            }
            *next = ino + 1;
        }
    }
}

impl Socket {
    pub fn shown(&self) -> Shown {
        let mut servers = Vec::new();
        let mut peer = None;
        let bound;
        let mut shown = {
            let state = self.state.lock();
            let (number, send_queue) = match &state.role {
                Role::Listening { backlog, pending } => {
                    servers.extend(pending.iter().cloned());
                    (Shown::LISTENING, *backlog)
                }
                Role::Connected(other) => {
                    peer = Some(other.clone());
                    (Shown::ESTABLISHED, 0)
                }
                Role::Unconnected | Role::Disconnected(_) => (Shown::CLOSED, 0),
            };
            bound = state.bound.clone();
            Shown {
                kind: self.kind,
                state: number,
                ino: self.inode.ino,
                uid: self.inode.metadata().uid,
                address: self.address(),
                file: None,
                peer: None,
                pending: Vec::new(),
                receive_queue: 0,
                send_queue,
                shutdown: u8::from(state.read_shut) | u8::from(state.write_shut) << 1,
                memory: [
                    state.queued,
                    state.settings.receive_buffer as usize,
                    state.settings.send_buffer as usize,
                ],
            }
        };
        if shown.state == Shown::LISTENING {
            shown.receive_queue = servers.len();
            let client = |server: &Arc<Socket>| server.peer().map_or(0, |client| client.inode.ino);
            shown.pending = servers.iter().map(client).collect();
        } else {
            shown.receive_queue = self.readable_bytes();
        }
        shown.file = bound.map(|path| {
            let metadata = path.inode().metadata();
            {
                let dev = path.filesystem().dev();
                (metadata.ino, dev.major << 20 | dev.minor)
            }
        });
        if let Some(peer) = peer {
            shown.peer = Some(peer.inode.ino);
            if self.kind.connected() {
                shown.send_queue = peer.readable_bytes();
            }
        }
        shown
    }
}

/// `/proc/net/unix`
pub fn proc_unix(net: &Net, _names: &UserNs, piece: &mut Piece) {
    if piece.is_first() {
        let header = "Num       RefCount Protocol Flags    Type St Inode Path\n";
        piece.lines.push(header);
    }
    let mut next = piece.from();
    visit(net, &mut next, |socket| {
        let takes = piece.takes(socket.inode.ino);
        if takes {
            write_line(&mut piece.lines, &socket.shown());
        }
        takes
    });
}

/// Writes what the table says of a socket.
fn write_line(out: &mut Lines, shown: &Shown) {
    const ACCEPTS: u32 = 1 << 16;
    let flags = if shown.state == Shown::LISTENING {
        ACCEPTS
    } else {
        0
    };
    // `SS_CONNECTED` and `SS_UNCONNECTED`.
    let state = if shown.state == Shown::ESTABLISHED {
        3
    } else {
        1
    };
    let _ = write!(
        out,
        "{:016}: {:08X} {:08X} {flags:08X} {:04X} {state:02X} {:5}",
        0,
        2,
        0,
        shown.kind.raw(),
        shown.ino,
    );
    match &shown.address {
        Address::Unnamed => {}
        Address::Path(path) => {
            out.push(" ");
            out.push_bytes(path);
        }
        Address::Abstract(name) => {
            out.push(" @");
            for &byte in name.iter() {
                out.push_bytes(&[if byte == 0 { b'@' } else { byte }]);
            }
        }
    }
    out.push("\n");
}

impl Drop for Socket {
    fn drop(&mut self) {
        self.net.unix.all.lock().remove(&self.inode.ino);
    }
}

impl FileOps for Socket {
    fn read(&self, file: &OpenFile, buf: &mut [u8]) -> vfs::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let received = self.recv(buf, Flags::default(), file.nonblocking())?;
        Ok(received.copied)
    }

    fn write(&self, file: &OpenFile, buf: &[u8]) -> vfs::Result<usize> {
        self.write_owned(file, Bytes::copy_from(buf))
    }

    fn write_owned(&self, file: &OpenFile, buf: Bytes) -> vfs::Result<usize> {
        self.send_owned(
            buf,
            Ancillary::default(),
            None,
            Flags::default(),
            file.nonblocking(),
        )
    }

    fn write_more(&self, file: &OpenFile, len: usize, gather: Gather) -> vfs::Result<usize> {
        let flags = Flags {
            no_signal: true,
            ..Flags::default()
        };
        let data = vfs::gathered(len, gather)?;
        self.send_owned(data, Ancillary::default(), None, flags, file.nonblocking())
    }

    fn poll(&self, _file: &OpenFile) -> PollEvents {
        self.poll_events()
    }

    fn ioctl(&self, _file: &OpenFile, cmd: u32, arg: u64) -> vfs::Result<u64> {
        match Ioctl(cmd) {
            Ioctl::SIOCATMARK if self.kind != Kind::Stream => Err(Errno::EOPNOTSUPP),
            // No urgent byte is ever sent.
            Ioctl::SIOCATMARK => {
                uaccess::write(arg, &0i32)?;
                Ok(0)
            }
            Ioctl::TIOCOUTQ => {
                uaccess::write(arg, &(self.outstanding().min(i32::MAX as usize) as i32))?;
                Ok(0)
            }
            Ioctl::FIONREAD if self.listening() => Err(Errno::EINVAL),
            Ioctl::FIONREAD => {
                uaccess::write(arg, &(self.readable_bytes() as i32))?;
                Ok(0)
            }
            _ => ioctl::ioctl(&self.net, cmd, arg, ioctl::Scope::Link),
        }
    }

    fn poll_head(&self) -> Option<Arc<dyn PollHead>> {
        Some(self.head.clone())
    }

    fn release(&self, _file: &OpenFile) {
        self.close(false);
    }

    fn name(&self) -> Vec<u8> {
        format!("socket:[{}]", self.inode.ino).into_bytes()
    }

    fn owned(&self) -> Option<&OwnedInode> {
        Some(&self.inode)
    }
}
