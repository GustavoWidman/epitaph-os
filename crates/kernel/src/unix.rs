//! `AF_UNIX` sockets: stream, datagram and sequenced-packet sockets on
//! one machine, named by a socket inode in the filesystem or by a name in
//! the abstract namespace.
//!
//! Every socket owns a receive queue of messages. A sender puts a message
//! on its peer's queue, or on the queue of the socket a datagram is
//! addressed to, and announces `IN` there; a reader takes from its own
//! queue and announces `OUT` to itself and its peer, whose writability the
//! queue's room decides. A message carries its bytes, the open files of
//! `SCM_RIGHTS`, which it holds by reference until they are received, and
//! the sender's credentials.
//!
//! A queue holds at most the sender's send buffer, counting a fixed
//! overhead per message, so no process pins more kernel memory than that
//! per socket it can reach. A stream reader joins messages, but stops
//! after one that carried descriptors, so they arrive with their bytes.
//!
//! A connected socket and its peer hold each other; closing either breaks
//! the pair. A socket in flight inside its own queue is not collected;
//! instead, as on Linux, a user other than root may not send more files
//! once it has more in flight than its descriptor limit, which bounds what
//! such cycles can pin.

use alloc::{
    collections::{BTreeMap, VecDeque},
    format,
    string::String,
    sync::{Arc, Weak},
    vec::Vec,
};
use core::{
    fmt::Write,
    sync::atomic::{AtomicU64, AtomicUsize, Ordering},
    time::Duration,
};

use abi::{Errno, Ioctl, Signal, Ucred};
use cred::Capability;
use landlock::{Domain, Scope};
use vfs::{FileOps, OpenFile, OwnedInode, Path, PollEvents, PollHead};

use crate::{
    fs::nameless::socket_inode,
    namespace::{Identity, Net, NetNs},
    netdev::{ioctl, socket::Control},
    poll::Head,
    process::{
        self, current,
        signal::{self, Restart, SI_USER},
        Process,
    },
    stamp::Stamps,
    sync::IrqSpinLock,
    uaccess,
};

/// Linux's default `SO_SNDBUF` and `SO_RCVBUF`.
pub const DEFAULT_BUFFER: usize = 212_992;
/// The largest `SO_SNDBUF` and `SO_RCVBUF` before doubling, Linux's
/// `wmem_max`.
pub const MAX_BUFFER: usize = 212_992;
/// The smallest send buffer, Linux's `SOCK_MIN_SNDBUF`.
pub const MIN_BUFFER: usize = 4_608;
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
}

/// A socket name as a program spells it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum Address {
    #[default]
    Unnamed,
    /// A filesystem path, without its NUL.
    Path(Vec<u8>),
    /// A name in the abstract namespace, without the leading NUL.
    Abstract(Vec<u8>),
}

/// Where a bound socket is found.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Key {
    /// The socket inode's address, which the bound socket keeps alive.
    Inode(usize),
    /// An abstract name, in the network namespace of this number. Sockets of
    /// each kind have names of their own.
    Abstract(u32, Kind, Vec<u8>),
}

/// Every socket of a network namespace by its inode number.
pub type Sockets = IrqSpinLock<BTreeMap<u64, Weak<Socket>>>;

static NAMES: IrqSpinLock<BTreeMap<Key, Weak<Socket>>> = IrqSpinLock::new(BTreeMap::new());

fn inode_key(path: &Path) -> Key {
    Key::Inode(Arc::as_ptr(path.inode()) as *const () as usize)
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
    data: Vec<u8>,
    /// How much of `data` a stream reader has taken.
    taken: usize,
    rights: Vec<Arc<OpenFile>>,
    /// Gives back the sender's count of files in flight when dropped.
    _in_flight: InFlight,
    _charge: Option<Charge>,
    cred: Sender,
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
#[derive(Clone)]
struct Peer {
    cred: Sender,
    process: Arc<Process>,
}

impl Peer {
    fn caller() -> Peer {
        Peer {
            cred: Sender::connecting(),
            process: current().process().clone(),
        }
    }
}

struct State {
    role: Role,
    address: Address,
    /// The socket inode of a path the socket is bound to.
    bound: Option<Path>,
    queue: VecDeque<Message>,
    /// What the queue's messages cost.
    queued: usize,
    send_buffer: usize,
    receive_buffer: usize,
    pass_cred: bool,
    stamps: Stamps,
    /// No more to read: `SHUT_RD`, or the peer's `SHUT_WR` or close.
    read_shut: bool,
    /// No more to write: `SHUT_WR`, or the peer's `SHUT_RD` or close.
    write_shut: bool,
    peer: Option<Peer>,
    /// What `SO_ERROR` takes.
    error: Option<Errno>,
    closed: bool,
}

impl State {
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
}

pub struct Socket {
    me: Weak<Socket>,
    kind: Kind,
    net: NetNs,
    /// The Landlock domain of the thread that made it.
    domain: Option<Domain>,
    state: IrqSpinLock<State>,
    /// What the datagrams it sent that nobody has read take of their queues.
    outstanding: Arc<AtomicUsize>,
    head: Arc<Head>,
    inode: OwnedInode,
}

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
pub struct Received {
    /// Bytes copied to the buffer.
    pub copied: usize,
    /// The whole message's length, larger than `copied` when it was cut.
    pub length: usize,
    pub rights: Vec<Arc<OpenFile>>,
    /// The sender's credentials, when the socket passes them.
    pub cred: Option<Sender>,
    /// Who sent it; see [`Socket::sender`].
    from: Address,
    /// When the message came, when the socket tells so. A stream has none.
    pub stamp: Option<Control>,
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
    pub process: Identity,
    pub uid: u32,
    pub gid: u32,
}

impl Sender {
    /// The calling process, as a connection records it.
    fn connecting() -> Sender {
        let cred = process::cred();
        Sender {
            process: current().process().identity().clone(),
            uid: cred.euid,
            gid: cred.egid,
        }
    }

    /// The calling process, as a message says.
    pub fn sending() -> Sender {
        let cred = process::cred();
        Sender {
            process: current().process().identity().clone(),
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
        let socket = Arc::new_cyclic(|me| Socket {
            me: me.clone(),
            kind,
            net,
            domain: process::cred().domain.clone(),
            outstanding: Arc::new(AtomicUsize::new(0)),
            state: IrqSpinLock::new(State {
                role: Role::Unconnected,
                address: Address::Unnamed,
                bound: None,
                queue: VecDeque::new(),
                queued: 0,
                send_buffer: DEFAULT_BUFFER,
                receive_buffer: DEFAULT_BUFFER,
                pass_cred: false,
                stamps: Stamps::default(),
                read_shut: false,
                write_shut: false,
                peer: None,
                error: None,
                closed: false,
            }),
            head: Arc::new(Head::new()),
            inode: socket_inode(),
        });
        let mut all = socket.net.unix.lock();
        all.insert(socket.inode.ino, Arc::downgrade(&socket));
        drop(all);
        socket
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

    /// The key of the abstract name `name`.
    fn abstract_key(&self, name: &[u8]) -> Key {
        Key::Abstract(self.net.origin.inode, self.kind, name.to_vec())
    }

    /// `EPERM` if the Landlock domain of the caller keeps it from `other` for
    /// its abstract name, which no rule on files could allow. One that is the
    /// peer already was in reach when it became that.
    fn may_reach(&self, other: &Arc<Socket>) -> Result<(), Errno> {
        if !matches!(other.state.lock().address, Address::Abstract(_)) {
            return Ok(());
        }
        let scope = Scope::LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET;
        let kept = match &process::cred().domain {
            Some(domain) => domain.keeps_from(other.domain.as_ref(), scope),
            None => false,
        };
        if kept && !self.peer().is_some_and(|peer| Arc::ptr_eq(&peer, other)) {
            return Err(Errno::EPERM);
        }
        Ok(())
    }

    fn this(&self) -> Arc<Socket> {
        self.me.upgrade().expect("a socket is alive while in use")
    }

    /// An abstract name for a socket bound without one: five hex digits,
    /// as Linux picks.
    fn autobind_name(&self) -> Vec<u8> {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        loop {
            let number = NEXT.fetch_add(1, Ordering::Relaxed) & 0xfffff;
            let name = format!("{number:05x}").into_bytes();
            if !NAMES.lock().contains_key(&self.abstract_key(&name)) {
                return name;
            }
        }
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
        if !matches!(self.state.lock().address, Address::Unnamed) {
            return Err(Errno::EINVAL);
        }
        let address = match address {
            Address::Unnamed => Address::Abstract(self.autobind_name()),
            named => named,
        };
        let (key, bound) = match &address {
            Address::Path(path) => {
                let node = make_node(path).map_err(|err| match err {
                    Errno::EEXIST => Errno::EADDRINUSE,
                    other => other,
                })?;
                (inode_key(&node), Some(node))
            }
            Address::Abstract(name) => (self.abstract_key(name), None),
            Address::Unnamed => unreachable!("an unnamed bind picks a name"),
        };
        {
            let mut names = NAMES.lock();
            if names
                .get(&key)
                .is_some_and(|other| other.strong_count() > 0)
            {
                return Err(Errno::EADDRINUSE);
            }
            names.insert(key, self.me.clone());
        }
        let mut state = self.state.lock();
        state.address = address;
        state.bound = bound;
        Ok(())
    }

    pub fn address(&self) -> Address {
        self.state.lock().address.clone()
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
        let mut state = self.state.lock();
        if matches!(state.address, Address::Unnamed) {
            return Err(Errno::EINVAL);
        }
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
        if !self.kind.connected() {
            if target.state.lock().closed {
                return Err(Errno::ECONNREFUSED);
            }
            self.may_reach(&target)?;
            self.send_to(Some(target), None);
            return Ok(());
        }
        let client = Peer::caller();
        // It is in the namespace of who connects, as on Linux.
        let server = Socket::new(self.kind, self.net.clone());
        let pass_cred = target.pass_cred();
        {
            let mut state = server.state.lock();
            state.pass_cred = pass_cred;
            state.role = Role::Connected(self.this());
            state.peer = Some(client.clone());
        }
        let queued = |target: &Arc<Socket>| -> Result<Option<Peer>, Errno> {
            if target.state.lock().pending()?.is_none() {
                return Ok(None);
            }
            match self.state.lock().role {
                Role::Unconnected => {}
                Role::Listening { .. } => return Err(Errno::EINVAL),
                Role::Connected(_) | Role::Disconnected(_) => return Err(Errno::EISCONN),
            }
            self.may_reach(target)?;
            let mut state = target.state.lock();
            let listener = state.peer.clone();
            Ok(state.pending()?.map(|pending| {
                pending.push_back(server.clone());
                listener.unwrap_or_else(|| client.clone())
            }))
        };
        let listener = match queued(&target)? {
            Some(listener) => listener,
            None if nonblocking => return Err(Errno::EAGAIN),
            None => target
                .head
                .wait(WRITABLE, None, Restart::Sys, || queued(&target).transpose())?
                .expect("an untimed wait ends with a value")?,
        };
        server.state.lock().address = target.address();
        {
            let mut state = self.state.lock();
            state.role = Role::Connected(server);
            state.peer = Some(listener);
        }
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
        if lost.is_empty() {
            return;
        }
        // Files in the messages close here, outside every lock.
        drop(lost);
        self.head.notify(WRITABLE);
        let told = {
            let mut state = old.state.lock();
            let mutual =
                matches!(&state.role, Role::Connected(peer) if Arc::ptr_eq(peer, &self.this()));
            let told = mutual && !state.closed;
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
            match &mut self.state.lock().role {
                Role::Listening { pending, .. } => Ok(pending.pop_front()),
                _ => Err(Errno::EINVAL),
            }
        };
        let server = match next()? {
            Some(server) => server,
            None if nonblocking => return Err(Errno::EAGAIN),
            None => self
                .head
                .wait(READABLE, None, Restart::Sys, || next().transpose())?
                .expect("an untimed wait ends with a value")?,
        };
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
        let nonblocking = nonblocking || flags.dont_wait;
        let mut ancillary = ancillary;
        ancillary.in_flight = InFlight::charge(ancillary.rights.len())?;
        let result = match self.kind {
            Kind::Stream => self.send_stream(data, ancillary, nonblocking),
            Kind::SeqPacket => {
                if let Some(error) = self.take_error() {
                    return Err(error);
                }
                let peer = self.connected_peer()?;
                self.send_message(&peer, data, ancillary, nonblocking)
            }
            Kind::Datagram => {
                let target = match to {
                    Some(target) => {
                        self.may_reach(&target)?;
                        target
                    }
                    None => self.peer().ok_or(Errno::ENOTCONN)?,
                };
                let result = self.send_message(&target, data, ancillary, nonblocking);
                if result == Err(Errno::ECONNREFUSED) {
                    self.send_to(None, Some(&target));
                }
                result
            }
        };
        if self.kind == Kind::Stream && result == Err(Errno::EPIPE) && !flags.no_signal {
            raise_sigpipe();
        }
        result
    }

    /// The peer a connected socket sends to; `EPIPE` once it has gone or
    /// writing is shut down.
    fn connected_peer(&self) -> Result<Arc<Socket>, Errno> {
        let state = self.state.lock();
        if state.write_shut {
            return Err(Errno::EPIPE);
        }
        match &state.role {
            Role::Connected(peer) => Ok(peer.clone()),
            Role::Disconnected(_) => Err(Errno::EPIPE),
            _ => Err(Errno::ENOTCONN),
        }
    }

    fn message(data: &[u8], ancillary: Ancillary, from: Address) -> Message {
        Message {
            data: data.to_vec(),
            taken: 0,
            rights: ancillary.rights,
            _in_flight: ancillary.in_flight,
            _charge: None,
            cred: ancillary.cred.unwrap_or_else(Sender::sending),
            from,
            at: None,
        }
    }

    /// How much of the send buffer a message to `target` may use.
    fn limit(&self) -> usize {
        self.state.lock().send_buffer
    }

    fn send_stream(
        &self,
        data: &[u8],
        mut ancillary: Ancillary,
        nonblocking: bool,
    ) -> Result<usize, Errno> {
        let peer = self.connected_peer()?;
        if data.is_empty() {
            return Ok(0);
        }
        let limit = self.limit();
        let mut sent = 0;
        while sent < data.len() {
            // Takes as much of the rest as the peer's queue has room for.
            let mut push = || -> Result<Option<usize>, Errno> {
                if self.state.lock().write_shut {
                    return Err(Errno::EPIPE);
                }
                let mut state = peer.state.lock();
                if state.closed || state.read_shut {
                    return Err(Errno::EPIPE);
                }
                let room = limit.saturating_sub(state.queued + MESSAGE_OVERHEAD);
                let chunk = (data.len() - sent).min(STREAM_CHUNK).min(room);
                if chunk == 0 {
                    return Ok(None);
                }
                let part = &data[sent..sent + chunk];
                let ancillary = core::mem::take(&mut ancillary);
                let message = Self::message(part, ancillary, Address::Unnamed);
                state.queued += message.cost();
                state.queue.push_back(message);
                Ok(Some(chunk))
            };
            let pushed = match push() {
                Ok(None) if !nonblocking => self
                    .head
                    .wait(WRITABLE, None, Restart::Sys, || push().transpose())
                    .and_then(|pushed| pushed.transpose()),
                other => other,
            };
            match pushed {
                Ok(Some(chunk)) => {
                    sent += chunk;
                    peer.head.notify(READABLE);
                }
                Ok(None) if sent == 0 => return Err(Errno::EAGAIN),
                Err(err) if sent == 0 => return Err(err),
                Ok(None) | Err(_) => break,
            }
        }
        Ok(sent)
    }

    /// Sends one whole message to `target`, waiting for room for all of it.
    fn send_message(
        &self,
        target: &Arc<Socket>,
        data: &[u8],
        ancillary: Ancillary,
        nonblocking: bool,
    ) -> Result<usize, Errno> {
        let limit = self.limit();
        if data.len() > limit.saturating_sub(32) {
            return Err(Errno::EMSGSIZE);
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
        let me = self.this();
        let mut push = || -> Result<Option<()>, Errno> {
            if self.state.lock().write_shut {
                return Err(Errno::EPIPE);
            }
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
            if let Role::Connected(peer) = &state.role {
                if !self.kind.connected() && !Arc::ptr_eq(peer, &me) {
                    return Err(Errno::EPERM);
                }
            }
            if state.queued + charge > limit && !state.queue.is_empty() {
                return Ok(None);
            }
            state.queued += charge;
            let mut message = message.take().expect("a message is sent once");
            message.at = state.stamps.now();
            state.queue.push_back(message);
            Ok(Some(()))
        };
        match push()? {
            Some(()) => {}
            None if nonblocking => return Err(Errno::EAGAIN),
            None => {
                // Room in `target`'s queue is announced on its head.
                target
                    .head
                    .wait(WRITABLE, None, Restart::Sys, || push().transpose())?
                    .expect("an untimed wait ends with a value")?;
            }
        }
        target.head.notify(READABLE);
        Ok(data.len())
    }

    /// `recv` into `buf`, which waits for a message even without room for a
    /// byte of it.
    pub fn recv(&self, buf: &mut [u8], flags: Flags, nonblocking: bool) -> Result<Received, Errno> {
        let nonblocking = nonblocking || flags.dont_wait;
        let mut take = || -> Result<Option<Received>, Errno> {
            let mut state = self.state.lock();
            if matches!(state.role, Role::Unconnected | Role::Listening { .. }) {
                match self.kind {
                    Kind::Stream => return Err(Errno::EINVAL),
                    Kind::SeqPacket => return Err(Errno::ENOTCONN),
                    Kind::Datagram => {}
                }
            }
            if self.kind != Kind::Stream || state.queue.is_empty() {
                if let Some(err) = state.error.take() {
                    return Err(err);
                }
            }
            if state.queue.is_empty() {
                let ended = state.read_shut && (self.kind.connected() || !nonblocking);
                if ended {
                    return Ok(Some(Received {
                        copied: 0,
                        length: 0,
                        rights: Vec::new(),
                        cred: None,
                        from: Address::Unnamed,
                        stamp: None,
                    }));
                }
                return Ok(None);
            }
            let pass_cred = state.pass_cred;
            let received = match self.kind {
                Kind::Stream => take_stream(&mut state, buf, flags.peek),
                Kind::Datagram | Kind::SeqPacket => take_message(&mut state, buf, flags.peek),
            };
            Ok(Some(Received {
                cred: received.cred.filter(|_| pass_cred),
                ..received
            }))
        };
        let mut received = match take()? {
            Some(received) => received,
            None if nonblocking => return Err(Errno::EAGAIN),
            None => self
                .head
                .wait(READABLE, None, Restart::Sys, || take().transpose())?
                .expect("an untimed wait ends with a value")?,
        };
        // `MSG_WAITALL` on a stream keeps reading until the buffer is full.
        while flags.wait_all
            && !flags.peek
            && self.kind == Kind::Stream
            && received.copied > 0
            && received.copied < buf.len()
            && received.rights.is_empty()
        {
            self.drained();
            let rest = &mut buf[received.copied..];
            let more = match self.recv(
                rest,
                Flags {
                    wait_all: false,
                    ..flags
                },
                nonblocking,
            ) {
                Ok(more) => more,
                Err(_) => break,
            };
            if more.copied == 0 {
                break;
            }
            received.copied += more.copied;
            received.length = received.copied;
            received.rights = more.rights;
        }
        if !flags.peek {
            self.drained();
        }
        Ok(received)
    }

    /// The name of who sent what was received.
    pub fn sender(&self, received: &Received) -> Address {
        match self.kind {
            Kind::Stream if received.copied > 0 => self.peer_address().unwrap_or_default(),
            _ => received.from.clone(),
        }
    }

    /// The queue shrank: senders waiting for room in it may go on. Those of a
    /// stream wait at their own end.
    fn drained(&self) {
        if self.kind != Kind::Stream {
            self.head.notify(WRITABLE);
        }
        if let Some(peer) = self.peer() {
            peer.head.notify(WRITABLE);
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

    pub fn buffers(&self) -> (usize, usize) {
        let state = self.state.lock();
        (state.send_buffer, state.receive_buffer)
    }

    /// Sets the send or receive buffer to twice `size`, within Linux's
    /// limits.
    pub fn set_buffer(&self, send: bool, size: usize) {
        let size = (size.min(MAX_BUFFER) * 2).max(MIN_BUFFER);
        let mut state = self.state.lock();
        if send {
            state.send_buffer = size;
        } else {
            state.receive_buffer = size;
        }
        drop(state);
        self.head.notify(WRITABLE);
    }

    pub fn pass_cred(&self) -> bool {
        self.state.lock().pass_cred
    }

    pub fn set_pass_cred(&self, on: bool) {
        self.state.lock().pass_cred = on;
    }

    pub fn stamps(&self) -> Stamps {
        self.state.lock().stamps
    }

    pub fn set_stamps(&self, name: u32, on: bool) {
        self.state.lock().stamps.set(name, on);
    }

    /// `SO_PEERCRED`: the peer's credentials when it connected, or the
    /// creator's for a socket pair.
    pub fn peer_cred(&self) -> Option<Sender> {
        let state = self.state.lock();
        state.peer.as_ref().map(|peer| peer.cred.clone())
    }

    /// The process [`Socket::peer_cred`] is about, for `SO_PEERPIDFD`.
    pub fn peer_process(&self) -> Option<Arc<Process>> {
        let state = self.state.lock();
        state.peer.as_ref().map(|peer| peer.process.clone())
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
        let limit = state.send_buffer;
        drop(state);
        let writable = peer.is_none_or(|peer| {
            let peer = peer.state.lock();
            peer.closed || peer.queued + MESSAGE_OVERHEAD <= limit
        });
        if writable {
            events = events | WRITABLE;
        }
        events
    }

    /// The socket's file is closed: it leaves its name, its peer sees the
    /// connection end, and pending connections are reset. `reset` resets
    /// the peer's connection too, as for a connection never accepted.
    fn close(&self, reset: bool) {
        let (role, queue, bound_key) = {
            let mut state = self.state.lock();
            state.closed = true;
            state.read_shut = true;
            state.write_shut = true;
            let key = match (&state.address, &state.bound) {
                (_, Some(path)) => Some(inode_key(path)),
                (Address::Abstract(name), None) => Some(self.abstract_key(name)),
                _ => None,
            };
            state.queued = 0;
            (
                core::mem::replace(&mut state.role, Role::Unconnected),
                core::mem::take(&mut state.queue),
                key,
            )
        };
        if let Some(key) = bound_key {
            let mut names = NAMES.lock();
            if names
                .get(&key)
                .is_some_and(|socket| core::ptr::eq(socket.as_ptr(), self))
            {
                names.remove(&key);
            }
        }
        // Unread data resets the connection, as on Linux.
        let reset = reset || !queue.is_empty();
        // Descriptors in flight close here, outside every lock.
        drop(queue);
        match role {
            Role::Connected(peer) if self.kind.connected() => {
                peer.disconnected(reset, self.address())
            }
            Role::Connected(_) | Role::Unconnected | Role::Disconnected(_) => {}
            Role::Listening { pending, .. } => {
                for server in pending {
                    server.close(true);
                }
            }
        }
        self.head.notify(HANGUP);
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

/// Takes stream bytes into `buf` from the front of the queue, across
/// messages, stopping after one that carried descriptors.
fn take_stream(state: &mut State, buf: &mut [u8], peek: bool) -> Received {
    let mut copied = 0;
    let mut rights = Vec::new();
    let mut cred: Option<Sender> = None;
    let mut index = 0;
    while copied < buf.len() {
        let Some(message) = state.queue.get_mut(index) else {
            break;
        };
        if cred.as_ref().is_some_and(|cred| *cred != message.cred) {
            break;
        }
        cred = Some(message.cred.clone());
        let left = message.left();
        let count = left.len().min(buf.len() - copied);
        buf[copied..copied + count].copy_from_slice(&left[..count]);
        copied += count;
        let carried = !message.rights.is_empty();
        if peek {
            if carried {
                rights = message.rights.clone();
                break;
            }
            index += 1;
            continue;
        }
        rights.append(&mut message.rights);
        message.taken += count;
        if message.left().is_empty() {
            let message = state
                .queue
                .pop_front()
                .expect("the message is at the front");
            state.queued -= message.cost();
        }
        if carried {
            break;
        }
    }
    Received {
        copied,
        length: copied,
        rights,
        cred,
        from: Address::Unnamed,
        stamp: None,
    }
}

/// Takes the first message into `buf`, cut to its size.
fn take_message(state: &mut State, buf: &mut [u8], peek: bool) -> Received {
    let message = state.queue.front().expect("the queue is not empty");
    let copied = message.data.len().min(buf.len());
    buf[..copied].copy_from_slice(&message.data[..copied]);
    let (length, cred, from) = (
        message.data.len(),
        message.cred.clone(),
        message.from.clone(),
    );
    let stamp = state.stamps.told(message.at);
    let rights = if peek {
        message.rights.clone()
    } else {
        let message = state.queue.pop_front().expect("the queue is not empty");
        state.queued -= message.cost();
        message.rights
    };
    Received {
        copied,
        length,
        rights,
        cred: Some(cred),
        from,
        stamp,
    }
}

/// The socket bound at `address`, for `connect` and `sendto` on `from`.
pub fn find(
    from: &Socket,
    address: &Address,
    lookup: impl FnOnce(&[u8]) -> Result<Path, Errno>,
) -> Result<Arc<Socket>, Errno> {
    let key = match address {
        Address::Unnamed => return Err(Errno::EINVAL),
        Address::Path(path) => {
            let node = lookup(path)?;
            if node.file_type() != vfs::FileType::Socket {
                return Err(Errno::ECONNREFUSED);
            }
            inode_key(&node)
        }
        Address::Abstract(name) => from.abstract_key(name),
    };
    let found = NAMES.lock().get(&key).and_then(Weak::upgrade);
    let found = found
        .filter(|socket| !socket.state.lock().closed)
        .ok_or(Errno::ECONNREFUSED)?;
    if found.kind != from.kind {
        return Err(Errno::EPROTOTYPE);
    }
    Ok(found)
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

/// Every open socket of `net`, in the order they were made.
pub fn sockets(net: &Net) -> Vec<Arc<Socket>> {
    let all = net.unix.lock();
    let sockets: Vec<_> = all.values().filter_map(Weak::upgrade).collect();
    drop(all);
    sockets
        .into_iter()
        .filter(|s| !s.state.lock().closed)
        .collect()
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
                address: state.address.clone(),
                file: None,
                peer: None,
                pending: Vec::new(),
                receive_queue: 0,
                send_queue,
                shutdown: u8::from(state.read_shut) | u8::from(state.write_shut) << 1,
                memory: [state.queued, state.receive_buffer, state.send_buffer],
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
pub fn proc_unix(net: &Net) -> String {
    const ACCEPTS: u32 = 1 << 16;
    let mut out = String::from("Num       RefCount Protocol Flags    Type St Inode Path\n");
    for socket in sockets(net) {
        let shown = socket.shown();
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
                let _ = write!(out, " {}", String::from_utf8_lossy(path));
            }
            Address::Abstract(name) => {
                let name = String::from_utf8_lossy(name).replace('\0', "@");
                let _ = write!(out, " @{name}");
            }
        }
        out.push('\n');
    }
    out
}

impl Drop for Socket {
    fn drop(&mut self) {
        self.net.unix.lock().remove(&self.inode.ino);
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
        self.send(
            buf,
            Ancillary::default(),
            None,
            Flags::default(),
            file.nonblocking(),
        )
    }

    fn poll(&self, _file: &OpenFile) -> PollEvents {
        self.poll_events()
    }

    fn ioctl(&self, _file: &OpenFile, cmd: u32, arg: u64) -> vfs::Result<u64> {
        match Ioctl(cmd) {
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
