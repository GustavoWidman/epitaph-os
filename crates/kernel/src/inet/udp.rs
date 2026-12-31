//! UDP sockets, and the queue of received datagrams that UDP and raw
//! sockets share.
//!
//! A datagram is delivered under the lock of the one socket it is for,
//! found through the sharded port table; sending takes the sender's lock
//! only to read its addresses.
//!
//! What a socket sends to other machines takes part of its send buffer until
//! it is on the ring of a card, or dropped. A datagram for this machine is in
//! the queue of its receiver when the send returns, so it takes none.
//!
//! A [`tunnel`] has sockets of its own, which hand it what comes.

pub mod record;
pub mod tunnel;
pub mod turns;

use alloc::{
    collections::VecDeque,
    format,
    sync::{Arc, Weak},
    vec::Vec,
};
use core::{
    ffi::CStr,
    mem,
    net::{IpAddr, SocketAddr},
    sync::atomic::AtomicBool,
    time::Duration,
};

use abi::{Errno, Ioctl};
use buffer::Buffer;
use net::{
    charge, gso,
    ip::{self, Datagram, Route},
    run::Run,
    wire::{ethernet::ethertype, udp, Malformed},
    Bytes, Payload,
};
use vfs::{FileOps, OpenFile, OwnedInode, PollEvents, PollHead};

use self::tunnel::Tunnel;
use super::{
    destination,
    diag::Shown,
    errors::{self, Ear, Errors, Report, Sent, Verdict},
    filter::Filter,
    ports::{Held, Hold, Holder, Taker},
    stats::Stat,
    Arrival, Asked, Common, Family, Owner, Queue, Seen, TooLong,
};
use crate::{
    cgroup::PacketFilters,
    fs::nameless::socket_inode,
    namespace::{Net, NetNs},
    netdev::{ioctl, send_buffer::SendBuffer, socket::WRITABLE},
    poll::Head,
    process::{signal::Restart, with_cred},
    stamp::{self, Last, Stamps},
    sync::{IrqSpinLock, IrqSpinLockGuard},
    time, uaccess,
};

/// What a queued datagram costs besides its bytes, so that a flood of
/// empty datagrams fills the queue too.
pub(super) const OVERHEAD: usize = 256;

/// The largest payload of one datagram: what fits in an IPv4 datagram,
/// and in the 16-bit length of an IPv6 payload.
pub fn max_payload(dst: IpAddr) -> usize {
    match dst {
        IpAddr::V4(_) => 65_535 - 20 - udp::HEADER,
        IpAddr::V6(_) => 65_535 - udp::HEADER,
    }
}

const READABLE: PollEvents = PollEvents(PollEvents::IN.0 | PollEvents::RDNORM.0);

/// A received datagram.
pub struct Message {
    pub from: SocketAddr,
    pub arrival: Arrival,
    pub data: Payload,
}

impl Message {
    /// The datagrams that it is.
    fn run(&self) -> Run {
        let segment = self.arrival.segment.map(usize::from);
        Run::of(self.data.len(), segment)
    }
}

/// Datagrams in the order in which they came.
#[derive(Default)]
struct Row {
    messages: VecDeque<Message>,
    /// What they hold against the limit of who receives them.
    bytes: usize,
}

impl Row {
    fn push(&mut self, message: Message) {
        self.bytes += message.data.len() + OVERHEAD;
        self.messages.push_back(message);
    }

    fn pop(&mut self) -> Option<Message> {
        let message = self.messages.pop_front()?;
        self.bytes -= message.data.len() + OVERHEAD;
        Some(message)
    }

    /// Takes the first `len` bytes of the message at the front, which has more.
    fn split(&mut self, len: usize) -> Option<Message> {
        let front = self.messages.front_mut()?;
        let data = front.data.part(0..len);
        front.data.advance(len);
        self.bytes -= len;
        Some(Message { data, ..*front })
    }
}

/// Datagrams waiting to be read, within a byte limit.
#[derive(Default)]
pub struct Inbox {
    /// Those that a queue of a native program took and had no room for. They
    /// are before all others.
    first: Row,
    others: Row,
}

impl Inbox {
    /// Queues `message` unless that passes `limit`; false when dropped.
    pub fn push(&mut self, message: Message, limit: usize) -> bool {
        let cost = message.data.len() + OVERHEAD;
        if self.held() + cost > limit && !self.is_empty() {
            return false;
        }
        self.others.push(message);
        true
    }

    fn messages(&self) -> impl Iterator<Item = &Message> {
        self.first.messages.iter().chain(&self.others.messages)
    }

    /// The next datagram, or with `peek` a look at the one that the byte
    /// `offset` of the queue is in, from that byte on. Several that came as one
    /// are one here too if they are to stay `together`.
    pub fn take(&mut self, peek: bool, mut offset: usize, together: bool) -> Option<Message> {
        let mut message = if peek {
            let message = self.messages().find(|message| {
                let len = message.data.len();
                let is_in = offset == 0 || offset < len;
                offset -= if is_in { 0 } else { len };
                is_in
            })?;
            let mut data = message.data.clone();
            data.advance(offset);
            if !together {
                let each = message.run().each.max(1);
                data.truncate(each - offset % each);
            }
            Message { data, ..*message }
        } else {
            let row = match self.first.messages.is_empty() {
                true => &mut self.others,
                false => &mut self.first,
            };
            let run = row.messages.front()?.run();
            match run.count > 1 && !together {
                true => row.split(run.each)?,
                false => row.pop()?,
            }
        };
        if !together {
            message.arrival.segment = None;
        }
        Some(message)
    }

    pub fn is_empty(&self) -> bool {
        self.first.messages.is_empty() && self.others.messages.is_empty()
    }

    /// The length of the next datagram, for `FIONREAD`, or of all that came as
    /// one with it if they stay `together`.
    pub fn next_len(&self, together: bool) -> usize {
        let next = self.messages().next();
        next.map_or(0, |message| match together {
            true => message.data.len(),
            false => message.run().each,
        })
    }

    /// What the queue holds against its limit.
    pub fn held(&self) -> usize {
        self.first.bytes + self.others.bytes
    }

    /// The bytes queued, as `/proc/net/udp` counts them.
    pub fn queued(&self) -> usize {
        self.messages().map(|message| message.data.len()).sum()
    }
}

/// What a datagram receive got.
#[derive(Clone, Copy, Debug)]
pub struct Received {
    pub from: Option<SocketAddr>,
    pub arrival: Option<Arrival>,
    /// The bytes handed to the sink.
    pub copied: usize,
    /// The datagram's whole length.
    pub length: usize,
    /// In place of a datagram, where one was too long to go whole, and the MTU
    /// of the path there.
    pub path_mtu: Option<(SocketAddr, u32)>,
}

impl Received {
    /// Without a datagram: what `path_mtu` tells, or the end.
    pub fn nothing(path_mtu: Option<(SocketAddr, u32)>) -> Received {
        Received {
            from: path_mtu.map(|(to, _)| to),
            arrival: None,
            copied: 0,
            length: 0,
            path_mtu,
        }
    }
}

/// Hands up to `max` bytes of `data` to `sink`.
pub fn copy_out(
    data: &Payload,
    max: usize,
    sink: &mut dyn FnMut(&[u8]) -> Result<usize, Errno>,
) -> Result<usize, Errno> {
    let mut copied = 0;
    for piece in data.pieces() {
        if copied == max {
            break;
        }
        let take = piece.len().min(max - copied);
        let written = sink(&piece.as_slice()[..take])?;
        copied += written;
        if written < take {
            break;
        }
    }
    Ok(copied)
}

/// Flags a datagram receive acts on.
#[derive(Clone, Copy, Debug, Default)]
pub struct RecvFlags {
    pub peek: bool,
    pub dont_wait: bool,
}

/// Where a datagram goes, and how.
struct Way {
    src: SocketAddr,
    dst: SocketAddr,
    options: Common,
    path: super::Path,
    segment: u16,
}

/// A datagram that is being put together. Its first piece settles where it
/// goes and how, whatever becomes of the socket before the last one.
struct Outgoing {
    way: Way,
    data: Bytes,
}

/// What became of the data of a send.
enum Prepared<'a> {
    /// Its datagram is to be delivered.
    Leaves(Built<'a>),
    /// It is part of a datagram that waits for more.
    Waits,
    /// The send buffer has no room for it.
    NoRoom,
}

/// A datagram that is about to leave.
struct Built<'a> {
    queue: Queue<'a>,
    /// What the error queue gets once it has left, if the socket asked.
    left: Option<Left>,
}

/// That a datagram left, for the error queue.
struct Left {
    data: Vec<u8>,
    at: Duration,
    stamps: Stamps,
}

struct State {
    /// The bound address, in its own family: an IPv6 socket bound to an
    /// IPv4-mapped address holds the IPv4 one.
    local: Option<SocketAddr>,
    remote: Option<SocketAddr>,
    /// A connected unicast route that stays on this host. Any address,
    /// route or socket option change invalidates it.
    local_path: Option<super::Path>,
    ingress: crate::cgroup::DatagramCache,
    egress: crate::cgroup::DatagramCache,
    options: Common,
    inbox: Inbox,
    last: Last,
    errors: Errors,
    read_shut: bool,
    write_shut: bool,
    drops: u64,
    filter: Filter,
    /// The bound wildcard, while the socket has the address of a connection in
    /// its place.
    wildcard: Option<IpAddr>,
    /// The system picked the port, which a socket keeps only for its peer.
    picked: bool,
    /// `UDP_SEGMENT`: what a send has is cut into datagrams of this length,
    /// zero to send it as one.
    segment: u16,
    /// `UDP_GRO`: a receive may give several datagrams of one length.
    batches: bool,
    /// `UDP_CORK`: sends add to one datagram until it is off.
    cork: bool,
    /// The datagram that the sends so far have left to be added to.
    pending: Option<Outgoing>,
    /// The number of the next send whose time is told.
    next_id: u32,
}

impl State {
    /// The error queue, and what of the socket matters to it.
    fn errors(&mut self, family: Family) -> (&mut Errors, Ear<'_>) {
        let ear = Ear {
            family,
            options: &self.options,
            connected: self.remote.is_some(),
            room: self
                .options
                .receive_space()
                .saturating_sub(self.inbox.held()),
        };
        (&mut self.errors, ear)
    }
}

pub struct UdpSocket {
    me: Weak<UdpSocket>,
    pub family: Family,
    /// Who takes what comes, for a socket that no program has.
    tunnel: Option<Arc<dyn Tunnel>>,
    pub net: Net,
    /// What keeps the namespace going, for one that a program has.
    _hold: Option<NetNs>,
    group: Arc<PacketFilters>,
    groups: Option<Arc<[u32]>>,
    state: IrqSpinLock<State>,
    head: Arc<Head>,
    inode: OwnedInode,
    buffer: SendBuffer,
    /// A queue of a native program has it.
    is_served: AtomicBool,
}

fn protocol_name(family: Family) -> &'static CStr {
    match family {
        Family::V4 => c"UDP",
        Family::V6 => c"UDPv6",
    }
}

/// Puts `more` behind `data`, with room for as much again if it has to move.
fn join(data: &mut Bytes, more: &[u8]) {
    let taken = data.append(more);
    if taken == more.len() {
        return;
    }
    let mut whole = Buffer::new((data.len() + more.len()) * 2);
    whole.extend(data);
    whole.extend(&more[taken..]);
    *data = whole.freeze();
}

/// Whether the Landlock domain of the caller, if it has one, lets a socket
/// without a port take any: `EACCES` if it does not.
fn may_autobind() -> Result<(), Errno> {
    let right = landlock::Net::LANDLOCK_ACCESS_NET_BIND_UDP;
    with_cred(|cred| match &cred.domain {
        Some(domain) if !domain.allows_port(right, 0) => Err(Errno::EACCES),
        _ => Ok(()),
    })
}

impl UdpSocket {
    /// How much is in `queue`: of the next datagram, or of the one that is
    /// held back and those that wait on their way out.
    pub fn queued(&self, queue: super::Held) -> i32 {
        let state = self.state.lock();
        let bytes = match queue {
            super::Held::Received => state.inbox.next_len(state.batches),
            super::Held::Sent => {
                let pending = state.pending.as_ref().map_or(0, |packet| packet.data.len());
                pending + self.buffer.taken()
            }
        };
        bytes as i32
    }

    pub fn new(family: Family, owner: Owner, net: NetNs) -> Arc<UdpSocket> {
        let group = PacketFilters::current();
        UdpSocket::opened(family, owner, net, group, super::supplementary_groups())
    }

    /// A socket whose opener is in `group` and has the supplementary `groups`.
    pub fn opened(
        family: Family,
        owner: Owner,
        net: NetNs,
        group: Arc<PacketFilters>,
        groups: Option<Arc<[u32]>>,
    ) -> Arc<UdpSocket> {
        Arc::new_cyclic(|me| UdpSocket {
            groups,
            ..UdpSocket::bare(
                me,
                family,
                owner,
                (Net::clone(&net), Some(net)),
                group,
                socket_inode(protocol_name(family)),
            )
        })
    }

    /// A socket of `net` that keeps it going if it has a hold on it, with the
    /// filters of `group`.
    fn bare(
        me: &Weak<UdpSocket>,
        family: Family,
        owner: Owner,
        (net, hold): (Net, Option<NetNs>),
        group: Arc<PacketFilters>,
        inode: OwnedInode,
    ) -> UdpSocket {
        let head = Arc::new(Head::new());
        UdpSocket {
            me: me.clone(),
            family,
            tunnel: None,
            net,
            _hold: hold,
            group,
            groups: None,
            state: IrqSpinLock::new(State {
                local: None,
                remote: None,
                local_path: None,
                ingress: Default::default(),
                egress: Default::default(),
                options: Common::with_buffers(family, owner),
                inbox: Inbox::default(),
                last: Last::default(),
                errors: Errors::default(),
                read_shut: false,
                write_shut: false,
                drops: 0,
                filter: Filter::default(),
                wildcard: None,
                picked: false,
                segment: 0,
                batches: false,
                cork: false,
                pending: None,
                next_id: 0,
            }),
            inode,
            buffer: SendBuffer::new(&head),
            head,
            is_served: AtomicBool::new(false),
        }
    }

    /// What the socket has of a port with the address `addr`.
    fn hold(&self, state: &State, addr: IpAddr) -> Hold {
        state.options.hold(self.family, addr)
    }

    /// Takes a port for the address that `wants` says, an ephemeral one for port
    /// 0. The search for that can take long, so the socket is not locked
    /// meanwhile. If another thread changes it, that thread was first and `wants`
    /// is asked again.
    fn with_port(
        &self,
        wants: impl Fn(&State) -> Result<Option<SocketAddr>, Errno>,
    ) -> Result<IrqSpinLockGuard<'_, State>, Errno> {
        let tables = &self.net.inet;
        loop {
            let state = self.state.lock();
            let Some(addr) = wants(&state)? else {
                return Ok(state);
            };
            let hold = self.hold(&state, addr.ip());
            let own = state.options.port_range;
            let is_named = addr.port() != 0;
            let locked = is_named.then_some(state);
            let holder = Holder {
                hold,
                // A socket with a peer has its port.
                remote: None,
                socket: self.me.clone(),
            };
            let range = &tables.range;
            let taker = match self.tunnel {
                Some(_) => Taker::Kernel,
                None => Taker::Datagram,
            };
            let port = (tables.udp).bind(addr.port(), holder, own, range, taker);
            let mut state = locked.unwrap_or_else(|| self.state.lock());
            if is_named || wants(&state) == Ok(Some(addr)) && self.hold(&state, addr.ip()) == hold {
                state.local = Some(SocketAddr::new(addr.ip(), port?));
                state.picked = !is_named;
                return Ok(state);
            }
            drop(state);
            if let Ok(port) = port {
                (tables.udp).remove(SocketAddr::new(addr.ip(), port), self, Held::Own);
            }
        }
    }

    /// Locks the socket once it has a port, which the system picks if a program
    /// did not. As on Linux that comes before all else that can fail.
    fn autobound(&self) -> Result<IrqSpinLockGuard<'_, State>, Errno> {
        self.with_port(|state| match state.local {
            Some(local) if local.port() != 0 => Ok(None),
            local => {
                may_autobind()?;
                let any = SocketAddr::new(self.family.any(), 0);
                Ok(Some(local.unwrap_or(any)))
            }
        })
        .map_err(|error| match error {
            Errno::EADDRINUSE => Errno::EAGAIN,
            error => error,
        })
    }

    pub fn bind(&self, addr: SocketAddr) -> Result<(), Errno> {
        let may = |state: &State| match state.local {
            Some(local) if local.port() != 0 => Err(Errno::EINVAL),
            _ => Ok(Some(addr)),
        };
        {
            let mut state = self.state.lock();
            if state.options.no_port && addr.port() == 0 {
                may(&state)?;
                state.local = Some(addr);
                return Ok(());
            }
        }
        self.with_port(may).map(drop)
    }

    /// `connect`: `None` dissolves the association, as `AF_UNSPEC` does.
    pub fn connect(&self, remote: Option<SocketAddr>) -> Result<(), Errno> {
        let Some(remote) = remote else {
            return self.disconnect();
        };
        let mut state = self.autobound()?;
        state.local_path = None;
        let remote = destination(remote);
        let mut local = state.local.expect("bound");
        let flow = state.options.flow(ip::UDP, local, remote);
        let path = state.options.path(&self.net, flow)?;
        if path.broadcast && !state.options.broadcast {
            return Err(Errno::EACCES);
        }
        let source = match local.ip() {
            ip if ip.is_unspecified() || ip.is_ipv4() != remote.is_ipv4() => Some(path.source()?),
            _ => None,
        };
        let wildcard = match local.ip() {
            ip if ip.is_unspecified() => Some(ip),
            _ => state.wildcard,
        };
        if let Some(source) = source {
            // The address the connection sends from, as `getsockname`
            // then reports it.
            local.set_ip(source);
        }
        let ports = &self.net.inet.udp;
        let peers = (state.remote, Some(remote));
        ports.reconnect(local.port(), self, peers, |hold| {
            if wildcard.is_some() {
                // Without a bound address the socket takes what comes to that
                // one alone.
                hold.addr = local.ip();
            }
        })?;
        state.wildcard = wildcard;
        state.local = Some(local);
        state.remote = Some(remote);
        state.errors.pending = None;
        Ok(())
    }

    /// Leaves the peer, and with it what the program did not bind the socket to.
    /// The interface goes too, as on Linux.
    fn disconnect(&self) -> Result<(), Errno> {
        let mut state = self.state.lock();
        state.local_path = None;
        if let Some(local) = state.local {
            let address = state.wildcard.unwrap_or(local.ip());
            let mut port = local.port();
            if state.picked {
                self.give_back(&state, local);
                port = 0;
            } else {
                let peers = (state.remote, None);
                let ports = &self.net.inet.udp;
                ports.reconnect(port, self, peers, |hold| {
                    (hold.addr, hold.device) = (address, 0);
                })?;
            }
            state.local = Some(SocketAddr::new(address, port));
            state.wildcard = None;
        }
        state.remote = None;
        state.options.device = 0;
        Ok(())
    }

    /// Gives back the port of `local`, which the socket has.
    fn give_back(&self, state: &State, local: SocketAddr) {
        let ports = &self.net.inet.udp;
        match state.remote {
            Some(peer) => ports.remove_connected(local.port(), self, peer),
            None => ports.remove(local, self, Held::Own),
        }
    }

    /// Has `change` change what the socket has of its port, if it has one.
    fn change_hold(&self, state: &State, change: impl FnOnce(&mut Hold)) -> Result<(), Errno> {
        let Some(local) = state.local.filter(|local| local.port() != 0) else {
            return Ok(());
        };
        let peers = (state.remote, state.remote);
        let ports = &self.net.inet.udp;
        ports.reconnect(local.port(), self, peers, change)
    }

    /// `SO_BINDTODEVICE`
    pub fn bind_device(&self, device: u32) -> Result<(), Errno> {
        let mut state = self.state.lock();
        state.local_path = None;
        state.options.device = device;
        self.change_hold(&state, |hold| hold.device = device)
    }

    /// `UDP_SEGMENT`
    pub fn segment(&self) -> u16 {
        self.state.lock().segment
    }

    pub fn set_segment(&self, segment: u16) {
        self.state.lock().segment = segment;
    }

    /// `UDP_GRO`
    pub fn takes_batches(&self) -> bool {
        self.state.lock().batches
    }

    pub fn take_batches(&self, batches: bool) {
        self.state.lock().batches = batches;
    }

    pub fn cork(&self) -> bool {
        self.state.lock().cork
    }

    /// Turned off, it sends the datagram that waits for more. Nobody hears
    /// if that fails.
    pub fn set_cork(&self, on: bool) {
        let mut state = self.state.lock();
        state.cork = on;
        if !on {
            if let Some(outgoing) = state.pending.take() {
                let _ = self.transmit(outgoing, state);
            }
        }
    }

    /// Whether a datagram waits for more, so that what the next send says
    /// besides its data does not count.
    pub fn pending(&self) -> bool {
        self.state.lock().pending.is_some()
    }

    /// Drops the datagram that waits for more.
    pub fn discard(&self) {
        self.state.lock().pending = None;
    }

    /// Sends `data` to `to`, or to the connected peer, as `asked`: as one
    /// datagram, or as several in one packet that is cut as late as it can
    /// be. With `more` or under a cork it waits for the sends that follow,
    /// and after such a send `data` goes with what is there already.
    /// It waits for room in the send buffer unless `nonblocking`.
    pub fn send(
        &self,
        mut data: Bytes,
        to: Option<SocketAddr>,
        asked: &Asked,
        more: bool,
        nonblocking: bool,
    ) -> Result<usize, Errno> {
        let ready = || {
            let state = self.state.lock();
            let is_over = state.errors.pending.is_some() || state.write_shut;
            is_over || self.buffer.has_room(state.options.send_space())
        };
        let timeout = || self.state.lock().options.send_timeout;
        let length = data.len();
        let send = || self.try_send(&mut data, to, asked, more);
        self.buffer.send(nonblocking, timeout, ready, send)?;
        Ok(length)
    }

    /// [`Self::send`] if there is room for it, or `false`, which leaves `data`
    /// where it is.
    fn try_send(
        &self,
        data: &mut Bytes,
        to: Option<SocketAddr>,
        asked: &Asked,
        more: bool,
    ) -> Result<bool, Errno> {
        match self.prepare(data, to, asked, more)? {
            Prepared::Leaves(built) => self.deliver_built(built)?,
            Prepared::Waits => {}
            Prepared::NoRoom => return Ok(false),
        }
        Ok(true)
    }

    /// Makes the datagram of [`Self::try_send`], or adds to the one that waits.
    /// It is never inlined, so that what it works the route out with is off the
    /// stack when the datagram leaves.
    #[inline(never)]
    fn prepare(
        &self,
        data: &mut Bytes,
        to: Option<SocketAddr>,
        asked: &Asked,
        more: bool,
    ) -> Result<Prepared<'_>, Errno> {
        let mut state = self.autobound()?;
        if let Some(error) = state.errors.pending.take() {
            return Err(error);
        }
        if state.write_shut {
            return Err(Errno::EPIPE);
        }
        // The first piece of a datagram waits for room, for all of them.
        let is_first = state.pending.is_none();
        let mut outgoing = if let Some(mut first) = state.pending.take() {
            join(&mut first.data, data);
            first
        } else {
            Outgoing {
                way: self.way(&mut state, to, asked)?,
                data: mem::take(data),
            }
        };
        let Way {
            dst, options, path, ..
        } = &outgoing.way;
        let whole = outgoing.data.len();
        if whole > max_payload(dst.ip()) {
            if dst.is_ipv4() && whole > usize::from(u16::MAX) {
                return Err(Errno::EMSGSIZE);
            }
            let too_long = options.no_packet(path, true);
            return Err(self.too_long(state, *dst, too_long));
        }
        let most = state.options.send_space();
        if is_first && self.net.may_wait(path) && !self.buffer.has_room(most) {
            *data = mem::take(&mut outgoing.data);
            return Ok(Prepared::NoRoom);
        }
        if more || state.cork {
            state.pending = Some(outgoing);
            return Ok(Prepared::Waits);
        }
        self.build(outgoing, state).map(Prepared::Leaves)
    }

    /// The way of a datagram to `to`, or to the connected peer, as `asked`.
    #[inline]
    fn way(&self, state: &mut State, to: Option<SocketAddr>, asked: &Asked) -> Result<Way, Errno> {
        // Only the connected destination without per-message routing
        // overrides can use a route saved by an earlier send.
        let connected = to.is_none()
            && asked.source.is_none()
            && asked.device.is_none()
            && asked.wishes.mark.is_none()
            && asked.tos.is_none()
            && !state.options.freebind;
        let segment = asked.segment.unwrap_or(state.segment);
        if let Some(path) = state
            .local_path
            .filter(|p| connected && p.local == Some(self.net.generation()))
        {
            return Ok(Way {
                src: state.local.expect("connected"),
                dst: state.remote.expect("connected"),
                options: asked.over(state.options),
                path,
                segment,
            });
        }
        let dst = match to {
            Some(to) => destination(to),
            None => state.remote.ok_or(Errno::EDESTADDRREQ)?,
        };
        if dst.port() == 0 {
            return Err(Errno::EINVAL);
        }
        let options = asked.over(state.options);
        let local = state.local.expect("bound");
        let mut bound = local;
        if let Some(source) = asked.source.filter(|ip| !ip.is_unspecified()) {
            bound.set_ip(source);
        }
        if asked.source.is_some() || options.freebind {
            options.check_source(&self.net, bound.ip())?;
        }
        let flow = options.flow(ip::UDP, bound, dst);
        let path = options.path(&self.net, flow)?;
        if path.broadcast && !options.broadcast {
            return Err(Errno::EACCES);
        }
        let src = match bound.ip() {
            _ if dst.ip().is_multicast() => match flow.src {
                Some(source) => source,
                None => path.source()?,
            },
            ip if ip.is_unspecified() || ip.is_multicast() => path.source()?,
            ip if path.source != Some(ip) && self.net.is_broadcast(ip) => path.source()?,
            ip if ip.is_ipv4() == dst.is_ipv4() => ip,
            _ => return Err(Errno::ENETUNREACH),
        };
        if connected && path.local.is_some() && src == local.ip() && !dst.ip().is_multicast() {
            state.local_path = Some(path);
        }
        Ok(Way {
            src: SocketAddr::new(src, local.port()),
            dst,
            options,
            path,
            segment,
        })
    }

    /// Builds the datagram and delivers it, without the lock of the socket.
    fn transmit(
        &self,
        outgoing: Outgoing,
        state: IrqSpinLockGuard<'_, State>,
    ) -> Result<(), Errno> {
        let built = self.build(outgoing, state)?;
        self.deliver_built(built)
    }

    /// Delivers a datagram, and notes when it left if the socket asked for that.
    fn deliver_built(&self, built: Built) -> Result<(), Errno> {
        let Built { queue, left } = built;
        queue.send()?;
        if let Some(Left { data, at, stamps }) = left {
            self.sent(data, at, stamps);
        }
        Ok(())
    }

    /// Releases the socket and builds the packet of a datagram.
    #[inline(never)]
    fn build(
        &self,
        Outgoing { way, data }: Outgoing,
        state: IrqSpinLockGuard<'_, State>,
    ) -> Result<Built<'_>, Errno> {
        let mut queue = Queue::new(&self.net);
        let left = self.build_in(&mut queue, &way, Payload::from_bytes(data), state)?;
        Ok(Built { queue, left })
    }

    /// [`Self::build`] for the end of `out`. Returns what the error queue gets
    /// once it has left.
    #[inline]
    fn build_in(
        &self,
        out: &mut Queue,
        way: &Way,
        data: Payload,
        mut state: IrqSpinLockGuard<'_, State>,
    ) -> Result<Option<Left>, Errno> {
        let &Way {
            src,
            dst,
            ref options,
            path,
            segment,
        } = way;
        let length = data.len();
        let ip_header = if dst.is_ipv4() { 20 } else { 40 };
        let size = usize::from(segment);
        let segment = (size != 0 && length > size).then_some(size);
        let largest = ip_header + udp::HEADER + segment.unwrap_or(length);
        if size != 0 && largest > options.mtu(&path) {
            return Err(Errno::EMSGSIZE);
        }
        if segment.is_some_and(|size| length.div_ceil(size) > gso::MOST_DATAGRAMS) {
            return Err(Errno::EINVAL);
        }
        let no_check = state.options.no_check && dst.is_ipv4();
        if no_check && size != 0 {
            return Err(Errno::EINVAL);
        }
        let dont_fragment = match options.forbids_cutting(&path, largest, true) {
            Ok(forbids) => forbids,
            Err(too_long) => return Err(self.too_long(state, dst, too_long)),
        };
        let route = Route {
            src: src.ip(),
            dst: dst.ip(),
            ttl: options.ttl_to(dst.ip(), &path),
            tos: options.tos,
            dont_fragment,
            offload: true,
        };
        out.net.inet.stats.count(route.dst.is_ipv6(), Stat::UdpOut);
        // Take the output hook decision once. With no rewriting rules
        // the socket already knows the exact IP header and length.
        let verdict = if state.remote == Some(dst) && !out.is_filtered_leaving() {
            self.group.send_udp(
                &mut state.egress,
                &bpf::skb::Flow {
                    src: route.src,
                    dst: route.dst,
                    interface: path.oif,
                },
                ip_header + udp::HEADER + length,
            )
        } else {
            None
        };
        let seen = state.options.seen(state.local.map(|local| local.ip()));
        drop(state);
        if verdict == Some(false) {
            return Err(Errno::EPERM);
        }
        let mut sender = options.sender(
            &path,
            match verdict {
                None => self.group.for_sending(),
                Some(_) => None,
            },
            &self.groups,
        );
        sender.checked = verdict.is_some();
        sender.socket = Some(seen);
        let (src_port, dst_port) = (src.port(), dst.port());
        let mut header = [0u8; udp::HEADER];
        udp::Header {
            src_port,
            dst_port,
            length: udp::HEADER + length,
            checksum: 0,
        }
        .emit(&mut header);
        let mut packet = ip::build(&route, ip::UDP, &header, 6, data);
        if no_check {
            // No device is to fill it in: 0 says that there is none.
            packet.checksum = net::bytes::Checksum::Valid;
        }
        packet.gso = segment.map(|size| size as u16);
        if self.net.may_wait(&path) {
            let cost = match segment {
                Some(_) => charge::size_of(0) + packet.len(),
                None => charge::size_of_pieces(packet.len(), path.mtu),
            };
            packet.charge = Some(self.buffer.charge(cost));
        }
        let left = options.stamps.transmit().then(|| {
            let data = if options.stamps.only_time() {
                Vec::new()
            } else {
                // `lo` gives its packets an Ethernet header.
                let mut ethernet = [0u8; 14];
                let kind = match dst.is_ipv4() {
                    true => ethertype::IPV4,
                    false => ethertype::IPV6,
                };
                ethernet[12..].copy_from_slice(&kind.to_be_bytes());
                let header = match path.local.is_some() {
                    true => &ethernet[..],
                    false => &[],
                };
                net::View::new(header, &packet).copy(usize::MAX)
            };
            Left {
                data,
                at: time::realtime(),
                stamps: options.stamps,
            }
        });
        out.send_from(packet, sender);
        Ok(left)
    }

    /// The error of a datagram for `dst` that is `too_long`, which goes on the
    /// error queue too.
    #[cold]
    fn too_long(
        &self,
        mut state: IrqSpinLockGuard<'_, State>,
        dst: SocketAddr,
        too_long: TooLong,
    ) -> Errno {
        // An unconnected socket of IPv4 has no port to tell of.
        let port = match state.remote {
            None if dst.is_ipv4() => 0,
            _ => dst.port(),
        };
        let (errors, ear) = state.errors(self.family);
        if errors.refuse(&ear, SocketAddr::new(dst.ip(), port), too_long) {
            let events = errors::events(&state.options);
            drop(state);
            self.head.notify(events);
        }
        Errno::EMSGSIZE
    }

    /// Puts on the error queue that the packet with `data` left at `at`, as
    /// `stamps` asks.
    #[cold]
    fn sent(&self, data: Vec<u8>, at: Duration, stamps: Stamps) {
        let Some(stamp) = stamps.software(Some(at)) else {
            return;
        };
        let mut state = self.state.lock();
        let id = match stamps.id() {
            true => state.next_id,
            false => 0,
        };
        state.next_id = state.next_id.wrapping_add(stamps.id().into());
        let (errors, ear) = state.errors(self.family);
        errors.left(&ear, data, stamp, id);
        let events = errors::events(&state.options);
        drop(state);
        self.head.notify(events);
    }

    /// Drops what the error queue has of errors.
    pub fn forget_errors(&self) {
        self.state.lock().errors.forget();
    }

    /// Takes the next entry of the error queue, `EAGAIN` without one.
    pub fn recv_error(&self) -> Result<Sent, Errno> {
        self.state.lock().errors.take()
    }

    /// Receives one datagram, handing up to `max` bytes of it to `sink`.
    pub fn recv(
        &self,
        max: usize,
        flags: RecvFlags,
        nonblocking: bool,
        sink: &mut dyn FnMut(&[u8]) -> Result<usize, Errno>,
    ) -> Result<Received, Errno> {
        let waits = !nonblocking && !flags.dont_wait;
        let mut path_mtu = None;
        let mut take = || -> Option<Result<Option<Message>, Errno>> {
            let mut state = self.state.lock();
            let tells = state.options.tells;
            path_mtu = state.errors.take_path(tells);
            if path_mtu.is_some() {
                return Some(Ok(None));
            }
            if let Some(error) = state.errors.pending.take() {
                return Some(Err(error));
            }
            let offset = state.options.peek_start(flags.peek);
            let together = state.batches;
            if let Some(message) = state.inbox.take(flags.peek, offset, together) {
                let state = &mut *state;
                let length = message.data.len();
                let read = if flags.peek { length.min(max) } else { length };
                state.options.read_bytes(flags.peek, read);
                let stamps = state.options.stamps;
                stamps.read(&mut state.last, message.arrival.at);
                if !flags.peek {
                    let stats = &self.net.inet.stats;
                    stats.count(message.arrival.to.is_ipv6(), Stat::UdpIn);
                }
                return Some(Ok(Some(message)));
            }
            // Only who would wait learns that no more is read.
            (state.read_shut && waits).then_some(Ok(None))
        };
        let message = match take() {
            Some(result) => result?,
            None if !waits => return Err(Errno::EAGAIN),
            None => {
                let deadline = self.receive_deadline();
                self.head
                    .wait(READABLE, deadline, Restart::unless_timed(deadline), take)?
                    .ok_or(Errno::EAGAIN)??
            }
        };
        let Some(message) = message else {
            return Ok(Received::nothing(path_mtu));
        };
        let copied = copy_out(&message.data, max, sink)?;
        Ok(Received {
            from: Some(message.from),
            arrival: Some(message.arrival),
            copied,
            length: message.data.len(),
            path_mtu: None,
        })
    }

    fn receive_deadline(&self) -> Option<crate::time::Instant> {
        let timeout = self.state.lock().options.receive_timeout;
        timeout.map(|timeout| crate::time::now() + timeout)
    }

    /// A datagram for this socket, which ran over interface `came_by`.
    fn deliver(&self, datagram: &Datagram, came_by: u32, mut message: Message) {
        let end = datagram.upper + udp::HEADER + message.data.len();
        let queued = {
            let mut state = self.state.lock();
            let allow = if state.remote.is_some() {
                self.group
                    .receive_udp(&mut state.ingress, datagram, came_by)
            } else {
                self.group.receive(datagram, came_by)
            };
            if !allow {
                return;
            }
            let limit = state.options.receive_space();
            let keep =
                state
                    .filter
                    .keep_datagram(&self.net, datagram, datagram.upper..end, came_by);
            message.data.truncate(keep.saturating_sub(udp::HEADER));
            message.arrival.at = state.options.stamps.now();
            message.arrival.drops = state.drops as u32;
            let count = message.run().count;
            let wanted = keep != 0 && !state.read_shut;
            let queued = wanted && state.inbox.push(message, limit);
            if !queued {
                state.drops += count as u64;
                let stats = &self.net.inet.stats;
                let v6 = datagram.dst.is_ipv6();
                stats.count(v6, Stat::UdpInErrors);
                if wanted {
                    stats.count(v6, Stat::UdpReceiveBufferErrors);
                }
            }
            queued
        };
        if queued {
            self.head.notify(READABLE);
        }
    }

    pub fn shutdown(&self, how: u32) -> Result<(), Errno> {
        use abi::socket::{SHUT_RD, SHUT_RDWR, SHUT_WR};
        let mut state = self.state.lock();
        if how > SHUT_RDWR {
            return Err(Errno::EINVAL);
        }
        if state.remote.is_none() {
            return Err(Errno::ENOTCONN);
        }
        state.read_shut |= how != SHUT_WR;
        state.write_shut |= how != SHUT_RD;
        drop(state);
        self.head.notify(READABLE | WRITABLE | PollEvents::RDHUP);
        Ok(())
    }

    pub fn local_address(&self) -> SocketAddr {
        let state = self.state.lock();
        state
            .local
            .unwrap_or_else(|| SocketAddr::new(self.family.any(), 0))
    }

    pub fn group(&self) -> &Arc<crate::cgroup::PacketFilters> {
        &self.group
    }

    /// What programs see of the socket.
    pub fn seen(&self) -> bpf::socket::Socket {
        let state = self.state.lock();
        let local = state.local.unwrap_or(SocketAddr::new(self.family.any(), 0));
        super::seen(self.family, ip::UDP, &state.options, local, state.remote)
    }

    pub fn peer_address(&self) -> Result<SocketAddr, Errno> {
        self.state.lock().remote.ok_or(Errno::ENOTCONN)
    }

    pub fn filter(&self) -> Filter {
        self.state.lock().filter.clone()
    }

    pub fn change_filter(
        &self,
        change: &mut dyn FnMut(&mut Filter) -> Result<(), Errno>,
    ) -> Result<(), Errno> {
        change(&mut self.state.lock().filter)
    }

    pub fn options(&self) -> Common {
        self.state.lock().options
    }

    pub fn set_options(&self, change: impl FnOnce(&mut Common)) {
        let mut state = self.state.lock();
        state.local_path = None;
        let id = state.options.stamps.id();
        let reuse = (state.options.reuseaddr, state.options.reuseport);
        let buffer = state.options.send_buffer;
        change(&mut state.options);
        let has_other_room = state.options.send_buffer != buffer;
        // A program can decide to share a port after binding it. Both
        // bind and receive look at the copy in the port table.
        let current = (state.options.reuseaddr, state.options.reuseport);
        if current != reuse {
            let _ = self.change_hold(&state, |hold| {
                (hold.reuseaddr, hold.reuseport) = current;
            });
        }
        if !id && state.options.stamps.id() {
            state.next_id = 0;
        }
        drop(state);
        if has_other_room {
            self.head.notify(WRITABLE);
        }
    }

    pub fn take_error(&self) -> Option<Errno> {
        self.state.lock().errors.pending.take()
    }

    /// Has the next call tell of `error`, as the one that took it tells of
    /// what came before.
    pub fn put_back_error(&self, error: Errno) {
        self.state.lock().errors.pending.get_or_insert(error);
    }

    fn poll_events(&self) -> PollEvents {
        let state = self.state.lock();
        let mut ready = PollEvents(0);
        if !state.inbox.is_empty() || state.read_shut {
            ready = ready | READABLE;
        }
        if state.read_shut {
            ready = ready | PollEvents::RDHUP;
        }
        if state.read_shut && state.write_shut {
            ready = ready | PollEvents::HUP;
        }
        if state.errors.any() {
            ready = ready | errors::events(&state.options);
        }
        if self.buffer.is_half_free(state.options.send_space()) {
            ready = ready | WRITABLE;
        }
        ready
    }

    fn release(&self) {
        self.net.inet.groups.close(&self.net, self.inode.ino);
        let state = self.state.lock();
        if let Some(local) = state.local {
            self.give_back(&state, local);
        }
    }

    /// What `ss` shows of the socket.
    pub fn shown(&self) -> Shown {
        let line = self.proc_entry();
        let state = self.state.lock();
        Shown {
            line,
            options: state.options,
            shutdown: u8::from(state.read_shut) | u8::from(state.write_shut) << 1,
            buffers: (state.options.receive_space(), state.options.send_space()),
            drops: state.drops as u32,
            timer: None,
            info: None,
        }
    }

    /// Bytes charged to the receive buffer, including datagram overhead.
    pub(super) fn buffered(&self) -> usize {
        self.state.lock().inbox.held()
    }

    /// A line of `/proc/net/udp`.
    pub fn proc_entry(&self) -> super::proc::SocketLine {
        let state = self.state.lock();
        super::proc::SocketLine {
            local: state
                .local
                .unwrap_or_else(|| SocketAddr::new(self.family.any(), 0)),
            remote: state
                .remote
                .unwrap_or_else(|| SocketAddr::new(self.family.any(), 0)),
            // `TCP_ESTABLISHED` for a connected socket, `TCP_CLOSE` else.
            state: if state.remote.is_some() { 1 } else { 7 },
            send_queue: self.buffer.taken() as u32,
            receive_queue: state.inbox.queued() as u32,
            uid: state.options.owner.uid,
            inode: self.inode.ino,
            v6: self.family == Family::V6,
        }
    }
}

/// The options and the own address of the socket that a datagram from
/// `remote` to `local` on interface `index` is for.
pub fn socket_for(net: &Net, local: SocketAddr, remote: SocketAddr, index: u32) -> Option<Seen> {
    let ports = &net.inet.udp;
    let socket = ports.lookup(local.port(), local.ip(), remote, Some(index), |_| true)?;
    let state = socket.state.lock();
    Some(state.options.seen(state.local.map(|local| local.ip())))
}

/// Reads `datagram`, one of IPv6 whose checksum is wrong: `Ok` if it has none
/// and is for a tunnel that takes such.
fn unsummed(
    net: &Net,
    datagram: &Datagram,
    index: u32,
) -> net::wire::Result<(udp::Header, Payload)> {
    let (header, data) = datagram.udp_unsummed()?;
    let from = SocketAddr::new(datagram.src, header.src_port);
    let reached = net.interface_reached(datagram.dst, index);
    let ports = &net.inet.udp;
    let socket = ports.lookup(header.dst_port, datagram.dst, from, Some(reached), |_| true);
    let tunnel = socket.as_ref().and_then(|socket| socket.tunnel.as_ref());
    match tunnel.is_some_and(|tunnel| tunnel.takes_unsummed()) {
        true => Ok((header, data)),
        false => Err(Malformed::Checksum),
    }
}

/// A datagram arriving for UDP on interface `index`, for filters on `came_by`.
pub fn input(
    datagram: &Datagram,
    index: u32,
    came_by: u32,
    group: bool,
    meta: &super::Meta,
    out: &mut Queue,
) {
    let (stats, v6) = (&out.net.inet.stats, datagram.dst.is_ipv6());
    let parts = match datagram.udp() {
        Err(Malformed::Checksum) if v6 => unsummed(out.net, datagram, index),
        parts => parts,
    };
    let (header, data) = match parts {
        Ok(parts) => parts,
        Err(error) => {
            stats.count(v6, Stat::UdpInErrors);
            if error == Malformed::Checksum {
                stats.count(v6, Stat::UdpInChecksumErrors);
            }
            return;
        }
    };
    let from = SocketAddr::new(datagram.src, header.src_port);
    let reached = out.net.interface_reached(datagram.dst, index);
    let ports = &out.net.inet.udp;
    let deliver = |socket: &UdpSocket, data| {
        let segment = datagram.packet.gso;
        let mut message = Message {
            from: super::scoped(from, reached),
            arrival: Arrival {
                port: header.dst_port,
                mark: meta.mark,
                priority: meta.priority,
                ..Arrival::of(datagram, reached)
            },
            data,
        };
        if datagram.packet.inner() != 0 {
            let tunnel = socket.tunnel.as_ref();
            if tunnel.is_some_and(|tunnel| tunnel.receive_whole(&message, datagram)) {
                return;
            }
            // Others get what a wire would have brought.
            for packet in gso::on_wire(&datagram.packet) {
                let Ok(one) = ip::parse(packet) else { return };
                let Ok((_, data)) = one.udp() else { return };
                let message = Message { data, ..message };
                match tunnel {
                    Some(tunnel) => tunnel.receive(message),
                    None => socket.deliver(&one, came_by, message),
                }
            }
            return;
        }
        if let Some(tunnel) = &socket.tunnel {
            message.arrival.segment = segment;
            return tunnel.receive(message);
        }
        match segment {
            Some(size) if !socket.is_served() && !socket.takes_batches() => {
                let segments = gso::segment(&datagram.packet, size.into());
                for packet in segments.unwrap_or_default() {
                    let Ok(one) = ip::parse(packet) else { return };
                    let Ok((_, data)) = one.udp() else { return };
                    socket.deliver(&one, came_by, Message { data, ..message });
                }
            }
            _ => {
                message.arrival.segment = segment;
                socket.deliver(datagram, came_by, message);
            }
        }
    };
    if group {
        let mut found = false;
        for socket in ports.recipients(header.dst_port, datagram.dst, from, index) {
            if datagram.dst.is_multicast()
                && !out.net.inet.groups.accepts(
                    socket.inode.ino,
                    index,
                    datagram.dst,
                    datagram.src,
                    socket.options().group_options(datagram.dst).all,
                )
            {
                continue;
            }
            found = true;
            deliver(&socket, data.clone());
        }
        if !found {
            stats.count(v6, Stat::UdpIgnoredMulti);
        }
    } else if let Some(socket) =
        ports.lookup(header.dst_port, datagram.dst, from, Some(reached), |_| true)
    {
        deliver(&socket, data);
    } else {
        stats.count(v6, Stat::UdpNoPorts);
        super::icmp::error(datagram, net::icmp::Error::Port, index, out);
    }
}

/// An ICMP message, `report`, says that a datagram from `local` of `net` to
/// `remote` with the `data` did not get there.
pub fn returned(
    net: &Net,
    (local, remote): (SocketAddr, SocketAddr),
    verdict: Verdict,
    report: &Report,
    data: &[u8],
) {
    let ports = &net.inet.udp;
    let socket = ports.lookup(local.port(), local.ip(), remote, None, |_| true);
    let Some(socket) = socket else {
        return;
    };
    let mut state = socket.state.lock();
    let v6 = remote.is_ipv6();
    let discover = state.options.discovery(v6);
    let Some(verdict) = errors::for_udp(verdict, discover, v6) else {
        return;
    };
    let (errors, ear) = state.errors(socket.family);
    if errors.hear(&ear, remote, verdict, report, data) {
        let events = errors::events(&state.options);
        drop(state);
        socket.head.notify(events);
    }
}

impl FileOps for UdpSocket {
    fn read(&self, file: &OpenFile, buf: &mut [u8]) -> vfs::Result<usize> {
        let mut at = 0;
        let received = self.recv(
            buf.len(),
            RecvFlags::default(),
            file.nonblocking(),
            &mut |bytes| {
                buf[at..at + bytes.len()].copy_from_slice(bytes);
                at += bytes.len();
                Ok(bytes.len())
            },
        )?;
        Ok(received.copied)
    }

    fn read_to(
        &self,
        file: &OpenFile,
        len: usize,
        sink: &mut dyn FnMut(&[u8]) -> vfs::Result<usize>,
    ) -> vfs::Result<usize> {
        Ok(self
            .recv(len, RecvFlags::default(), file.nonblocking(), sink)?
            .copied)
    }

    fn write(&self, file: &OpenFile, buf: &[u8]) -> vfs::Result<usize> {
        self.write_owned(file, Bytes::copy_from(buf))
    }

    fn write_owned(&self, file: &OpenFile, buf: Bytes) -> vfs::Result<usize> {
        self.send(buf, None, &Asked::default(), false, file.nonblocking())
    }

    fn poll(&self, _file: &OpenFile) -> PollEvents {
        self.poll_events()
    }

    fn ioctl(&self, _file: &OpenFile, cmd: u32, arg: u64) -> vfs::Result<u64> {
        if stamp::is_ioctl(cmd) {
            let at = {
                let state = &mut *self.state.lock();
                state.options.stamps.last(&mut state.last)
            };
            return stamp::ioctl(cmd, arg, at);
        }
        match Ioctl(cmd) {
            Ioctl::TIOCOUTQ => {
                uaccess::write(arg, &self.queued(super::Held::Sent))?;
                Ok(0)
            }
            Ioctl::FIONREAD => {
                uaccess::write(arg, &self.queued(super::Held::Received))?;
                Ok(0)
            }
            _ => ioctl::ioctl(&self.net, cmd, arg, ioctl::Scope::Inet),
        }
    }

    fn poll_head(&self) -> Option<Arc<dyn PollHead>> {
        Some(self.head.clone())
    }

    fn release(&self, _file: &OpenFile) {
        super::close_seen(&self.group, || self.seen());
        UdpSocket::release(self);
    }

    fn name(&self) -> Vec<u8> {
        format!("socket:[{}]", self.inode.ino).into_bytes()
    }

    fn owned(&self) -> Option<&OwnedInode> {
        Some(&self.inode)
    }
}
