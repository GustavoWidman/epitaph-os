//! Netlink sockets: of `NETLINK_ROUTE`, through which programs read and
//! change links, addresses, routes, rules and neighbors and hear of changes,
//! of `NETLINK_SOCK_DIAG`, which lists sockets, of `NETLINK_NETFILTER`, for
//! the packet filter, of `NETLINK_KOBJECT_UEVENT`, which tells of devices,
//! and of `NETLINK_GENERIC`.
//!
//! A send runs the requests in it before it returns, under the locks of
//! the configuration they read or change, and queues the answers on the
//! socket. A dump is written a buffer at a time as the program reads, so a
//! long one costs the program's pace and no more. It keeps the place it got
//! to and goes on from there in what is there by then; those of links,
//! addresses, statistics and the peers of a WireGuard interface say so if
//! that changed meanwhile. Changes are announced to the sockets in their
//! group whoever made them.
//!
//! What waits to be read stays within `SO_RCVBUF`: past that, messages are
//! dropped and the next receive fails with `ENOBUFS`, as on Linux, so a
//! program knows to read everything again.
//!
//! Programs also talk to each other: by port, where a sender waits for room,
//! and by group, which takes the privilege over the network but for
//! `NETLINK_USERSOCK`, in which the kernel has no part.
//!
//! Lock order: the configuration's writer, the sockets' list, a socket.

mod address;
mod bridge;
mod data;
mod diag;
mod generic;
mod info;
mod link;
mod namespace;
mod neighbor;
mod netfilter;
mod nexthop;
pub mod record;
mod request;
mod route;
mod rule;
mod stats;
mod traffic;
mod tunnel;
pub mod uevent;

pub use data::forget_answers;
#[cfg(feature = "ktest")]
pub use data::test_go_on;
pub use tunnel::{change_tunnel, tunnel_settings};

use alloc::{collections::VecDeque, format, sync::Arc, vec::Vec};
use core::fmt::Write;

use ::random::Secret;
use abi::{
    socket::{
        AF_NETLINK, AF_UNSPEC, MSG_DONTWAIT, MSG_OOB, MSG_PEEK, SCM_CREDENTIALS, SOCK_DGRAM,
        SOCK_RAW,
    },
    Errno, Pod, SocketOption, Ucred,
};
use cred::{Capability, Cred, UserNs};
use net::{
    netlink::{flags, group, kind, messages, Message, Writer},
    Bytes,
};
use vfs::{FileOps, OpenFile, OwnedInode, PollEvents, PollHead};

use self::data::{Counted, Data};
use super::{
    config::{Change, Config, Origin},
    ioctl,
    socket::{self, Control, LinkSocket, Received, Settings, Wishes, OVERHEAD, READABLE, WRITABLE},
};
use crate::{
    cgroup::memory::patiently,
    fs::nameless::socket_inode,
    inet::filter::Filter,
    mm::asked,
    namespace::{Net, NetNs},
    poll::Head,
    process::{self, current},
    procfs::Piece,
    random,
    sync::IrqSpinLock,
    unix::Sender,
    walk::MOST,
};
pub use address::group_changed;
pub use bridge::station_changed;
pub use netfilter::{filter_event, filter_log, listening};
use request::{Answer, Asker, Dump, Refused};
pub use traffic::keep_handle;
#[cfg(feature = "ktest")]
pub use traffic::set_root;

/// Whose privileges a request has: the caller's, and of one that names no
/// address also those the socket was opened with, as a program may be
/// tricked into writing to a socket it was handed.
pub struct Rights<'a> {
    opener: Option<&'a Cred>,
}

impl Rights<'_> {
    /// Whether they are enough to change the network `net`.
    fn over(&self, net: &Net) -> bool {
        self.have(Capability::NetAdmin, net)
    }

    /// Whether `capability` over what belongs to `net` is among them.
    fn have(&self, capability: Capability, net: &Net) -> bool {
        let capable = |cred: &Cred| cred.capable_in(&net.origin.owner, capability);
        capable(&process::cred()) && self.opener.is_none_or(capable)
    }
}

/// Who a socket talks to: the part of the kernel that its protocol names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Protocol {
    /// `NETLINK_ROUTE`
    Route = 0,
    /// `NETLINK_USERSOCK`
    User = 2,
    /// `NETLINK_SOCK_DIAG`
    Diag = 4,
    /// `NETLINK_NETFILTER`
    Netfilter = 12,
    /// `NETLINK_KOBJECT_UEVENT`
    Uevent = 15,
    /// `NETLINK_GENERIC`
    Generic = 16,
}

impl Protocol {
    fn from_raw(protocol: u32) -> Option<Protocol> {
        use Protocol::*;
        [Route, User, Diag, Netfilter, Uevent, Generic]
            .into_iter()
            .find(|&known| known as u32 == protocol)
    }

    /// Whether there is a `group` to join.
    fn has_group(self, group: u32) -> Result<(), Errno> {
        /// The sockets closed, of TCP and UDP over both versions of IP.
        const CLOSED: u32 = 4;
        /// What every protocol has room for that asks for no more.
        const LEAST: u32 = 32;
        let last = match self {
            Protocol::Route => group::MAX,
            Protocol::Diag => CLOSED,
            Protocol::Netfilter => netfilter::LAST_GROUP,
            Protocol::User | Protocol::Uevent => LEAST,
            Protocol::Generic if group <= u64::BITS => {
                return match group {
                    0 => Err(Errno::EINVAL),
                    generic::NOTIFY => Ok(()),
                    _ => Err(Errno::ENOENT),
                }
            }
            Protocol::Generic => 0,
        };
        if group == 0 || group > last {
            return Err(Errno::EINVAL);
        }
        Ok(())
    }
}

/// `sizeof(struct sockaddr_nl)`.
const SOCKADDR_NL: usize = 12;
/// What `SO_SNDBUF` holds besides a message.
const SEND_OVERHEAD: usize = 32;

/// The least and the most a dump writes at a time: Linux's
/// `NLMSG_GOODSIZE`, and more for a program that reads with room for it.
const SMALL_CHUNK: usize = 3776;
const LARGE_CHUNK: usize = 32 * 1024 - 320;

const SOL_NETLINK: u32 = 270;
const NETLINK_ADD_MEMBERSHIP: u32 = 1;
const NETLINK_DROP_MEMBERSHIP: u32 = 2;
const NETLINK_PKTINFO: u32 = 3;
const NETLINK_BROADCAST_ERROR: u32 = 4;
const NETLINK_NO_ENOBUFS: u32 = 5;
const NETLINK_LIST_MEMBERSHIPS: u32 = 9;
const NETLINK_CAP_ACK: u32 = 10;
const NETLINK_EXT_ACK: u32 = 11;
const NETLINK_GET_STRICT_CHK: u32 = 12;

/// A message waiting to be read.
#[derive(Clone)]
struct Queued {
    data: Data,
    /// The group it was sent to, zero for an answer.
    group: u32,
    /// The program that sent it and its port, `None` for the kernel's own.
    from: Option<(u32, Sender)>,
}

impl Queued {
    /// One of the kernel's, to `group`.
    fn new(data: Vec<u8>, group: u32) -> Queued {
        Queued {
            data: Data::plain(Bytes::from_vec(data)),
            group,
            from: None,
        }
    }

    /// An answer, which has secrets if it is `counted`.
    fn answer(data: Vec<u8>, counted: Option<Counted>) -> Queued {
        Queued {
            data: Data::new(data, counted),
            group: 0,
            from: None,
        }
    }

    fn cost(&self) -> usize {
        self.data.len() + OVERHEAD
    }
}

/// The dump of a socket, of which there is one at a time.
#[derive(Default)]
enum Dumping {
    #[default]
    Nothing,
    /// The next part is to come once there is room for it.
    Waits(Dump),
    /// A thread is writing the next part.
    IsWritten,
}

impl Dumping {
    fn is_some(&self) -> bool {
        !matches!(self, Dumping::Nothing)
    }
}

#[derive(Default)]
struct State {
    /// `nl_pid`: zero until bound.
    port: u32,
    /// The groups joined: bit `n - 1` for group `n`.
    groups: u64,
    /// The port and the group `connect` named.
    peer: Option<(u32, Option<u32>)>,
    queue: VecDeque<Queued>,
    bytes: usize,
    /// Messages were dropped since the queue was last empty.
    congested: bool,
    error: Option<Errno>,
    dump: Dumping,
    /// The most room a receive has had, at most [`LARGE_CHUNK`].
    room: usize,
    settings: Settings,
    filter: Filter,
    pktinfo: bool,
    broadcast_error: bool,
    no_enobufs: bool,
    cap_ack: bool,
    ext_ack: bool,
    strict: bool,
    closed: bool,
}

impl State {
    /// Queues `message`, or drops it when the queue is full; false when the
    /// program is to hear of that.
    fn push(&mut self, message: Queued) -> bool {
        if self.is_full() {
            if !self.no_enobufs && !self.congested {
                self.congested = true;
                self.error = Some(Errno::ENOBUFS);
            }
            return false;
        }
        self.enqueue(message);
        true
    }

    fn is_full(&self) -> bool {
        self.congested || self.bytes > self.settings.receive_buffer
    }

    /// Queues what the filter keeps of `message`.
    fn enqueue(&mut self, mut message: Queued) {
        let keep = self.filter.keep(message.data.as_slice());
        if keep == 0 {
            return;
        }
        message.data.truncate(keep);
        self.bytes += message.cost();
        self.queue.push_back(message);
    }

    /// The dump under way, for its next part, if there is room for that.
    fn take_dump(&mut self) -> Option<Dump> {
        if self.bytes > self.settings.receive_buffer / 2 {
            return None;
        }
        match core::mem::replace(&mut self.dump, Dumping::IsWritten) {
            Dumping::Waits(dump) => Some(dump),
            other => {
                self.dump = other;
                None
            }
        }
    }

    fn take(&mut self, peek: bool) -> Option<Result<Queued, Errno>> {
        if let Some(error) = self.error.take() {
            return Some(Err(error));
        }
        if peek {
            return self.queue.front().cloned().map(Ok);
        }
        let message = self.queue.pop_front()?;
        self.bytes -= message.cost();
        if self.queue.is_empty() {
            self.congested = false;
        }
        Some(Ok(message))
    }
}

pub struct NetlinkSocket {
    net: NetNs,
    kind: u32,
    protocol: Protocol,
    /// NFLOG may still have the socket in the receive interrupt when
    /// the opener closes it and leaves its credentials to the socket.
    opener: process::work::DropInTask<Arc<Cred>>,
    state: IrqSpinLock<State>,
    head: Arc<Head>,
    /// Tells the programs that send to it of room in the queue.
    room: Head,
    inode: OwnedInode,
}

/// Every open socket of a network namespace. Its lock also keeps two sockets
/// of a protocol from binding one port.
pub type Sockets = IrqSpinLock<Vec<Arc<NetlinkSocket>>>;

/// Goes through the sockets of `net`, from that with the inode number `next`
/// or the first after it, until `visit` is false for one, at which `next`
/// stays. True at the end.
fn visit(net: &Net, next: &mut u64, mut visit: impl FnMut(&Arc<NetlinkSocket>) -> bool) -> bool {
    loop {
        let some: Vec<_> = {
            let sockets = net.netlink.lock();
            let first = sockets.partition_point(|socket| socket.inode.ino < *next);
            sockets[first..].iter().take(MOST).cloned().collect()
        };
        if some.is_empty() {
            return true;
        }
        for socket in some {
            *next = socket.inode.ino;
            if !visit(&socket) {
                return false;
            }
            *next += 1;
        }
    }
}

/// Announces `changes`, which made the `config` of `net`, to the sockets in
/// their groups, and to the one that asked for them if it wants an echo.
pub(super) fn announce<'a>(
    net: &Net,
    config: &Config,
    changes: impl Iterator<Item = &'a Change>,
    origin: Option<Origin>,
) {
    let sockets = net.netlink.lock();
    let echo = origin.filter(|origin| origin.echo);
    let groups = sockets
        .iter()
        .filter(|socket| socket.protocol == Protocol::Route)
        .fold(0, |groups, socket| groups | socket.state.lock().groups);
    if groups == 0 && echo.is_none() {
        return;
    }
    for change in changes {
        let (data, group) = request::notification(config, change, origin);
        if !data.is_empty() {
            // Who deletes a link gets no echo of what that begins with.
            let echo = echo.filter(|_| !matches!(change, Change::Closed(_)));
            let port = echo.map(|echo| echo.port);
            broadcast(&sockets, Protocol::Route, Queued::new(data, group), port);
        }
    }
}

/// Sends `data` to the sockets of `net` in `group`.
fn tell(net: &Net, data: Vec<u8>, group: u32) {
    let message = Queued::new(data, group);
    broadcast(&net.netlink.lock(), Protocol::Route, message, None);
}

/// Sends `message` to those of `sockets` of `protocol` in its group and to
/// the one with `port`.
fn broadcast(
    sockets: &[Arc<NetlinkSocket>],
    protocol: Protocol,
    message: Queued,
    port: Option<u32>,
) {
    let bit = group_bit(message.group);
    let talks = |socket: &&Arc<NetlinkSocket>| socket.protocol == protocol;
    for socket in sockets.iter().filter(talks) {
        let (own, groups) = {
            let state = socket.state.lock();
            (state.port, state.groups)
        };
        if groups & bit != 0 || port == Some(own) {
            socket.deliver(message.clone());
        }
    }
}

fn group_bit(group: u32) -> u64 {
    1 << (group - 1)
}

/// The one group a message goes to when an address names `groups`.
fn first_group(groups: u32) -> Option<u32> {
    (groups != 0).then(|| groups.trailing_zeros() + 1)
}

/// `group` as an address names it.
fn mask(group: Option<u32>) -> u32 {
    group.map_or(0, |group| group_bit(group) as u32)
}

fn address(port: u32, groups: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(SOCKADDR_NL);
    out.extend((AF_NETLINK as u16).to_ne_bytes());
    out.extend([0; 2]);
    out.extend(port.to_ne_bytes());
    out.extend(groups.to_ne_bytes());
    out
}

/// The port and groups of a `struct sockaddr_nl`.
fn parse_address(address: &[u8]) -> Result<(u32, u32), Errno> {
    let bytes: &[u8; SOCKADDR_NL] = address.first_chunk().ok_or(Errno::EINVAL)?;
    if u32::from(u16::from_ne_bytes([bytes[0], bytes[1]])) != AF_NETLINK {
        return Err(Errno::EINVAL);
    }
    let word = |at: usize| u32::from_ne_bytes(bytes[at..at + 4].try_into().expect("4 bytes"));
    Ok((word(4), word(8)))
}

impl NetlinkSocket {
    pub fn new(kind: u32, protocol: u32) -> Result<Arc<NetlinkSocket>, Errno> {
        if kind != SOCK_RAW && kind != SOCK_DGRAM {
            return Err(Errno::ESOCKTNOSUPPORT);
        }
        let protocol = Protocol::from_raw(protocol).ok_or(Errno::EPROTONOSUPPORT)?;
        Self::opened(kind, protocol, process::cred(), Net::current())
    }

    /// One that somebody with the credentials `opener` opened in `net`.
    pub fn opened(
        kind: u32,
        protocol: Protocol,
        opener: Arc<Cred>,
        net: NetNs,
    ) -> Result<Arc<Self>, Errno> {
        let socket = Arc::new(NetlinkSocket {
            kind,
            protocol,
            opener: opener.into(),
            net,
            state: IrqSpinLock::new(State::default()),
            head: Arc::new(Head::new()),
            room: Head::new(),
            inode: socket_inode(c"NETLINK"),
        });
        {
            let mut sockets = socket.net.netlink.lock();
            asked::grow(&mut sockets, 1)?;
            let number = socket.inode.ino;
            let at = sockets.partition_point(|other| other.inode.ino < number);
            sockets.insert(at, socket.clone());
        }
        if socket.protocol == Protocol::Uevent {
            uevent::listen(&socket);
        }
        Ok(socket)
    }

    /// Takes the socket out of every group and frees its port.
    pub fn close(&self) {
        {
            let mut sockets = self.net.netlink.lock();
            sockets.retain(|socket| !core::ptr::eq(&**socket, self));
        }
        let port = {
            let mut state = self.state.lock();
            state.closed = true;
            state.port
        };
        self.room.notify(WRITABLE);
        match self.protocol {
            Protocol::Netfilter => netfilter::closed(self, port),
            Protocol::Uevent => uevent::closed(self),
            _ => {}
        }
    }

    /// The port and the group of an `address` to send to, which only who
    /// administers the network may name but to talk to the kernel.
    fn destination(&self, address: &[u8]) -> Result<(u32, Option<u32>), Errno> {
        let (port, groups) = parse_address(address)?;
        if (port, groups) != (0, 0) && self.protocol != Protocol::User {
            self.net.require(Capability::NetAdmin)?;
        }
        Ok((port, first_group(groups)))
    }

    /// Whether it may join groups: anybody hears of routes, and only who
    /// administers the network of its filter.
    fn may_listen(&self) -> Result<(), Errno> {
        match self.protocol {
            Protocol::Netfilter => self.net.require(Capability::NetAdmin),
            _ => Ok(()),
        }
    }

    /// The groups it is in changed.
    fn listens(&self) {
        if self.protocol == Protocol::Netfilter {
            netfilter::groups_changed(&self.net);
        }
    }

    /// Queues `data` from the kernel, whatever else waits to be read.
    pub fn post(&self, data: Vec<u8>) {
        self.state.lock().enqueue(Queued::new(data, 0));
        self.head.notify(READABLE);
    }

    fn deliver(&self, message: Queued) {
        let queued = self.state.lock().push(message);
        self.head
            .notify(if queued { READABLE } else { PollEvents::ERR });
    }

    /// Binds the socket to `port`, or with zero to one of the kernel's
    /// choice, the process id unless that is taken. Returns the port.
    fn bind_port(&self, port: u32) -> Result<u32, Errno> {
        let sockets = self.net.netlink.lock();
        let held = self.state.lock().port;
        if held != 0 {
            return match port {
                0 => Ok(held),
                port if port == held => Ok(held),
                _ => Err(Errno::EINVAL),
            };
        }
        let taken = |port: u32| {
            let mut sockets = sockets.iter();
            sockets.any(|s| s.protocol == self.protocol && s.state.lock().port == port)
        };
        let port = match port {
            0 => {
                let pid = current().process().identity().own() as u32;
                if taken(pid) {
                    // Above any process id, as Linux's are.
                    let mut bytes = [0u8; 4];
                    random::fill(&mut bytes);
                    let mut port = u32::from_ne_bytes(bytes) | 1 << 31;
                    while taken(port) {
                        port = port.wrapping_sub(1) | 1 << 31;
                    }
                    port
                } else {
                    pid
                }
            }
            port if taken(port) => return Err(Errno::EADDRINUSE),
            port => port,
        };
        self.state.lock().port = port;
        Ok(port)
    }

    /// Runs the requests in `data`, which came from `port` and may change
    /// things where it has `rights`, and queues what answers them.
    fn requests(&self, port: u32, rights: &Rights, data: &mut [u8]) {
        match self.protocol {
            Protocol::Netfilter => self.filter_requests(port, rights, data),
            _ => self.requests_of(port, rights, data),
        }
    }

    fn requests_of(&self, port: u32, rights: &Rights, mut data: &mut [u8]) {
        loop {
            let Some(message) = messages(data).next() else {
                return;
            };
            let (header, length) = (message.header, message.whole.len());
            let request = header.flags & flags::REQUEST != 0 && header.kind >= kind::MIN;
            let result = if request {
                self.request(port, rights, &message)
            } else {
                Ok(true)
            };
            if self.protocol == Protocol::Generic {
                generic::wipe_keys(&mut data[..length]);
            }
            match result {
                // A dump ends with a message of its own.
                Ok(false) => {}
                Ok(true) if header.flags & flags::ACK == 0 => {}
                result => {
                    let message = messages(data).next();
                    let message = message.expect("it was there before it ran");
                    self.acknowledge(port, &message, result.map(|_| ()));
                }
            }
            let next = length.next_multiple_of(4).min(data.len());
            data = &mut data[next..];
        }
    }

    /// Queues the acknowledgment of `message`, or why it was refused.
    fn acknowledge(&self, port: u32, message: &Message, result: Result<(), Refused>) {
        let (error, why, offset) = match result {
            Ok(()) => (0, None, None),
            Err(refused) => (refused.errno as i32, refused.why, refused.offset),
        };
        let (capped, explained) = {
            let state = self.state.lock();
            (state.cap_ack, state.ext_ack)
        };
        let why = why.filter(|_| explained);
        let offset = offset.filter(|_| explained);
        let mut writer = Writer::new(usize::MAX);
        writer.acknowledge(port, message, error, why, offset, capped);
        self.answer(writer.into_bytes());
    }

    /// Runs one request; false when a dump answers it.
    fn request(&self, port: u32, rights: &Rights, message: &Message) -> Result<bool, Refused> {
        let (strict, explained) = {
            let state = self.state.lock();
            (state.strict, state.ext_ack)
        };
        let asker = Asker {
            port,
            rights,
            strict,
            explained,
        };
        let answer = match self.protocol {
            Protocol::Route => request::request(&self.net, &asker, message),
            Protocol::Diag => diag::request(&self.net, &asker, message),
            Protocol::Netfilter => netfilter::request(self, port, message),
            Protocol::Generic => generic::request(&self.net, &asker, message),
            Protocol::Uevent => uevent::request(&self.net, &asker, message),
            Protocol::User => Err(Errno::EOPNOTSUPP.into()),
        };
        match answer? {
            Answer::Done => Ok(true),
            Answer::Error(data) => {
                self.answer(data);
                Ok(false)
            }
            Answer::Reply(data) => {
                self.answer(data);
                Ok(true)
            }
            Answer::Dump(dump) => {
                {
                    let mut state = self.state.lock();
                    if state.dump.is_some() {
                        return Err(Errno::EBUSY.into());
                    }
                    state.dump = Dumping::Waits(dump);
                }
                self.continue_dump();
                Ok(false)
            }
        }
    }

    /// Writes the next part of the dump under way, if there is room. Dropped
    /// announcements do not cost the dump a part of it. The socket is not
    /// locked meanwhile, as the part may tell of the socket itself. Without
    /// memory for it the next receive fails with `ENOBUFS`, as on Linux, and
    /// the one after that goes on.
    fn continue_dump(&self) {
        let (mut dump, most) = {
            let mut state = self.state.lock();
            let Some(dump) = state.take_dump() else {
                return;
            };
            (dump, state.room.max(SMALL_CHUNK))
        };
        let counted = Counted::new(self.protocol);
        let room = || asked::room(most).or_else(|_| asked::room(SMALL_CHUNK));
        let part = patiently(room).map(|room| {
            let (mut data, ended) = dump.fill(&self.net, room);
            // It may wait for long, so a short one gives back what it left,
            // unless there is no memory to move it to.
            if data.len() <= data.capacity() / 2 {
                if let Ok(mut short) = asked::room(data.len()) {
                    short.extend_from_slice(&data);
                    let old = core::mem::replace(&mut data, short);
                    if counted.is_some() {
                        drop(Secret::new(old));
                    }
                }
            }
            (data, ended)
        });
        let is_over = matches!(part, Ok((_, true)));
        {
            let mut state = self.state.lock();
            match part {
                Ok((data, _)) => state.enqueue(Queued::answer(data, counted)),
                Err(_) => state.error = Some(Errno::ENOBUFS),
            }
            state.dump = Dumping::Nothing;
            if !is_over {
                state.dump = Dumping::Waits(dump);
            }
        }
        self.head.notify(READABLE);
    }

    /// Has the socket tell of a WireGuard `interface`, as a program asks for.
    #[cfg(feature = "ktest")]
    pub fn test_tell(&self, interface: Arc<super::Interface>) -> Result<(), Errno> {
        let device = super::wireguard::of(&interface.port).ok_or(Errno::EOPNOTSUPP)?;
        let changes = device.hold()?.changes();
        let dump = generic::dump_wireguard(Default::default(), interface, changes);
        self.state.lock().dump = Dumping::Waits(dump);
        self.continue_dump();
        Ok(())
    }

    fn answer(&self, data: Vec<u8>) {
        self.deliver(Queued::new(data, 0));
    }

    /// Queues `message` on the other sockets in its group, but for the one
    /// with the port `besides`, to which it goes as well.
    fn send_to_group(&self, message: &Queued, besides: u32) {
        let bit = group_bit(message.group);
        for socket in self.net.netlink.lock().iter() {
            if socket.protocol != self.protocol || core::ptr::eq(&**socket, self) {
                continue;
            }
            let listens = {
                let state = socket.state.lock();
                state.groups & bit != 0 && state.port != besides
            };
            if listens {
                socket.deliver(message.clone());
            }
        }
    }

    /// Queues `message`, which comes from the port `own`, on the socket with
    /// the port `to` once that has room for it.
    fn send_to_port(
        &self,
        message: Queued,
        own: u32,
        to: u32,
        nonblocking: bool,
    ) -> Result<(), Errno> {
        let receiver = {
            let sockets = self.net.netlink.lock();
            let mut sockets = sockets.iter();
            let found = sockets.find(|s| s.protocol == self.protocol && s.state.lock().port == to);
            found.cloned().ok_or(Errno::ECONNREFUSED)?
        };
        let timeout = self.settings().send_timeout;
        let mut message = Some(message);
        socket::wait_for(&receiver.room, WRITABLE, timeout, nonblocking, || {
            let mut state = receiver.state.lock();
            if state.closed || state.peer.is_some_and(|(port, _)| port != own) {
                return Some(Err(Errno::ECONNREFUSED));
            }
            if state.is_full() {
                return None;
            }
            state.enqueue(message.take()?);
            Some(Ok(()))
        })?;
        receiver.head.notify(READABLE);
        Ok(())
    }
}

impl LinkSocket for NetlinkSocket {
    fn net(&self) -> &Net {
        &self.net
    }

    fn domain(&self) -> u32 {
        AF_NETLINK
    }

    fn kind(&self) -> u32 {
        self.kind
    }

    fn protocol(&self) -> u32 {
        self.protocol as u32
    }

    fn settings(&self) -> Settings {
        self.state.lock().settings
    }

    fn set_settings(&self, change: &mut dyn FnMut(&mut Settings)) {
        change(&mut self.state.lock().settings);
    }

    fn take_error(&self) -> Option<Errno> {
        self.state.lock().error.take()
    }

    fn memory(&self) -> [u32; 9] {
        let state = self.state.lock();
        let settings = &state.settings;
        let buffers = (settings.receive_buffer, settings.send_buffer);
        socket::memory(state.bytes, buffers, 0, 0)
    }

    fn filter(&self) -> Filter {
        self.state.lock().filter.clone()
    }

    fn change_filter(
        &self,
        change: &mut dyn FnMut(&mut Filter) -> Result<(), Errno>,
    ) -> Result<(), Errno> {
        change(&mut self.state.lock().filter)
    }

    fn bind(&self, address: &[u8]) -> Result<(), Errno> {
        let (port, groups) = parse_address(address)?;
        if groups != 0 {
            self.may_listen()?;
        }
        self.bind_port(port)?;
        {
            let mut state = self.state.lock();
            // The address names the first 32 groups only.
            let low = u64::from(u32::MAX);
            state.groups = state.groups & !low | u64::from(groups);
        }
        self.listens();
        Ok(())
    }

    fn connect(&self, address: &[u8]) -> Result<(), Errno> {
        let family: &[u8; 2] = address.first_chunk().ok_or(Errno::EINVAL)?;
        let peer = if u32::from(u16::from_ne_bytes(*family)) == AF_UNSPEC {
            None
        } else {
            let peer = self.destination(address)?;
            self.bind_port(0)?;
            Some(peer)
        };
        self.state.lock().peer = peer;
        Ok(())
    }

    fn local_address(&self) -> Vec<u8> {
        let state = self.state.lock();
        address(state.port, state.groups as u32)
    }

    fn peer_address(&self) -> Result<Vec<u8>, Errno> {
        let (port, group) = self.state.lock().peer.unwrap_or_default();
        Ok(address(port, mask(group)))
    }

    fn send(
        &self,
        length: usize,
        read: &mut dyn FnMut() -> Result<Bytes, Errno>,
        to: Option<&[u8]>,
        _wishes: Wishes,
        flags: u32,
    ) -> Result<(), Errno> {
        if flags & MSG_OOB != 0 {
            return Err(Errno::EOPNOTSUPP);
        }
        if length == 0 {
            return Err(Errno::ENODATA);
        }
        let (peer, group) = match to {
            Some(to) => self.destination(to)?,
            None => self.state.lock().peer.unwrap_or_default(),
        };
        let port = self.bind_port(0)?;
        if length > self.settings().send_buffer.saturating_sub(SEND_OVERHEAD) {
            return Err(Errno::EMSGSIZE);
        }
        let mut data = read()?;
        let to_kernel = peer == 0 && self.protocol != Protocol::User;
        if group.is_some() || !to_kernel {
            let message = Queued {
                data: Data::plain(Bytes::copy_from(&data)),
                group: group.unwrap_or(0),
                from: Some((port, Sender::sending())),
            };
            if group.is_some() {
                self.send_to_group(&message, peer);
            }
            if !to_kernel {
                return self.send_to_port(message, port, peer, flags & MSG_DONTWAIT != 0);
            }
        }
        let opener = to.is_none().then_some(self.opener.as_ref());
        if data.unshared().is_none() {
            data = Bytes::copy_from(&data);
        }
        let own = data.unshared().ok_or(Errno::ENOBUFS)?;
        self.requests(port, &Rights { opener }, own);
        Ok(())
    }

    fn recv(
        &self,
        max: usize,
        flags: u32,
        nonblocking: bool,
        sink: socket::Sink,
    ) -> Result<Received, Errno> {
        if flags & MSG_OOB != 0 {
            return Err(Errno::EOPNOTSUPP);
        }
        let (timeout, is_empty) = {
            let mut state = self.state.lock();
            state.room = state.room.max(max.min(LARGE_CHUNK));
            (state.settings.receive_timeout, state.queue.is_empty())
        };
        // There was no memory for the part that comes next.
        if is_empty {
            self.continue_dump();
        }
        let nonblocking = nonblocking || flags & MSG_DONTWAIT != 0;
        let peek = flags & MSG_PEEK != 0;
        let message = socket::wait(&self.head, timeout, nonblocking, || {
            self.state.lock().take(peek)
        })?;
        if !peek {
            self.continue_dump();
            self.room.notify(WRITABLE);
        }
        let data = message.data.as_slice();
        let copied = sink(&data[..data.len().min(max)])?;
        let (pktinfo, pass_cred) = {
            let state = self.state.lock();
            (state.pktinfo, state.settings.pass_cred)
        };
        let pktinfo = pktinfo.then(|| Control {
            level: SOL_NETLINK,
            kind: NETLINK_PKTINFO,
            data: message.group.to_ne_bytes().to_vec(),
        });
        // The kernel's own: process 0, root.
        const KERNEL: Ucred = Ucred {
            pid: 0,
            uid: 0,
            gid: 0,
        };
        let (port, sender) = message.from.unzip();
        let credentials = pass_cred.then(|| Control {
            level: SocketOption::SOL_SOCKET.0,
            kind: SCM_CREDENTIALS as u32,
            data: sender
                .map_or(KERNEL, |sender| sender.shown())
                .as_bytes()
                .to_vec(),
        });
        let group = Some(message.group).filter(|&group| group != 0);
        Ok(Received {
            from: address(port.unwrap_or(0), mask(group)),
            copied,
            length: data.len(),
            control: pktinfo.into_iter().chain(credentials).collect(),
        })
    }

    fn option(&self, level: u32, name: u32, room: usize) -> Result<(Vec<u8>, usize), Errno> {
        if level != SOL_NETLINK {
            return Err(Errno::ENOPROTOOPT);
        }
        let state = self.state.lock();
        let on = match name {
            NETLINK_LIST_MEMBERSHIPS => {
                // Whole words of it, and the length all of them take.
                let groups = state.groups.to_le_bytes();
                let whole = room.min(groups.len()) / 4 * 4;
                return Ok((groups[..whole].to_vec(), groups.len()));
            }
            NETLINK_PKTINFO => state.pktinfo,
            NETLINK_BROADCAST_ERROR => state.broadcast_error,
            NETLINK_NO_ENOBUFS => state.no_enobufs,
            NETLINK_CAP_ACK => state.cap_ack,
            NETLINK_EXT_ACK => state.ext_ack,
            NETLINK_GET_STRICT_CHK => state.strict,
            _ => return Err(Errno::ENOPROTOOPT),
        };
        if room < size_of::<i32>() {
            return Err(Errno::EINVAL);
        }
        Ok((i32::from(on).to_ne_bytes().to_vec(), size_of::<i32>()))
    }

    fn set_option(&self, level: u32, name: u32, value: &[u8]) -> Result<(), Errno> {
        if level != SOL_NETLINK {
            return Err(Errno::ENOPROTOOPT);
        }
        let value = socket::read_int(value).unwrap_or(0);
        if matches!(name, NETLINK_ADD_MEMBERSHIP | NETLINK_DROP_MEMBERSHIP) {
            let group = value as u32;
            self.may_listen()?;
            self.protocol.has_group(group)?;
            {
                let mut state = self.state.lock();
                match name {
                    NETLINK_ADD_MEMBERSHIP => state.groups |= group_bit(group),
                    _ => state.groups &= !group_bit(group),
                }
            }
            self.listens();
            return Ok(());
        }
        let mut state = self.state.lock();
        match name {
            NETLINK_PKTINFO => state.pktinfo = value != 0,
            NETLINK_BROADCAST_ERROR => state.broadcast_error = value != 0,
            NETLINK_NO_ENOBUFS => {
                state.no_enobufs = value != 0;
                if state.no_enobufs {
                    state.congested = false;
                }
            }
            NETLINK_CAP_ACK => state.cap_ack = value != 0,
            NETLINK_EXT_ACK => state.ext_ack = value != 0,
            NETLINK_GET_STRICT_CHK => state.strict = value != 0,
            _ => return Err(Errno::ENOPROTOOPT),
        }
        Ok(())
    }
}

/// `/proc/net/netlink`
pub fn proc(net: &Net, _: &UserNs, piece: &mut Piece) {
    if piece.is_first() {
        piece.lines.push(
            "sk               Eth Pid        Groups   Rmem     Wmem     Dump  Locks    Drops    Inode\n",
        );
    }
    let mut next = piece.from();
    visit(net, &mut next, |socket| {
        if !piece.takes(socket.inode.ino) {
            return false;
        }
        let state = socket.state.lock();
        let _ = writeln!(
            piece.lines,
            "{:016} {:<3} {:<10} {:08x} {:<8} {:<8} {:<5} {:<8} {:<8} {:<8}",
            0,
            socket.protocol as u32,
            state.port,
            state.groups as u32,
            state.bytes,
            0,
            u32::from(state.dump.is_some()),
            2,
            0,
            socket.inode.ino,
        );
        true
    });
}

impl FileOps for NetlinkSocket {
    fn read(&self, file: &OpenFile, buf: &mut [u8]) -> vfs::Result<usize> {
        let room = buf.len();
        let received = self.recv(room, 0, file.nonblocking(), &mut |bytes| {
            buf[..bytes.len()].copy_from_slice(bytes);
            Ok(bytes.len())
        })?;
        Ok(received.copied)
    }

    fn write(&self, file: &OpenFile, buf: &[u8]) -> vfs::Result<usize> {
        let flags = if file.nonblocking() { MSG_DONTWAIT } else { 0 };
        let mut read = || Ok(Bytes::copy_from(buf));
        self.send(buf.len(), &mut read, None, Wishes::default(), flags)?;
        Ok(buf.len())
    }

    fn poll(&self, _file: &OpenFile) -> PollEvents {
        let state = self.state.lock();
        let mut ready = WRITABLE;
        if !state.queue.is_empty() || matches!(state.dump, Dumping::Waits(_)) {
            ready = ready | READABLE;
        }
        if state.error.is_some() {
            ready = ready | PollEvents::ERR;
        }
        ready
    }

    fn ioctl(&self, _file: &OpenFile, cmd: u32, arg: u64) -> vfs::Result<u64> {
        ioctl::ioctl(&self.net, cmd, arg, ioctl::Scope::Link)
    }

    fn poll_head(&self) -> Option<Arc<dyn PollHead>> {
        Some(self.head.clone())
    }

    fn release(&self, _file: &OpenFile) {
        self.close();
    }

    fn name(&self) -> Vec<u8> {
        format!("socket:[{}]", self.inode.ino).into_bytes()
    }

    fn owned(&self) -> Option<&OwnedInode> {
        Some(&self.inode)
    }
}
