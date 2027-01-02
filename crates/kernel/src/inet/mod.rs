//! Internet sockets.
//!
//! The protocols themselves are the `net` crate's: this module owns what
//! the kernel adds around them, the sockets and their locks, the tables
//! that find a socket for a packet, the timers, and the IP layer between
//! the sockets and the interfaces of `netdev`.
//!
//! A packet a socket sends goes on a [`Queue`] the sending call owns, and
//! the call delivers it once it has let go of the socket's lock. Each
//! packet takes the route to its destination: one to this machine goes
//! through `lo` straight back to the input path, which finds the socket it
//! is for and feeds it in, under that socket's lock alone; one to another
//! machine goes out its interface. Whatever a local socket answers goes on
//! the same queue, so a whole exchange over `lo`, a handshake or a write
//! and its acknowledgment, runs to its end on the calling CPU without a
//! lock shared by every packet. Timers deliver the same way from the timer
//! interrupt, and a card's receive path from its interrupt.
//!
//! A packet an interface received takes a route as well, which says whether
//! it is for this machine or for another, to which [`forward`] sends it on
//! by the same queue. On its way it passes the hooks of [`netfilter`], where
//! rules may stop it or change it.

pub mod buffers;
pub mod diag;
pub mod errors;
pub mod filter;
pub mod forward;
pub mod fou;
pub mod icmp;
pub mod memory;
pub mod mib;
pub mod multicast;
pub mod netfilter;
pub mod outer;
mod pair;
pub mod ports;
pub mod proc;
pub mod record;
pub mod settings;
pub mod stats;
pub mod tcp;
pub mod udp;

use alloc::{boxed::Box, collections::VecDeque, sync::Arc, vec::Vec};
use core::{
    mem,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    num::NonZeroU32,
    sync::atomic::{AtomicU64, AtomicUsize, Ordering},
    time::Duration,
};

pub use ::filter::context::Meta;
use ::filter::{
    context::{Hook, Origin, Socket as Seen, Whole},
    queue::{Decision, Waiting},
};
use abi::Errno;
use bpf::socket::Kind as Event;
use net::{
    bytes::Checksum,
    charge::{self, SendMemory},
    exception::{self, Exception, Exceptions},
    frag::{self, Reassembler},
    hash::{Ends, Secret},
    icmp::{Error, Limiter},
    ip::{self, Datagram},
    route::{scope, Flow, Kind as RouteKind, NoRoute},
    wire::{
        ethernet::{Header, Mac},
        ipv4, ipv6,
    },
    Packet,
};
use spin::Once;
use vfs::{FileOps, OpenFile, OwnedInode};

use netfilter::{queue::comes_to, Crossing, LetGo, Next, Passage};

use self::{
    buffers::{RECEIVE_BUFFER, SEND_BUFFER},
    stats::Stat,
};
use crate::{
    cgroup::PacketFilters,
    irq,
    namespace::Net,
    netdev::{
        self, config, config::scope_of, socket::Wishes, Config, Count, Direction, Kind, Link,
        LOOPBACK,
    },
    percpu::{self, MAX_CPUS},
    random,
    stamp::Stamps,
    sync::{get_or_make, IrqSpinLock},
};

/// The most payload a TCP packet to another machine carries. What is more
/// than one segment the card cuts, or the output path for a card that
/// cannot. Headers take what is left of the longest IP packet, which is as
/// much as Linux leaves them: 45 segments of an Ethernet fit, and what a
/// write of 64 KiB has more than those is less than a segment.
pub const SEGMENT_LIMIT: usize = 65535 - 320;
/// The hop limit a socket sends with until `IP_TTL` changes it.
pub const DEFAULT_TTL: u8 = 64;

/// What programs see of a socket that `common` belongs to. A protocol of its
/// own fills in the rest.
fn seen(
    family: Family,
    protocol: u8,
    common: &Common,
    local: SocketAddr,
    remote: Option<SocketAddr>,
) -> bpf::socket::Socket {
    // `TCP_ESTABLISHED` and `TCP_CLOSE`, whatever the protocol.
    let state = if remote.is_some() { 1 } else { 7 };
    let in_family = |address: SocketAddr| match family {
        Family::V4 => address,
        Family::V6 => SocketAddr::new(ip::map(address.ip()).into(), address.port()),
    };
    bpf::socket::Socket {
        device: common.device,
        family: family.raw(),
        kind: abi::socket::SOCK_DGRAM,
        protocol: protocol.into(),
        mark: common.mark,
        priority: common.transmit.priority,
        source: Some(in_family(local)),
        destination: remote.map(in_family),
        state,
    }
}

/// Runs the programs that see sockets close, for one that `group` has.
fn close_seen(group: &PacketFilters, socket: impl FnOnce() -> bpf::socket::Socket) {
    if crate::cgroup::watches_sockets() && group.events.has(Event::Release) {
        group.events.release(&socket());
    }
}

/// An address family of internet sockets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Family {
    V4,
    V6,
}

impl Family {
    pub fn raw(self) -> u32 {
        match self {
            Family::V4 => abi::socket::AF_INET,
            Family::V6 => abi::socket::AF_INET6,
        }
    }

    /// The wildcard address of the family.
    pub fn any(self) -> IpAddr {
        match self {
            Family::V4 => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            Family::V6 => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        }
    }
}

/// The options every internet socket has.
#[derive(Clone, Copy, Debug)]
pub struct Common {
    /// Socket priority, rate in bytes/s and earliest departure in monotonic ns.
    pub transmit: net::bytes::Transmit,
    /// SO_TXTIME flags for CLOCK_MONOTONIC, absent until enabled.
    pub txtime: Option<u32>,
    pub reuseaddr: bool,
    pub reuseport: bool,
    /// `IPV6_V6ONLY`: an IPv6 socket that takes no IPv4 traffic.
    pub v6only: bool,
    pub preferences: net::source::Preferences,
    /// `SO_SNDBUF` and `SO_RCVBUF`, already doubled as Linux does. TCP has
    /// none until a program sets it; other sockets get the default when made.
    pub send_buffer: BufferSize,
    pub receive_buffer: BufferSize,
    pub receive_timeout: Option<Duration>,
    pub send_timeout: Option<Duration>,
    pub tos: u8,
    pub ttl: u8,
    pub unicast_hops: Option<u8>,
    /// How multicast datagrams of each family leave.
    pub multicast: multicast::Options,
    pub multicast6: multicast::Options,
    /// `IP_MULTICAST_IF`: the address they leave from over IPv4.
    pub multicast_address: Ipv4Addr,
    /// `SO_PEEK_OFF`: how far into the queue the next `MSG_PEEK` looks.
    /// Below 0 each looks at the front.
    pub peek_offset: i32,
    /// `SO_OOBINLINE`: urgent bytes stay in the stream.
    pub oob_inline: bool,
    /// `SO_RCVLOWAT`: how many bytes a read of a stream waits for.
    pub low_water: u32,
    /// `IP_BIND_ADDRESS_NO_PORT`: a bind to port 0 leaves the choice of a
    /// port to `connect` or the first send.
    pub no_port: bool,
    /// `IP_LOCAL_PORT_RANGE`: the first ephemeral port in the lower half and
    /// the last in the upper, zero for those of the namespace.
    pub port_range: u32,
    /// `IP_UNICAST_IF` and `IPV6_UNICAST_IF`: the interface that packets to
    /// one host leave through, zero for that of their route.
    pub unicast_if: u32,
    pub unicast_if6: u32,
    /// `IPV6_PKTINFO`: likewise for what a UDP or ping socket sends to groups
    /// too.
    pub sticky_if6: u32,
    /// `SO_DONTROUTE`: only hosts on the socket's own links are reached.
    pub dont_route: bool,
    pub keepalive: bool,
    pub broadcast: bool,
    /// `SO_NO_CHECK`: UDP over IPv4 sends no checksums.
    pub no_check: bool,
    /// `SO_LINGER`: on, and its timeout in seconds.
    pub linger: Option<u32>,
    pub owner: Owner,
    /// `SO_BINDTODEVICE`: the interface the socket sends through, zero
    /// for any.
    pub device: u32,
    /// `SO_MARK`, for the rules that choose a routing table.
    pub mark: u32,
    /// `IP_FREEBIND` and `IP_TRANSPARENT`: the socket may have an address
    /// that is not this machine's.
    pub freebind: bool,
    pub transparent: bool,
    /// What a receive tells of each datagram through control messages.
    pub tells: Tells,
    pub stamps: Stamps,
    pub discover: Discover,
    pub discover6: Discover,
    /// `IPV6_MTU`: the longest fragments of IPv6 to cut a datagram into, zero
    /// for what the path takes.
    pub fragments6: u32,
    /// `IPV6_DONTFRAG`: a send of more than goes in one packet fails.
    pub whole6: bool,
    /// `IP_RECVERR` and `IPV6_RECVERR`: errors of what was sent go on the
    /// error queue.
    pub receive_errors: [bool; 2],
}

/// The size of a buffer, unless a program set none. It takes four bytes, as a
/// TCP socket has no room to spare.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BufferSize(Option<NonZeroU32>);

impl BufferSize {
    /// `size`, which no option leaves zero or makes longer than an `i32`.
    pub fn of(size: usize) -> BufferSize {
        BufferSize(NonZeroU32::new(size as u32))
    }

    pub fn is_set(self) -> bool {
        self.0.is_some()
    }

    pub fn unwrap_or(self, default: usize) -> usize {
        self.0.map_or(default, |size| size.get() as usize)
    }
}

/// Who opened the file of a socket, as the user and group that files are made
/// with. The user alone may share its port through `SO_REUSEPORT`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Owner {
    pub uid: u32,
    pub gid: u32,
}

impl Owner {
    /// The calling thread's.
    pub fn current() -> Owner {
        let cred = crate::process::cred();
        Owner {
            uid: cred.fsuid,
            gid: cred.fsgid,
        }
    }

    fn origin(self) -> Origin {
        Origin::Program {
            user: self.uid,
            group: self.gid,
        }
    }
}

/// The supplementary groups of the calling thread, which the sockets it makes
/// keep for their packets: none when it has none.
fn supplementary_groups() -> Option<Arc<[u32]>> {
    let cred = crate::process::cred();
    (!cred.groups.is_empty()).then(|| cred.groups.clone())
}

/// What a packet of a socket carries of its `groups`: nothing while no rule
/// looks at them, to spare it a reference.
fn asked(groups: &Option<Arc<[u32]>>) -> Option<Arc<[u32]>> {
    let asked = groups.as_ref().filter(|_| netfilter::asks_groups());
    asked.cloned()
}

/// Why a datagram is too long to go.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TooLong {
    /// The length of the longest packet that may.
    pub mtu: usize,
    /// `IPV6_DONTFRAG` forbade to cut it.
    pub whole: bool,
}

/// `IP_MTU_DISCOVER` and `IPV6_MTU_DISCOVER`, in the order of their values:
/// how a socket other than one of TCP minds the MTU of a path.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub enum Discover {
    /// Whoever has to may cut what it sends.
    Dont,
    /// Only this machine cuts, and only what is too big for the path.
    #[default]
    Want,
    /// Nobody cuts: a send of more than the path takes fails.
    Do,
    /// Likewise, but what routers said of the path does not count.
    Probe,
    /// Nobody here cuts, others may, and what routers said does not count.
    Interface,
    /// Whoever has to may cut, and what routers said does not count.
    Omit,
}

impl Discover {
    pub fn from_raw(raw: i32) -> Option<Discover> {
        use Discover::*;
        let all = [Dont, Want, Do, Probe, Interface, Omit];
        all.get(usize::try_from(raw).ok()?).copied()
    }

    /// Whether this machine cuts what is too long for the path.
    fn cuts(self) -> bool {
        use Discover::*;
        matches!(self, Dont | Want | Omit)
    }
}

/// A set of the things a receive can tell of a datagram besides its bytes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Tells(u32);

impl Tells {
    /// `IP_PKTINFO`: where the datagram was sent and where it came in.
    pub const INFO: Tells = Tells(1);
    /// `IP_RECVTTL`
    pub const TTL: Tells = Tells(1 << 1);
    /// `IP_RECVTOS`
    pub const TOS: Tells = Tells(1 << 2);
    /// `IPV6_RECVPKTINFO`
    pub const INFO6: Tells = Tells(1 << 3);
    /// `IPV6_RECVHOPLIMIT`
    pub const HOP_LIMIT: Tells = Tells(1 << 4);
    /// `IPV6_RECVTCLASS`
    pub const CLASS: Tells = Tells(1 << 5);
    /// `IP_RECVORIGDSTADDR` and `IPV6_RECVORIGDSTADDR`
    pub const DESTINATION: Tells = Tells(1 << 6);
    pub const DESTINATION6: Tells = Tells(1 << 7);
    /// `SO_RCVMARK`
    pub const MARK: Tells = Tells(1 << 8);
    /// `SO_RCVPRIORITY`
    pub const PRIORITY: Tells = Tells(1 << 9);
    /// `SO_RXQ_OVFL`: how many datagrams were dropped so far.
    pub const DROPS: Tells = Tells(1 << 10);
    /// `SO_SELECT_ERR_QUEUE`: `poll` shows errors as priority data too.
    pub const SELECT_ERROR: Tells = Tells(1 << 11);
    /// `TCP_INQ`: how many bytes a read of a stream left.
    pub const TCP_INQ: Tells = Tells(1 << 12);
    /// `IPV6_RECVPATHMTU`: with what MTU a datagram was too long to send
    /// whole.
    pub const PATH_MTU: Tells = Tells(1 << 13);
    /// `IP_RECVFRAGSIZE` and `IPV6_RECVFRAGSIZE`: how long the longest
    /// fragment of the datagram was.
    pub const FRAGMENT: Tells = Tells(1 << 14);
    pub const FRAGMENT6: Tells = Tells(1 << 15);
    /// `IP_RECVOPTS` and `IP_RETOPTS`: the options of the IP header, which no
    /// datagram here is told to have.
    pub const OPTIONS: Tells = Tells(1 << 16);
    pub const RETURN_OPTIONS: Tells = Tells(1 << 17);
    /// `IPV6_2292PKTINFO` and `IPV6_2292HOPLIMIT`: the same as `INFO6` and
    /// `HOP_LIMIT` under older names.
    pub const OLD_INFO6: Tells = Tells(1 << 18);
    pub const OLD_HOP_LIMIT: Tells = Tells(1 << 19);

    pub fn has(self, one: Tells) -> bool {
        self.0 & one.0 != 0
    }

    /// Those that are about the headers of a datagram.
    pub fn of_header(self) -> Tells {
        let others = [Tells::MARK, Tells::PRIORITY, Tells::DROPS];
        Tells(others.iter().fold(self.0, |tells, one| tells & !one.0))
    }

    pub fn set(&mut self, one: Tells, on: bool) {
        self.0 = if on { self.0 | one.0 } else { self.0 & !one.0 };
    }
}

/// What the IP header and the arrival of a datagram say of it.
#[derive(Clone, Copy, Debug)]
pub struct Arrival {
    pub to: IpAddr,
    /// The port it was sent to, zero for a protocol that has none.
    pub port: u16,
    pub priority: u32,
    pub mark: u32,
    /// The datagrams its socket had dropped by then.
    pub drops: u32,
    pub index: u32,
    pub ttl: u8,
    pub tos: u8,
    /// The length of each datagram, if it is several that came as one.
    pub segment: Option<u16>,
    /// The length of its longest fragment, zero if it came whole.
    pub fragment: u32,
    /// When it came to the socket, if that was to tell so.
    pub at: Option<Duration>,
}

impl Arrival {
    pub fn of(datagram: &Datagram, index: u32) -> Arrival {
        Arrival {
            to: datagram.dst,
            port: 0,
            priority: 0,
            mark: 0,
            drops: 0,
            index,
            ttl: datagram.ttl,
            tos: datagram.tos,
            segment: None,
            fragment: datagram.longest as u32,
            at: None,
        }
    }
}

/// What control messages ask of one datagram in place of what its socket
/// has.
#[derive(Clone, Copy, Debug, Default)]
pub struct Asked {
    pub wishes: Wishes,
    pub source: Option<IpAddr>,
    pub device: Option<u32>,
    pub ttl: Option<u8>,
    pub tos: Option<u8>,
    /// The two bits of `tos` that say how a network is to tell that it is
    /// full. No route depends on them.
    pub ecn: Option<u8>,
    /// `UDP_SEGMENT`
    pub segment: Option<u16>,
    /// `IPV6_DONTFRAG`
    pub whole6: Option<bool>,
}

impl Asked {
    /// The options of the datagram, from those of its socket.
    pub fn over(&self, mut options: Common) -> Common {
        options.device = self.device.unwrap_or(options.device);
        options.ttl = self.ttl.unwrap_or(options.ttl);
        if let Some(ttl) = self.ttl {
            options.unicast_hops = Some(ttl);
            options.multicast.hops = ttl;
            options.multicast6.hops = ttl;
        }
        options.tos = self.tos.unwrap_or(options.tos);
        if let Some(ecn) = self.ecn {
            options.tos = options.tos & !3 | ecn;
        }
        options.whole6 = self.whole6.unwrap_or(options.whole6);
        let Wishes {
            departure,
            mark,
            priority,
        } = self.wishes;
        options.mark = mark.unwrap_or(options.mark);
        options.transmit.departure = departure.unwrap_or(0);
        options.transmit.priority = priority.unwrap_or(options.transmit.priority);
        options
    }
}

impl Default for Common {
    fn default() -> Common {
        Common {
            transmit: net::bytes::Transmit::default(),
            txtime: None,
            reuseaddr: false,
            reuseport: false,
            v6only: false,
            preferences: net::source::Preferences::default(),
            send_buffer: BufferSize::default(),
            receive_buffer: BufferSize::default(),
            receive_timeout: None,
            send_timeout: None,
            tos: 0,
            ttl: DEFAULT_TTL,
            unicast_hops: None,
            multicast: multicast::Options::default(),
            multicast6: multicast::Options::default(),
            multicast_address: Ipv4Addr::UNSPECIFIED,
            peek_offset: -1,
            oob_inline: false,
            low_water: 1,
            no_port: false,
            port_range: 0,
            unicast_if: 0,
            unicast_if6: 0,
            sticky_if6: 0,
            dont_route: false,
            keepalive: false,
            broadcast: false,
            no_check: false,
            linger: None,
            owner: Owner::default(),
            device: 0,
            mark: 0,
            freebind: false,
            transparent: false,
            tells: Tells::default(),
            stamps: Stamps::default(),
            discover: Discover::default(),
            discover6: Discover::default(),
            fragments6: 0,
            whole6: false,
            receive_errors: [false; 2],
        }
    }
}

impl Common {
    fn new(family: Family, owner: Owner) -> Self {
        let mut options = Self {
            owner,
            ..Self::default()
        };
        // IPv6 initializes IPV6_MULTICAST_ALL only. A dual-stack socket
        // must opt into other sockets' IPv4 memberships separately.
        options.multicast.all = family == Family::V4;
        options
    }

    /// The options of a new socket that is not one of TCP.
    fn with_buffers(family: Family, owner: Owner) -> Self {
        Self {
            send_buffer: BufferSize::of(SEND_BUFFER.of_new() as usize),
            receive_buffer: BufferSize::of(RECEIVE_BUFFER.of_new() as usize),
            ..Self::new(family, owner)
        }
    }

    /// `SO_SNDBUF` of a socket that is not one of TCP.
    pub fn send_space(&self) -> usize {
        self.send_buffer.unwrap_or(SEND_BUFFER.of_new() as usize)
    }

    /// `SO_RCVBUF` of a socket that is not one of TCP.
    pub fn receive_space(&self) -> usize {
        self.receive_buffer
            .unwrap_or(RECEIVE_BUFFER.of_new() as usize)
    }

    /// Where a read starts: past the offset for a peek, else at the front.
    pub fn peek_start(&self, peek: bool) -> usize {
        if peek {
            self.peek_offset.max(0) as usize
        } else {
            0
        }
    }

    /// Moves the offset with the `count` bytes that a read got: past them
    /// for a peek, else back with those behind them.
    pub fn read_bytes(&mut self, peek: bool, count: usize) {
        if self.peek_offset >= 0 {
            let count = count.min(i32::MAX as usize) as i32;
            self.peek_offset = if peek {
                self.peek_offset.saturating_add(count)
            } else {
                (self.peek_offset - count).max(0)
            };
        }
    }

    pub fn group_options(&self, group: IpAddr) -> multicast::Options {
        if group.is_ipv6() {
            self.multicast6
        } else {
            self.multicast
        }
    }

    /// What sends the socket's packets along `path`. `groups` are the
    /// [`supplementary_groups`] of its owner.
    pub fn sender(
        &self,
        path: &Path,
        group: Option<Arc<crate::cgroup::PacketFilters>>,
        groups: &Option<Arc<[u32]>>,
    ) -> Sender {
        Sender {
            group,
            groups: asked(groups),
            checked: false,
            device: match self.device {
                0 => path.device,
                device => device,
            },
            mark: self.mark,
            transmit: self.transmit,
            uid: self.owner.uid,
            origin: self.owner.origin(),
            local: path.local,
            suppress_loop: !self.multicast.looping,
            suppress_loop6: !self.multicast6.looping,
            own_mtu: self.discovery(path.v6) >= Discover::Probe,
            cuts6: match self.fragments6 {
                _ if !self.discover6.cuts() => 0,
                0 => usize::MAX,
                longest => longest as usize,
            },
            socket: None,
        }
    }

    /// What rules see of a whole socket that is bound to `address`.
    fn seen(&self, address: Option<IpAddr>) -> Seen {
        Seen {
            transparent: self.transparent,
            whole: Some(Whole {
                mark: self.mark,
                wildcard: address.is_none_or(|address| address.is_unspecified()),
            }),
        }
    }

    /// How many hops a packet to `dst` may take.
    fn unicast_ttl(&self, path: &Path) -> u8 {
        path.hop_limit
            .map_or(self.ttl, |limit| self.unicast_hops.unwrap_or(limit))
    }

    pub fn ttl_to(&self, dst: IpAddr, path: &Path) -> u8 {
        match dst.is_multicast() {
            true => self.group_options(dst).hops,
            false => self.unicast_ttl(path),
        }
    }

    /// What it asked for a family.
    pub fn discovery(&self, v6: bool) -> Discover {
        match v6 {
            true => self.discover6,
            false => self.discover,
        }
    }

    /// The largest packet the socket takes to go along `path` whole.
    pub fn mtu(&self, path: &Path) -> usize {
        let mtu = match self.discovery(path.v6) >= Discover::Probe {
            true => path.own_mtu,
            false => path.mtu,
        };
        match self.fragments6 {
            longest @ 1.. if path.v6 => mtu.min(longest as usize),
            _ => mtu,
        }
    }

    /// Whether routers must not cut a packet of `size` bytes, or why it is too
    /// long if it would have to be cut here and may not be. The answer to
    /// `IPV6_DONTFRAG` counts if the socket `heeds` that.
    pub fn forbids_cutting(&self, path: &Path, size: usize, heeds: bool) -> Result<bool, TooLong> {
        use Discover::*;
        let (discover, mtu) = (self.discovery(path.v6), self.mtu(path));
        // The way to this machine takes whatever the socket lets go.
        let whole = size <= mtu || path.local.is_some() && mtu >= path.mtu;
        let kept = heeds && path.v6 && self.whole6;
        if !whole && (kept || !discover.cuts()) {
            return Err(TooLong { mtu, whole: kept });
        }
        Ok(match discover {
            Do | Probe => true,
            Want => whole,
            Dont | Interface | Omit => false,
        })
    }

    /// Why a datagram does not go that is too long for any packet.
    pub fn no_packet(&self, path: &Path, heeds: bool) -> TooLong {
        TooLong {
            mtu: self.mtu(path),
            whole: heeds && path.v6 && self.whole6,
        }
    }

    /// The path of `flow`, `ENETUNREACH` when it leads over a router and the
    /// socket takes none.
    pub fn path(&self, net: &Net, flow: Flow) -> Result<Path, Errno> {
        let route = path_with(net, flow, self.preferences)?;
        if self.dont_route && route.gateway {
            return Err(Errno::ENETUNREACH);
        }
        Ok(route)
    }

    /// What the route of a packet of `protocol` from `src`, or from whatever
    /// address the route has, to `dst` depends on.
    pub fn flow(&self, protocol: u8, src: SocketAddr, dst: SocketAddr) -> Flow {
        let mut oif = self.device;
        if oif == 0 && dst.is_ipv6() && protocol != ip::TCP {
            oif = self.sticky_if6;
        }
        let mut source = Some(src.ip()).filter(|ip| !ip.is_unspecified() && !ip.is_multicast());
        if dst.ip().is_multicast() {
            if oif == 0 {
                oif = self.group_options(dst.ip()).index;
            }
            if dst.is_ipv4() && source.is_none() && !self.multicast_address.is_unspecified() {
                source = Some(self.multicast_address.into());
            }
        } else if oif == 0 {
            oif = if dst.is_ipv6() {
                self.unicast_if6
            } else {
                self.unicast_if
            };
        }
        Flow {
            src: source,
            oif,
            mark: self.mark,
            uid: self.owner.uid,
            tos: self.tos,
            protocol,
            sport: src.port(),
            dport: dst.port(),
            ..Flow::to(dst.ip())
        }
    }

    /// Whether the socket may be bound to `address`: the wildcard, one of
    /// this machine's, or any if the program asked for that.
    pub fn bindable(&self, net: &Net, address: IpAddr) -> bool {
        address.is_unspecified() || self.freebind || self.transparent || net.is_local(address)
    }

    /// What a socket of `family` with these options has of a port.
    fn rights(&self, family: Family) -> ports::Rights {
        ports::Rights {
            family,
            v6only: self.v6only,
            reuseaddr: self.reuseaddr,
            reuseport: self.reuseport,
            device: self.device,
        }
    }

    /// The same with the address `addr`.
    fn hold(&self, family: Family, addr: IpAddr) -> ports::Hold {
        self.rights(family).hold(addr, Some(self.owner.uid))
    }

    /// Checks `source`, which the program chose for what it sends: one of
    /// this machine's addresses, unless the socket may send as anybody.
    /// `IP_FREEBIND` alone lets an IPv4 socket only receive.
    fn check_source(&self, net: &Net, source: IpAddr) -> Result<(), Errno> {
        let anybody = self.transparent || (self.freebind && source.is_ipv6());
        if anybody || source.is_unspecified() || net.is_local(source) {
            return Ok(());
        }
        Err(match source {
            IpAddr::V4(_) => Errno::ENETUNREACH,
            IpAddr::V6(_) => Errno::EINVAL,
        })
    }
}

/// What a network namespace has of the sockets and between them.
#[derive(Default)]
pub struct Tables {
    /// A loopback discipline needs to see even local TCP segments.
    pub shaped: core::sync::atomic::AtomicBool,
    /// The TCP sockets by their ports, and the connections.
    pub tcp: ports::Ports<tcp::TcpSocket>,
    pub connections: tcp::Connections,
    pub udp: ports::Ports<udp::UdpSocket>,
    pub raw: icmp::RawSockets,
    /// The ping sockets by their idents.
    pub ping: ports::Ports<icmp::RawSocket>,
    pub groups: multicast::Memberships,
    pub tunnels: outer::Tunnels,
    pub fou: fou::Ports,
    pub range: ports::Range,
    pub unprivileged: ports::Unprivileged,
    pub settings: settings::Settings,
    pub stats: stats::Stats,
    /// One for each family, so that neither takes the room of the other.
    reassemblers: [IrqSpinLock<Reassembler>; 2],
    /// What holds back the errors to senders.
    limiter: IrqSpinLock<Limiter>,
    learned: Learned,
    /// How many shards of the TCP ports are cleared as the namespace ends.
    ended: AtomicUsize,
}

impl Tables {
    /// Those of the first network namespace.
    pub fn of_first() -> Tables {
        Tables {
            connections: tcp::Connections::of_first(),
            ..Tables::default()
        }
    }

    fn reassembler(&self, v6: bool) -> &IrqSpinLock<Reassembler> {
        &self.reassemblers[usize::from(v6)]
    }
}

/// What routers said of single destinations. Every packet that leaves asks for
/// its own, and nearly all of them see without a lock that there is nothing.
#[derive(Default)]
struct Learned {
    /// Once a router said something.
    parts: Once<Box<[Part]>>,
    /// Of how many destinations something is known.
    count: AtomicUsize,
}

#[derive(Default)]
struct Part {
    exceptions: IrqSpinLock<Exceptions>,
    marks: Marks,
}

/// The [marks](exception::Marks) of a part, which whoever has its lock writes.
/// The lock is on another cache line.
#[derive(Default)]
#[repr(align(64))]
struct Marks([AtomicU64; 8]);

impl Learned {
    #[inline]
    fn place(dst: IpAddr) -> exception::Place {
        let dst = SocketAddr::new(dst, 0);
        exception::Place::of(flow_hash(dst, dst, Table::Exceptions))
    }

    #[inline]
    fn get(&self, dst: IpAddr) -> Option<Exception> {
        if self.count.load(Ordering::Relaxed) == 0 {
            return None;
        }
        let place = Self::place(dst);
        let part = &self.parts.get()?[place.part];
        let marks = part.marks.0[place.word].load(Ordering::Relaxed);
        (marks & place.bit != 0).then(|| self.look_up(part, dst))?
    }

    #[inline(never)]
    fn look_up(&self, part: &Part, dst: IpAddr) -> Option<Exception> {
        let now = now();
        let mut exceptions = part.exceptions.lock();
        let known = exceptions.get(now, dst);
        if exceptions.have_ended(now) {
            self.change(part, &mut exceptions, |exceptions| exceptions.trim(now));
        }
        known
    }

    fn learn(&self, dst: IpAddr, change: impl FnOnce(&mut Exception)) {
        let make = || (0..exception::PARTS).map(|_| Part::default()).collect();
        let part = &get_or_make(&self.parts, make)[Self::place(dst).part];
        let mut exceptions = part.exceptions.lock();
        self.change(part, &mut exceptions, |exceptions| {
            exceptions.learn(now(), dst, change);
        });
    }

    fn clear(&self) {
        if self.count.load(Ordering::Relaxed) == 0 {
            return;
        }
        for part in self.parts.get().into_iter().flatten() {
            let mut exceptions = part.exceptions.lock();
            if !exceptions.is_empty() {
                self.change(part, &mut exceptions, Exceptions::clear);
            }
        }
    }

    /// Has the marks and the count follow what `change` does to the
    /// `exceptions` of `part`.
    fn change(
        &self,
        part: &Part,
        exceptions: &mut Exceptions,
        change: impl FnOnce(&mut Exceptions),
    ) {
        let before = exceptions.len();
        change(exceptions);
        for (word, marks) in part.marks.0.iter().zip(exceptions.marks(Self::place)) {
            if word.load(Ordering::Relaxed) != marks {
                word.store(marks, Ordering::Relaxed);
            }
        }
        let more = exceptions.len().wrapping_sub(before);
        if more != 0 {
            // What are fewer wrap around.
            self.count.fetch_add(more, Ordering::Relaxed);
        }
    }
}

/// Forgets what routers said, as it may not hold after the routes changed.
pub fn routes_changed(net: &Net) {
    net.inet.learned.clear();
}

/// Resets what closed sockets left in `net`, whose last hold went, a piece at
/// a time: whether there is more.
pub fn end_some(net: &Net) -> bool {
    /// Takes well below a millisecond.
    const PIECE: usize = 256;
    let ended = &net.inet.ended;
    let mut left = PIECE;
    for shard in ended.load(Ordering::Relaxed)..ports::SHARDS {
        left = left.saturating_sub(net.inet.tcp.clear(shard));
        ended.store(shard + 1, Ordering::Relaxed);
        if left == 0 {
            return true;
        }
    }
    net.inet.connections.end_some(left)
}

/// Ends the rest of `net` after [`end_some`].
pub fn end(net: &Net) {
    net.netfilter.end();
    net.inet.groups.end(net);
    net.inet.fou.end();
}

/// The stack's clock.
pub fn now() -> net::Instant {
    net::Instant(crate::time::now().as_nanos())
}

/// The kernel's instant for one of the stack's.
pub fn kernel_instant(at: net::Instant) -> crate::time::Instant {
    crate::time::Instant::from_nanos(at.nanos())
}

/// Where packets to a destination go.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Path {
    /// It is one of IPv6.
    v6: bool,
    /// A router is on it.
    gateway: bool,
    /// The outgoing IPv6 interface default.
    hop_limit: Option<u8>,
    /// The largest packet that gets there, as far as is known.
    pub mtu: usize,
    /// The largest that the route and its link take, whatever routers said.
    pub own_mtu: usize,
    /// The MSS to offer to a TCP peer, zero for what the MTU allows.
    pub advmss: usize,
    /// The packets stay on this machine, says the configuration of this
    /// generation.
    pub local: Option<u64>,
    /// The destination is a broadcast address.
    pub broadcast: bool,
    /// The interface that what goes to a group or to everybody leaves by,
    /// which the address of its sender may have chosen; zero for the rest.
    pub device: u32,
    /// The address to send from, unless the socket has its own.
    source: Option<IpAddr>,
    /// The interface that packets leave by, as long as nothing sends them
    /// elsewhere.
    pub oif: u32,
}

impl Path {
    /// The address to send from: `ENETUNREACH` when the interface has
    /// none.
    pub fn source(&self) -> Result<IpAddr, Errno> {
        self.source.ok_or(Errno::ENETUNREACH)
    }
}

/// The errno of a packet without a route.
pub fn unroutable(error: NoRoute) -> Errno {
    match error {
        NoRoute::Network => Errno::ENETUNREACH,
        NoRoute::Host => Errno::EHOSTUNREACH,
        NoRoute::Prohibited => Errno::EACCES,
        NoRoute::Blackhole => Errno::EINVAL,
    }
}

/// Where the packets of `flow` go; an error without a route.
pub fn path(net: &Net, flow: Flow) -> Result<Path, Errno> {
    path_with(net, flow, net::source::Preferences::default())
}

fn path_with(net: &Net, mut flow: Flow, prefs: net::source::Preferences) -> Result<Path, Errno> {
    let config = net.config();
    if !config.routes.by_destination(flow.dst.is_ipv6()) {
        spread(net, &mut flow);
    }
    let path = config.path(&flow).map_err(unroutable)?;
    let mut mtu = path.mtu;
    if !path.is_local() {
        if let Some(learned) = net.inet.learned.get(flow.dst).filter(|l| l.mtu != 0) {
            mtu = mtu.min(learned.mtu);
        }
    }
    // What a path takes less than its link says nothing of the way back.
    let outgoing = config.link(path.oif);
    let link = outgoing.map_or(mtu, |link| link.ip_mtu(flow.dst));
    let advmss = match path.advmss {
        0 if mtu < link => net::ip::max_payload(flow.dst, link) - 20,
        advmss => advmss,
    };
    Ok(Path {
        v6: flow.dst.is_ipv6(),
        gateway: path.gateway.is_some(),
        hop_limit: outgoing
            .filter(|_| flow.dst.is_ipv6())
            .map(|l| l.conf6.get(net::conf::V6::HopLimit) as u8),
        mtu,
        own_mtu: path.mtu,
        advmss,
        local: path.is_local().then_some(config.generation),
        broadcast: path.kind == RouteKind::Broadcast,
        device: match path.kind {
            RouteKind::Broadcast | RouteKind::Multicast => path.oif,
            _ if flow.oif != 0 => flow.oif,
            _ => 0,
        },
        source: config.source_with(&path, flow.dst, prefs),
        oif: path.oif,
    })
}

/// Sets what chooses among the hops of a route for `flow`.
pub fn spread(net: &Net, flow: &mut Flow) {
    let by_ports = net.inet.settings.hashes_ports(flow.dst.is_ipv6());
    flow.spread(secret(), by_ports);
}

/// Where a connection to `dst` goes: the wildcard address means this
/// machine, as on Linux.
pub fn destination(dst: SocketAddr) -> SocketAddr {
    match dst.ip() {
        IpAddr::V4(v4) if v4.is_unspecified() => {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), dst.port())
        }
        IpAddr::V6(v6) if v6.is_unspecified() => {
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), dst.port())
        }
        _ => dst,
    }
}

/// Whether `address` is one of a link or of an interface, which many machines
/// can have, so that it says who is meant only together with the interface.
pub fn needs_scope(address: IpAddr) -> bool {
    match address {
        IpAddr::V6(v6) if v6.is_multicast() => matches!(v6.octets()[1] & 0xf, 1 | 2),
        address => scope_of(address) == scope::LINK,
    }
}

/// `address` with interface `index` as its scope, if it needs one.
pub fn scoped(mut address: SocketAddr, index: u32) -> SocketAddr {
    if let SocketAddr::V6(v6) = &mut address {
        let needed = needs_scope(IpAddr::V6(*v6.ip()));
        v6.set_scope_id(if needed { index } else { 0 });
    }
    address
}

/// The key of the hashes that go out to others, chosen at first use.
static SENT: Once<Secret> = Once::new();
/// The key of hashes that never leave the machine: for tables and other
/// choices that only it knows of. It is chosen at first use.
static TABLES: Once<Secret> = Once::new();

fn sent_key() -> &'static Secret {
    get_or_make(&SENT, new_key)
}

/// Takes the keys of the last kernel, before anybody asks for a hash. The
/// sequence numbers and the timestamps of a new connection have to begin past
/// those of the one before it between the same ends. And of several sockets
/// that share a port a peer goes on with the same one, which may be the only
/// one that knows it.
pub fn go_on_from(left: &handover::parts::Network) {
    SENT.call_once(|| Secret(left.key));
    TABLES.call_once(|| Secret(left.key_of_tables));
}

pub(crate) fn secret() -> &'static Secret {
    get_or_make(&TABLES, new_key)
}

fn new_key() -> Secret {
    let mut bytes = [0; 16];
    random::fill(&mut bytes);
    let (words, _) = bytes.as_chunks();
    Secret([words[0], words[1]].map(u64::from_le_bytes))
}

/// What the hash of a connection's ends finds or chooses here. Each has hashes
/// of its own.
#[derive(Clone, Copy)]
pub enum Table {
    /// The connection.
    Connections,
    /// The one of a `SO_REUSEPORT` group that takes it.
    Groups,
    /// What the limiter knows of a peer.
    Peers,
    /// What routers said of a destination.
    Exceptions,
    /// The datagram socket on a port that is connected to a peer.
    Datagrams,
}

/// A keyed hash of a connection's addresses, for this machine alone.
#[inline]
pub fn flow_hash(local: SocketAddr, remote: SocketAddr, table: Table) -> u64 {
    secret().hash(Ends::new(local, remote, table as u32).words())
}

/// What goes out to others that is made from the hash of a connection's ends.
/// Each has hashes of its own, so that one tells nothing of another.
#[derive(Clone, Copy)]
pub enum Sent {
    /// Where its sequence numbers and its timestamps start.
    Starts,
    /// Where the ports for connections to a peer start.
    Ports,
    /// The port that a tunnel sends the packets of a connection from.
    Tunnel,
}

/// A keyed hash of a connection's addresses that others may see: it tells them
/// nothing of the hash of any other connection.
pub fn sent_hash(local: SocketAddr, remote: SocketAddr, sent: Sent) -> u64 {
    let ends = Ends::new(local, remote, sent as u32);
    sent_key().shown(ends.words())
}

/// Which of the limiter's slots a peer has.
fn peer_hash(peer: IpAddr) -> u32 {
    let peer = SocketAddr::new(peer, 0);
    flow_hash(peer, peer, Table::Peers) as u32
}

/// The initial sequence number of RFC 6528, a 4 µs clock plus a keyed hash of
/// the connection's addresses, and what is added to its timestamps. Each has a
/// half of the hash, and neither half tells anything of the other.
pub fn starts(local: SocketAddr, remote: SocketAddr) -> (net::tcp::Seq, u32) {
    let hash = sent_hash(local, remote, Sent::Starts);
    let clock = (crate::time::now().as_nanos() / 4000) as u32;
    let sequence = clock.wrapping_add((hash >> 32) as u32);
    (net::tcp::Seq(sequence), hash as u32)
}

impl Net {
    /// Whether something has to see each packet that this machine sends
    /// itself.
    #[inline]
    pub fn watches_lo(&self) -> bool {
        self.netfilter.sees_local()
            || self.packets.watched()
            || self.inet.raw.has_taps()
            || self.inet.shaped.load(Ordering::Acquire)
    }

    /// Whether what takes `path` may wait on its way out, and so is charged to
    /// the send buffer of its socket.
    #[inline]
    pub fn may_wait(&self, path: &Path) -> bool {
        path.local.is_none() || self.inet.shaped.load(Ordering::Acquire)
    }

    /// Counts `length` bytes that went to a socket of this machine without the
    /// packets of `mss` bytes they would have filled.
    #[inline]
    pub fn count_straight(&self, peer: SocketAddr, length: usize, mss: usize) -> (usize, usize) {
        /// What each packet would have begun with: the headers and the
        /// timestamps.
        const TCP: usize = 32;
        let v6 = peer.is_ipv6();
        let ip = if v6 { ipv6::HEADER } else { ipv4::HEADER };
        let packets = match length <= mss {
            true => 1,
            false => length.div_ceil(mss),
        };
        let stats = &self.inet.stats;
        percpu::this().backlog.processed(packets);
        stats.add(v6, Stat::Straight, packets);
        let octets = length + packets * (ip + TCP);
        stats.add(v6, Stat::StraightOctets, octets);
        (packets, octets)
    }
}

/// A queue each CPU keeps, so a call's queue reuses its room.
static SPARE: [IrqSpinLock<VecDeque<Entry>>; MAX_CPUS] =
    [const { IrqSpinLock::new(VecDeque::new()) }; MAX_CPUS];

/// The most packets a spare queue keeps room for.
const SPARE_ROOM: usize = 64;

/// What the route of a packet depends on besides its headers.
#[derive(Clone, Default)]
pub struct Sender {
    /// UDP already checked the socket policy while there were no
    /// output or postrouting rules that could rewrite the addresses.
    checked: bool,
    /// From [`crate::cgroup::PacketFilters::for_sending`].
    group: Option<Arc<crate::cgroup::PacketFilters>>,
    /// Socket priority, rate in bytes/s and earliest departure in monotonic ns.
    pub transmit: net::bytes::Transmit,
    /// The interface its socket is bound to, zero for none.
    pub device: u32,
    pub mark: u32,
    /// The user of its socket, for the rules that choose a routing table.
    pub uid: u32,
    /// Whose it is for the rules of a filter.
    pub origin: Origin,
    /// The supplementary groups of who opened the socket, sorted: none as well
    /// while no rule looks at them.
    pub groups: Option<Arc<[u32]>>,
    /// What else rules see of its socket, whose mark another call than this
    /// one set.
    pub socket: Option<Seen>,
    /// The packet was built for this machine, as the configuration of this
    /// generation had it, so it takes no route. Under another the input path
    /// looks whether the address is still there.
    pub local: Option<u64>,
    /// What routers said of the path's MTU does not count.
    pub own_mtu: bool,
    /// The longest fragments to cut an IPv6 packet into that is too long for
    /// its path, zero if that is not to be: routers never cut one, and TCP
    /// sends shorter segments instead.
    pub cuts6: usize,
    /// Sockets of this machine do not hear its multicast packets of each
    /// family.
    pub suppress_loop: bool,
    pub suppress_loop6: bool,
}

impl Sender {
    /// What the machine says of itself. Linux has sockets for that, which are
    /// bound to no address and have no mark, and rules see them.
    fn machine() -> Sender {
        let whole = Whole {
            mark: 0,
            wildcard: true,
        };
        Sender {
            socket: Some(Seen {
                transparent: false,
                whole: Some(whole),
            }),
            origin: Origin::Kernel,
            cuts6: usize::MAX,
            ..Sender::default()
        }
    }

    /// Whether the programs of the socket's control group let the packet
    /// leave through `interface`.
    #[inline]
    fn lets_out(&self, packet: &Packet, interface: u32) -> bool {
        let group = self.group.as_ref();
        group.is_none_or(|group| group.send(packet, interface))
    }
}

/// What a [`Queue`] does next.
#[allow(clippy::large_enum_variant)]
enum Entry {
    Send(Packet, Sender),
    /// The packets of a connection whose turn it is are delivered.
    Pass(tcp::Turn),
    /// A packet goes on that waited for what a program says of it.
    GoOn(Box<Waiting<Next>>, Decision),
}

/// Packets a call sends, delivered by [`Queue::flush`] once the call holds
/// no socket lock.
pub struct Queue<'a> {
    /// Where they are sent and arrive.
    pub net: &'a Net,
    entries: VecDeque<Entry>,
    /// How many packets were put in.
    count: usize,
    /// What rules answer packets with that they reject, each with what it
    /// has of the connection it is about.
    answers: Vec<(Packet, Sender, Meta)>,
    /// The rules that packets go through, once one came to a hook.
    rules: Option<netfilter::Rules>,
}

impl<'a> Queue<'a> {
    pub fn new(net: &'a Net) -> Queue<'a> {
        Queue {
            net,
            entries: VecDeque::new(),
            count: 0,
            answers: Vec::new(),
            rules: None,
        }
    }

    #[inline]
    pub fn send_from(&mut self, mut packet: Packet, sender: Sender) {
        packet.transmit = sender.transmit;
        if self.entries.capacity() == 0 {
            self.entries = mem::take(&mut *SPARE[percpu::this().id].lock());
        }
        self.entries.push_back(Entry::Send(packet, sender));
        self.count += 1;
    }

    /// Passes on the turn of a connection once all is delivered that was put in
    /// so far.
    #[inline]
    fn ends_with(&mut self, turn: tcp::Turn) {
        self.entries.push_back(Entry::Pass(turn));
    }

    /// The queue as the output of `sender`'s connection.
    pub fn from(&mut self, sender: Sender) -> From<'_, 'a> {
        From {
            queue: self,
            sender,
            memory: None,
        }
    }

    /// Delivers every packet along its route, and every packet that
    /// delivering them sends, in order.
    #[inline]
    pub fn flush(self) {
        if !self.entries.is_empty() || !self.answers.is_empty() {
            let _ = self.send();
        } else if self.rules.is_some() {
            // One that was only sent on, or that nobody answered.
            netfilter::tell(self.net);
        }
    }

    /// [`Queue::flush`], which fails with `EPERM` when a rule keeps one of
    /// the packets from leaving that were there at first.
    pub fn send(mut self) -> Result<(), Errno> {
        let mut config = None;
        let mut own = self.count;
        let _held = (own > 1).then(netdev::doorbell::hold);
        let mut result = Ok(());
        loop {
            if !self.answers.is_empty() {
                self.answer(config.get_or_insert_with(|| self.net.config()));
            }
            // It stays where it is while the packet leaves, as a copy would take
            // as much of the stack again.
            let mut entry = self.entries.pop_front();
            let (packet, sender) = match entry {
                Some(Entry::Send(ref mut packet, ref sender)) => (packet, sender),
                Some(Entry::Pass(turn)) => {
                    turn.pass(&mut self);
                    continue;
                }
                Some(Entry::GoOn(waiting, decision)) => {
                    let config = config.get_or_insert_with(|| self.net.config());
                    irq::with_room(|| {
                        netfilter::queue::go_on(config, waiting, decision, &mut self);
                    });
                    continue;
                }
                None => break,
            };
            let config = config.get_or_insert_with(|| self.net.config());
            // An acknowledgement gives the other end nothing to do.
            let gives = own > 0 && !packet.payload.is_empty();
            let left = output(config, packet, sender, &mut Meta::default(), &mut self);
            if gives {
                crate::sched::note_given();
            }
            if own > 0 {
                own -= 1;
                if !left {
                    result = Err(Errno::EPERM);
                }
            }
        }
        if self.rules.is_some() {
            netfilter::tell(self.net);
        }
        if self.entries.capacity() <= SPARE_ROOM {
            let mut spare = SPARE[percpu::this().id].lock();
            if spare.capacity() < self.entries.capacity() {
                *spare = mem::take(&mut self.entries);
            }
        }
        result
    }

    /// Sends what rules answered the packets with that they rejected.
    #[cold]
    #[inline(never)]
    fn answer(&mut self, config: &Config) {
        while let Some((mut packet, sender, mut meta)) = self.answers.pop() {
            output(config, &mut packet, &sender, &mut meta, self);
        }
    }
}

impl net::tcp::Output for Queue<'_> {
    fn send(&mut self, packet: Packet) {
        self.net.inet.stats.tcp_out(&packet);
        self.send_from(packet, Sender::default());
    }
}

/// A [`Queue`] whose packets are all one sender's.
pub struct From<'a, 'net> {
    queue: &'a mut Queue<'net>,
    sender: Sender,
    /// What data takes, if it may wait somewhere.
    memory: Option<&'a Arc<SendMemory>>,
}

impl<'a, 'net> From<'a, 'net> {
    /// The same, with data counted in `memory`.
    pub fn counted(self, memory: Option<&'a Arc<SendMemory>>) -> From<'a, 'net> {
        From { memory, ..self }
    }
}

impl From<'_, '_> {
    /// Counts a packet as sent, and what its data takes.
    #[inline]
    fn count_out(&self, packet: &mut Packet) {
        self.queue.net.inet.stats.tcp_out(packet);
        // An acknowledgment that waits holds nothing up.
        if let Some(memory) = self.memory.filter(|_| !packet.payload.is_empty()) {
            let cost = charge::size_of_stream(packet.payload.len());
            packet.charge = Some(memory.charge(cost));
        }
    }

    fn sender(&self) -> &Sender {
        &self.sender
    }

    #[inline]
    fn push(&mut self, packet: Packet) {
        self.queue.send_from(packet, self.sender.clone());
    }

    #[inline]
    fn ends_with(&mut self, turn: tcp::Turn) {
        self.queue.ends_with(turn);
    }
}

impl net::tcp::Output for From<'_, '_> {
    fn send(&mut self, mut packet: Packet) {
        self.count_out(&mut packet);
        self.push(packet);
    }

    fn count(&mut self, event: net::tcp::Counter) {
        use net::tcp::Counter;
        let stat = match event {
            Counter::Timeout => Stat::Timeout,
            Counter::SynRetransmit => Stat::SynRetransmit,
            Counter::FastRetransmit => Stat::FastRetransmit,
            Counter::LossProbe => Stat::LossProbe,
            Counter::LossProbeRecovery => Stat::LossProbeRecovery,
            Counter::OutOfOrder => Stat::OutOfOrder,
            Counter::OutOfOrderDrop => Stat::OutOfOrderDrop,
            Counter::ReceiveDrop => Stat::ReceiveDrop,
            Counter::ZeroWindowDrop => Stat::ZeroWindowDrop,
            Counter::WindowProbe => Stat::WindowProbe,
            Counter::KeepAlive => Stat::KeepAlive,
            Counter::OldSegment => Stat::OldSegment,
            Counter::OldAck => Stat::OldAck,
            Counter::DelayedAck => Stat::DelayedAck,
            Counter::AckCompressed => Stat::AckCompressed,
        };
        self.queue.net.inet.stats.count(false, stat);
    }

    fn has_room(&mut self, limit: impl FnOnce() -> usize) -> bool {
        let waits = self.memory.filter(|memory| memory.taken() != 0);
        waits.is_none_or(|memory| memory.is_below(limit()))
    }

    fn resent(&mut self, segments: u32) {
        let stats = &self.queue.net.inet.stats;
        stats.add(false, Stat::TcpRetransmitted, segments as usize);
    }
}

/// The destination of a packet the stack built.
pub(crate) fn packet_destination(packet: &Packet) -> Option<IpAddr> {
    let front = packet.front();
    match front.first()? >> 4 {
        4 if front.len() >= ipv4::HEADER => {
            let octets: [u8; 4] = front[16..20].try_into().ok()?;
            Some(IpAddr::V4(Ipv4Addr::from(octets)))
        }
        6 if front.len() >= ipv6::HEADER => {
            let octets: [u8; 16] = front[24..40].try_into().ok()?;
            Some(IpAddr::V6(Ipv6Addr::from(octets)))
        }
        _ => None,
    }
}

#[inline]
fn count_transmit(net: &Net, dst: IpAddr, broadcast: bool, len: usize) {
    let stats = &net.inet.stats;
    let v6 = dst.is_ipv6();
    stats.count(v6, Stat::OutTransmits);
    stats.add(v6, Stat::OutOctets, len);
    if dst.is_multicast() || broadcast || matches!(dst, IpAddr::V4(addr) if addr.is_broadcast()) {
        stats.group(v6, dst.is_multicast(), true, len);
    }
}

/// Counts an interface's own packet, such as a neighbor solicitation.
pub fn count_output(net: &Net, packet: &Packet) {
    count_request(net, packet, false);
    if let Some(dst) = packet_destination(packet) {
        count_transmit(net, dst, false, packet.len());
    }
}

/// Counts a packet this machine made.
#[inline]
fn count_request(net: &Net, packet: &Packet, local: bool) {
    let stats = &net.inet.stats;
    let front = packet.front();
    let v6 = front.first().is_some_and(|byte| byte >> 4 == 6);
    if local {
        stats.count(v6, Stat::LocalOutput);
        stats.add(v6, Stat::LocalOctets, packet.len());
    } else {
        stats.count(v6, Stat::OutRequests);
    }
    let (protocol, icmp) = if v6 { (6, ip::ICMPV6) } else { (9, ip::ICMP) };
    if front.get(protocol) == Some(&icmp) {
        let upper = match front[0] {
            _ if v6 => ipv6::HEADER,
            first => usize::from(first & 0xf) * 4,
        };
        stats.icmp(v6, true, front.get(upper).copied().unwrap_or(u8::MAX));
    }
}

/// Takes `packet`, which this machine made, and sends it along its route: back
/// in through `lo` when it is for this machine, else out its interface. False
/// when a rule keeps it.
///
/// The packet is a few hundred bytes. From here to its frame each function
/// passes it on by reference, as each would have room for a copy on the stack
/// for as long as the device sends.
#[inline]
fn output(
    config: &Config,
    packet: &mut Packet,
    sender: &Sender,
    meta: &mut Meta,
    out: &mut Queue,
) -> bool {
    meta.mark = sender.mark;
    meta.priority = sender.transmit.priority;
    meta.device = sender.device;
    let filtered = !sender.checked && out.is_filtered_leaving();
    // What is said for this machine needs no route, but passes hooks by.
    if let Some(generation) = sender.local.filter(|_| !filtered) {
        if !sender.lets_out(packet, LOOPBACK) {
            return false;
        }
        loopback(
            config,
            packet,
            generation == config.generation,
            true,
            meta,
            out,
        );
        return true;
    }
    count_request(out.net, packet, false);
    let Some(dst) = packet_destination(packet) else {
        return true;
    };
    let v6 = dst.is_ipv6();
    let mut flow = Flow::to(dst);
    if !config.routes.by_destination(dst.is_ipv6()) {
        let Some(whole) = ip::flow(packet) else {
            return true;
        };
        flow = whole;
        flow.mark = sender.mark;
        flow.uid = sender.uid;
        spread(out.net, &mut flow);
    }
    flow.oif = sender.device;
    let Some(path) = path_out(config, &flow, sender, out) else {
        out.net.inet.stats.count(v6, Stat::OutNoRoutes);
        return true;
    };
    if filtered {
        return output_filtered(config, packet, sender, path, meta, out);
    }
    if !sender.lets_out(packet, path.oif) {
        return false;
    }
    leave_whole(config, &path, dst, packet, sender, meta, out);
    true
}

/// Where a packet of this machine goes, with what routers said of the way.
#[inline]
fn path_out(config: &Config, flow: &Flow, sender: &Sender, out: &Queue) -> Option<config::Path> {
    let mut path = config.path(flow).ok()?;
    if path.kind == RouteKind::Unicast {
        if let Some(learned) = out.net.inet.learned.get(flow.dst) {
            path.gateway = learned.gateway.or(path.gateway);
            if learned.mtu != 0 && !sender.own_mtu {
                path.mtu = path.mtu.min(learned.mtu);
            }
        }
    }
    Some(path)
}

/// [`output`] through the hooks, for a packet that has a route.
#[inline(never)]
fn output_filtered(
    config: &Config,
    packet: &mut Packet,
    sender: &Sender,
    path: config::Path,
    meta: &mut Meta,
    out: &mut Queue,
) -> bool {
    match ip::parse(packet.take()) {
        Ok(mut datagram) => send_filtered(config, &mut datagram, sender, path, meta, None, out),
        Err(_) => true,
    }
}

/// Takes a packet of this machine through the hooks, or through what is left
/// of them once a program `let_go` of it, and out. False when a rule keeps it.
fn send_filtered(
    config: &Config,
    datagram: &mut Datagram,
    sender: &Sender,
    mut path: config::Path,
    meta: &mut Meta,
    let_go: Option<LetGo>,
    out: &mut Queue,
) -> bool {
    let passage = pass_leaving(config, datagram, sender, &mut path, meta, let_go, out);
    if !passage.goes_on() {
        return matches!(passage, Passage::Taken);
    }
    let packet = &mut datagram.packet;
    if !sender.lets_out(packet, path.oif) {
        return false;
    }
    packet.transmit.priority = meta.priority;
    leave_whole(config, &path, datagram.dst, packet, sender, meta, out);
    true
}

/// What the hooks say of a packet of this machine. One that rules change may
/// take another route, which is its `path` then. It is never inlined, as the
/// rules are done when the packet leaves.
#[inline(never)]
fn pass_leaving(
    config: &Config,
    datagram: &mut Datagram,
    sender: &Sender,
    path: &mut config::Path,
    meta: &mut Meta,
    mut let_go: Option<LetGo>,
    out: &mut Queue,
) -> Passage {
    let v6 = datagram.dst.is_ipv6();
    for hook in [Hook::Output, Hook::Postrouting] {
        if !comes_to(hook, &let_go) || let_go.is_none() && !out.is_filtered(hook, v6) {
            continue;
        }
        let crossing = Crossing {
            hook,
            iif: None,
            oif: config.link(path.oif),
            ethernet: None,
            origin: sender.origin,
            groups: sender.groups.as_deref().unwrap_or_default(),
            sender: sender.socket,
        };
        let next = || Next::Send(Box::new((sender.clone(), *path)));
        let let_go = let_go.take();
        match out.pass(config, crossing, datagram, meta, let_go, &next) {
            Passage::Elsewhere if hook == Hook::Output => {
                let flow = out.flow_again(datagram, meta, sender);
                let Some(other) = path_out(config, &flow, sender, out) else {
                    out.net.inet.stats.count(v6, Stat::OutNoRoutes);
                    return Passage::Stopped;
                };
                *path = other;
            }
            Passage::On | Passage::Elsewhere => {}
            over => return over,
        }
    }
    Passage::On
}

/// [`leave`] for a packet of this machine, whose sender hears of it when the
/// path shrank since it chose the size.
#[inline]
fn leave_whole(
    config: &Config,
    path: &config::Path,
    dst: IpAddr,
    packet: &mut Packet,
    sender: &Sender,
    meta: &mut Meta,
    out: &mut Queue,
) {
    if dst.is_multicast() && path.oif != LOOPBACK {
        let looping = if dst.is_ipv6() {
            !sender.suppress_loop6
        } else {
            !sender.suppress_loop
        };
        if looping {
            loop_to_groups(config, path.oif, packet, meta, out);
        }
        if packet.front().get(if dst.is_ipv6() { 7 } else { 8 }) == Some(&0) {
            return;
        }
    }
    let cuts6 = match sender.cuts6 {
        1.. if ip::packet_size(packet) <= path.mtu => usize::MAX,
        cuts6 => cuts6,
    };
    if leave(config, path, dst, packet, cuts6, meta, out).is_err() {
        say_too_big(packet, path, out);
    }
}

/// Brings a copy of `packet`, which leaves for a group by the interface `oif`,
/// to the sockets of this machine that are in the group.
#[inline(never)]
fn loop_to_groups(config: &Config, oif: u32, packet: &Packet, meta: &Meta, out: &mut Queue) {
    let Some(link) = config.link(oif) else {
        return;
    };
    let entrance = Entrance {
        link,
        ethernet: None,
        host: false,
        kind: None,
    };
    irq::with_room(|| {
        let mut meta = Meta {
            mark: meta.mark,
            priority: meta.priority,
            ..Meta::default()
        };
        input(config, packet.clone(), entrance, &mut meta, out);
    });
}

/// Tells the sender of `packet`, on this machine, what its `path` takes.
#[cold]
#[inline(never)]
fn say_too_big(packet: &Packet, path: &config::Path, out: &mut Queue) {
    if let Some(quoted) = net::icmp::Quoted::parse(packet.front()) {
        icmp::too_big(&quoted, packet.front(), path.mtu, path.oif, out);
    }
}

/// A packet that is too big for its path and cannot be cut.
struct TooBig;

/// Takes `packet`, of this machine or forwarded, and sends it over the interface
/// of `path`; leaves it to the caller when it is too big and cannot be cut. One
/// of IPv6 may be only if `cuts6` says how short its fragments have to be, which
/// it then is for a wider path too.
#[inline]
fn leave(
    config: &Config,
    path: &config::Path,
    dst: IpAddr,
    packet: &mut Packet,
    cuts6: usize,
    meta: &mut Meta,
    out: &mut Queue,
) -> Result<(), TooBig> {
    let Some(link) = config.link(path.oif) else {
        return Ok(());
    };
    count_transmit(
        out.net,
        dst,
        path.kind == RouteKind::Broadcast,
        packet.len(),
    );
    if link.interface.kind == Kind::Loopback {
        loopback(config, packet, path.is_local(), false, meta, out);
        return Ok(());
    }
    let v6 = dst.is_ipv6();
    let mtu = match cuts6 {
        1.. if v6 => path.mtu.min(cuts6),
        _ => path.mtu,
    };
    if ip::packet_size(packet) <= mtu {
        packet.tx_queue = meta.queue;
        netdev::ethernet::output(link, path, dst, packet, meta.mark);
        return Ok(());
    }
    let cuts = if v6 {
        cuts6 != 0
    } else {
        ip::may_fragment(packet)
    };
    let stats = &out.net.inet.stats;
    let Some(fragments) = cuts.then(|| fragments(packet, mtu)).flatten() else {
        stats.count(v6, Stat::FragmentationFailed);
        return Err(TooBig);
    };
    stats.count(v6, Stat::Fragmented);
    stats.add(v6, Stat::FragmentsMade, fragments.len());
    for mut fragment in fragments {
        fragment.tx_queue = meta.queue;
        netdev::ethernet::output(link, path, dst, &mut fragment, meta.mark);
    }
    Ok(())
}

/// The fragments of `packet` for a path of `mtu`, unless its headers leave no
/// room for data or it is broken. A super-segment is cut into its segments
/// first.
#[cold]
#[inline(never)]
fn fragments(packet: &mut Packet, mtu: usize) -> Option<Vec<Packet>> {
    let mut fragments = if let Some(mss) = packet.gso {
        let mut segments = net::gso::segment(packet, usize::from(mss)).ok()?;
        let cut = segments.iter_mut().map(|segment| fragments(segment, mtu));
        cut.collect::<Option<Vec<_>>>()?.concat()
    } else {
        if packet.checksum == Checksum::Missing {
            net::gso::finish_checksum(packet).ok()?;
        }
        frag::fragment(packet, mtu, fragment_id(packet)).ok()?
    };
    packet.leave_charge_to(&mut fragments);
    Some(fragments)
}

/// An id for the fragments of `packet`, which no other machine can guess:
/// a random one for IPv6, and for IPv4, which has few, one that was not used
/// for long.
pub fn fragment_id(packet: &Packet) -> u32 {
    if packet.front().first().is_some_and(|first| first >> 4 == 4) {
        return next_id().into();
    }
    let mut id = [0; 4];
    random::fill(&mut id);
    u32::from_ne_bytes(id).max(1)
}

/// The id for the next IPv4 packet that somebody may cut.
pub fn next_id() -> u16 {
    static IDS: Once<frag::Ids> = Once::new();
    let ids = get_or_make(&IDS, || {
        let mut seed = alloc::vec![0; frag::Ids::SEED];
        random::fill(&mut seed);
        frag::Ids::new(seed.into())
    });
    ids.next()
}

/// Takes `packet` and hands it back to the input path through `lo`, which counts
/// it as sent and received. A packet whose route is known to be `local` needs no
/// other, and what the filter knows of it stays with it. It is never inlined, as
/// what goes to a card needs none of its stack.
#[inline(never)]
fn loopback(
    config: &Config,
    packet: &mut Packet,
    local: bool,
    direct: bool,
    meta: &mut Meta,
    out: &mut Queue,
) {
    let Some(lo) = config.link(LOOPBACK).filter(|link| link.is_open()) else {
        return;
    };
    if lo.interface.traffic.active() {
        return schedule_loopback(lo, packet, local, direct, meta);
    }
    loopback_input(config, lo, packet, local, direct, meta, out);
}

/// Only configured loopback links need to save the hook state with the frame.
#[cold]
fn schedule_loopback(lo: &Link, packet: &mut Packet, local: bool, direct: bool, meta: &mut Meta) {
    let header = Header::new(Mac::ZERO, Mac::ZERO, netdev::ethernet::ethertype_of(packet));
    let context = netdev::qdisc::Local {
        local,
        direct,
        meta: mem::take(meta),
    };
    netdev::qdisc::send(
        &lo.interface,
        netdev::qdisc::Outgoing {
            frame: netdev::Frame::new(header, packet.take()),
            local: Some(context),
        },
    );
}

pub(crate) fn resume_loopback(net: &Net, mut packet: Packet, mut context: netdev::qdisc::Local) {
    let config = net.config();
    let Some(lo) = config.link(LOOPBACK).filter(|link| link.is_open()) else {
        return;
    };
    let mut out = Queue::new(net);
    loopback_input(
        &config,
        lo,
        &mut packet,
        context.local,
        context.direct,
        &mut context.meta,
        &mut out,
    );
    out.flush();
}

#[inline]
fn loopback_input(
    config: &Config,
    lo: &Link,
    packet: &mut Packet,
    local: bool,
    direct: bool,
    meta: &mut Meta,
    out: &mut Queue,
) {
    if direct {
        // One record supplies both the interface and IP output totals.
        count_request(out.net, packet, true);
        crate::irq::count::local();
    } else {
        crate::irq::count::receive();
        lo.interface.count(Count::Received(packet.len()));
    }
    if out.net.packets.watched() {
        let kind = netdev::ethernet::ethertype_of(packet);
        let header = Header::new(Mac::ZERO, Mac::ZERO, kind);
        let tap = |packet: &Packet, direction| {
            netdev::packet::tap(&lo.interface, &header, packet, meta.mark, direction);
        };
        tap(packet, Direction::Outgoing);
        // It arrived, before anybody can read that it did.
        packet.charge = None;
        tap(packet, Direction::Host);
    }
    let entrance = Entrance {
        link: lo,
        ethernet: None,
        host: true,
        kind: local.then_some(RouteKind::Local),
    };
    // What comes of a packet at its socket would stand on top of the call
    // that sent it.
    irq::with_room(|| input(config, packet.take(), entrance, meta, out));
}

/// How a packet comes in.
pub struct Entrance<'a> {
    link: &'a Link,
    /// The header of its frame, unless it came over `lo`.
    ethernet: Option<&'a Header>,
    /// Its frame was for this station, not for a group of them.
    host: bool,
    /// The kind of its route, if it has one already.
    kind: Option<RouteKind>,
}

/// A packet that arrived on `link` in a frame with `header`, delivered to the
/// sockets it is for or sent on, with what they answer sent along. `host`
/// unless its frame was for a group of stations.
pub fn receive(
    net: &Net,
    config: &Config,
    packet: Packet,
    link: &Link,
    header: &Header,
    host: bool,
    mut meta: Meta,
) {
    let mut out = Queue::new(net);
    let entrance = Entrance {
        link,
        ethernet: Some(header),
        host,
        kind: None,
    };
    input(config, packet, entrance, &mut meta, &mut out);
    out.flush();
}

/// A packet arriving: for this machine, for a group, which reaches UDP and
/// ICMP only, or for another machine.
#[inline]
fn input(
    config: &Config,
    mut packet: Packet,
    entrance: Entrance,
    meta: &mut Meta,
    out: &mut Queue,
) {
    // It arrived. A socket or a reassembly may keep it for any time.
    packet.charge = None;
    let dropped = || entrance.link.interface.count(Count::ReceiveDropped);
    let stats = &out.net.inet.stats;
    let first = packet.front().first().copied().unwrap_or_default();
    let v6 = first >> 4 == 6;
    stats.add(v6, Stat::InOctets, packet.len());
    let mut datagram = match ip::parse(packet) {
        Ok(datagram) => datagram,
        Err(error) => {
            use net::wire::Malformed;
            stats.count(v6, Stat::InReceives);
            if error == Malformed::Checksum {
                stats.count(v6, Stat::InCsumErrors);
            }
            stats.count(
                v6,
                if error == Malformed::Truncated {
                    Stat::InTruncatedPkts
                } else {
                    Stat::InHeaderErrors
                },
            );
            return dropped();
        }
    };
    // A bridge may have put it together already.
    datagram.longest = meta.longest;
    let ecn = [
        Stat::InNoECTPkts,
        Stat::InECT1Pkts,
        Stat::InECT0Pkts,
        Stat::InCEPkts,
    ];
    stats.count(v6, ecn[usize::from(datagram.tos & 3)]);
    // The bridge's prerouting hook has already run the IP chains.
    if meta.bridge_input == 0 && out.is_filtered(Hook::Prerouting, v6) {
        let dst = datagram.dst;
        return arrive(config, datagram, dst, entrance, meta, None, out);
    }
    find_way(config, datagram, entrance, meta, out);
}

/// Takes a packet, which was to go to `dst`, through the first hook, or through
/// what is left of that once a program `let_go` of it. One whose connection
/// matters has to be whole for that, so that a fragment waits for the others.
fn arrive(
    config: &Config,
    mut datagram: Datagram,
    dst: IpAddr,
    mut entrance: Entrance,
    meta: &mut Meta,
    let_go: Option<LetGo>,
    out: &mut Queue,
) {
    if let_go.is_none() && datagram.fragment && out.is_tracked() {
        match reassemble(datagram, entrance.link, out) {
            Some(whole) => datagram = whole,
            None => return,
        }
    }
    let crossing = Crossing::arriving(Hook::Prerouting, entrance.link, entrance.ethernet);
    let next = || Next::Arrive {
        host: entrance.host,
        kind: entrance.kind,
        dst,
    };
    let passage = out.pass(config, crossing, &mut datagram, meta, let_go, &next);
    if !passage.goes_on() {
        return;
    }
    if datagram.dst != dst {
        entrance.kind = None;
    }
    find_way(config, datagram, entrance, meta, out);
}

/// Finds out where a packet goes that arrived.
#[inline]
fn find_way(
    config: &Config,
    mut datagram: Datagram,
    entrance: Entrance,
    meta: &mut Meta,
    out: &mut Queue,
) {
    let Entrance {
        link, host, kind, ..
    } = entrance;
    let index = link.index();
    let dropped = || link.interface.count(Count::ReceiveDropped);
    let stats = &out.net.inet.stats;
    let v6 = datagram.dst.is_ipv6();
    if index != LOOPBACK && forward::is_martian(config, link, &datagram) {
        return dropped();
    }
    let group = match datagram.dst {
        IpAddr::V4(v4) => v4.is_broadcast() || v4.is_multicast(),
        IpAddr::V6(v6) => v6.is_multicast(),
    };
    let mut flow = Flow {
        src: Some(datagram.src),
        iif: index,
        ..Flow::to(datagram.dst)
    };
    if kind.is_none() && !config.routes.by_destination(v6) {
        flow = datagram.flow(index);
        flow.mark = meta.mark;
        spread(out.net, &mut flow);
    }
    let kind = match kind {
        _ if group => RouteKind::Broadcast,
        Some(kind) => kind,
        None => match config.find(&flow) {
            Ok(found) => found.route.kind,
            Err(error) if host => return forward::unroutable(config, link, &datagram, error, out),
            Err(_) => return dropped(),
        },
    };
    match kind {
        RouteKind::Local | RouteKind::Anycast | RouteKind::Broadcast => {}
        _ if host => return forward::forward(config, &entrance, datagram, &flow, meta, out),
        _ => return dropped(),
    }
    if kind == RouteKind::Broadcast {
        stats.group(v6, datagram.dst.is_multicast(), false, datagram.end);
    }
    // What this machine sent to a group it is in itself has no frame.
    if index != LOOPBACK && !(group && entrance.ethernet.is_none()) {
        if group {
            // The way back is the same for all groups.
            flow.dst = Ipv4Addr::UNSPECIFIED.into();
        }
        if !forward::valid_source(config, link, &flow, None) {
            return forward::martian(config, link, &datagram);
        }
    }
    if datagram.dst.is_multicast()
        && !matches!(datagram.protocol, ip::ICMPV6 | 2)
        && !out
            .net
            .inet
            .groups
            .joined(config, index, datagram.dst, datagram.src)
    {
        return dropped();
    }
    if kind != RouteKind::Local && datagram.protocol == ip::TCP {
        return dropped();
    }
    if datagram.fragment {
        match reassemble(datagram, link, out) {
            Some(whole) => datagram = whole,
            None => return,
        }
    }
    let group = kind == RouteKind::Broadcast;
    take_in(config, datagram, &entrance, group, meta, None, out);
}

/// Hands a packet for this machine, or for a `group` that it is in, to its
/// sockets once it is through the last hook, or through what is left of that
/// after a program `let_go` of it.
#[inline]
fn take_in(
    config: &Config,
    mut datagram: Datagram,
    entrance: &Entrance,
    group: bool,
    meta: &mut Meta,
    let_go: Option<LetGo>,
    out: &mut Queue,
) {
    let link = entrance.link;
    if let_go.is_some() || out.is_filtered(Hook::Input, datagram.dst.is_ipv6()) {
        let crossing = Crossing::arriving(Hook::Input, link, entrance.ethernet);
        let next = || Next::TakeIn { group };
        let passage = out.pass(config, crossing, &mut datagram, meta, let_go, &next);
        if !passage.goes_on() {
            return;
        }
    }
    // What this machine tells its own address on a link is of that link. The
    // filters of the sockets go on seeing `lo`.
    let came_by = link.index();
    let index = match came_by {
        LOOPBACK if scope_of(datagram.dst) == scope::LINK => config
            .link_with(datagram.dst, meta.device)
            .unwrap_or(LOOPBACK),
        index => index,
    };
    dispatch(&datagram, index, came_by, group, meta, out);
}

/// The datagram that a fragment which came over `link` is the last missing
/// part of.
#[cold]
fn reassemble(fragment: Datagram, link: &Link, out: &mut Queue) -> Option<Datagram> {
    let v6 = fragment.dst.is_ipv6();
    let stats = &out.net.inet.stats;
    stats.count(v6, Stat::ReassemblyNeeded);
    let failed = || {
        stats.count(v6, Stat::ReassemblyFailed);
        link.interface.count(Count::ReceiveDropped);
        None
    };
    let whole = out
        .net
        .inet
        .reassembler(v6)
        .lock()
        .insert(now(), &fragment, link.index());
    let Ok(whole) = whole else {
        return failed();
    };
    let whole = whole?;
    match ip::parse(whole.packet) {
        Ok(datagram) => {
            stats.count(v6, Stat::Reassembled);
            Some(Datagram {
                longest: whole.longest,
                ..datagram
            })
        }
        Err(_) => failed(),
    }
}

fn dispatch(
    datagram: &Datagram,
    index: u32,
    came_by: u32,
    group: bool,
    meta: &Meta,
    out: &mut Queue,
) {
    let v6 = datagram.dst.is_ipv6();
    if matches!(datagram.protocol, ip::TCP | ip::UDP) && out.net.inet.raw.has_taps() {
        icmp::deliver_raw(out.net, datagram, datagram.protocol, index, came_by);
    }
    if datagram.protocol == ip::TCP {
        return tcp::input(datagram, index, came_by, out);
    }
    out.net.inet.stats.count(v6, Stat::InDelivers);
    match datagram.protocol {
        ip::UDP => udp::input(datagram, index, came_by, group, meta, out),
        2 if !v6 => {
            multicast::input(out.net, index, datagram);
            icmp::deliver_raw(out.net, datagram, 2, index, came_by);
        }
        ip::ICMP | ip::ICMPV6 => icmp::input(datagram, index, came_by, out),
        protocol => {
            let raw = icmp::deliver_raw(out.net, datagram, protocol, index, came_by);
            let tunnel = outer::input(datagram, index, meta, out);
            if !raw && !tunnel {
                out.net.inet.stats.count(v6, Stat::InUnknownProtocols);
                icmp::error(datagram, Error::Protocol, index, out);
            }
        }
    }
}

/// One of the internet sockets an open file may be.
pub enum Socket {
    Tcp(Arc<tcp::TcpSocket>),
    Udp(Arc<udp::UdpSocket>),
    Raw(Arc<icmp::RawSocket>),
}

/// Bytes that a socket holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Held {
    /// Those to read next, as `SIOCINQ` counts them.
    Received,
    /// Those that are not gone yet, as `SIOCOUTQ` counts them.
    Sent,
}

impl Socket {
    /// How much is in `queue`.
    pub fn queued(&self, queue: Held) -> Result<i32, Errno> {
        match self {
            Socket::Tcp(socket) => socket.queued(queue),
            Socket::Udp(socket) => Ok(socket.queued(queue)),
            Socket::Raw(socket) => socket.queued(queue),
        }
    }

    pub fn of(file: &OpenFile) -> Option<Socket> {
        if let Some(socket) = file.ops_as::<tcp::TcpSocket>() {
            return Some(Socket::Tcp(socket));
        }
        if let Some(socket) = file.ops_as::<udp::UdpSocket>() {
            return Some(Socket::Udp(socket));
        }
        file.ops_as::<icmp::RawSocket>().map(Socket::Raw)
    }

    pub fn net(&self) -> &Net {
        match self {
            Socket::Tcp(socket) => &socket.net,
            Socket::Udp(socket) => &socket.net,
            Socket::Raw(socket) => &socket.net,
        }
    }

    pub fn owned(&self) -> Option<&OwnedInode> {
        match self {
            Socket::Tcp(socket) => socket.owned(),
            Socket::Udp(socket) => socket.owned(),
            Socket::Raw(socket) => socket.owned(),
        }
    }

    /// The programs of the control group that the socket was made in, if they
    /// have any for `event`.
    pub fn programs(&self, event: Event) -> Option<Arc<PacketFilters>> {
        if !crate::cgroup::watches_sockets() {
            return None;
        }
        let group = match self {
            Socket::Tcp(socket) => socket.group(),
            Socket::Udp(socket) => socket.group().clone(),
            Socket::Raw(socket) => socket.group().clone(),
        };
        group.events.has(event).then_some(group)
    }

    pub fn family(&self) -> Family {
        match self {
            Socket::Tcp(socket) => socket.family,
            Socket::Udp(socket) => socket.family,
            Socket::Raw(socket) => socket.family,
        }
    }
}

/// The errno of a failed connection.
pub fn errno(error: net::tcp::Error) -> Errno {
    match error {
        net::tcp::Error::Refused => Errno::ECONNREFUSED,
        net::tcp::Error::Reset => Errno::ECONNRESET,
        net::tcp::Error::Broken => Errno::EPIPE,
        net::tcp::Error::TimedOut => Errno::ETIMEDOUT,
        net::tcp::Error::NoRoute => Errno::ENETUNREACH,
        net::tcp::Error::NoHost => Errno::EHOSTUNREACH,
        net::tcp::Error::Forbidden => Errno::EACCES,
    }
}
