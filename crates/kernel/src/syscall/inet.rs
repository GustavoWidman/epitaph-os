//! The socket calls of `AF_INET` and `AF_INET6`. These handlers move
//! `sockaddr_in` and `sockaddr_in6`, messages and options between user
//! memory and the sockets of `inet`.

mod iptables;
mod multicast;
mod programs;
use multicast::{IP_MSFILTER, MCAST_JOIN_GROUP, MCAST_MSFILTER};

use alloc::{sync::Arc, vec::Vec};
use core::{
    net::{IpAddr, Ipv6Addr, SocketAddr},
    sync::atomic::Ordering,
    time::Duration,
};

use abi::{socket::*, Errno, Iovec, Msghdr, SocketOption, Timeval};
use buffer::{Buffer, Bytes};
use cred::Capability;
use landlock::{Domain, Net as Ports};
use vfs::OpenFile;

use super::{
    between_steps, control,
    event::open,
    filter,
    net::{Name, OptionRoom},
    rw::Cursor,
    Result,
};
use crate::{
    cgroup::{memory, watches_sockets},
    inet::{
        self,
        buffers::{BufferLimit, RECEIVE_BUFFER, SEND_BUFFER},
        errors::Sent,
        filter::Filter,
        icmp::RawSocket,
        netfilter,
        tcp::{self, TcpSocket},
        udp::{self, UdpSocket},
        Arrival, Asked, BufferSize, Common, Discover, Family, Owner, Socket, Tells,
    },
    namespace::Net,
    netdev::NAME_SIZE,
    process::{self, capable, cred, signal},
    stamp::Stamps,
    uaccess,
};

const SOCKADDR_IN: usize = 16;
const SOCKADDR_IN6: usize = 28;
/// The shortest `sockaddr_in6` Linux takes, RFC 2133's without a scope.
const SOCKADDR_IN6_SHORT: usize = 24;
/// `sizeof(struct sockaddr_storage)`.
/// The most bytes a call gathers from user memory at a time.
const CHUNK: usize = 1 << 20;

pub(super) const IPPROTO_IP: u32 = 0;
const IPPROTO_ICMP: u32 = 1;
const IPPROTO_TCP: u32 = 6;
pub(super) const IPPROTO_UDP: u32 = 17;
pub(super) const IPPROTO_IPV6: u32 = 41;
const IPPROTO_ICMPV6: u32 = 58;
const SOL_RAW: u32 = 255;

const MSG_MORE: u32 = 0x8000;

/// Accepted.
pub(super) const SO_PRIORITY: u32 = SocketOption::SO_PRIORITY.0;
pub(super) const SO_RCVTIMEO: u32 = SocketOption::SO_RCVTIMEO.0;
pub(super) const SO_SNDTIMEO: u32 = SocketOption::SO_SNDTIMEO.0;
pub(super) const SO_BINDTODEVICE: u32 = 25;
const SOL_SOCKET: u32 = SocketOption::SOL_SOCKET.0;
const SO_BINDTOIFINDEX: u32 = 62;
const SO_MARK: u32 = SocketOption::SO_MARK.0;
const SO_MAX_PACING_RATE: u32 = SocketOption::SO_MAX_PACING_RATE.0;
const SO_TXTIME: u32 = SocketOption::SO_TXTIME.0;

const TCP_NODELAY: u32 = 1;
const TCP_MAXSEG: u32 = 2;
const TCP_INQ: u32 = 36;
const TCP_CORK: u32 = 3;
const TCP_KEEPIDLE: u32 = 4;
const TCP_KEEPINTVL: u32 = 5;
const TCP_KEEPCNT: u32 = 6;
const TCP_SYNCNT: u32 = 7;
const TCP_LINGER2: u32 = 8;
const TCP_DEFER_ACCEPT: u32 = 9;
const TCP_WINDOW_CLAMP: u32 = 10;
const TCP_INFO: u32 = 11;
const TCP_QUICKACK: u32 = 12;
const TCP_CONGESTION: u32 = 13;
const TCP_USER_TIMEOUT: u32 = 18;
const TCP_FASTOPEN: u32 = 23;
const TCP_NOTSENT_LOWAT: u32 = 25;

/// The congestion control of all connections.
const CONGESTION: &[u8; 16] = b"reno\0\0\0\0\0\0\0\0\0\0\0\0";

const UDP_CORK: u32 = 1;
pub(super) const UDP_SEGMENT: u32 = 103;
pub(super) const UDP_GRO: u32 = 104;

pub(super) const IP_TOS: u32 = 1;
pub(super) const IP_TTL: u32 = 2;
const IP_HDRINCL: u32 = 3;
const IP_RECVOPTS: u32 = 6;
const IP_RETOPTS: u32 = 7;
const IP_PKTOPTIONS: u32 = 9;
pub(super) const IP_RECVFRAGSIZE: u32 = 25;
pub(super) const IP_ORIGDSTADDR: u32 = 20;
pub(super) const IPV6_ORIGDSTADDR: u32 = 74;
const SO_RXQ_OVFL: u32 = SocketOption::SO_RXQ_OVFL.0;
const SO_SELECT_ERR_QUEUE: u32 = SocketOption::SO_SELECT_ERR_QUEUE.0;
const SO_RCVMARK: u32 = SocketOption::SO_RCVMARK.0;
const SO_RCVPRIORITY: u32 = SocketOption::SO_RCVPRIORITY.0;
const IP_UNICAST_IF: u32 = 50;
const IP_LOCAL_PORT_RANGE: u32 = 51;
const IPV6_UNICAST_IF: u32 = 76;
pub(super) const IP_PKTINFO: u32 = 8;
const IP_MTU_DISCOVER: u32 = 10;
const IP_RECVERR: u32 = 11;
const IP_RECVTTL: u32 = 12;
const IP_RECVTOS: u32 = 13;
const IP_MTU: u32 = 14;
const IP_FREEBIND: u32 = 15;
const IP_TRANSPARENT: u32 = 19;
const IP_BIND_ADDRESS_NO_PORT: u32 = 24;
const IP_MULTICAST_IF: u32 = 32;
const IP_MULTICAST_TTL: u32 = 33;
const IP_MULTICAST_LOOP: u32 = 34;
const IP_ADD_MEMBERSHIP: u32 = 35;
const IP_DROP_MEMBERSHIP: u32 = 36;
const IP_MULTICAST_ALL: u32 = 49;
const IPV6_MULTICAST_ALL: u32 = 29;

const IPV6_ADDR_PREFERENCES: u32 = 72;
const IPV6_UNICAST_HOPS: u32 = 16;
const IPV6_MULTICAST_IF: u32 = 17;
const IPV6_MULTICAST_HOPS: u32 = 18;
const IPV6_MULTICAST_LOOP: u32 = 19;
const IPV6_JOIN_GROUP: u32 = 20;
const IPV6_LEAVE_GROUP: u32 = 21;
const IPV6_MTU_DISCOVER: u32 = 23;
const IPV6_MTU: u32 = 24;
pub(super) const IPV6_2292PKTINFO: u32 = 2;
const IPV6_2292PKTOPTIONS: u32 = 6;
pub(super) const IPV6_2292HOPLIMIT: u32 = 8;
const IPV6_CHECKSUM: u32 = 7;
const IPV6_RECVPATHMTU: u32 = 60;
const IPV6_PATHMTU: u32 = 61;
pub(super) const IPV6_DONTFRAG: u32 = 62;
pub(super) const IPV6_RECVFRAGSIZE: u32 = 77;
const IPV6_RECVERR: u32 = 25;
const IPV6_V6ONLY: u32 = 26;
const IPV6_HDRINCL: u32 = 36;
const IPV6_RECVPKTINFO: u32 = 49;
pub(super) const IPV6_PKTINFO: u32 = 50;
const IPV6_RECVHOPLIMIT: u32 = 51;
pub(super) const IPV6_HOPLIMIT: u32 = 52;
const IPV6_RECVTCLASS: u32 = 66;
pub(super) const IPV6_TCLASS: u32 = 67;
const IPV6_TRANSPARENT: u32 = 75;
/// `SO_ORIGINAL_DST`, also of IPv6.
const ORIGINAL_DST: u32 = 80;
/// `SO_IP_SET`, by which the rules' programs find the index of a set.
const IP_SET: u32 = 83;
const IPV6_FREEBIND: u32 = 78;

/// `ICMP_FILTER` at `SOL_RAW` and `ICMP6_FILTER` at `IPPROTO_ICMPV6`.
const ICMP_FILTER: u32 = 1;

pub fn is_inet(domain: u32) -> bool {
    domain == AF_INET || domain == AF_INET6
}

/// Whether one of the caller's groups is in `ping_group_range`, which none
/// is by default.
fn may_ping(net: &Net) -> Result<()> {
    let (first, last) = net.inet.settings.ping_range();
    let cred = cred();
    let mut groups = core::iter::once(&cred.egid).chain(cred.groups.iter());
    if groups.any(|group| (first..=last).contains(group)) {
        return Ok(());
    }
    Err(Errno::EACCES)
}

/// A new socket, open without a descriptor.
pub fn socket(domain: u32, raw_type: u32, protocol: u32) -> Result<Arc<OpenFile>> {
    if protocol >= 263 || raw_type & !(SOCK_TYPE_MASK | SOCK_NONBLOCK | SOCK_CLOEXEC) != 0 {
        return Err(Errno::EINVAL);
    }
    let family = if domain == AF_INET {
        Family::V4
    } else {
        Family::V6
    };
    let icmp = match family {
        Family::V4 => IPPROTO_ICMP,
        Family::V6 => IPPROTO_ICMPV6,
    };
    let owner = Owner::current();
    let net = Net::current();
    let kind = raw_type & SOCK_TYPE_MASK;
    let (socket, made) = match kind {
        SOCK_STREAM => match protocol {
            0 | IPPROTO_TCP => {
                let made = programs::make(family, kind, IPPROTO_TCP)?;
                (Socket::Tcp(TcpSocket::new(family, owner, net)), made)
            }
            _ => return Err(Errno::EPROTONOSUPPORT),
        },
        SOCK_DGRAM => match protocol {
            0 | IPPROTO_UDP => {
                let made = programs::make(family, kind, IPPROTO_UDP)?;
                (Socket::Udp(UdpSocket::new(family, owner, net)), made)
            }
            protocol if protocol == icmp => {
                may_ping(&net)?;
                let made = programs::make(family, kind, protocol)?;
                (Socket::Raw(RawSocket::new_ping(family, owner, net)?), made)
            }
            _ => return Err(Errno::EPROTONOSUPPORT),
        },
        SOCK_RAW => {
            // Any protocol but the wildcard. IPPROTO_RAW defaults to
            // sending the program's own IP header.
            let protocol = match u8::try_from(protocol) {
                Ok(0) | Err(_) => return Err(Errno::EPROTONOSUPPORT),
                Ok(protocol) => protocol,
            };
            net.require(Capability::NetRaw)?;
            let made = programs::make(family, kind, protocol.into())?;
            let socket = RawSocket::new(family, protocol, owner, net)?;
            (Socket::Raw(socket), made)
        }
        _ => return Err(Errno::ESOCKTNOSUPPORT),
    };
    if let Some([device, mark, priority]) = made {
        set_common(&socket, |options| {
            options.device = device;
            options.mark = mark;
            options.transmit.priority = priority;
        });
    }
    let ops: Arc<dyn vfs::FileOps> = match socket {
        Socket::Tcp(socket) => socket,
        Socket::Udp(socket) => socket,
        Socket::Raw(socket) => socket,
    };
    open(ops, raw_type & SOCK_NONBLOCK != 0)
}

/// What an address argument names.
enum Target {
    Address(SocketAddr),
    /// `AF_UNSPEC`, which dissolves a datagram socket's association.
    Unspecified,
}

/// A socket address a call was given, of whatever family.
struct Argument {
    bytes: [u8; SOCKADDR_IN6],
    /// The length the caller gave, which may be more than `bytes` has.
    length: usize,
}

impl Argument {
    fn of(name: &Name) -> Result<Argument> {
        let length = name.len();
        if length < 2 {
            return Err(Errno::EINVAL);
        }
        let mut bytes = [0u8; SOCKADDR_IN6];
        let take = length.min(SOCKADDR_IN6);
        bytes[..take].copy_from_slice(&name[..take]);
        Ok(Argument { bytes, length })
    }

    fn family(&self) -> u32 {
        u32::from(u16::from_ne_bytes([self.bytes[0], self.bytes[1]]))
    }

    /// `EINVAL` if it is shorter than `length`.
    fn holds(&self, length: usize) -> Result<()> {
        match self.length < length {
            true => Err(Errno::EINVAL),
            false => Ok(()),
        }
    }

    fn port(&self) -> u16 {
        u16::from_be_bytes([self.bytes[2], self.bytes[3]])
    }

    fn v4(&self) -> Result<SocketAddr> {
        self.holds(SOCKADDR_IN)?;
        let ip: [u8; 4] = self.bytes[4..8].try_into().expect("4 bytes");
        Ok(SocketAddr::new(IpAddr::V4(ip.into()), self.port()))
    }

    /// What a socket of `family` takes it for. An IPv4-mapped address comes
    /// back as the IPv4 one.
    fn target(&self, family: Family, datagram: bool) -> Result<Target> {
        match (family, self.family()) {
            (_, AF_UNSPEC) => Ok(Target::Unspecified),
            (Family::V4, AF_INET) => self.v4().map(Target::Address),
            (Family::V4, _) => {
                self.holds(SOCKADDR_IN)?;
                Err(Errno::EAFNOSUPPORT)
            }
            // An IPv6 datagram socket takes IPv4 peers too, as on Linux.
            (Family::V6, AF_INET) if datagram => self.v4().map(Target::Address),
            (Family::V6, AF_INET6) => {
                self.holds(SOCKADDR_IN6_SHORT)?;
                let octets: [u8; 16] = self.bytes[8..24].try_into().expect("16 bytes");
                let ip = net::ip::unmap(IpAddr::V6(Ipv6Addr::from(octets)));
                let mut address = SocketAddr::new(ip, self.port());
                if inet::needs_scope(ip) && self.length >= SOCKADDR_IN6 {
                    if let SocketAddr::V6(addr) = &mut address {
                        addr.set_scope_id(u32::from_ne_bytes(
                            self.bytes[24..28].try_into().expect("scope"),
                        ));
                    }
                }
                Ok(Target::Address(address))
            }
            (Family::V6, _) => {
                self.holds(SOCKADDR_IN6_SHORT)?;
                Err(Errno::EAFNOSUPPORT)
            }
        }
    }

    /// The address a socket of `family` binds to. Linux takes `AF_UNSPEC`
    /// with the IPv4 wildcard for that, for old programs.
    fn to_bind(&self, family: Family) -> Result<SocketAddr> {
        match (self.target(family, false)?, family) {
            (Target::Address(address), _) => Ok(address),
            (Target::Unspecified, Family::V4) => match self.v4()? {
                address if address.ip().is_unspecified() => Ok(address),
                _ => Err(Errno::EAFNOSUPPORT),
            },
            (Target::Unspecified, Family::V6) => {
                self.holds(SOCKADDR_IN6_SHORT)?;
                Err(Errno::EAFNOSUPPORT)
            }
        }
    }
}

/// The interface that `address` names, zero for none.
fn scope(address: SocketAddr) -> u32 {
    match address {
        SocketAddr::V4(_) => 0,
        SocketAddr::V6(address) => address.scope_id(),
    }
}

/// Encodes `address` as the socket's family names addresses: an IPv6
/// socket shows an IPv4 address mapped.
pub(super) fn encode(family: Family, address: SocketAddr) -> ([u8; SOCKADDR_IN6], usize) {
    let mut bytes = [0u8; SOCKADDR_IN6];
    bytes[2..4].copy_from_slice(&address.port().to_be_bytes());
    match (family, address.ip()) {
        (Family::V4, IpAddr::V4(v4)) => {
            bytes[..2].copy_from_slice(&(AF_INET as u16).to_ne_bytes());
            bytes[4..8].copy_from_slice(&v4.octets());
            (bytes, SOCKADDR_IN)
        }
        (_, ip) => {
            bytes[..2].copy_from_slice(&(AF_INET6 as u16).to_ne_bytes());
            bytes[8..24].copy_from_slice(&net::ip::map(ip).octets());
            bytes[24..28].copy_from_slice(&scope(address).to_ne_bytes());
            (bytes, SOCKADDR_IN6)
        }
    }
}

fn write_address(family: Family, buffer: u64, length: u64, address: SocketAddr) -> Result<()> {
    let (bytes, whole) = encode(family, address);
    super::net::put_address(buffer, length, &bytes[..whole])
}

/// The interface that a socket is bound to once it is bound or connected to
/// `address`, zero for none. An address of a link needs one, which the address
/// names or the socket has.
fn device_for(socket: &Socket, address: SocketAddr) -> Result<u32> {
    let bound = common(socket).device;
    if !inet::needs_scope(address.ip()) {
        return Ok(bound);
    }
    match scope(address) {
        0 if bound == 0 => Err(Errno::EINVAL),
        0 => Ok(bound),
        named => Ok(named),
    }
}

/// `SO_BINDTODEVICE`
fn bind_device(socket: &Socket, device: u32) -> Result<()> {
    match socket {
        Socket::Tcp(socket) => socket.bind_device(device),
        Socket::Udp(socket) => socket.bind_device(device),
        Socket::Raw(socket) => {
            socket.set_options(|options| options.device = device);
            Ok(())
        }
    }
}

/// Checks an address to bind: one of this machine's or the wildcard, unless
/// the socket may have any, and a port below 1024 only with
/// `CAP_NET_BIND_SERVICE` or if `any_port`.
fn check_bind(socket: &Socket, address: SocketAddr, any_port: bool) -> Result<()> {
    if let (Socket::Tcp(_) | Socket::Udp(_), IpAddr::V4(_)) = (socket, address.ip()) {
        if socket.family() == Family::V6 && v6only(socket) {
            return Err(Errno::EINVAL);
        }
    }
    if inet::needs_scope(address.ip()) {
        let device = device_for(socket, address)?;
        let config = socket.net().config();
        config.link(device).ok_or(Errno::ENODEV)?;
        let options = common(socket);
        let anywhere = options.freebind || options.transparent || address.ip().is_multicast();
        if !anywhere && config.link_with(address.ip(), device) != Some(device) {
            return Err(Errno::EADDRNOTAVAIL);
        }
    }
    let is_of_many = |ip: IpAddr| match socket {
        Socket::Tcp(_) => false,
        Socket::Udp(_) | Socket::Raw(_) => ip.is_multicast() || socket.net().is_broadcast(ip),
    };
    if !common(socket).bindable(socket.net(), address.ip()) && !is_of_many(address.ip()) {
        return Err(Errno::EADDRNOTAVAIL);
    }
    let port = !any_port && !matches!(socket, Socket::Raw(_));
    let start = socket.net().inet.unprivileged.start();
    let privileged = port && (1..start).contains(&address.port());
    if privileged && !socket.net().allows(Capability::NetBindService) {
        return Err(Errno::EACCES);
    }
    Ok(())
}

fn common(socket: &Socket) -> Common {
    match socket {
        Socket::Tcp(socket) => socket.options().common,
        Socket::Udp(socket) => socket.options(),
        Socket::Raw(socket) => socket.options(),
    }
}

fn set_common(socket: &Socket, change: impl FnOnce(&mut Common)) {
    match socket {
        Socket::Tcp(socket) => socket.set_options(|options| change(&mut options.common)),
        Socket::Udp(socket) => socket.set_options(change),
        Socket::Raw(socket) => socket.set_options(change),
    }
}

/// Has `socket` send with the type of service, or the traffic class, `class`.
/// How a stream marks congestion is its own.
fn set_class(socket: &Socket, class: u8) {
    const ECN: u8 = 3;
    let kept = if matches!(socket, Socket::Tcp(_)) {
        ECN
    } else {
        0
    };
    set_common(socket, |options| {
        options.tos = class & !kept | options.tos & kept;
    });
}

fn v6only(socket: &Socket) -> bool {
    common(socket).v6only
}

fn local_address(socket: &Socket) -> SocketAddr {
    match socket {
        Socket::Tcp(socket) => socket.local_address(),
        Socket::Udp(socket) => socket.local_address(),
        Socket::Raw(socket) => socket.local_address(),
    }
}

/// `taken`, which is what a socket takes `argument` for, unless it is a TCP or
/// UDP socket and the Landlock domain of the caller withholds `right` on the
/// port: `EACCES`. Such a domain also has `EINVAL` for an address of the other
/// IP family.
fn confine<T>(socket: &Socket, right: Ports, argument: &Argument, taken: Result<T>) -> Result<T> {
    let cred = cred();
    let domain = cred.domain.as_ref();
    let Some(domain) = domain.filter(|domain| domain.handles_port(right)) else {
        return taken;
    };
    if matches!(socket, Socket::Raw(_)) {
        return taken;
    }
    match (socket.family(), argument.family()) {
        (Family::V4, AF_INET6) | (Family::V6, AF_INET) => Err(Errno::EINVAL),
        // To end a connection is always allowed.
        (_, AF_UNSPEC)
            if right == Ports::LANDLOCK_ACCESS_NET_CONNECT_TCP
                || right == Ports::LANDLOCK_ACCESS_NET_CONNECT_SEND_UDP =>
        {
            taken
        }
        _ => {
            let taken = taken?;
            match domain.allows_port(right, argument.port()) {
                true => Ok(taken),
                false => Err(Errno::EACCES),
            }
        }
    }
}

/// Whether `domain` lets a UDP socket of `family` send to the port of `name`.
fn may_send(domain: &Domain, family: Family, name: &Name) -> Result<()> {
    let right = Ports::LANDLOCK_ACCESS_NET_CONNECT_SEND_UDP;
    if !domain.handles_port(right) {
        return Ok(());
    }
    let argument = Argument::of(name)?;
    match (family, argument.family()) {
        (Family::V6, AF_UNSPEC) => return Err(Errno::EACCES),
        (Family::V4, AF_INET6) | (Family::V6, AF_INET) => return Err(Errno::EINVAL),
        (Family::V4, AF_INET | AF_UNSPEC) => argument.holds(SOCKADDR_IN)?,
        (Family::V6, AF_INET6) => argument.holds(SOCKADDR_IN6_SHORT)?,
        _ => return Err(Errno::EAFNOSUPPORT),
    }
    match domain.allows_port(right, argument.port()) {
        true => Ok(()),
        false => Err(Errno::EACCES),
    }
}

pub fn bind(socket: Socket, name: &Name) -> Result {
    let mut argument = Argument::of(name)?;
    let right = match socket {
        Socket::Udp(_) => Ports::LANDLOCK_ACCESS_NET_BIND_UDP,
        _ => Ports::LANDLOCK_ACCESS_NET_BIND_TCP,
    };
    let address = argument.to_bind(socket.family());
    let (address, any_port) = if watches_sockets() {
        // Programs see an address before anything but its length is checked.
        confine(&socket, right, &argument, Ok(()))?;
        let any_port = programs::bind(&socket, &mut argument)?;
        (argument.to_bind(socket.family())?, any_port)
    } else {
        (confine(&socket, right, &argument, address)?, false)
    };
    check_bind(&socket, address, any_port)?;
    let again = local_address(&socket).port() != 0;
    if inet::needs_scope(address.ip()) && !again {
        bind_device(&socket, device_for(&socket, address)?)?;
    }
    let address = inet::scoped(address, 0);
    match socket {
        Socket::Tcp(socket) => socket.bind(address)?,
        Socket::Udp(socket) => socket.bind(address)?,
        Socket::Raw(socket) => socket.bind(address)?,
    }
    Ok(0)
}

pub fn listen(socket: Socket, backlog: i32) -> Result {
    let Socket::Tcp(socket) = socket else {
        return Err(Errno::EOPNOTSUPP);
    };
    let backlog = usize::try_from(backlog).map_or(tcp::MAX_BACKLOG, |b| b.min(tcp::MAX_BACKLOG));
    socket.listen(backlog)?;
    Ok(0)
}

/// The peer `address` names to a socket, the wildcard meaning this machine.
/// Whether a route leads there is for the socket to find out, once, when
/// it connects or sends.
fn peer(socket: &Socket, address: SocketAddr) -> Result<SocketAddr> {
    if socket.family() == Family::V6 && address.is_ipv4() && v6only(socket) {
        return Err(Errno::ENETUNREACH);
    }
    Ok(inet::destination(address))
}

/// The MTU of the route to a connected socket's peer, for `IP_MTU`.
fn path_mtu(socket: &Socket) -> Result<usize> {
    let peer = match socket {
        Socket::Tcp(socket) => socket.peer_address(),
        Socket::Udp(socket) => socket.peer_address(),
        Socket::Raw(socket) => socket.peer_address(),
    }?;
    let flow = common(socket).flow(protocol(socket) as u8, local_address(socket), peer);
    let path = inet::path(socket.net(), flow).map_err(|_| Errno::ENOTCONN)?;
    Ok(path.mtu)
}

/// `struct ip6_mtuinfo`: an IPv6 address, the interface that it is of, and the
/// MTU of the path there.
fn mtu_info(to: Option<SocketAddr>, device: u32, mtu: u32) -> Vec<u8> {
    let mut info = match to {
        Some(to) => encode(Family::V6, to).0,
        None => [0; SOCKADDR_IN6],
    };
    info[24..].copy_from_slice(&device.to_ne_bytes());
    [&info[..], &mtu.to_ne_bytes()].concat()
}

/// `IP_PKTOPTIONS`, or `IPV6_2292PKTOPTIONS` for `six`: how the SYN of an
/// accepted connection came, as far as the options that a receive of datagrams
/// heeds ask for it.
fn packet_options(tcp: &TcpSocket, six: bool, room: OptionRoom) -> Result {
    let options = tcp.options();
    let common = options.common;
    let (local, peer) = (tcp.local_address().ip(), tcp.peer_address());
    let peer = peer.map_or(tcp.family.any(), |peer| peer.ip());
    let mut told = Vec::new();
    let mut tell = |tells: Tells, kind: u32, data: Vec<u8>| {
        let level = if six { IPPROTO_IPV6 } else { IPPROTO_IP };
        if common.tells.has(tells) {
            told.push(crate::netdev::socket::Control { level, kind, data });
        }
    };
    if six {
        // The address is that of the peer, as Linux has it once data came.
        let (index, address) = match common.multicast6.index {
            0 => (common.sticky_if6, Ipv6Addr::UNSPECIFIED),
            index => (index, net::ip::map(peer)),
        };
        let info = [&address.octets()[..], &index.to_ne_bytes()].concat();
        let class = if peer.is_ipv6() {
            options.arrived_tos
        } else {
            0
        };
        let hops = int(common.multicast6.hops.into());
        tell(Tells::INFO6, IPV6_PKTINFO, info.clone());
        tell(Tells::HOP_LIMIT, IPV6_HOPLIMIT, hops.clone());
        tell(Tells::CLASS, IPV6_TCLASS, int(class.into()));
        tell(Tells::OLD_INFO6, IPV6_2292PKTINFO, info);
        tell(Tells::OLD_HOP_LIMIT, IPV6_2292HOPLIMIT, hops);
    } else {
        let address = match local {
            IpAddr::V4(local) => local.octets(),
            IpAddr::V6(_) => [0; 4],
        };
        let info = [common.multicast.index.to_ne_bytes(), address, address].concat();
        tell(Tells::INFO, IP_PKTINFO, info);
        tell(Tells::TTL, IP_TTL, int(common.multicast.hops.into()));
        tell(Tells::TOS, IP_TOS, int(options.arrived_tos.into()));
    }
    let mut header: Msghdr = abi::Pod::zeroed();
    header.msg_control = room.address;
    header.msg_controllen = room.bytes()? as u64;
    control::write(&mut header, &told)?;
    room.write(&[], header.msg_controllen as usize)
}

/// The index of the interface a socket is bound to, zero for none.
pub(super) fn device(socket: &Socket) -> u32 {
    common(socket).device
}

/// Whether `option` of `SOL_SOCKET` binds a socket to an interface.
pub(super) fn binds_device(option: u32) -> bool {
    matches!(option, SO_BINDTODEVICE | SO_BINDTOIFINDEX)
}

/// Reads the value of an option that [`binds_device`]: the index of the
/// interface, zero for none. From the interface `bound`, unless that is
/// zero, only who may have raw sockets takes a socket away.
pub(super) fn read_device(
    net: &Net,
    option: u32,
    value: u64,
    length: u32,
    bound: u32,
) -> Result<u32> {
    let device = if option == SO_BINDTOIFINDEX {
        read_int(value, length)?
    } else {
        let mut name = [0u8; NAME_SIZE];
        let take = (length as usize).min(name.len() - 1);
        uaccess::copy_from_user(value, &mut name[..take])?;
        let end = name.iter().position(|&byte| byte == 0).unwrap_or(take);
        match &name[..end] {
            b"" => 0,
            name => net.config().link_named(name).ok_or(Errno::ENODEV)?.index() as i32,
        }
    };
    if bound != 0 && !net.allows(Capability::NetRaw) {
        return Err(Errno::EPERM);
    }
    u32::try_from(device).map_err(|_| Errno::EINVAL)
}

/// Tells of the interface `bound` to a reader of an option that
/// [`binds_device`].
pub(super) fn tell_device(net: &Net, option: u32, bound: u32, room: OptionRoom) -> Result {
    if option == SO_BINDTOIFINDEX {
        return room.fill(&int(bound.into()));
    }
    let length = room.bytes()?;
    if bound == 0 {
        return room.write(&[], 0);
    }
    if length < NAME_SIZE {
        return Err(Errno::EINVAL);
    }
    let mut name = {
        let config = net.config();
        let link = config.link(bound).ok_or(Errno::ENODEV)?;
        link.interface.name.as_bytes().to_vec()
    };
    name.push(0);
    room.write(&name, name.len())
}

/// Binds `socket` to the interface of `address`, an address of a link that it
/// connects to. A group is on the one that the socket sends to groups by.
fn join_link(socket: &Socket, address: SocketAddr) -> Result<()> {
    if let Socket::Tcp(socket) = socket {
        socket.may_connect()?;
    }
    let options = common(socket);
    let device = match device_for(socket, address) {
        Err(_) if address.ip().is_multicast() => options.multicast6.index,
        device => device?,
    };
    if device == 0 || (options.device != 0 && options.device != device) {
        return Err(Errno::EINVAL);
    }
    match device == options.device {
        true => Ok(()),
        false => bind_device(socket, device),
    }
}

pub fn connect(file: &OpenFile, socket: Socket, name: &Name) -> Result {
    let datagram = !matches!(socket, Socket::Tcp(_));
    let mut argument = Argument::of(name)?;
    let right = match socket {
        Socket::Udp(_) => Ports::LANDLOCK_ACCESS_NET_CONNECT_SEND_UDP,
        _ => Ports::LANDLOCK_ACCESS_NET_CONNECT_TCP,
    };
    let target = if watches_sockets() {
        confine(&socket, right, &argument, Ok(()))?;
        programs::connect(&socket, &mut argument)?;
        argument.target(socket.family(), datagram)?
    } else {
        let target = argument.target(socket.family(), datagram);
        confine(&socket, right, &argument, target)?
    };
    let address = match target {
        Target::Address(address) => Some(peer(&socket, address)?),
        Target::Unspecified => None,
    };
    if let (Socket::Tcp(socket), Some(_)) = (&socket, address) {
        if let Some(result) = socket.go_on_connecting(file.nonblocking()) {
            return result.map(|()| 0);
        }
    }
    let address = match address {
        Some(address) if inet::needs_scope(address.ip()) => {
            join_link(&socket, address)?;
            Some(inet::scoped(address, 0))
        }
        address => address,
    };
    match (socket, address) {
        (Socket::Tcp(socket), Some(address)) => socket.connect(address, file.nonblocking())?,
        (Socket::Tcp(socket), None) => socket.disconnect()?,
        (Socket::Udp(socket), address) => socket.connect(address)?,
        (Socket::Raw(socket), address) => socket.connect(address)?,
    }
    Ok(0)
}

/// Takes the next connection, writes its peer's address to `address`, and
/// returns it open without a descriptor.
pub fn accept(
    file: &OpenFile,
    socket: &Socket,
    address: u64,
    length: u64,
    nonblocking: bool,
) -> Result<Arc<OpenFile>> {
    let Socket::Tcp(socket) = socket else {
        return Err(Errno::EOPNOTSUPP);
    };
    let child = socket.accept(file.nonblocking())?;
    // Also of a connection that was reset while it waited, which only the
    // program's next call on it tells.
    let (_, peer) = child.connection_addresses().ok_or(Errno::ECONNABORTED)?;
    let family = socket.family;
    let peer = inet::scoped(peer, child.options().common.device);
    let child = open(child, nonblocking)?;
    if address != 0 {
        write_address(family, address, length, peer)?;
    }
    Ok(child)
}

pub fn getsockname(socket: Socket, address: u64, length: u64) -> Result {
    let local = inet::scoped(local_address(&socket), common(&socket).device);
    write_address(socket.family(), address, length, local)?;
    Ok(0)
}

/// `SO_ORIGINAL_DST` and `IP6T_SO_ORIGINAL_DST`: where the peer of a
/// connection sent it, before a rule led it here.
fn original_destination(socket: &Socket, family: Family, room: OptionRoom) -> Result {
    let Socket::Tcp(_) = socket else {
        return Err(Errno::ENOPROTOOPT);
    };
    let peer = peer_address(socket).map_err(|_| Errno::ENOENT)?;
    let address = netfilter::original_destination(socket.net(), local_address(socket), peer)
        .filter(|address| address.is_ipv4() == (family == Family::V4))
        .ok_or(Errno::ENOENT)?;
    let (bytes, length) = encode(family, address);
    if room.bytes()? < length {
        return Err(Errno::EINVAL);
    }
    room.write(&bytes[..length], length)
}

fn peer_address(socket: &Socket) -> Result<SocketAddr> {
    match socket {
        Socket::Tcp(socket) => socket.peer_address(),
        Socket::Udp(socket) => socket.peer_address(),
        Socket::Raw(socket) => socket.peer_address(),
    }
}

pub fn getpeername(socket: Socket, address: u64, length: u64) -> Result {
    let peer = inet::scoped(peer_address(&socket)?, common(&socket).device);
    write_address(socket.family(), address, length, peer)?;
    Ok(0)
}

pub fn shutdown(socket: Socket, how: u32) -> Result {
    match socket {
        Socket::Tcp(socket) => socket.shutdown(how)?,
        Socket::Udp(socket) => socket.shutdown(how)?,
        Socket::Raw(_) => return Err(Errno::ENOTCONN),
    }
    Ok(0)
}

pub(super) fn int(value: i64) -> Vec<u8> {
    (value as i32).to_ne_bytes().to_vec()
}

pub(super) fn timeval(timeout: Option<Duration>) -> Vec<u8> {
    let timeout = timeout.unwrap_or_default();
    let value = Timeval {
        tv_sec: timeout.as_secs() as i64,
        tv_usec: i64::from(timeout.subsec_micros()),
    };
    abi::Pod::as_bytes(&value).to_vec()
}

fn kind(socket: &Socket) -> u32 {
    match socket {
        Socket::Tcp(_) => SOCK_STREAM,
        Socket::Udp(_) => SOCK_DGRAM,
        Socket::Raw(raw) if raw.ping => SOCK_DGRAM,
        Socket::Raw(_) => SOCK_RAW,
    }
}

fn protocol(socket: &Socket) -> u32 {
    match socket {
        Socket::Tcp(_) => IPPROTO_TCP,
        Socket::Udp(_) => IPPROTO_UDP,
        Socket::Raw(raw) => u32::from(raw.protocol),
    }
}

fn buffers(socket: &Socket) -> (usize, usize) {
    let options = common(socket);
    match socket {
        Socket::Tcp(_) => (
            options.send_buffer.unwrap_or(net::tcp::DEFAULT_SEND_BUFFER),
            options
                .receive_buffer
                .unwrap_or(net::tcp::DEFAULT_RECEIVE_BUFFER),
        ),
        _ => (options.send_space(), options.receive_space()),
    }
}

/// Whether `name` is an option that only raw sockets of IPv6 have, and `raw` is
/// one: they take these at the level of raw sockets too.
fn of_raw_v6(raw: &RawSocket, name: u32) -> bool {
    let known = matches!(name, IPV6_CHECKSUM | IPV6_HDRINCL);
    known && raw.family == Family::V6 && !raw.ping
}

/// Whether the options of `level` are those of the tables of IPv6, or of IPv4.
/// Nothing if `socket` has neither there.
fn has_tables(socket: &Socket, level: u32) -> Option<bool> {
    let is_raw = matches!(socket, Socket::Raw(raw) if !raw.ping);
    match (level, socket.family()) {
        (IPPROTO_IP, Family::V4) => Some(false),
        (IPPROTO_IP, Family::V6) if !is_raw => Some(false),
        (IPPROTO_IPV6, Family::V6) => Some(true),
        _ => None,
    }
}

/// The error for an option that `socket` does not have: a raw socket of
/// another protocol than ICMP has no filter for its messages.
fn unknown_option(socket: &Socket, level: u32, name: u32) -> Errno {
    let filter = match socket.family() {
        Family::V4 => level == SOL_RAW && name == ICMP_FILTER,
        Family::V6 => level == IPPROTO_ICMPV6,
    };
    match socket {
        Socket::Raw(raw) if filter && !raw.ping && !raw.filters(raw.family) => Errno::EOPNOTSUPP,
        _ => Errno::ENOPROTOOPT,
    }
}

pub fn getsockopt(socket: Socket, level: u32, name: u32, room: OptionRoom) -> Result {
    let filter = || match &socket {
        Socket::Tcp(socket) => socket.filter(),
        Socket::Udp(socket) => socket.filter(),
        Socket::Raw(socket) => socket.filter(),
    };
    if level == SocketOption::SOL_SOCKET.0 {
        if let Some(done) = filter::option(name, filter, room) {
            return done;
        }
        if SocketOption(name) == SocketOption::SO_PEERNAME {
            let peer = inet::scoped(peer_address(&socket)?, common(&socket).device);
            let (bytes, length) = encode(socket.family(), peer);
            return room.name(&bytes[..length]);
        }
    }
    if let Some(v6) = has_tables(&socket, level) {
        if let Some(done) = iptables::get(socket.net(), v6, name, room) {
            return done;
        }
    }
    match (level, name) {
        (IPPROTO_IP, IP_SET) => {
            let net = socket.net();
            if !net.allows(Capability::NetAdmin) {
                return Err(Errno::EPERM);
            }
            let mut data = [0; 44];
            let bytes = data.get_mut(..room.bytes()?).ok_or(Errno::EINVAL)?;
            uaccess::copy_from_user(room.address, bytes)?;
            {
                let _writer = net.netfilter.writer();
                net.netfilter.ipsets.sockopt(bytes)?;
            }
            return room.fill(bytes);
        }
        (IPPROTO_IP, ORIGINAL_DST) => return original_destination(&socket, Family::V4, room),
        (IPPROTO_IPV6, ORIGINAL_DST) => return original_destination(&socket, Family::V6, room),
        (IPPROTO_IP, IP_PKTOPTIONS) | (IPPROTO_IPV6, IPV6_2292PKTOPTIONS) => {
            let six = level == IPPROTO_IPV6;
            if let Socket::Tcp(tcp) = &socket {
                if !six || tcp.family == Family::V6 {
                    return packet_options(tcp, six, room);
                }
            }
        }
        _ => {}
    }
    let options = common(&socket);
    let bytes = match (level, &socket) {
        (level, _) if level == SocketOption::SOL_SOCKET.0 => match name {
            SO_RCVTIMEO => timeval(options.receive_timeout),
            SO_SNDTIMEO => timeval(options.send_timeout),
            SO_PRIORITY => int(options.transmit.priority.into()),
            SO_MAX_PACING_RATE => rate_bytes(options.transmit.rate, room)?,
            SO_TXTIME => departures_bytes(options.txtime),
            SO_SELECT_ERR_QUEUE | SO_RXQ_OVFL | SO_RCVMARK | SO_RCVPRIORITY
                if matches!(socket, Socket::Udp(_)) =>
            {
                int(options.tells.has(told_by(level, name)).into())
            }
            name if Stamps::timestamping(name) => options.stamps.flags().to_vec(),
            name if Stamps::have(name) => int(options.stamps.is_on(name).into()),
            SO_MARK => int(options.mark as i32 as i64),
            name => match SocketOption(name) {
                SocketOption::SO_TYPE => int(kind(&socket).into()),
                SocketOption::SO_DOMAIN => int(socket.family().raw().into()),
                SocketOption::SO_PROTOCOL => int(protocol(&socket).into()),
                SocketOption::SO_ERROR => {
                    let error = match &socket {
                        Socket::Tcp(socket) => socket.take_error(),
                        Socket::Udp(socket) => socket.take_error(),
                        Socket::Raw(socket) => socket.take_error(),
                    };
                    int(error.map_or(0, |error| error as i64))
                }
                SocketOption::SO_SNDBUF => int(buffers(&socket).0 as i64),
                SocketOption::SO_RCVBUF => int(buffers(&socket).1 as i64),
                SocketOption::SO_PEEK_OFF if matches!(socket, Socket::Raw(_)) => {
                    return Err(Errno::EOPNOTSUPP)
                }
                SocketOption::SO_PEEK_OFF => int(options.peek_offset.into()),
                SocketOption::SO_REUSEADDR => int(options.reuseaddr.into()),
                SocketOption::SO_REUSEPORT => int(options.reuseport.into()),
                SocketOption::SO_KEEPALIVE => int(options.keepalive.into()),
                SocketOption::SO_NO_CHECK => int(options.no_check.into()),
                SocketOption::SO_BROADCAST => int(options.broadcast.into()),
                SocketOption::SO_ACCEPTCONN => int(match &socket {
                    Socket::Tcp(socket) => socket.listening().into(),
                    _ => 0,
                }),
                SocketOption::SO_DONTROUTE => int(options.dont_route.into()),
                SocketOption::SO_OOBINLINE => int(options.oob_inline.into()),
                SocketOption::SO_RCVLOWAT => int(options.low_water.into()),
                SocketOption::SO_SNDLOWAT => int(1),
                SocketOption::SO_LINGER => {
                    let mut linger = int(options.linger.is_some().into());
                    linger.extend(int(options.linger.unwrap_or(0).into()));
                    linger
                }
                _ => return Err(Errno::ENOPROTOOPT),
            },
        },
        (IPPROTO_TCP, Socket::Tcp(tcp)) => {
            let options = tcp.options();
            match name {
                TCP_INQ => int(options.common.tells.has(Tells::TCP_INQ).into()),
                TCP_NODELAY => int(options.nodelay.into()),
                TCP_CORK => int(options.cork.into()),
                TCP_KEEPIDLE => int(tcp.keep().0.as_secs() as i64),
                TCP_KEEPINTVL => int(tcp.keep().1.as_secs() as i64),
                TCP_KEEPCNT => int(tcp.keep().2.into()),
                TCP_SYNCNT => int(options.syn_count.into()),
                TCP_DEFER_ACCEPT => int(options.defer_accept.into()),
                TCP_USER_TIMEOUT => int(options.user_timeout.into()),
                TCP_QUICKACK => int(tcp.acks_quickly().into()),
                TCP_MAXSEG => int(match tcp.info().snd_mss {
                    0 if options.max_segment != 0 => options.max_segment,
                    0 => 536,
                    mss => mss,
                }
                .into()),
                TCP_LINGER2 => int(options.linger2.into()),
                TCP_WINDOW_CLAMP => int(tcp.window_clamp().into()),
                TCP_FASTOPEN => int(options.fastopen.into()),
                TCP_NOTSENT_LOWAT => int(options.notsent_lowat.into()),
                TCP_INFO => tcp.info().to_linux(),
                TCP_CONGESTION => CONGESTION.to_vec(),
                _ => return Err(Errno::ENOPROTOOPT),
            }
        }
        (IPPROTO_UDP, Socket::Udp(udp)) => match name {
            UDP_CORK => int(udp.cork().into()),
            UDP_SEGMENT => int(udp.segment().into()),
            UDP_GRO => int(udp.takes_batches().into()),
            _ => return Err(Errno::ENOPROTOOPT),
        },
        (IPPROTO_IP, Socket::Raw(raw)) if raw.family == Family::V6 && !raw.ping => {
            return Err(Errno::ENOPROTOOPT)
        }
        (IPPROTO_IP, _) => match name {
            IP_UNICAST_IF => options.unicast_if.to_be_bytes().to_vec(),
            IP_LOCAL_PORT_RANGE => options.port_range.to_ne_bytes().to_vec(),
            IP_TOS => int(options.tos.into()),
            IP_TTL => int(options.ttl.into()),
            IP_MTU => int(path_mtu(&socket)? as i64),
            IP_PKTINFO | IP_RECVTTL | IP_RECVTOS | IP_ORIGDSTADDR | IP_RECVFRAGSIZE
            | IP_RECVOPTS | IP_RETOPTS => int(options.tells.has(told_by(level, name)).into()),
            IP_FREEBIND => int(options.freebind.into()),
            IP_TRANSPARENT => int(options.transparent.into()),
            IP_MTU_DISCOVER => int(options.discover as i64),
            IP_HDRINCL => match &socket {
                Socket::Raw(raw) if raw.family == Family::V6 => return Err(Errno::ENOPROTOOPT),
                Socket::Raw(raw) => int(raw.hdrincl().into()),
                _ => int(0),
            },
            IP_RECVERR => int(options.receive_errors[0].into()),
            IP_BIND_ADDRESS_NO_PORT => int(options.no_port.into()),
            IP_MULTICAST_TTL => int(options.multicast.hops.into()),
            IP_MULTICAST_IF => options.multicast_address.octets().to_vec(),
            IP_MULTICAST_LOOP => int(options.multicast.looping.into()),
            IP_MULTICAST_ALL => int(options.multicast.all.into()),
            IP_MSFILTER | MCAST_MSFILTER => return multicast::get(&socket, false, name, room),
            _ => return Err(Errno::ENOPROTOOPT),
        },
        (IPPROTO_IPV6 | SOL_RAW, Socket::Raw(raw)) if of_raw_v6(raw, name) => match name {
            IPV6_HDRINCL => int(raw.hdrincl().into()),
            _ => int(raw.checksum_at().map_or(-1, i64::from)),
        },
        (IPPROTO_IPV6, _) if socket.family() == Family::V6 => match name {
            IPV6_UNICAST_IF => options.unicast_if6.to_be_bytes().to_vec(),
            IPV6_V6ONLY => int(options.v6only.into()),
            IPV6_ADDR_PREFERENCES => int(options.preferences.bits().into()),
            IPV6_UNICAST_HOPS => int(options.unicast_hops.unwrap_or(inet::DEFAULT_TTL).into()),
            IPV6_TCLASS => int(options.tos.into()),
            IPV6_MTU => int(path_mtu(&socket)? as i64),
            IPV6_PATHMTU if room.bytes()? < SOCKADDR_IN6 + 4 => return Err(Errno::EINVAL),
            IPV6_PATHMTU => mtu_info(None, 0, path_mtu(&socket)? as u32),
            IPV6_DONTFRAG => int(options.whole6.into()),
            IPV6_MULTICAST_HOPS => int(options.multicast6.hops.into()),
            IPV6_MULTICAST_IF => int(options.multicast6.index.into()),
            IPV6_MULTICAST_LOOP => int(options.multicast6.looping.into()),
            IPV6_MULTICAST_ALL => int(options.multicast6.all.into()),
            MCAST_MSFILTER => return multicast::get(&socket, true, name, room),
            IPV6_RECVPKTINFO | IPV6_RECVHOPLIMIT | IPV6_RECVTCLASS | IPV6_ORIGDSTADDR
            | IPV6_RECVPATHMTU | IPV6_RECVFRAGSIZE | IPV6_2292PKTINFO | IPV6_2292HOPLIMIT => {
                int(options.tells.has(told_by(level, name)).into())
            }
            IPV6_FREEBIND => int(options.freebind.into()),
            IPV6_TRANSPARENT => int(options.transparent.into()),
            IPV6_MTU_DISCOVER => int(options.discover6 as i64),
            IPV6_RECVERR => int(options.receive_errors[1].into()),
            _ => return Err(Errno::ENOPROTOOPT),
        },
        (IPPROTO_ICMPV6, Socket::Raw(raw)) if name == ICMP_FILTER && raw.filters(Family::V6) => raw
            .icmp_filter()
            .iter()
            .flat_map(|word| word.to_ne_bytes())
            .collect(),
        (SOL_RAW, Socket::Raw(raw)) if name == ICMP_FILTER && raw.filters(Family::V4) => {
            raw.icmp_filter()[0].to_ne_bytes().to_vec()
        }
        (SOL_RAW, Socket::Raw(raw)) if !raw.ping => {
            return Err(unknown_option(&socket, level, name));
        }
        // Reading from an IPv4 socket is all that tells an unknown level from
        // an unknown option.
        _ if socket.family() == Family::V4 => return Err(Errno::EOPNOTSUPP),
        _ => return Err(unknown_option(&socket, level, name)),
    };
    if level == IPPROTO_IP
        && !matches!(name, IP_MULTICAST_IF | IP_LOCAL_PORT_RANGE | IP_UNICAST_IF)
        && bytes.len() == 4
        && bytes[1..] == [0; 3]
        && (1..4).contains(&room.bytes()?)
    {
        return room.write(&bytes[..1], 1);
    }
    room.fill(&bytes)
}

/// What the option `name` of `level` has a receive tell.
fn told_by(level: u32, name: u32) -> Tells {
    match (level, name) {
        (SOL_SOCKET, SO_SELECT_ERR_QUEUE) => Tells::SELECT_ERROR,
        (SOL_SOCKET, SO_RXQ_OVFL) => Tells::DROPS,
        (SOL_SOCKET, SO_RCVMARK) => Tells::MARK,
        (SOL_SOCKET, SO_RCVPRIORITY) => Tells::PRIORITY,
        (IPPROTO_IP, IP_ORIGDSTADDR) => Tells::DESTINATION,
        (IPPROTO_IPV6, IPV6_ORIGDSTADDR) => Tells::DESTINATION6,
        (IPPROTO_IP, IP_PKTINFO) => Tells::INFO,
        (IPPROTO_IP, IP_RECVTTL) => Tells::TTL,
        (IPPROTO_IP, IP_RECVFRAGSIZE) => Tells::FRAGMENT,
        (IPPROTO_IP, IP_RECVOPTS) => Tells::OPTIONS,
        (IPPROTO_IP, IP_RETOPTS) => Tells::RETURN_OPTIONS,
        (IPPROTO_IP, _) => Tells::TOS,
        (_, IPV6_RECVPKTINFO) => Tells::INFO6,
        (_, IPV6_RECVHOPLIMIT) => Tells::HOP_LIMIT,
        (_, IPV6_RECVPATHMTU) => Tells::PATH_MTU,
        (_, IPV6_2292PKTINFO) => Tells::OLD_INFO6,
        (_, IPV6_2292HOPLIMIT) => Tells::OLD_HOP_LIMIT,
        (_, IPV6_RECVFRAGSIZE) => Tells::FRAGMENT6,
        _ => Tells::CLASS,
    }
}

/// Checks that the caller may send packets with a mark or as another
/// machine in `net`.
pub(super) fn may_mark(net: &Net) -> Result<()> {
    if net.allows(Capability::NetAdmin) || net.allows(Capability::NetRaw) {
        return Ok(());
    }
    Err(Errno::EPERM)
}

/// `IP_TRANSPARENT`
fn set_transparent(socket: &Socket, on: bool) -> Result<()> {
    if on {
        may_mark(socket.net())?;
    }
    set_common(socket, |options| options.transparent = on);
    Ok(())
}

/// `IP_UNICAST_IF`, or `IPV6_UNICAST_IF` for `six`, whose index has the
/// order of the network.
fn unicast_if(socket: &Socket, value: u64, length: u32, six: bool) -> Result<()> {
    if length != 4 {
        return Err(Errno::EINVAL);
    }
    let index = read_int(value, length)? as u32;
    let index = u32::from_be(index);
    if index != 0 {
        if socket.net().config().link(index).is_none() {
            return Err(Errno::EADDRNOTAVAIL);
        }
        if common(socket).device != 0 {
            return Err(Errno::EINVAL);
        }
    }
    set_common(socket, |options| {
        if six {
            options.unicast_if6 = index
        } else {
            options.unicast_if = index
        }
    });
    Ok(())
}

/// `IP_RECVERR`, or `IPV6_RECVERR` for `six`. Without it the errors that the
/// queue has are gone, those of the other family too.
fn receive_errors(socket: &Socket, six: bool, on: bool) {
    set_common(socket, |options| {
        options.receive_errors[usize::from(six)] = on
    });
    if !on {
        match socket {
            Socket::Tcp(_) => {}
            Socket::Udp(socket) => socket.forget_errors(),
            Socket::Raw(socket) => socket.forget_errors(),
        }
    }
}

/// Checks a priority for a packet in `net`. Those above the one of interactive
/// programs are for who administers the network.
pub(super) fn may_prioritize(net: &Net, priority: i32) -> Result<u32> {
    if !(0..=6).contains(&priority) {
        may_mark(net)?;
    }
    Ok(priority as u32)
}

/// Reads the value of `SO_PRIORITY`.
pub(super) fn set_priority(net: &Net, value: u64, length: u32) -> Result<u32> {
    may_prioritize(net, read_int(value, length)?)
}

/// Reads the value of `SO_MAX_PACING_RATE`, in bytes per second, which may
/// have 32 bits.
pub(super) fn read_rate(value: u64, length: u32) -> Result<u64> {
    if length >= 8 {
        return uaccess::read(value);
    }
    Ok(match uaccess::read::<u32>(value)? {
        u32::MAX => u64::MAX,
        rate => rate.into(),
    })
}

/// What a program with this `room` reads of the rate.
pub(super) fn rate_bytes(rate: u64, room: OptionRoom) -> Result<Vec<u8>> {
    Ok(match room.bytes()? {
        8.. => rate.to_ne_bytes().to_vec(),
        _ => int(rate.min(u32::MAX.into()) as i64),
    })
}

/// Reads the value of `SO_TXTIME`, whose clock has to be `CLOCK_MONOTONIC`:
/// its flags.
pub(super) fn read_departures(value: u64, length: u32) -> Result<u32> {
    if length != 8 {
        return Err(Errno::EINVAL);
    }
    let [clock, flags]: [u32; 2] = uaccess::read(value)?;
    if clock != 1 || flags & !3 != 0 {
        return Err(Errno::EINVAL);
    }
    Ok(flags)
}

/// What a program reads of `SO_TXTIME`.
pub(super) fn departures_bytes(flags: Option<u32>) -> Vec<u8> {
    [1, flags.unwrap_or(0)].map(u32::to_ne_bytes).concat()
}

/// Reads an `int` option, which Linux takes from a shorter value too.
pub(super) fn read_int(value: u64, length: u32) -> Result<i32> {
    match length {
        0 => Err(Errno::EINVAL),
        1..=3 => Ok(i32::from(uaccess::read::<u8>(value)?)),
        _ => uaccess::read(value),
    }
}

/// The timeout at `value`: none is forever, and one below zero is over as it
/// starts.
pub(super) fn read_timeval(value: u64, length: u32) -> Result<Option<Duration>> {
    if (length as usize) < size_of::<Timeval>() {
        return Err(Errno::EINVAL);
    }
    let timeval: Timeval = uaccess::read(value)?;
    if timeval.tv_usec < 0 || timeval.tv_usec >= 1_000_000 {
        return Err(Errno::EDOM);
    }
    if timeval.tv_sec < 0 {
        return Ok(Some(Duration::ZERO));
    }
    let timeout = Duration::new(timeval.tv_sec as u64, timeval.tv_usec as u32 * 1000);
    // The longest are no limit either, as Linux counts in ticks of 4 ms.
    let is_limit = !timeout.is_zero() && timeout.as_secs() < i64::MAX as u64 / 250 - 1;
    Ok(is_limit.then_some(timeout))
}

/// What `SO_SNDBUF` or `SO_RCVBUF` set to `value` gives: doubled for the
/// bookkeeping, as Linux does, within its bounds.
pub(super) fn buffer_size(value: i32, force: bool, limit: &BufferLimit) -> usize {
    // The ordinary options clamp an unsigned request before doubling.
    let value = if force {
        value.max(0) as usize
    } else {
        (value as u32).min(limit.maximum.load(Ordering::Relaxed)) as usize
    }
    .min(i32::MAX as usize / 2);
    (value * 2).max(limit.minimum as usize)
}

pub fn setsockopt(socket: Socket, level: u32, name: u32, value: u64, length: u32) -> Result {
    let change = |change: &mut dyn FnMut(&mut Filter) -> Result<()>| match &socket {
        Socket::Tcp(socket) => socket.change_filter(change),
        Socket::Udp(socket) => socket.change_filter(change),
        Socket::Raw(socket) => socket.change_filter(change),
    };
    // TCP and UDP integer options require an entire int. IPv4 also
    // takes a byte for some of its options.
    let is_number = match (level, &socket) {
        (IPPROTO_TCP, Socket::Tcp(_)) => name != TCP_CONGESTION,
        (IPPROTO_UDP, Socket::Udp(_)) => true,
        _ => false,
    };
    if length < 4 && is_number {
        return Err(Errno::EINVAL);
    }
    if level == SocketOption::SOL_SOCKET.0 && name != SO_BINDTODEVICE && length < 4 {
        return Err(Errno::EINVAL);
    }
    if level == SocketOption::SOL_SOCKET.0 && filter::set_option(name, value, length, change)? {
        return Ok(0);
    }
    if let Some(v6) = has_tables(&socket, level) {
        if let Some(done) = iptables::set(socket.net(), v6, name, value, length) {
            return done.map(|()| 0);
        }
    }
    let flag = || read_int(value, length).map(|value| value != 0);
    match (level, &socket) {
        (level, _) if level == SocketOption::SOL_SOCKET.0 => match name {
            SO_RCVTIMEO => {
                let timeout = read_timeval(value, length)?;
                set_common(&socket, |options| options.receive_timeout = timeout);
            }
            SO_SNDTIMEO => {
                let timeout = read_timeval(value, length)?;
                set_common(&socket, |options| options.send_timeout = timeout);
            }
            SO_PRIORITY => {
                let priority = set_priority(socket.net(), value, length)?;
                set_common(&socket, |options| options.transmit.priority = priority);
            }
            SO_MAX_PACING_RATE => {
                let rate = read_rate(value, length)?;
                set_common(&socket, |options| options.transmit.rate = rate);
            }
            SO_TXTIME => {
                let flags = read_departures(value, length)?;
                set_common(&socket, |options| options.txtime = Some(flags));
            }
            SO_SELECT_ERR_QUEUE | SO_RXQ_OVFL | SO_RCVMARK | SO_RCVPRIORITY
                if matches!(socket, Socket::Udp(_)) =>
            {
                let on = flag()?;
                set_common(&socket, |options| {
                    options.tells.set(told_by(level, name), on)
                });
            }
            name if Stamps::timestamping(name) => {
                let request = Stamps::request(
                    name,
                    read_int(value, length)?,
                    matches!(socket, Socket::Udp(_)),
                )?;
                set_common(&socket, |options| options.stamps.configure(request));
            }
            name if Stamps::have(name) => {
                let on = flag()?;
                set_common(&socket, |options| options.stamps.set(name, on));
            }
            option if binds_device(option) => {
                let device = read_device(socket.net(), option, value, length, device(&socket))?;
                bind_device(&socket, device)?;
            }
            SO_MARK => {
                let mark = read_int(value, length)? as u32;
                may_mark(socket.net())?;
                set_common(&socket, |options| options.mark = mark);
            }
            name => match SocketOption(name) {
                SocketOption::SO_SNDBUFFORCE | SocketOption::SO_RCVBUFFORCE
                    if !capable(Capability::NetAdmin) =>
                {
                    return Err(Errno::EPERM);
                }
                SocketOption::SO_SNDBUF | SocketOption::SO_SNDBUFFORCE => {
                    let force = SocketOption(name) == SocketOption::SO_SNDBUFFORCE;
                    let size = buffer_size(read_int(value, length)?, force, &SEND_BUFFER);
                    set_common(&socket, |options| {
                        options.send_buffer = BufferSize::of(size)
                    });
                }
                SocketOption::SO_RCVBUF | SocketOption::SO_RCVBUFFORCE => {
                    let force = SocketOption(name) == SocketOption::SO_RCVBUFFORCE;
                    let size = buffer_size(read_int(value, length)?, force, &RECEIVE_BUFFER);
                    set_common(&socket, |options| {
                        options.receive_buffer = BufferSize::of(size)
                    });
                }
                SocketOption::SO_PEEK_OFF => {
                    if matches!(socket, Socket::Raw(_)) {
                        return Err(Errno::EOPNOTSUPP);
                    }
                    let offset = read_int(value, length)?;
                    set_common(&socket, |options| options.peek_offset = offset);
                }
                SocketOption::SO_REUSEADDR => {
                    let on = flag()?;
                    set_common(&socket, |options| options.reuseaddr = on);
                }
                SocketOption::SO_REUSEPORT => {
                    let on = flag()?;
                    set_common(&socket, |options| options.reuseport = on);
                }
                SocketOption::SO_KEEPALIVE => {
                    let on = flag()?;
                    set_common(&socket, |options| options.keepalive = on);
                }
                SocketOption::SO_NO_CHECK => {
                    let on = flag()?;
                    set_common(&socket, |options| options.no_check = on);
                }
                SocketOption::SO_BROADCAST => {
                    let on = flag()?;
                    set_common(&socket, |options| options.broadcast = on);
                }
                SocketOption::SO_LINGER => {
                    if length < 8 {
                        return Err(Errno::EINVAL);
                    }
                    let [on, seconds]: [i32; 2] = uaccess::read(value)?;
                    let linger = (on != 0).then_some(seconds.max(0) as u32);
                    set_common(&socket, |options| options.linger = linger);
                }
                SocketOption::SO_DONTROUTE => {
                    let on = flag()?;
                    set_common(&socket, |options| options.dont_route = on);
                }
                SocketOption::SO_OOBINLINE => {
                    let on = flag()?;
                    set_common(&socket, |options| options.oob_inline = on);
                }
                SocketOption::SO_RCVLOWAT => {
                    let number = read_int(value, length)?;
                    let size = super::net::low_water(number) as u32;
                    match &socket {
                        Socket::Tcp(socket) => socket.set_low_water(size as usize),
                        _ => set_common(&socket, |options| options.low_water = size),
                    }
                }
                _ => return Err(Errno::ENOPROTOOPT),
            },
        },
        (IPPROTO_TCP, Socket::Tcp(_)) if name == TCP_CONGESTION => {
            if length < 1 {
                return Err(Errno::EINVAL);
            }
            let mut wanted = [0; CONGESTION.len()];
            let take = (length as usize).min(wanted.len() - 1);
            uaccess::copy_from_user(value, &mut wanted[..take])?;
            let end = wanted.iter().position(|&byte| byte == 0).unwrap_or(take);
            if !CONGESTION.starts_with(&wanted[..=end]) {
                return Err(Errno::ENOENT);
            }
        }
        (IPPROTO_TCP, Socket::Tcp(tcp)) => {
            let number = read_int(value, length)?;
            let seconds = |low: i32, high: i32| -> Result<Duration> {
                if !(low..=high).contains(&number) {
                    return Err(Errno::EINVAL);
                }
                Ok(Duration::from_secs(number as u64))
            };
            match name {
                TCP_INQ => {
                    if !(0..=1).contains(&number) {
                        return Err(Errno::EINVAL);
                    }
                    tcp.set_options(|options| {
                        options.common.tells.set(Tells::TCP_INQ, number != 0)
                    });
                }
                TCP_NODELAY => tcp.set_options(|options| options.nodelay = number != 0),
                TCP_CORK => tcp.set_options(|options| options.cork = number != 0),
                TCP_KEEPIDLE => {
                    let idle = seconds(1, 32767)?;
                    tcp.set_options(|options| options.keep_idle = Some(idle));
                }
                TCP_KEEPINTVL => {
                    let interval = seconds(1, 32767)?;
                    tcp.set_options(|options| options.keep_interval = Some(interval));
                }
                TCP_KEEPCNT => {
                    seconds(1, 127)?;
                    tcp.set_options(|options| options.keep_count = Some(number as u8));
                }
                TCP_SYNCNT => {
                    seconds(1, 127)?;
                    tcp.set_options(|options| options.syn_count = number as u32);
                }
                TCP_DEFER_ACCEPT => {
                    tcp.set_options(|options| options.defer_accept = number.max(0) as u32)
                }
                TCP_USER_TIMEOUT => {
                    if number < 0 {
                        return Err(Errno::EINVAL);
                    }
                    tcp.set_options(|options| options.user_timeout = number as u32);
                }
                TCP_QUICKACK => tcp.quick_ack(number != 0),
                TCP_MAXSEG => {
                    if number != 0 && !(88..=32767).contains(&number) {
                        return Err(Errno::EINVAL);
                    }
                    tcp.set_options(|options| options.max_segment = number as u32);
                }
                TCP_NOTSENT_LOWAT => {
                    tcp.set_options(|options| options.notsent_lowat = number as u32)
                }
                TCP_FASTOPEN => tcp.set_fastopen(number)?,
                TCP_WINDOW_CLAMP => tcp.set_window_clamp(number)?,
                TCP_LINGER2 => tcp.set_options(|options| {
                    options.linger2 = match number {
                        0 => 60,
                        _ => number.clamp(-1, 120),
                    };
                }),
                _ => return Err(Errno::ENOPROTOOPT),
            }
        }
        (IPPROTO_UDP, Socket::Udp(udp)) => match name {
            UDP_CORK => udp.set_cork(flag()?),
            UDP_SEGMENT => {
                let segment = read_int(value, length)?;
                udp.set_segment(u16::try_from(segment).map_err(|_| Errno::EINVAL)?);
            }
            UDP_GRO => udp.take_batches(flag()?),
            _ => return Err(Errno::ENOPROTOOPT),
        },
        (IPPROTO_IP, Socket::Raw(raw)) if raw.family == Family::V6 && !raw.ping => {
            return Err(Errno::ENOPROTOOPT)
        }
        (IPPROTO_IP, _) => {
            let number = || read_int(value, length);
            match name {
                IP_LOCAL_PORT_RANGE => {
                    if length != 4 {
                        return Err(Errno::EINVAL);
                    }
                    let range = number()? as u32;
                    let (low, high) = (range as u16, (range >> 16) as u16);
                    if high > 0 && low > high {
                        return Err(Errno::EINVAL);
                    }
                    set_common(&socket, |options| options.port_range = range);
                }
                IP_UNICAST_IF => unicast_if(&socket, value, length, false)?,
                IP_TOS => set_class(&socket, number()? as u8),
                IP_TTL => {
                    let ttl = match number()? {
                        -1 => inet::DEFAULT_TTL,
                        ttl @ 1..=255 => ttl as u8,
                        _ => return Err(Errno::EINVAL),
                    };
                    set_common(&socket, |options| options.ttl = ttl);
                }
                IP_MULTICAST_TTL => {
                    if matches!(socket, Socket::Tcp(_)) {
                        return Err(Errno::EINVAL);
                    }
                    let ttl = match number()? {
                        -1 => 1,
                        ttl => u8::try_from(ttl).map_err(|_| Errno::EINVAL)?,
                    };
                    set_common(&socket, |options| options.multicast.hops = ttl);
                }
                IP_RECVFRAGSIZE if matches!(socket, Socket::Tcp(_)) => {
                    return Err(Errno::EINVAL);
                }
                IP_PKTINFO | IP_RECVTTL | IP_RECVTOS | IP_ORIGDSTADDR | IP_RECVFRAGSIZE
                | IP_RECVOPTS | IP_RETOPTS => {
                    let on = flag()?;
                    let tells = told_by(level, name);
                    set_common(&socket, |options| options.tells.set(tells, on));
                }
                IP_FREEBIND => {
                    let on = flag()?;
                    set_common(&socket, |options| options.freebind = on);
                }
                IP_TRANSPARENT => {
                    let on = flag()?;
                    set_transparent(&socket, on)?;
                }
                IP_MTU_DISCOVER => {
                    let discover = Discover::from_raw(number()?).ok_or(Errno::EINVAL)?;
                    set_common(&socket, |options| options.discover = discover);
                }
                IP_MULTICAST_LOOP => {
                    let on = flag()?;
                    set_common(&socket, |options| options.multicast.looping = on);
                }
                IP_MULTICAST_ALL => {
                    let value = number()?;
                    if !(0..=1).contains(&value) {
                        return Err(Errno::EINVAL);
                    }
                    set_common(&socket, |options| options.multicast.all = value != 0);
                }
                IP_MULTICAST_IF => multicast::outgoing(&socket, false, value, length)?,
                IP_ADD_MEMBERSHIP..=MCAST_MSFILTER => {
                    multicast::membership(&socket, false, name, value, length)?
                }
                IP_RECVERR => receive_errors(&socket, false, length != 0 && flag()?),
                IP_BIND_ADDRESS_NO_PORT => {
                    let on = flag()?;
                    set_common(&socket, |options| options.no_port = on);
                }
                IP_HDRINCL => match &socket {
                    Socket::Raw(raw) if !raw.ping && raw.family == Family::V4 => {
                        raw.set_hdrincl(length != 0 && flag()?)
                    }
                    _ => return Err(Errno::ENOPROTOOPT),
                },
                _ => return Err(Errno::ENOPROTOOPT),
            }
        }
        (IPPROTO_IPV6 | SOL_RAW, Socket::Raw(raw)) if of_raw_v6(raw, name) => {
            if length < 4 {
                return Err(Errno::EINVAL);
            }
            let number = read_int(value, length)?;
            let of_icmp = u32::from(raw.protocol) == IPPROTO_ICMPV6 && level == IPPROTO_IPV6;
            match name {
                IPV6_HDRINCL => raw.set_hdrincl(number != 0),
                _ if of_icmp || number > 0 && number % 2 != 0 => return Err(Errno::EINVAL),
                _ => raw.set_checksum_at(u32::try_from(number).ok()),
            }
        }
        (IPPROTO_IPV6, _) if socket.family() == Family::V6 => {
            // A whole `int` or more, unlike the options of IPv4.
            let number = || match length {
                0..4 => Err(Errno::EINVAL),
                _ => read_int(value, length),
            };
            let flag = || number().map(|value| value != 0);
            match name {
                IPV6_PKTINFO => {
                    if length < 20 {
                        return Err(Errno::EINVAL);
                    }
                    let index: u32 = uaccess::read(value + 16)?;
                    if ![0, index].contains(&common(&socket).device) {
                        return Err(Errno::EINVAL);
                    }
                    set_common(&socket, |options| options.sticky_if6 = index);
                }
                IPV6_UNICAST_IF => unicast_if(&socket, value, length, true)?,
                IPV6_V6ONLY => {
                    let on = flag()?;
                    if local_address(&socket).port() != 0 {
                        return Err(Errno::EINVAL);
                    }
                    set_common(&socket, |options| options.v6only = on);
                }
                IPV6_ADDR_PREFERENCES => {
                    let bits = number()?;
                    let preferences = common(&socket)
                        .preferences
                        .with(bits)
                        .ok_or(Errno::EINVAL)?;
                    set_common(&socket, |options| options.preferences = preferences);
                }
                IPV6_UNICAST_HOPS => {
                    let hops = match number()? {
                        -1 => None,
                        hops @ 0..=255 => Some(hops as u8),
                        _ => return Err(Errno::EINVAL),
                    };
                    set_common(&socket, |options| options.unicast_hops = hops);
                }
                IPV6_TCLASS => {
                    let class = match number()? {
                        -1 => 0,
                        class => u8::try_from(class).map_err(|_| Errno::EINVAL)?,
                    };
                    set_class(&socket, class);
                }
                IPV6_MULTICAST_HOPS => {
                    if matches!(socket, Socket::Tcp(_)) {
                        return Err(Errno::ENOPROTOOPT);
                    }
                    let hops = match number()? {
                        -1 => 1,
                        hops => u8::try_from(hops).map_err(|_| Errno::EINVAL)?,
                    };
                    set_common(&socket, |options| options.multicast6.hops = hops);
                }
                IPV6_MULTICAST_IF => multicast::outgoing(&socket, true, value, length)?,
                IPV6_MULTICAST_LOOP | IPV6_MULTICAST_ALL => {
                    let n = number()?;
                    if name == IPV6_MULTICAST_LOOP && !(0..=1).contains(&n) {
                        return Err(Errno::EINVAL);
                    }
                    set_common(&socket, |options| {
                        if name == IPV6_MULTICAST_LOOP {
                            options.multicast6.looping = n != 0;
                        } else {
                            options.multicast6.all = n != 0;
                        }
                    });
                }
                IPV6_JOIN_GROUP | IPV6_LEAVE_GROUP | MCAST_JOIN_GROUP..=MCAST_MSFILTER => {
                    multicast::membership(&socket, true, name, value, length)?
                }
                IPV6_RECVERR => receive_errors(&socket, true, flag()?),
                IPV6_MTU_DISCOVER => {
                    let discover = Discover::from_raw(number()?).ok_or(Errno::EINVAL)?;
                    set_common(&socket, |options| options.discover6 = discover);
                }
                IPV6_MTU => {
                    let mtu = number()?;
                    if mtu != 0 && mtu < net::wire::ipv6::MIN_MTU as i32 {
                        return Err(Errno::EINVAL);
                    }
                    set_common(&socket, |options| options.fragments6 = mtu as u32);
                }
                IPV6_DONTFRAG => {
                    // Linux takes a value that is too short for zero.
                    let on = length >= 4 && flag()?;
                    set_common(&socket, |options| options.whole6 = on);
                }
                IPV6_RECVPKTINFO | IPV6_RECVHOPLIMIT | IPV6_RECVTCLASS | IPV6_ORIGDSTADDR
                | IPV6_RECVPATHMTU | IPV6_RECVFRAGSIZE | IPV6_2292PKTINFO | IPV6_2292HOPLIMIT => {
                    let on = flag()?;
                    let tells = told_by(level, name);
                    set_common(&socket, |options| options.tells.set(tells, on));
                }
                IPV6_FREEBIND => {
                    let on = flag()?;
                    set_common(&socket, |options| options.freebind = on);
                }
                IPV6_TRANSPARENT => {
                    let on = flag()?;
                    set_transparent(&socket, on)?;
                }
                _ => return Err(Errno::ENOPROTOOPT),
            }
        }
        (IPPROTO_ICMPV6, Socket::Raw(raw)) if name == ICMP_FILTER && raw.filters(Family::V6) => {
            if length < 32 {
                return Err(Errno::EINVAL);
            }
            let filter: [u32; 8] = uaccess::read(value)?;
            raw.set_icmp_filter(filter);
        }
        (SOL_RAW, Socket::Raw(raw)) if name == ICMP_FILTER && raw.filters(Family::V4) => {
            if length < 4 {
                return Err(Errno::EINVAL);
            }
            let mut filter = [0u32; 8];
            filter[0] = uaccess::read(value)?;
            raw.set_icmp_filter(filter);
        }
        _ => return Err(unknown_option(&socket, level, name)),
    }
    Ok(0)
}

/// The flags of a send or receive.
#[derive(Clone, Copy, Debug, Default)]
struct Flags {
    urgent: bool,
    peek: bool,
    dont_wait: bool,
    wait_all: bool,
    no_signal: bool,
    more: bool,
    trunc: bool,
}

fn flags(socket: &Socket, raw: u32) -> Result<Flags> {
    if raw & MSG_OOB != 0 && !matches!(socket, Socket::Tcp(_)) {
        return Err(Errno::EOPNOTSUPP);
    }
    if raw & MSG_ERRQUEUE != 0 {
        return Err(Errno::EAGAIN);
    }
    Ok(Flags {
        urgent: raw & MSG_OOB != 0,
        peek: raw & MSG_PEEK != 0,
        dont_wait: raw & MSG_DONTWAIT != 0,
        wait_all: raw & MSG_WAITALL != 0,
        no_signal: raw & MSG_NOSIGNAL != 0,
        more: raw & MSG_MORE != 0,
        trunc: raw & MSG_TRUNC != 0,
    })
}

/// Where a message's bytes come from: one buffer, or the vectors of a
/// `sendmsg`.
#[derive(Clone, Copy)]
pub(crate) enum Source<'a> {
    Buffer(u64, usize),
    Vectors(&'a [Iovec]),
}

impl Source<'_> {
    pub(super) fn len(&self) -> usize {
        match self {
            Source::Buffer(_, length) => *length,
            Source::Vectors(vectors) => total(vectors),
        }
    }

    /// Gathers `length` bytes from `offset` on.
    pub(super) fn gather(&self, offset: usize, length: usize) -> Result<Bytes> {
        let mut cursor = self.cursor();
        cursor.skip(offset);
        let mut gather = || {
            let gathered =
                vfs::gathered(length, &mut |buffer, length| cursor.append(buffer, length));
            (!matches!(gathered, Err(Errno::ENOMEM))).then_some(gathered)
        };
        memory::with_room(&mut gather)?
    }

    fn cursor(&self) -> Cursor<'_> {
        match self {
            Source::Buffer(address, length) => Cursor::one(*address, *length as u64),
            Source::Vectors(vectors) => Cursor::new(vectors),
        }
    }
}

/// Sends what `source` holds, to `to` when given, as the control data `asks`.
pub fn send(
    file: &OpenFile,
    socket: &Socket,
    source: &Source,
    to: Option<&Name>,
    asks: super::net::Control,
    raw_flags: u32,
) -> Result {
    let flags = flags(socket, raw_flags)?;
    let nonblocking = file.nonblocking() || flags.dont_wait;
    let result = match socket {
        // It has its peer, and takes no controls.
        Socket::Tcp(tcp) => send_stream(tcp, source, &flags, nonblocking),
        _ => send_datagram(socket, source, to, asks, (&flags, nonblocking)),
    };
    if result == Err(Errno::EPIPE) && !flags.no_signal {
        crate::unix::raise_sigpipe();
    }
    Ok(result? as u64)
}

/// [`send`] on a connection. Apart from the other, which has addresses and
/// controls on the stack, as sending a segment goes deep.
#[inline(never)]
fn send_stream(
    tcp: &TcpSocket,
    source: &Source,
    flags: &Flags,
    nonblocking: bool,
) -> Result<usize> {
    let total = source.len();
    let mut send_flags = tcp::SendFlags {
        urgent: flags.urgent,
        dont_wait: flags.dont_wait,
        more: flags.more,
        whole: false,
        after: signal::has_moved() > 0,
    };
    let mut cursor = source.cursor();
    let gather = &mut |buffer: &mut Buffer, length: usize| cursor.append(buffer, length);
    let mut done = 0;
    loop {
        let take = (total - done).min(CHUNK);
        match tcp.send_with(take, gather, send_flags, nonblocking) {
            Ok(sent) => {
                done += sent;
                send_flags.after = true;
                if done == total || sent < take || between_steps().is_err() {
                    return Ok(done);
                }
            }
            Err(err) if done == 0 => return Err(err),
            Err(_) => return Ok(done),
        }
    }
}

/// [`send`] of one datagram.
#[inline(never)]
fn send_datagram(
    socket: &Socket,
    source: &Source,
    to: Option<&Name>,
    asks: super::net::Control,
    (flags, nonblocking): (&Flags, bool),
) -> Result<usize> {
    let total = source.len();
    if let (Socket::Udp(_), Some(name)) = (socket, to) {
        process::with_cred(|cred| match &cred.domain {
            Some(domain) => may_send(domain, socket.family(), name),
            None => Ok(()),
        })?;
    }
    // A corked datagram keeps its original destination and controls.
    // A connected send without either has nothing to override.
    let pending =
        (to.is_some() || asks.length != 0) && matches!(socket, Socket::Udp(udp) if udp.pending());
    let to = if pending { None } else { to };
    let mut asked = match socket {
        _ if pending || asks.length == 0 => Asked::default(),
        _ => control::asked(socket.net(), socket.family(), asks)?,
    };
    if asked.wishes.departure.is_some() && common(socket).txtime.is_none() {
        return Err(Errno::EINVAL);
    }
    let to = match to {
        None => None,
        Some(to) => match Argument::of(to)?.target(socket.family(), true)? {
            Target::Address(address) => Some(send_to(socket, address, &mut asked)?),
            Target::Unspecified => return Err(Errno::EAFNOSUPPORT),
        },
    };
    match socket {
        // The caller has it.
        Socket::Tcp(_) => Err(Errno::EOPNOTSUPP),
        Socket::Udp(udp) => {
            let length = datagram(socket, total)?;
            let data = source.gather(0, length).inspect_err(|_| udp.discard())?;
            udp.send(data, to, &asked, flags.more, nonblocking)
        }
        Socket::Raw(raw) => {
            let length = datagram(socket, total)?;
            raw.send(&source.gather(0, length)?, to, &asked, nonblocking)
        }
    }
}

/// Where a datagram goes that `socket` sends to `address`. The interface that
/// this names is `asked` for then.
fn send_to(socket: &Socket, address: SocketAddr, asked: &mut Asked) -> Result<SocketAddr> {
    let to = peer(socket, address)?;
    let to = match watches_sockets() {
        true => peer(socket, programs::send(socket, address, asked)?)?,
        false => to,
    };
    name_link(socket, to, asked)?;
    Ok(inet::scoped(to, 0))
}

/// The same for what a queue of the caller sends, if the caller may.
pub fn send_from_queue(
    socket: &Arc<UdpSocket>,
    address: SocketAddr,
    asked: &mut Asked,
) -> Result<SocketAddr> {
    let right = Ports::LANDLOCK_ACCESS_NET_CONNECT_SEND_UDP;
    let may_send = process::with_cred(|cred| {
        let domain = cred.domain.as_ref();
        let domain = domain.filter(|domain| domain.handles_port(right));
        domain.is_none_or(|domain| domain.allows_port(right, address.port()))
    });
    if !may_send {
        return Err(Errno::EACCES);
    }
    let ip = net::ip::unmap(address.ip());
    if socket.family == Family::V4 && ip.is_ipv6() {
        return Err(Errno::EAFNOSUPPORT);
    }
    let address = inet::scoped(SocketAddr::new(ip, address.port()), scope(address));
    send_to(&Socket::Udp(socket.clone()), address, asked)
}

/// How many of the `total` bytes of a datagram `socket` has to look at. IPv4
/// refuses at once what no packet can hold; IPv6 looks for the way first, for
/// the error to say what it takes, and one byte too many does for that.
fn datagram(socket: &Socket, total: usize) -> Result<usize> {
    const MOST: usize = u16::MAX as usize;
    if total > MOST && socket.family() == Family::V4 {
        return Err(Errno::EMSGSIZE);
    }
    Ok(total.min(MOST + 1))
}

/// The bytes `vectors` hold together.
fn total(vectors: &[Iovec]) -> usize {
    vectors.iter().fold(0usize, |sum, vector| {
        sum.saturating_add(vector.iov_len as usize)
    })
}

/// Where a received message's bytes go: one buffer or a message's
/// vectors, each filled up to the first byte that cannot be written.
pub(super) struct Sink<'a> {
    vectors: &'a [Iovec],
    index: usize,
    offset: usize,
    /// `MSG_TRUNC` on a stream: the bytes are taken and dropped.
    discard: bool,
}

impl Sink<'_> {
    pub(super) fn new(vectors: &[Iovec], discard: bool) -> Sink<'_> {
        Sink {
            vectors,
            index: 0,
            offset: 0,
            discard,
        }
    }

    pub(super) fn room(&self) -> usize {
        total(self.vectors)
    }

    pub(super) fn put(&mut self, mut bytes: &[u8]) -> core::result::Result<usize, Errno> {
        if self.discard {
            return Ok(bytes.len());
        }
        let mut written = 0;
        while !bytes.is_empty() && self.index < self.vectors.len() {
            let vector = self.vectors[self.index];
            let left = vector.iov_len as usize - self.offset;
            if left == 0 {
                self.index += 1;
                self.offset = 0;
                continue;
            }
            let take = left.min(bytes.len());
            let copied =
                uaccess::copy_to_user_partial(vector.iov_base + self.offset as u64, &bytes[..take]);
            written += copied;
            self.offset += copied;
            if copied < take {
                return if written == 0 {
                    Err(Errno::EFAULT)
                } else {
                    Ok(written)
                };
            }
            bytes = &bytes[take..];
        }
        Ok(written)
    }
}

/// What a receive got: the bytes, the whole message's length, its sender
/// and how it came.
struct Got {
    copied: usize,
    length: usize,
    from: Option<SocketAddr>,
    arrival: Option<Arrival>,
    /// Without a message, where one was too long to go, and the MTU there.
    path_mtu: Option<(SocketAddr, u32)>,
}

fn receive(file: &OpenFile, socket: &Socket, sink: &mut Sink, flags: Flags) -> Result<Got> {
    let nonblocking = file.nonblocking();
    let room = sink.room();
    let mut put = |bytes: &[u8]| sink.put(bytes);
    let datagram = |received: udp::Received| Got {
        copied: received.copied,
        length: received.length,
        from: received.from,
        arrival: received.arrival,
        path_mtu: received.path_mtu,
    };
    let datagram_flags = udp::RecvFlags {
        peek: flags.peek,
        dont_wait: flags.dont_wait,
    };
    Ok(match socket {
        Socket::Tcp(tcp) => {
            let recv_flags = tcp::RecvFlags {
                peek: flags.peek,
                dont_wait: flags.dont_wait,
                wait_all: flags.wait_all,
            };
            let copied = if flags.urgent {
                tcp.recv_urgent(flags.peek, &mut put)?
            } else {
                tcp.recv(room, recv_flags, nonblocking, &mut put)?
            };
            Got {
                copied,
                length: copied,
                from: tcp.peer_address().ok(),
                arrival: None,
                path_mtu: None,
            }
        }
        Socket::Udp(udp) => datagram(udp.recv(room, datagram_flags, nonblocking, &mut put)?),
        Socket::Raw(raw) => datagram(raw.recv(room, datagram_flags, nonblocking, &mut put)?),
    })
}

/// Has a datagram to `to` leave by the interface that this names. `asked` may
/// have named the same one.
fn name_link(socket: &Socket, to: SocketAddr, asked: &mut Asked) -> Result<()> {
    let named = scope(to);
    if named != 0 {
        if asked.device.is_some_and(|device| device != named) {
            return Err(Errno::EINVAL);
        }
        asked.device = Some(named);
    }
    let Socket::Raw(raw) = socket else {
        return Ok(());
    };
    // A ping socket has to know the link, and keeps to the one it is bound to.
    let options = common(socket);
    let elsewhere = named != 0 && options.device != 0 && options.device != named;
    let from = SocketAddr::new(Family::V6.any(), 0);
    let nowhere = || {
        let known = named | options.flow(IPPROTO_ICMPV6 as u8, from, to).oif;
        inet::needs_scope(to.ip()) && known == 0
    };
    match raw.ping && to.is_ipv6() && (elsewhere || nowhere()) {
        true => Err(Errno::EINVAL),
        false => Ok(()),
    }
}

/// Takes the next entry of the error queue of `socket`. Nothing goes on that of
/// a TCP socket, whose calls fail with the errors of its connection.
fn next_error(socket: &Socket) -> Result<Sent> {
    match socket {
        Socket::Tcp(_) => Err(Errno::EAGAIN),
        Socket::Udp(socket) => socket.recv_error(),
        Socket::Raw(socket) => socket.recv_error(),
    }
}

pub fn recvfrom(
    file: &OpenFile,
    socket: &Socket,
    buf: u64,
    length: u64,
    raw_flags: u32,
    address: u64,
    address_length: u64,
) -> Result {
    if raw_flags & MSG_ERRQUEUE != 0 {
        let sent = next_error(socket)?;
        let copied = sent.data.len().min(length as usize);
        uaccess::copy_to_user(buf, &sent.data[..copied])?;
        if address != 0 {
            if let Some(dst) = sent.destination {
                write_address(socket.family(), address, address_length, dst)?;
            } else {
                super::net::put_address(address, address_length, &[])?;
            }
        }
        return Ok(if raw_flags & MSG_TRUNC != 0 {
            sent.data.len()
        } else {
            copied
        } as u64);
    }
    let flags = flags(socket, raw_flags)?;
    let stream = matches!(socket, Socket::Tcp(_));
    let vectors = &[Iovec {
        iov_base: buf,
        iov_len: length,
    }];
    let mut sink = Sink::new(vectors, stream && flags.trunc);
    let got = receive(file, socket, &mut sink, flags)?;
    if address != 0 {
        if stream {
            super::net::put_address(address, address_length, &[])?;
        } else if let Some(from) = got.from {
            write_address(socket.family(), address, address_length, from)?;
        }
    }
    Ok(if flags.trunc { got.length } else { got.copied } as u64)
}

/// Receives one message into `vectors` and the name `header` names, and
/// updates `header` for the caller to write back.
pub fn receive_message(
    file: &OpenFile,
    socket: &Socket,
    vectors: &[Iovec],
    header: &mut Msghdr,
    raw_flags: u32,
) -> Result {
    if raw_flags & MSG_ERRQUEUE != 0 {
        let sent = next_error(socket)?;
        let copied = Sink::new(vectors, false).put(&sent.data)?;
        if let Some(dst) = sent.destination.filter(|_| header.msg_name != 0) {
            let (name, len) = encode(socket.family(), dst);
            uaccess::copy_to_user(
                header.msg_name,
                &name[..len.min(header.msg_namelen as usize)],
            )?;
            header.msg_namelen = len as u32;
        } else {
            header.msg_namelen = 0;
        }
        header.msg_flags = MSG_ERRQUEUE;
        if copied < sent.data.len() {
            header.msg_flags |= MSG_TRUNC;
        }
        let mut told = sent.arrival.map_or(Vec::new(), |arrival| {
            let mut options = common(socket);
            options.tells = options.tells.of_header();
            control::told(socket.net(), &options, &arrival)
        });
        told.extend(sent.control);
        control::write(header, &told)?;
        return Ok(if raw_flags & MSG_TRUNC != 0 {
            sent.data.len()
        } else {
            copied
        } as u64);
    }
    let flags = flags(socket, raw_flags)?;
    let stream = matches!(socket, Socket::Tcp(_));
    let mut sink = Sink::new(vectors, stream && flags.trunc);
    let got = receive(file, socket, &mut sink, flags)?;
    let mut out_flags = raw_flags & MSG_OOB;
    if got.length > got.copied {
        out_flags |= MSG_TRUNC;
    }
    if header.msg_name != 0 {
        match got.from.filter(|_| !stream) {
            Some(from) => {
                let (bytes, whole) = encode(socket.family(), from);
                let copied = whole.min(header.msg_namelen as usize);
                uaccess::copy_to_user(header.msg_name, &bytes[..copied])?;
                header.msg_namelen = whole as u32;
            }
            None => header.msg_namelen = 0,
        }
    }
    header.msg_flags = out_flags;
    let mut told = got.arrival.map_or(Vec::new(), |arrival| {
        control::told(socket.net(), &common(socket), &arrival)
    });
    if let Some((to, mtu)) = got.path_mtu {
        told.push(crate::netdev::socket::Control {
            level: IPPROTO_IPV6,
            kind: IPV6_PATHMTU,
            data: mtu_info(Some(to), common(socket).device, mtu),
        });
    }
    if let Socket::Tcp(tcp) = socket {
        if let Some(bytes) = tcp.inq() {
            told.push(crate::netdev::socket::Control {
                level: IPPROTO_TCP,
                kind: TCP_INQ,
                data: bytes.to_ne_bytes().to_vec(),
            });
        }
    }
    control::write(header, &told)?;
    Ok(if flags.trunc { got.length } else { got.copied } as u64)
}
