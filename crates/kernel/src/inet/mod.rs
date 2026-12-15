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

pub mod filter;
pub mod icmp;
pub mod ports;
pub mod proc;
pub mod tcp;
pub mod udp;

use alloc::{collections::VecDeque, sync::Arc};
use core::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    time::Duration,
};

use abi::Errno;
use net::{
    frag::Reassembler,
    ip::{self, Datagram},
    route::Kind as RouteKind,
    wire::{
        ethernet::{Header, Mac},
        ipv4, ipv6,
    },
    Packet,
};
use spin::Once;
use vfs::OpenFile;

use crate::{
    namespace::Net,
    netdev::{self, Config, Count, Direction, Kind, LOOPBACK},
    percpu::{self, MAX_CPUS},
    random,
    sync::IrqSpinLock,
};

/// The most payload a TCP packet to another machine carries. What is more
/// than one segment the card cuts, or the output path for a card that
/// cannot.
pub const SEGMENT_LIMIT: usize = 64 * 1024 - 1024;
/// The hop limit a socket sends with until `IP_TTL` changes it.
pub const DEFAULT_TTL: u8 = 64;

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
    pub reuseaddr: bool,
    pub reuseport: bool,
    /// `IPV6_V6ONLY`: an IPv6 socket that takes no IPv4 traffic.
    pub v6only: bool,
    /// `SO_SNDBUF` and `SO_RCVBUF` as set, already doubled as Linux does;
    /// `None` until set.
    pub send_buffer: Option<usize>,
    pub receive_buffer: Option<usize>,
    pub receive_timeout: Option<Duration>,
    pub send_timeout: Option<Duration>,
    pub tos: u8,
    pub ttl: u8,
    pub keepalive: bool,
    pub broadcast: bool,
    /// `SO_LINGER`: on, and its timeout in seconds.
    pub linger: Option<u32>,
    /// The effective user that made the socket, who alone may share its
    /// port through `SO_REUSEPORT`.
    pub uid: u32,
    /// `SO_BINDTODEVICE`: the interface the socket sends through, zero
    /// for any.
    pub device: u32,
}

impl Default for Common {
    fn default() -> Common {
        Common {
            reuseaddr: false,
            reuseport: false,
            v6only: false,
            send_buffer: None,
            receive_buffer: None,
            receive_timeout: None,
            send_timeout: None,
            tos: 0,
            ttl: DEFAULT_TTL,
            keepalive: false,
            broadcast: false,
            linger: None,
            uid: 0,
            device: 0,
        }
    }
}

impl Common {
    /// What sends the socket's packets along `path`.
    pub fn sender(&self, path: &Path) -> Sender {
        Sender {
            device: self.device,
            local: path.local,
        }
    }
}

/// What a network namespace has of the sockets and between them.
#[derive(Default)]
pub struct Tables {
    /// The TCP sockets by their ports, and the connections.
    pub tcp: ports::Ports<tcp::TcpSocket>,
    pub connections: tcp::Connections,
    pub udp: ports::Ports<udp::UdpSocket>,
    pub raw: icmp::RawSockets,
    pub range: ports::Range,
    pub unprivileged: ports::Unprivileged,
    /// The groups, from the first to the second, whose members may open ping
    /// sockets once there are any.
    pub pingers: IrqSpinLock<proc::Pingers>,
    reassembler: IrqSpinLock<Reassembler>,
}

/// Resets what closed sockets left in `net`, whose last hold went.
pub fn end(net: &Net) {
    for connection in net.inet.connections.all() {
        connection.abort();
    }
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
    /// The MTU of the link, or of `lo` for this machine.
    pub mtu: usize,
    /// The packets stay on this machine.
    pub local: bool,
    /// The destination is a broadcast address.
    pub broadcast: bool,
    /// The address to send from, unless the socket has its own.
    source: Option<IpAddr>,
}

impl Path {
    /// The address to send from: `ENETUNREACH` when the interface has
    /// none.
    pub fn source(&self) -> Result<IpAddr, Errno> {
        self.source.ok_or(Errno::ENETUNREACH)
    }
}

/// Where packets to `dst` go, through interface `device` unless zero;
/// `ENETUNREACH` without a route.
pub fn path(net: &Net, dst: IpAddr, device: u32) -> Result<Path, Errno> {
    let config = net.config();
    let path = config.path(dst, device).ok_or(Errno::ENETUNREACH)?;
    Ok(Path {
        mtu: path.mtu,
        local: path.local,
        broadcast: path.route.kind == RouteKind::Broadcast,
        source: config.source_along(&path, dst),
    })
}

/// The source address for traffic to `dst` through `device` unless zero:
/// `ENETUNREACH` without a route.
pub fn source_for(net: &Net, dst: IpAddr, device: u32) -> Result<IpAddr, Errno> {
    net.config()
        .source_for(dst, device)
        .ok_or(Errno::ENETUNREACH)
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

/// Whether an address may be bound: the wildcard or one of this
/// machine's.
pub fn bindable(net: &Net, address: IpAddr) -> bool {
    address.is_unspecified() || net.is_local(address)
}

/// A secret for sequence numbers and port choices, chosen at first use.
fn secret() -> u64 {
    static SECRET: Once<u64> = Once::new();
    *SECRET.call_once(|| {
        let mut bytes = [0u8; 8];
        random::fill(&mut bytes);
        u64::from_le_bytes(bytes)
    })
}

/// A keyed hash of a connection's addresses.
pub fn flow_hash(local: SocketAddr, remote: SocketAddr, salt: u64) -> u64 {
    let mut hash = secret() ^ salt.wrapping_mul(0x9e37_79b9_7f4a_7c15);
    let mut mix = |value: u64| {
        hash ^= value;
        hash = hash.wrapping_mul(0xff51_afd7_ed55_8ccd);
        hash ^= hash >> 33;
    };
    for address in [local, remote] {
        let octets = net::checksum::ip_octets(address.ip());
        mix(u64::from_le_bytes(octets[..8].try_into().expect("8 bytes")));
        mix(u64::from_le_bytes(octets[8..].try_into().expect("8 bytes")));
        mix(u64::from(address.port()));
    }
    hash
}

/// The initial sequence number of RFC 6528: a 4 µs clock plus a keyed
/// hash of the connection's addresses.
pub fn initial_sequence(local: SocketAddr, remote: SocketAddr) -> net::tcp::Seq {
    let clock = (crate::time::now().as_nanos() / 4000) as u32;
    net::tcp::Seq(clock.wrapping_add(flow_hash(local, remote, 1) as u32))
}

/// A queue each CPU keeps, so a call's queue reuses its room.
static SPARE: [IrqSpinLock<VecDeque<(Packet, Sender)>>; MAX_CPUS] =
    [const { IrqSpinLock::new(VecDeque::new()) }; MAX_CPUS];

/// The most packets a spare queue keeps room for.
const SPARE_ROOM: usize = 64;

/// What the route of a packet depends on besides its headers.
#[derive(Clone, Copy, Debug, Default)]
pub struct Sender {
    /// The interface its socket is bound to, zero for none.
    pub device: u32,
    /// The packet was built for this machine, so it takes no route: should
    /// the address have gone since, the input path drops it.
    pub local: bool,
}

/// Packets a call sends, delivered by [`Queue::flush`] once the call holds
/// no socket lock.
pub struct Queue<'a> {
    /// Where they are sent and arrive.
    pub net: &'a Net,
    packets: VecDeque<(Packet, Sender)>,
}

impl<'a> Queue<'a> {
    pub fn new(net: &'a Net) -> Queue<'a> {
        Queue {
            net,
            packets: core::mem::take(&mut *SPARE[percpu::this().id].lock()),
        }
    }

    pub fn send_from(&mut self, packet: Packet, sender: Sender) {
        self.packets.push_back((packet, sender));
    }

    /// The queue as the output of `sender`'s connection.
    pub fn from(&mut self, sender: Sender) -> From<'_, 'a> {
        From {
            queue: self,
            sender,
        }
    }

    /// Delivers every packet along its route, and every packet that
    /// delivering them sends, in order.
    pub fn flush(mut self) {
        let mut config = None;
        while let Some((packet, sender)) = self.packets.pop_front() {
            let config = config.get_or_insert_with(|| self.net.config());
            output(config, packet, sender, &mut self);
        }
        if self.packets.capacity() <= SPARE_ROOM {
            let mut spare = SPARE[percpu::this().id].lock();
            if spare.capacity() < self.packets.capacity() {
                *spare = core::mem::take(&mut self.packets);
            }
        }
    }
}

impl net::tcp::Output for Queue<'_> {
    fn send(&mut self, packet: Packet) {
        self.send_from(packet, Sender::default());
    }
}

/// A [`Queue`] whose packets are all one sender's.
pub struct From<'a, 'net> {
    queue: &'a mut Queue<'net>,
    sender: Sender,
}

impl net::tcp::Output for From<'_, '_> {
    fn send(&mut self, packet: Packet) {
        self.queue.send_from(packet, self.sender);
    }
}

/// The destination of a packet the stack built.
fn packet_destination(packet: &Packet) -> Option<IpAddr> {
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

/// Sends `packet` along its route: back in through `lo` when it is for
/// this machine, else out its interface.
#[inline]
fn output(config: &Config, packet: Packet, sender: Sender, out: &mut Queue) {
    if sender.local {
        return loopback(config, packet, out);
    }
    let Some(dst) = packet_destination(&packet) else {
        return;
    };
    let Some(route) = config.route(dst, sender.device) else {
        return;
    };
    match route.kind {
        RouteKind::Local => loopback(config, packet, out),
        RouteKind::Unicast | RouteKind::Broadcast | RouteKind::Multicast => {
            let Some(link) = config.link(route.oif).filter(|link| link.is_up()) else {
                return;
            };
            match link.interface.kind {
                Kind::Loopback => loopback(config, packet, out),
                Kind::Ethernet => netdev::ethernet::output(link, &route, dst, packet),
            }
        }
        _ => {}
    }
}

/// Hands `packet` back to the input path through `lo`, which counts it as
/// sent and received.
#[inline]
fn loopback(config: &Config, packet: Packet, out: &mut Queue) {
    let Some(lo) = config.link(LOOPBACK).filter(|link| link.is_up()) else {
        return;
    };
    let length = packet.len();
    lo.interface.count(Count::Sent(length));
    lo.interface.count(Count::Received(length));
    if out.net.packets.watched() {
        let header = Header {
            dst: Mac::ZERO,
            src: Mac::ZERO,
            ethertype: netdev::ethernet::ethertype_of(&packet),
        };
        for direction in [Direction::Outgoing, Direction::Host] {
            netdev::packet::tap(&lo.interface, &header, &packet, direction);
        }
    }
    input(config, packet, LOOPBACK, out);
}

/// A packet an interface received, delivered to the sockets it is for,
/// with what they answer sent along.
pub fn receive(net: &Net, config: &Config, packet: Packet, interface: u32) {
    let mut out = Queue::new(net);
    input(config, packet, interface, &mut out);
    out.flush();
}

/// A packet arriving on interface `index`. IP forwarding is off, so a
/// packet for another machine is dropped; broadcast and multicast reach
/// UDP and ICMP only.
fn input(config: &Config, packet: Packet, index: u32, out: &mut Queue) {
    let dropped = || {
        if let Some(link) = config.link(index) {
            link.interface.count(Count::ReceiveDropped);
        }
    };
    let datagram = match ip::parse(packet) {
        Ok(datagram) if datagram.fragment => {
            if datagram.dst.is_ipv6() {
                return dropped();
            }
            let mut reassembler = out.net.inet.reassembler.lock();
            let whole = reassembler.insert(now(), &datagram);
            drop(reassembler);
            if let Ok(Some(whole)) = whole {
                input(config, whole, index, out);
            }
            return;
        }
        Ok(datagram) => datagram,
        Err(_) => return dropped(),
    };
    // Loopback addresses never come off a wire, nor does a packet from one
    // of this host's addresses or from a group: Linux takes them for
    // martians.
    if index != LOOPBACK {
        let group = match datagram.src {
            IpAddr::V4(v4) => v4.is_broadcast() || v4.is_multicast(),
            IpAddr::V6(v6) => v6.is_multicast(),
        };
        if group
            || ip::is_loopback(datagram.dst)
            || ip::is_loopback(datagram.src)
            || config.is_local(datagram.src)
        {
            return dropped();
        }
    }
    if !config.is_local(datagram.dst) {
        let group = match datagram.dst {
            IpAddr::V4(v4) => {
                v4.is_broadcast()
                    || v4.is_multicast()
                    || config
                        .routes
                        .lookup(datagram.dst, Some(index))
                        .is_some_and(|route| route.kind == RouteKind::Broadcast)
            }
            IpAddr::V6(v6) => v6.is_multicast(),
        };
        let datagram_protocol = matches!(datagram.protocol, ip::UDP | ip::ICMP | ip::ICMPV6);
        if !group || !datagram_protocol {
            return dropped();
        }
    }
    let unspecified_allowed = datagram.protocol == ip::ICMPV6;
    if datagram.src.is_unspecified() && !unspecified_allowed {
        return dropped();
    }
    dispatch(&datagram, index, out);
}

fn dispatch(datagram: &Datagram, index: u32, out: &mut Queue) {
    match datagram.protocol {
        ip::TCP => tcp::input(datagram, index, out),
        ip::UDP => udp::input(datagram, index, out),
        ip::ICMP | ip::ICMPV6 => icmp::input(datagram, index, out),
        protocol => {
            if !icmp::deliver_raw(out.net, datagram, protocol, index) {
                icmp::unreachable(datagram, icmp::Unreachable::Protocol, out);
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

impl Socket {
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
        net::tcp::Error::TimedOut => Errno::ETIMEDOUT,
    }
}
