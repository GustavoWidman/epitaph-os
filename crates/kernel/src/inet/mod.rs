//! Internet sockets over the loopback device.
//!
//! The protocols themselves are the `net` crate's: this module owns what
//! the kernel adds around them, the sockets and their locks, the tables
//! that find a socket for a packet, the timers, and `lo`.
//!
//! A packet a socket sends goes on a [`Queue`] the sending call owns, and
//! the call delivers it once it has let go of the socket's lock: `lo`
//! hands it straight back to the input path, which finds the socket it is
//! for and feeds it in, under that socket's lock alone. Whatever that
//! socket answers goes on the same queue, so a whole exchange, a
//! handshake or a write and its acknowledgment, runs to its end on the
//! calling CPU without a lock shared by every packet. Timers deliver the
//! same way from the timer interrupt.

pub mod icmp;
pub mod ports;
pub mod proc;
pub mod tcp;
pub mod udp;

use alloc::{collections::VecDeque, sync::Arc};
use core::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};

use abi::Errno;
use net::{
    frag::Reassembler,
    ip::{self, Datagram, Parsed},
    Packet,
};
use spin::Once;
use vfs::{AnonymousInode, Dev, OpenFile};

use crate::{
    percpu::{self, MAX_CPUS},
    random,
    sync::IrqSpinLock,
    uaccess,
};

/// `lo`'s MTU, as on Linux.
pub const LOOPBACK_MTU: usize = 65536;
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
        }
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

/// Whether `address` is this machine's: `lo` holds 127.0.0.0/8 and ::1.
pub fn is_local(address: IpAddr) -> bool {
    ip::is_loopback(address)
}

/// The source address for traffic to `dst`, which must be reachable:
/// `lo`'s address of the same family.
pub fn source_for(dst: IpAddr) -> Result<IpAddr, Errno> {
    match dst {
        IpAddr::V4(v4) if v4.is_loopback() => Ok(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        IpAddr::V6(v6) if v6.is_loopback() => Ok(IpAddr::V6(Ipv6Addr::LOCALHOST)),
        _ => Err(Errno::ENETUNREACH),
    }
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

/// Whether an address may be bound: the wildcard or one of `lo`'s.
pub fn bindable(address: IpAddr) -> bool {
    address.is_unspecified() || is_local(address)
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

/// Counters of `lo`, one set per CPU so that counting takes no shared
/// cache line.
struct Counters {
    packets: AtomicU64,
    bytes: AtomicU64,
    dropped: AtomicU64,
}

static LO: [Counters; MAX_CPUS] = [const {
    Counters {
        packets: AtomicU64::new(0),
        bytes: AtomicU64::new(0),
        dropped: AtomicU64::new(0),
    }
}; MAX_CPUS];

/// `lo`'s packets, bytes and drops so far, summed over the CPUs.
pub fn loopback_counters() -> (u64, u64, u64) {
    LO.iter().fold((0, 0, 0), |(p, b, d), c| {
        (
            p + c.packets.load(Ordering::Relaxed),
            b + c.bytes.load(Ordering::Relaxed),
            d + c.dropped.load(Ordering::Relaxed),
        )
    })
}

fn count(dropped: bool, bytes: usize) {
    let counters = &LO[percpu::this().id];
    if dropped {
        counters.dropped.fetch_add(1, Ordering::Relaxed);
    } else {
        counters.packets.fetch_add(1, Ordering::Relaxed);
        counters.bytes.fetch_add(bytes as u64, Ordering::Relaxed);
    }
}

/// A queue each CPU keeps, so a call's queue reuses its room.
static SPARE: [IrqSpinLock<VecDeque<Packet>>; MAX_CPUS] =
    [const { IrqSpinLock::new(VecDeque::new()) }; MAX_CPUS];

/// The most packets a spare queue keeps room for.
const SPARE_ROOM: usize = 64;

/// Packets a call sends, delivered by [`Queue::flush`] once the call holds
/// no socket lock.
pub struct Queue(VecDeque<Packet>);

impl Queue {
    pub fn new() -> Queue {
        Queue(core::mem::take(&mut *SPARE[percpu::this().id].lock()))
    }

    /// Delivers every packet through `lo`, and every packet that
    /// delivering them sends, in order.
    pub fn flush(mut self) {
        while let Some(packet) = self.0.pop_front() {
            count(false, packet.len());
            input(packet, &mut self);
        }
        if self.0.capacity() <= SPARE_ROOM {
            let mut spare = SPARE[percpu::this().id].lock();
            if spare.capacity() < self.0.capacity() {
                *spare = core::mem::take(&mut self.0);
            }
        }
    }
}

impl Default for Queue {
    fn default() -> Queue {
        Queue::new()
    }
}

impl net::tcp::Output for Queue {
    fn send(&mut self, packet: Packet) {
        self.0.push_back(packet);
    }
}

static REASSEMBLER: IrqSpinLock<Reassembler> = IrqSpinLock::new(Reassembler::new());

/// A packet arriving on `lo`.
fn input(packet: Packet, out: &mut Queue) {
    let datagram = match ip::parse(packet) {
        Ok(Parsed::Datagram(datagram)) => datagram,
        Ok(Parsed::Fragment(header, packet)) => {
            let whole = REASSEMBLER.lock().insert(now(), header, &packet);
            if let Ok(Some(whole)) = whole {
                input(whole, out);
            }
            return;
        }
        Err(_) => return count(true, 0),
    };
    if !is_local(datagram.dst) || datagram.src.is_unspecified() {
        return count(true, 0);
    }
    dispatch(&datagram, out);
}

fn dispatch(datagram: &Datagram, out: &mut Queue) {
    match datagram.protocol {
        ip::TCP => tcp::input(datagram, out),
        ip::UDP => udp::input(datagram, out),
        ip::ICMP | ip::ICMPV6 => icmp::input(datagram, out),
        _ => icmp::unreachable(datagram, icmp::Unreachable::Protocol, out),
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

/// A new socket's inode number, which `/proc/net` and `/proc/<pid>/fd`
/// show. Numbered in order, as nothing about a socket's memory may leak.
pub fn next_inode() -> u64 {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

/// The inode `fstat` shows for a socket: a socket file on the anonymous
/// device sockets share, as on Linux.
pub fn socket_inode(ino: u64) -> AnonymousInode {
    const S_IFSOCK: u32 = 0o140000;
    AnonymousInode {
        mode: S_IFSOCK | 0o777,
        dev: Dev::new(0, 8),
        ino,
    }
}

/// `lo`'s interface index.
const LOOPBACK_INDEX: i32 = 1;
const SIOCGIFNAME: u32 = 0x8910;
const SIOCGIFFLAGS: u32 = 0x8913;
const SIOCSIFFLAGS: u32 = 0x8914;
const SIOCGIFADDR: u32 = 0x8915;
const SIOCGIFMTU: u32 = 0x8921;
const SIOCGIFINDEX: u32 = 0x8933;
/// `IFF_UP | IFF_LOOPBACK | IFF_RUNNING`.
const LOOPBACK_FLAGS: i16 = 0x1 | 0x8 | 0x40;
/// `sizeof(struct ifreq)`: the name, then a union of 24 bytes.
const IFREQ: usize = 40;
const IFNAMSIZ: usize = 16;

/// The interface calls an internet socket takes, about `lo`, the one
/// interface there is. Its flags can be set, but it stays up.
pub fn interface_ioctl(cmd: u32, arg: u64) -> Result<u64, Errno> {
    if !matches!(
        cmd,
        SIOCGIFNAME | SIOCGIFFLAGS | SIOCSIFFLAGS | SIOCGIFADDR | SIOCGIFMTU | SIOCGIFINDEX
    ) {
        return Err(Errno::ENOTTY);
    }
    let mut request = [0u8; IFREQ];
    uaccess::copy_from_user(arg, &mut request)?;
    if cmd == SIOCGIFNAME {
        let index = i32::from_ne_bytes(request[16..20].try_into().expect("4 bytes"));
        if index != LOOPBACK_INDEX {
            return Err(Errno::ENODEV);
        }
        request[..IFNAMSIZ].fill(0);
        request[..2].copy_from_slice(b"lo");
        uaccess::copy_to_user(arg, &request)?;
        return Ok(0);
    }
    let name = &request[..IFNAMSIZ];
    let end = name.iter().position(|&byte| byte == 0).unwrap_or(IFNAMSIZ);
    if &name[..end] != b"lo" {
        return Err(Errno::ENODEV);
    }
    let value = &mut request[IFNAMSIZ..];
    match cmd {
        SIOCGIFFLAGS => value[..2].copy_from_slice(&LOOPBACK_FLAGS.to_ne_bytes()),
        SIOCSIFFLAGS => return Ok(0),
        SIOCGIFADDR => {
            value.fill(0);
            value[..2].copy_from_slice(&(abi::socket::AF_INET as u16).to_ne_bytes());
            value[4..8].copy_from_slice(&Ipv4Addr::LOCALHOST.octets());
        }
        SIOCGIFMTU => value[..4].copy_from_slice(&(LOOPBACK_MTU as i32).to_ne_bytes()),
        _ => value[..4].copy_from_slice(&LOOPBACK_INDEX.to_ne_bytes()),
    }
    uaccess::copy_to_user(arg, &request)?;
    Ok(0)
}
