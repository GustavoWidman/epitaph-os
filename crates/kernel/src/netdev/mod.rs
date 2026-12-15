//! Network interfaces: `lo`, and an `eth` interface for each network card.
//!
//! An [`Interface`] holds what never changes about a link, its index, name,
//! kind, MAC and device, and what the packet path counts on it, one set of
//! counters per CPU. What an administrator changes, the link's flags and
//! MTU, its addresses and the routing table, is one [`Config`]: every
//! packet reads it and few calls write it, so it is published as an
//! immutable snapshot that each CPU holds a copy of (see [`config`]).
//!
//! Below IP, [`ethernet`] frames packets for a card and takes frames from
//! it: ARP and Neighbor Discovery resolve next hops through the sharded
//! neighbor cache of [`neighbor`], and router advertisements configure
//! IPv6 addresses. [`virtio_net`] drives the cards.

pub mod config;
pub mod ethernet;
pub mod ioctl;
pub mod neighbor;
pub mod proc;
pub mod virtio_net;

use alloc::{boxed::Box, string::String, sync::Arc, vec::Vec};
use core::{
    fmt,
    sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering},
};

use net::{
    wire::ethernet::{Header, Mac},
    Packet,
};

pub use config::{config, Address, Change, Config, Link};

use crate::{
    percpu::{self, MAX_CPUS},
    sync::IrqSpinLock,
};

/// `lo`'s index, as on Linux.
pub const LOOPBACK: u32 = 1;
/// `lo`'s MTU, as on Linux.
pub const LOOPBACK_MTU: usize = 65536;
/// An Ethernet card's MTU until it is changed.
pub const ETHERNET_MTU: usize = 1500;
/// The smallest MTU an interface takes, Linux's `ETH_MIN_MTU`.
pub const MIN_MTU: usize = 68;
/// `IFNAMSIZ`: a name and its terminating zero.
pub const NAME_SIZE: usize = 16;

/// The `IFF_*` flags of `SIOCGIFFLAGS` and `ifi_flags`.
pub mod flags {
    pub const UP: u32 = 0x1;
    pub const BROADCAST: u32 = 0x2;
    pub const LOOPBACK: u32 = 0x8;
    pub const RUNNING: u32 = 0x40;
    pub const NOARP: u32 = 0x80;
    pub const PROMISC: u32 = 0x100;
    pub const ALLMULTI: u32 = 0x200;
    pub const MULTICAST: u32 = 0x1000;
    pub const LOWER_UP: u32 = 0x10000;
    /// The flags an administrator sets; the others describe the link.
    pub const SETTABLE: u32 = UP | PROMISC | ALLMULTI;
}

/// The link layer an interface speaks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Loopback,
    Ethernet,
}

impl Kind {
    /// The `ARPHRD_*` hardware type.
    pub fn hardware_type(self) -> u16 {
        match self {
            Kind::Loopback => 772,
            Kind::Ethernet => 1,
        }
    }
}

/// An interface name: at most 15 bytes.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Name([u8; NAME_SIZE]);

impl Name {
    /// The name `text`, if it fits.
    pub fn new(text: &[u8]) -> Option<Name> {
        if text.is_empty() || text.len() >= NAME_SIZE || text.contains(&0) {
            return None;
        }
        let mut bytes = [0; NAME_SIZE];
        bytes[..text.len()].copy_from_slice(text);
        Some(Name(bytes))
    }

    /// The name at the front of `bytes`, up to its first zero, as `struct
    /// ifreq` carries it.
    pub fn from_c(bytes: &[u8]) -> Option<Name> {
        let bytes = &bytes[..bytes.len().min(NAME_SIZE)];
        let end = bytes
            .iter()
            .position(|&byte| byte == 0)
            .unwrap_or(bytes.len());
        Name::new(&bytes[..end])
    }

    pub fn as_bytes(&self) -> &[u8] {
        let end = self
            .0
            .iter()
            .position(|&byte| byte == 0)
            .unwrap_or(NAME_SIZE);
        &self.0[..end]
    }

    /// The name with its zero padding, as `struct ifreq` takes it.
    pub fn padded(&self) -> [u8; NAME_SIZE] {
        self.0
    }

    pub fn as_str(&self) -> &str {
        core::str::from_utf8(self.as_bytes()).unwrap_or("?")
    }
}

impl fmt::Display for Name {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl fmt::Debug for Name {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}", self.as_str())
    }
}

/// The offloads a card does for frames it sends.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Offloads {
    /// It finishes partial TCP and UDP checksums.
    pub checksum: bool,
    /// It segments TCP super-segments over IPv4 and over IPv6.
    pub tso4: bool,
    pub tso6: bool,
}

/// A frame to send: its Ethernet header, then an IP or ARP packet.
pub struct Frame {
    pub header: Header,
    pub packet: Packet,
}

impl Frame {
    pub fn len(&self) -> usize {
        net::wire::ethernet::HEADER + self.packet.len()
    }

    pub fn is_empty(&self) -> bool {
        false
    }
}

/// A network card's driver.
pub trait Device: Send + Sync {
    /// Sends `frame` on the calling CPU's queue, or drops it.
    fn transmit(&self, frame: Frame);

    fn offloads(&self) -> Offloads;

    /// Receives every frame on the link, or every multicast frame, or only
    /// those for this card and broadcast, as packet sockets ask.
    fn set_receive_mode(&self, promiscuous: bool, all_multicast: bool);
}

/// The counts `/proc/net/dev` and `ip -s link` show.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    pub rx_packets: u64,
    pub rx_bytes: u64,
    pub rx_errors: u64,
    pub rx_dropped: u64,
    pub rx_multicast: u64,
    pub tx_packets: u64,
    pub tx_bytes: u64,
    pub tx_errors: u64,
    pub tx_dropped: u64,
}

/// One CPU's counters, on a cache line of their own.
#[derive(Default)]
#[repr(align(64))]
struct Counters {
    rx_packets: AtomicU64,
    rx_bytes: AtomicU64,
    rx_errors: AtomicU64,
    rx_dropped: AtomicU64,
    rx_multicast: AtomicU64,
    tx_packets: AtomicU64,
    tx_bytes: AtomicU64,
    tx_errors: AtomicU64,
    tx_dropped: AtomicU64,
}

/// A counter of [`Stats`] to add to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Count {
    Received(usize),
    ReceiveError,
    ReceiveDropped,
    Multicast,
    Sent(usize),
    SendError,
    SendDropped,
}

/// A link: what never changes about it, and its counters.
pub struct Interface {
    pub index: u32,
    pub name: Name,
    pub kind: Kind,
    pub mac: Mac,
    /// The largest MTU the device takes.
    pub max_mtu: usize,
    device: Option<Arc<dyn Device>>,
    /// The device sees a link: `IFF_LOWER_UP`.
    carrier: AtomicBool,
    counters: Box<[Counters]>,
    /// Router solicitations sent since the interface came up, and whether
    /// a router has answered.
    solicitations: AtomicU32,
    advertised: AtomicBool,
}

impl Interface {
    fn new(index: u32, name: Name, kind: Kind, mac: Mac, max_mtu: usize) -> Interface {
        Interface {
            index,
            name,
            kind,
            mac,
            max_mtu,
            device: None,
            carrier: AtomicBool::new(kind == Kind::Loopback),
            counters: (0..MAX_CPUS).map(|_| Counters::default()).collect(),
            solicitations: AtomicU32::new(0),
            advertised: AtomicBool::new(false),
        }
    }

    pub fn device(&self) -> Option<&Arc<dyn Device>> {
        self.device.as_ref()
    }

    pub fn carrier(&self) -> bool {
        self.carrier.load(Ordering::Relaxed)
    }

    /// The card found its link or lost it.
    pub fn set_carrier(&self, up: bool) {
        if self.carrier.swap(up, Ordering::Relaxed) != up {
            config::announce(&Change::Link(self.index));
        }
    }

    pub fn count(&self, count: Count) {
        let counters = &self.counters[percpu::this().id];
        let add = |counter: &AtomicU64, value: usize| {
            counter.fetch_add(value as u64, Ordering::Relaxed);
        };
        match count {
            Count::Received(bytes) => {
                add(&counters.rx_packets, 1);
                add(&counters.rx_bytes, bytes);
            }
            Count::ReceiveError => add(&counters.rx_errors, 1),
            Count::ReceiveDropped => add(&counters.rx_dropped, 1),
            Count::Multicast => add(&counters.rx_multicast, 1),
            Count::Sent(bytes) => {
                add(&counters.tx_packets, 1);
                add(&counters.tx_bytes, bytes);
            }
            Count::SendError => add(&counters.tx_errors, 1),
            Count::SendDropped => add(&counters.tx_dropped, 1),
        }
    }

    /// The counters summed over the CPUs.
    pub fn stats(&self) -> Stats {
        let load = |counter: &AtomicU64| counter.load(Ordering::Relaxed);
        self.counters
            .iter()
            .fold(Stats::default(), |stats, counters| Stats {
                rx_packets: stats.rx_packets + load(&counters.rx_packets),
                rx_bytes: stats.rx_bytes + load(&counters.rx_bytes),
                rx_errors: stats.rx_errors + load(&counters.rx_errors),
                rx_dropped: stats.rx_dropped + load(&counters.rx_dropped),
                rx_multicast: stats.rx_multicast + load(&counters.rx_multicast),
                tx_packets: stats.tx_packets + load(&counters.tx_packets),
                tx_bytes: stats.tx_bytes + load(&counters.tx_bytes),
                tx_errors: stats.tx_errors + load(&counters.tx_errors),
                tx_dropped: stats.tx_dropped + load(&counters.tx_dropped),
            })
    }
}

impl fmt::Debug for Interface {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}#{}", self.name, self.index)
    }
}

/// Every interface, for registering the next. The packet path reads the
/// configuration's links instead.
static INTERFACES: IrqSpinLock<Vec<Arc<Interface>>> = IrqSpinLock::new(Vec::new());

/// Adds `lo`, up with 127.0.0.1/8 and ::1. Linux leaves `lo` down until
/// asked; Epitaph's has always been up, and programs rely on that.
pub fn init() {
    let name = Name::new(b"lo").expect("a short name");
    let lo = Arc::new(Interface::new(
        LOOPBACK,
        name,
        Kind::Loopback,
        Mac::ZERO,
        LOOPBACK_MTU,
    ));
    INTERFACES.lock().push(lo.clone());
    config::init(Link {
        interface: lo,
        flags: 0,
        mtu: LOOPBACK_MTU,
    });
    let _ = config::change(|draft| draft.set_flags(LOOPBACK, flags::UP));
}

/// Adds an Ethernet interface for `device`, named `eth0`, `eth1` and on in
/// the order the cards are found, down until an administrator brings it
/// up, as on Linux.
pub fn add_ethernet(
    device: Arc<dyn Device>,
    mac: Mac,
    mtu: usize,
    max_mtu: usize,
) -> Arc<Interface> {
    let interface = {
        let mut interfaces = INTERFACES.lock();
        let index = interfaces.iter().map(|i| i.index).max().unwrap_or(0) + 1;
        let cards = interfaces
            .iter()
            .filter(|i| i.kind == Kind::Ethernet)
            .count();
        let name = alloc::format!("eth{cards}");
        let mut interface = Interface::new(
            index,
            Name::new(name.as_bytes()).expect("a short name"),
            Kind::Ethernet,
            mac,
            max_mtu,
        );
        interface.device = Some(device);
        let interface = Arc::new(interface);
        interfaces.push(interface.clone());
        interface
    };
    let link = Link {
        interface: interface.clone(),
        flags: 0,
        mtu: mtu.clamp(MIN_MTU, max_mtu),
    };
    let _ = config::change(|draft| {
        draft.add_link(link);
        Ok(())
    });
    interface
}

/// Every interface, in index order.
pub fn interfaces() -> Vec<Arc<Interface>> {
    let mut all = INTERFACES.lock().clone();
    all.sort_by_key(|interface| interface.index);
    all
}

/// The MAC address in Linux's text form.
pub fn mac_text(mac: Mac) -> String {
    alloc::format!("{mac}")
}

/// Where a frame came from or went, for packet sockets: `PACKET_HOST`,
/// `PACKET_BROADCAST`, `PACKET_MULTICAST`, `PACKET_OTHERHOST` and
/// `PACKET_OUTGOING`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    Host = 0,
    Broadcast = 1,
    Multicast = 2,
    OtherHost = 3,
    Outgoing = 4,
}

/// Every frame an Ethernet interface receives or sends passes here, with
/// its Ethernet header and its packet, for packet sockets to see. It runs
/// on the packet path, in interrupt context, so it must not block.
pub fn tap(_interface: &Interface, _header: &Header, _packet: &Packet, _direction: Direction) {}
