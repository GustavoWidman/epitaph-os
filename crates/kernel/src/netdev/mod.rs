//! Network interfaces: `lo`, an `eth` interface for each network card,
//! pairs of `veth` ones, and those made of others or of nothing: `bridge`,
//! `vlan`, `macvlan` and `dummy`, tunnels to other machines, the TUN and TAP
//! devices of programs, and the encrypted tunnels of [`wireguard`].
//!
//! A [`Port`] holds what never changes about a link, its kind and device,
//! and what the packet path counts on it, one set of counters per CPU. An
//! [`Interface`] is a port in a network namespace, with its index, name and
//! MAC. What an administrator changes, the link's flags and MTU, its
//! addresses and the routing table, is one [`Config`] for each namespace:
//! every packet reads it and few calls write it, so it is published as an
//! immutable snapshot that each CPU holds a copy of (see [`config`]).
//! [`links`] makes interfaces, puts some above others and moves them between
//! namespaces.
//!
//! Below IP, [`ethernet`] frames packets for a card and takes frames from
//! it: ARP and Neighbor Discovery resolve next hops through the sharded
//! neighbor cache of [`neighbor`], and router advertisements configure
//! IPv6 addresses. [`virtio_net`] drives the cards, and
//! [`veth`] joins two interfaces, [`bridge`] many. What stands above an
//! interface takes its frames in [`above`]. Frames pass the packet
//! sockets of [`packet`] on their way in and out, and programs configure
//! interfaces through the calls of [`ioctl`] or the sockets of
//! [`netlink`].

pub mod above;
pub mod backlog;
pub mod bridge;
pub mod config;
pub mod doorbell;
pub mod dummy;
pub mod ethernet;
mod ethtool;
pub mod intel;
pub mod ioctl;
pub mod known;
pub mod links;
pub mod macvlan;
pub mod made;
pub mod neighbor;
pub mod netlink;
pub mod packet;
pub mod proc;
pub mod qdisc;
pub mod quiet;
pub mod send_buffer;
pub mod socket;
pub(crate) mod transmit;
pub mod tun;
pub mod tunnel;
mod tunnel_ioctl;
pub mod veth;
pub mod virtio_net;
pub mod vlan;
pub mod wireguard;

use alloc::{
    boxed::Box,
    format,
    string::{String, ToString},
    sync::Arc,
};
use core::{
    fmt,
    ops::Deref,
    sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering},
};

use abi::Errno;
use net::{
    wire::ethernet::{Header, Mac},
    Packet,
};

pub use above::Above;
pub use config::{Address, Change, Config, Link};
pub use links::{add_ethernet, end};

use crate::{
    device,
    inet::stats::Stat,
    namespace::Net,
    percpu::{self, MAX_CPUS},
    sync::Published,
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
    pub const POINTOPOINT: u32 = 0x10;
    pub const RUNNING: u32 = 0x40;
    pub const NOARP: u32 = 0x80;
    pub const PROMISC: u32 = 0x100;
    pub const ALLMULTI: u32 = 0x200;
    pub const MULTICAST: u32 = 0x1000;
    pub const LOWER_UP: u32 = 0x10000;
    /// The flags an administrator sets; the others describe the link.
    pub const SETTABLE: u32 = UP | NOARP | PROMISC | ALLMULTI | MULTICAST;
    /// The kernel's own, which nobody is told of: no packet passes the link
    /// while the network is [quiet](super::quiet). Only what takes a packet in
    /// and what finds a path for one ask for it, as the rest either sets
    /// something up or sends what the kernel itself asks or tells the
    /// neighbors, which changes no socket here, and any answer to it is
    /// dropped on its way in.
    pub(super) const QUIET: u32 = 1 << 31;
}

/// The link layer an interface speaks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Loopback,
    Ethernet,
    /// None: the interface takes bare IP packets.
    Bare,
}

impl Kind {
    /// The `ARPHRD_*` hardware type.
    pub fn hardware_type(self) -> u16 {
        match self {
            Kind::Loopback => 772,
            Kind::Ethernet => 1,
            Kind::Bare => 65534,
        }
    }

    /// The length of the header a packet socket sees before the packet,
    /// VLAN tags aside.
    pub fn header_len(self) -> usize {
        match self {
            Kind::Loopback | Kind::Ethernet => net::wire::ethernet::HEADER,
            Kind::Bare => 0,
        }
    }
}

/// An interface name: at most 15 bytes.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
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
    /// It cuts packets that carry several UDP datagrams, over either.
    pub uso: bool,
    /// It takes a packet in more than [`PIECES`](net::bytes::PIECES) pieces.
    pub long: bool,
    /// It finishes the checksum of a packet inside one that a tunnel sent,
    /// with whatever headers around it.
    pub inner_checksum: bool,
    /// It cuts all of these inside one that a tunnel sent.
    pub tunnel: bool,
}

impl Offloads {
    /// What an interface that has no card does: it passes packets on as they
    /// are, and the card they come to at last, if any, does the rest.
    pub const ALL: Offloads = Offloads {
        checksum: true,
        tso4: true,
        tso6: true,
        uso: true,
        long: true,
        inner_checksum: true,
        tunnel: true,
    };
}

/// A frame: its Ethernet header, then an IP or ARP packet.
#[derive(Clone)]
pub struct Frame {
    pub header: Header,
    pub packet: Packet,
    /// Active hooks at this device, before any bridge port is selected.
    pub hooks: u32,
    /// Allocated only while passing link-layer rules.
    pub filter: Option<Box<filter::context::Meta>>,
}

impl Frame {
    /// An Ethernet frame that has passed no hooks.
    pub fn new(header: Header, packet: Packet) -> Self {
        Self {
            header,
            packet,
            hooks: 0,
            filter: None,
        }
    }

    /// Takes it from where it was, and leaves nothing there.
    pub fn take(&mut self) -> Frame {
        Frame {
            header: self.header,
            packet: self.packet.take(),
            hooks: self.hooks,
            filter: self.filter.take(),
        }
    }

    /// Has the rules on its way through `net` know it by `mark` and by the
    /// priority of its packet.
    pub fn set_mark(&mut self, mark: u32, net: &Net) {
        let priority = self.packet.transmit.priority;
        if (mark, priority) != (0, 0) {
            self.filter = Some(Box::new(filter::context::Meta {
                mark,
                priority,
                namespace: net.origin.inode,
                ..Default::default()
            }));
        }
    }

    /// The mark that its sender or a rule of the link layer gave it.
    #[inline]
    pub fn mark(&self) -> u32 {
        self.filter.as_ref().map_or(0, |meta| meta.mark)
    }

    /// A software link can carry a frame across namespaces in either
    /// direction. Only the bound on recursive redirects spans that hop.
    fn enter(&mut self, net: &Net) {
        let Some(meta) = self.filter.as_deref_mut() else {
            return;
        };
        if meta.namespace != net.origin.inode {
            if meta.redirects == 0 {
                self.filter = None;
            } else {
                *meta = filter::context::Meta {
                    namespace: net.origin.inode,
                    redirects: meta.redirects,
                    ..Default::default()
                };
            }
        }
    }

    /// Forgets the priority, the bridge and the connection of a frame that goes
    /// over a wire between two interfaces: at the far end it arrives like any
    /// other. Its mark and the count of redirects stay.
    fn scrub(&mut self) {
        self.packet.transmit.priority = 0;
        if let Some(meta) = self.filter.as_deref_mut() {
            *meta = filter::context::Meta {
                namespace: meta.namespace,
                mark: meta.mark,
                redirects: meta.redirects,
                ..Default::default()
            };
        }
    }

    pub fn len(&self) -> usize {
        self.header.len() + self.packet.len()
    }

    pub fn is_empty(&self) -> bool {
        false
    }
}

/// A network card's driver.
pub trait Device: Send + Sync {
    /// Sends `frame` on its selected queue, or drops it.
    fn transmit(&self, frame: Frame);

    /// Wake a driver that opens its endpoints only while the link is up.
    fn state_changed(&self) {}

    /// Visit the discipline under the lock of transmit ring `index` (zero based).
    fn discipline(&self, _index: usize, _visit: &mut dyn FnMut(&mut qdisc::Discipline)) {}
    /// Drain transmit ring `index` if `key` is its current pacing timer.
    fn resume(&self, _index: usize, _key: crate::sched::timer::TimerKey) {}

    /// The receive and transmit queue pairs in use, as listed in sysfs.
    fn queue_pairs(&self) -> usize {
        1
    }

    /// Visits the byte limit of a hardware transmit ring under the ring's lock.
    fn byte_limit(&self, _index: usize, _visit: &mut dyn FnMut(&mut queue::ByteLimit)) {}

    /// Tells the device of the frames on transmit ring `queue` that it was not
    /// told of, as their sender held its [`doorbell`].
    fn ring(&self, _queue: usize) {}

    /// Negotiated megabits per second and full duplex when known.
    fn speed_duplex(&self) -> Option<(u32, bool)> {
        None
    }

    fn rss(&self) -> bool {
        false
    }
    fn rx_checksum(&self) -> bool {
        false
    }
    fn offloads(&self) -> Offloads;

    /// Receives every frame on the link, or every multicast frame, or only
    /// those for this card and broadcast, as packet sockets ask.
    fn set_receive_mode(&self, promiscuous: bool, all_multicast: bool);

    /// The address a card was made with, if it has one.
    fn permanent_mac(&self) -> Option<Mac> {
        None
    }

    /// How many buffers a card has to receive into, if it goes on with fewer
    /// where there is no memory for others. One that says `None` drops the
    /// frame instead and has as many as ever.
    #[cfg(feature = "ktest")]
    fn receive_buffers(&self) -> Option<usize> {
        None
    }

    /// Has a card receive the frames to `mac` in place of those to the
    /// address it has. When it fails, it still receives the latter.
    fn set_mac(&self, _mac: Mac) -> Result<(), Errno> {
        Err(Errno::EOPNOTSUPP)
    }

    /// The other end, if the device is one of a `veth`.
    fn peer(&self) -> Option<Arc<Port>> {
        None
    }

    fn what(&self) -> What<'_> {
        What::Card
    }

    /// The device of the machine that it is, if it is one.
    fn hardware(&self) -> Option<&Arc<device::Device>> {
        None
    }
}

/// What kind of device one is.
#[derive(Clone, Copy)]
pub enum What<'a> {
    Card,
    Veth,
    Dummy,
    Bridge(&'a bridge::Bridge),
    Vlan(&'a vlan::Vlan),
    Macvlan(&'a macvlan::Macvlan),
    Tun(&'a tun::Tun),
    Tunnel(&'a tunnel::Tunnel),
    Wireguard(&'a wireguard::Wireguard),
}

impl What<'_> {
    /// What `ip -d link` calls it, `IFLA_INFO_KIND`; a card has no name.
    pub fn name(self) -> Option<&'static str> {
        Some(match self {
            What::Card => return None,
            What::Veth => "veth",
            What::Dummy => "dummy",
            What::Bridge(_) => "bridge",
            What::Vlan(_) => "vlan",
            What::Macvlan(_) => "macvlan",
            What::Tun(_) => "tun",
            What::Tunnel(tunnel) => tunnel.flavor.name(),
            What::Wireguard(_) => "wireguard",
        })
    }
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

/// Where an interface is.
#[derive(Clone)]
pub struct Place {
    pub net: Net,
    pub index: u32,
}

/// What stays of a link whatever it is called and wherever it goes: its
/// device, and what is counted on it.
pub struct Port {
    /// Software transmit queue and the handle of a multiqueue root.
    pub traffic: qdisc::Traffic,
    pub kind: Kind,
    /// The largest MTU the device takes.
    pub max_mtu: usize,
    device: Option<Arc<dyn Device>>,
    /// Where what the device receives arrives.
    place: Published<Place>,
    /// The device sees a link: `IFF_LOWER_UP`.
    carrier: AtomicBool,
    carrier_up: AtomicU32,
    carrier_down: AtomicU32,
    /// What stands on the interface, and whether anything does.
    above: Published<Above>,
    topped: AtomicBool,
    counters: Box<[Counters]>,
    /// The device counts its packets itself, as others go over its wire than
    /// those that the interface sends and receives.
    counts_itself: bool,
    /// Router solicitations sent since the interface came up, and whether
    /// a router has answered.
    solicitations: AtomicU32,
    advertised: AtomicBool,
    /// An administrator chose the address of the card.
    chosen_mac: AtomicBool,
    /// The segments that its card receives are merged.
    merges: AtomicBool,
}

/// A link in its namespace. One that moves, or gets another name or
/// address, is another interface of the same [`Port`].
pub struct Interface {
    /// The network namespace it is in.
    pub net: Net,
    pub index: u32,
    pub name: Name,
    pub mac: Mac,
    pub port: Arc<Port>,
    path: String,
}

impl Deref for Interface {
    type Target = Port;

    #[inline]
    fn deref(&self) -> &Port {
        &self.port
    }
}

impl Interface {
    pub fn new(net: Net, index: u32, name: Name, mac: Mac, port: Arc<Port>) -> Interface {
        Interface {
            net,
            index,
            name,
            mac,
            path: port.path_as(&name),
            port,
        }
    }

    /// Its directory in sysfs, as [`device::Device::path`] is.
    pub fn path(&self) -> &str {
        &self.path
    }

    /// What an event about it says besides what happened, a line for each
    /// key, which its `uevent` file shows too.
    pub fn keys(&self) -> String {
        let kind = match self.what() {
            What::Bridge(_) => "DEVTYPE=bridge\n",
            What::Vlan(_) => "DEVTYPE=vlan\n",
            What::Wireguard(_) => "DEVTYPE=wireguard\n",
            _ => "",
        };
        let (name, index) = (&self.name, self.index);
        format!("{kind}INTERFACE={name}\nIFINDEX={index}\n")
    }
}

impl Port {
    /// The directory of the interface in sysfs while it is called `name`.
    pub fn path_as(&self, name: &Name) -> String {
        let on = self.device().and_then(|device| device.hardware());
        let class = device::Subsystem::Class("net");
        device::place(on.map(|on| &**on), Some(class), &name.to_string())
    }

    /// It is never inlined, so that the port is not in the frame of the caller.
    #[inline(never)]
    fn new(kind: Kind, max_mtu: usize, device: Option<Arc<dyn Device>>) -> Arc<Port> {
        let what = device.as_ref().map(|device| device.what());
        let counts_itself = matches!(what, Some(What::Wireguard(_)));
        Arc::new(Port {
            traffic: qdisc::Traffic::default(),
            kind,
            max_mtu,
            device,
            place: Published::new(),
            carrier: AtomicBool::new(kind == Kind::Loopback),
            carrier_up: AtomicU32::new(0),
            carrier_down: AtomicU32::new(0),
            above: Published::new(),
            topped: AtomicBool::new(false),
            counters: (0..MAX_CPUS).map(|_| Counters::default()).collect(),
            counts_itself,
            solicitations: AtomicU32::new(0),
            advertised: AtomicBool::new(false),
            chosen_mac: AtomicBool::new(false),
            merges: AtomicBool::new(true),
        })
    }

    pub fn device(&self) -> Option<&Arc<dyn Device>> {
        self.device.as_ref()
    }

    /// The address a card was made with, if it has one.
    pub fn permanent_mac(&self) -> Option<Mac> {
        self.device()?.permanent_mac()
    }

    /// Whether an administrator chose its address.
    pub fn has_chosen_mac(&self) -> bool {
        self.chosen_mac.load(Ordering::Relaxed)
    }

    /// `NET_ADDR_*`: whether the address was the card's, or made up when it
    /// had none, or chosen.
    pub fn mac_origin(&self) -> u8 {
        let chosen = self.has_chosen_mac();
        match self.what() {
            What::Card if !chosen => u8::from(self.permanent_mac().is_none()),
            _ => 3,
        }
    }

    /// The `ARPHRD_*` hardware type.
    pub fn hardware_type(&self) -> u16 {
        match self.what() {
            What::Tunnel(tunnel) => tunnel.hardware_type(),
            _ => self.kind.hardware_type(),
        }
    }

    /// The other end of a `veth`.
    pub fn peer(&self) -> Option<Arc<Port>> {
        self.device()?.peer()
    }

    pub fn what(&self) -> What<'_> {
        self.device().map_or(What::Card, |device| device.what())
    }

    /// The smallest MTU it takes.
    pub fn min_mtu(&self) -> usize {
        match self.what() {
            What::Tunnel(tunnel) => tunnel.min_mtu(),
            _ => MIN_MTU,
        }
    }

    /// Where its interface is, unless it is gone.
    pub fn place(&self) -> Option<Arc<Place>> {
        self.place.get()
    }

    /// Whether its interface is number `index` of `net`.
    pub fn is_at(&self, net: &Net, index: u32) -> bool {
        let place = self.place.get();
        place.is_some_and(|place| place.index == index && place.net == *net)
    }

    /// Borrows this port's link from a bridge's configuration snapshot.
    /// A port moved to another namespace can have the same index there.
    pub fn link_in<'a>(&self, config: &'a Config) -> Option<&'a Link> {
        let link = config.link(self.place.get()?.index)?;
        core::ptr::eq(&*link.interface.port, self).then_some(link)
    }

    /// The link as it is where it is, unless it is gone.
    pub fn link(&self) -> Option<Link> {
        let place = self.place.get()?;
        let config = place.net.config();
        let link = config.link(place.index)?;
        core::ptr::eq(&*link.interface.port, self).then(|| link.clone())
    }

    pub fn interface(&self) -> Option<Arc<Interface>> {
        self.link().map(|link| link.interface)
    }

    /// The interface a link leads to, `IFLA_LINK`: the one below, or the
    /// other end.
    pub fn counterpart(&self) -> Option<Arc<Interface>> {
        match self.what() {
            What::Vlan(vlan) => vlan.lower.interface(),
            What::Macvlan(macvlan) => macvlan.lower.interface(),
            _ => self.peer()?.interface(),
        }
    }

    pub fn is_up(&self) -> bool {
        self.place.get().is_some_and(|place| {
            let config = place.net.config();
            let here = |link: &&Link| core::ptr::eq(&*link.interface.port, self);
            let link = config.link(place.index).filter(here);
            link.is_some_and(Link::is_up)
        })
    }

    /// How often the device has found and lost its link.
    pub fn carrier_changes(&self) -> (u32, u32) {
        (
            self.carrier_up.load(Ordering::Relaxed),
            self.carrier_down.load(Ordering::Relaxed),
        )
    }

    pub fn carrier(&self) -> bool {
        self.carrier.load(Ordering::Relaxed)
    }

    /// The card found its link or lost it, and who stands on the interface
    /// with it.
    pub fn set_carrier(&self, up: bool) {
        if self.change_carrier(up) {
            above::follow(self, false);
        }
    }

    /// Notes and announces whether there is a link; whether that is new.
    fn change_carrier(&self, up: bool) -> bool {
        let new = self.note_carrier(up);
        if new {
            self.announce();
        }
        new
    }

    /// Notes whether there is a link, for a caller with a lock that telling
    /// of it takes; whether that is new.
    fn note_carrier(&self, up: bool) -> bool {
        let new = self.carrier.swap(up, Ordering::Relaxed) != up;
        if new {
            let count = if up {
                &self.carrier_up
            } else {
                &self.carrier_down
            };
            count.fetch_add(1, Ordering::Relaxed);
        }
        new
    }

    /// Tells that something about the link changed which its configuration
    /// does not hold.
    pub fn announce(&self) {
        if let Some(place) = self.place.get() {
            place.net.link_changed(place.index);
        }
    }

    /// Whether the segments that its card receives are merged.
    pub fn merges(&self) -> bool {
        self.merges.load(Ordering::Relaxed)
    }

    pub fn set_merges(&self, on: bool) {
        self.merges.store(on, Ordering::Relaxed);
    }

    /// The bytes `frame` has on this link.
    pub fn length_of(&self, frame: &Frame) -> usize {
        match self.kind {
            Kind::Bare => frame.packet.len(),
            _ => frame.len(),
        }
    }

    /// Counts a frame that the interface sent or received, unless its device
    /// does.
    #[inline]
    fn count_frame(&self, count: Count) {
        if !self.counts_itself {
            self.count(count);
        }
    }

    pub fn count(&self, count: Count) {
        let counters = &self.counters[percpu::this().id];
        let add = |counter: &AtomicU64, value: usize| {
            counter.fetch_add(value as u64, Ordering::Relaxed);
        };
        match count {
            Count::Received(bytes) => {
                percpu::this().backlog.processed(1);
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

    /// The counters summed over the CPUs. What `lo` received is what it sent,
    /// so it counts that once.
    pub fn stats(&self) -> Stats {
        let mut stats = self.own_stats();
        if self.kind == Kind::Loopback {
            if let Some(place) = self.place.get() {
                let counts = &place.net.inet.stats;
                for v6 in [false, true] {
                    stats.rx_packets +=
                        counts.get(v6, Stat::Straight) + counts.get(v6, Stat::LocalOutput);
                    stats.rx_bytes +=
                        counts.get(v6, Stat::StraightOctets) + counts.get(v6, Stat::LocalOctets);
                }
            }
            stats.tx_packets = stats.rx_packets;
            stats.tx_bytes = stats.rx_bytes;
        }
        stats
    }

    /// The same without what `lo` leaves to others to count.
    fn own_stats(&self) -> Stats {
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

    /// Counts what another kernel did before.
    fn count_all(&self, stats: &Stats) {
        let counters = &self.counters[0];
        let add = |counter: &AtomicU64, more: u64| {
            counter.fetch_add(more, Ordering::Relaxed);
        };
        add(&counters.rx_packets, stats.rx_packets);
        add(&counters.rx_bytes, stats.rx_bytes);
        add(&counters.rx_errors, stats.rx_errors);
        add(&counters.rx_dropped, stats.rx_dropped);
        add(&counters.rx_multicast, stats.rx_multicast);
        add(&counters.tx_packets, stats.tx_packets);
        add(&counters.tx_bytes, stats.tx_bytes);
        add(&counters.tx_errors, stats.tx_errors);
        add(&counters.tx_dropped, stats.tx_dropped);
    }
}

impl fmt::Debug for Interface {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}#{}", self.name, self.index)
    }
}

/// Adds the first `lo`, up with 127.0.0.1/8 and ::1. Linux leaves `lo` down
/// until asked; Epitaph's has always been up, and programs rely on that.
pub fn init() {
    let net = &Net::INITIAL;
    add_loopback(net);
    let _ = net.change(|draft| draft.set_flags(LOOPBACK, flags::UP));
}

/// Adds the `lo` of a new network namespace, down.
pub fn add_loopback(net: &Net) {
    let lo = Arc::new(Interface::new(
        net.clone(),
        LOOPBACK,
        Name::new(b"lo").expect("a short name"),
        Mac::ZERO,
        Port::new(Kind::Loopback, LOOPBACK_MTU, None),
    ));
    lo.port.place.lock().publish(Place {
        net: net.clone(),
        index: LOOPBACK,
    });
    net.start(Link::new(lo, LOOPBACK_MTU));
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
