//! The `wireguard` family, with which `wg` and others set up WireGuard
//! interfaces and read what they are like.

use alloc::sync::Arc;
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};

use abi::socket::{AF_INET, AF_INET6};
use net::netlink::{change_attributes, Rule, NESTED};
use wireguard::{allowed::Prefix, Secret};

use super::{
    nlm, AttributeWriter, Attributes, Capability, Errno, Family, GenericBody, Header, Message,
    Writer, CAN_DO, CAN_DUMP, HAS_POLICY, UNS_ADMIN_PERM,
};
use crate::{
    namespace::Net,
    netdev::{
        netlink::request::{Answer, Asker, Dump, Result},
        wireguard::{
            self as devices,
            peer::{Peer, Told},
            settings::Held,
        },
        Interface,
    },
    sched,
};

pub const ID: u16 = 0x14;
const VERSION: u8 = 1;

const GET_DEVICE: u8 = 0;
const SET_DEVICE: u8 = 1;

pub const FAMILY: Family = Family {
    id: ID,
    name: b"wireguard",
    version: VERSION,
    attributes: DEVICE.len() as u32,
    operations: &[
        (GET_DEVICE, CAN_DUMP | HAS_POLICY | UNS_ADMIN_PERM),
        (SET_DEVICE, CAN_DO | HAS_POLICY | UNS_ADMIN_PERM),
    ],
};

/// `WGDEVICE_A_*`, `WGPEER_A_*` and `WGALLOWEDIP_A_*`.
mod device {
    pub const IFINDEX: u16 = 1;
    pub const IFNAME: u16 = 2;
    pub const PRIVATE_KEY: u16 = 3;
    pub const PUBLIC_KEY: u16 = 4;
    pub const FLAGS: u16 = 5;
    pub const LISTEN_PORT: u16 = 6;
    pub const FWMARK: u16 = 7;
    pub const PEERS: u16 = 8;
}
mod peer {
    pub const PUBLIC_KEY: u16 = 1;
    pub const PRESHARED_KEY: u16 = 2;
    pub const FLAGS: u16 = 3;
    pub const ENDPOINT: u16 = 4;
    pub const KEEPALIVE_INTERVAL: u16 = 5;
    pub const LAST_HANDSHAKE: u16 = 6;
    pub const RX_BYTES: u16 = 7;
    pub const TX_BYTES: u16 = 8;
    pub const ALLOWED: u16 = 9;
    pub const PROTOCOL_VERSION: u16 = 10;
}
mod allowed {
    pub const FAMILY: u16 = 1;
    pub const ADDRESS: u16 = 2;
    pub const MASK: u16 = 3;
    pub const FLAGS: u16 = 4;
}

/// `WGDEVICE_F_REPLACE_PEERS`.
const REPLACE_PEERS: u32 = 1;
/// `WGPEER_F_*`.
const REMOVE_ME: u32 = 1;
const REPLACE_ALLOWED: u32 = 2;
const UPDATE_ONLY: u32 = 4;
/// `WGALLOWEDIP_F_REMOVE_ME`.
const REMOVE_ADDRESS: u32 = 1;

const KEY: usize = 32;
const INTERFACE_NAME: usize = 15;
const SOCKADDR_IN: usize = 16;
const SOCKADDR_IN6: usize = 28;
/// The one version of the protocol there is.
const PROTOCOL: u32 = 1;

const DEVICE: &[Rule] = &[
    Rule::Number(4),
    Rule::String(INTERFACE_NAME),
    Rule::Exactly(KEY),
    Rule::Exactly(KEY),
    Rule::Flags(REPLACE_PEERS),
    Rule::Number(2),
    Rule::Number(4),
    Rule::List(PEER),
];
const PEER: &[Rule] = &[
    Rule::Exactly(KEY),
    Rule::Exactly(KEY),
    Rule::Flags(REMOVE_ME | REPLACE_ALLOWED | UPDATE_ONLY),
    Rule::AtLeast(SOCKADDR_IN),
    Rule::Number(2),
    Rule::Exactly(16),
    Rule::Number(8),
    Rule::Number(8),
    Rule::List(ALLOWED),
    Rule::Number(4),
];
const ALLOWED: &[Rule] = &[
    Rule::Number(2),
    Rule::AtLeast(4),
    Rule::Number(1),
    Rule::Flags(REMOVE_ADDRESS),
];

pub(super) fn request(net: &Net, asker: &Asker, message: &Message) -> Result<Answer> {
    let (body, rest) = message.parse::<GenericBody>()?;
    let dump = message.header.flags & nlm::DUMP == nlm::DUMP;
    if (body.command, dump) != (GET_DEVICE, true) && (body.command, dump) != (SET_DEVICE, false) {
        return Err(Errno::EOPNOTSUPP.into());
    }
    if !asker.rights.have(Capability::NetAdmin, net) {
        return Err(Errno::EPERM.into());
    }
    let attributes = Attributes::new(rest);
    attributes.check(DEVICE)?;
    let interface = named(net, &attributes)?;
    let device = devices::of(&interface.port).ok_or(Errno::EOPNOTSUPP)?;
    if !dump {
        let mut held = device.hold()?;
        held.change();
        set(&mut held, &attributes)?;
        return Ok(Answer::Done);
    }
    let header = Header {
        kind: ID,
        flags: nlm::MULTI,
        seq: message.header.seq,
        port: asker.port,
    };
    let changes = device.hold()?.changes();
    Ok(Answer::Dump(dump_of(header, interface, changes)))
}

/// All there is to tell of `interface`, whose settings had been changed so
/// often.
pub(in super::super) fn dump_of(header: Header, interface: Arc<Interface>, changes: u32) -> Dump {
    let mut place = Some(Place {
        changes,
        ..Place::default()
    });
    Dump::streaming(header, move |_, writer, header| {
        if let Some(from) = place {
            place = tell(writer, header, &interface, from);
        }
        place.is_none()
    })
}

/// The interface that a request is about, which it names in one way.
fn named(net: &Net, attributes: &Attributes) -> Result<Arc<Interface>> {
    let config = net.config();
    let index = attributes.u32(device::IFINDEX)?;
    let link = match (index, attributes.string(device::IFNAME)) {
        (Some(index), None) => config.link(index),
        (None, Some(name)) => config.link_named(name),
        _ => return Err(Errno::EBADR.into()),
    };
    Ok(link.ok_or(Errno::ENODEV)?.interface.clone())
}

fn set(held: &mut Held, attributes: &Attributes) -> Result<()> {
    let mark = attributes.u32(device::FWMARK)?;
    let port = attributes.u16(device::LISTEN_PORT)?;
    if mark.is_some() || port.is_some() {
        held.require_origin()?;
    }
    if let Some(mark) = mark {
        held.set_mark(mark);
    }
    if let Some(port) = port {
        held.set_port(port)?;
    }
    if attributes.u32(device::FLAGS)?.unwrap_or(0) & REPLACE_PEERS != 0 {
        held.remove_peers();
    }
    if let Some(key) = secret(attributes, device::PRIVATE_KEY) {
        held.set_private(&key);
    }
    let peers = attributes.nested(device::PEERS);
    for peer in peers.iter().flat_map(|peers| peers.list()) {
        set_peer(held, &peer?)?;
        sched::reschedule_if_needed();
    }
    Ok(())
}

/// Wipes the keys in `attributes` of a request, as they are kept elsewhere
/// now, if at all.
pub(super) fn wipe_keys(attributes: &mut [u8]) {
    change_attributes(attributes, |kind, value| match kind {
        device::PRIVATE_KEY => random::wipe(value),
        device::PEERS => change_attributes(value, |_, peer| {
            change_attributes(peer, |kind, value| {
                if kind == peer::PRESHARED_KEY {
                    random::wipe(value);
                }
            });
        }),
        _ => {}
    });
}

/// The key in attribute `kind`.
fn secret(attributes: &Attributes, kind: u16) -> Option<Secret<KEY>> {
    let key = attributes.get(kind)?.first_chunk()?;
    Some(Secret::copy(key))
}

fn set_peer(held: &mut Held, attributes: &Attributes) -> Result<()> {
    let key = attributes.array::<KEY>(peer::PUBLIC_KEY)?;
    let key = key.ok_or(Errno::EINVAL)?;
    let flags = attributes.u32(peer::FLAGS)?.unwrap_or(0);
    let version = attributes.u32(peer::PROTOCOL_VERSION)?;
    if version.is_some_and(|version| version != PROTOCOL) {
        return Err(Errno::EPFNOSUPPORT.into());
    }
    let peer = match held.peer(&key) {
        Some(peer) => peer,
        None if flags & (REMOVE_ME | UPDATE_ONLY) != 0 => return Ok(()),
        None => match held.add(&key)? {
            Some(peer) => peer,
            None => return Ok(()),
        },
    };
    if flags & REMOVE_ME != 0 {
        held.remove(&peer);
        return Ok(());
    }
    if let Some(key) = secret(attributes, peer::PRESHARED_KEY) {
        held.preshare(&peer, key);
    }
    if let Some(endpoint) = attributes.get(peer::ENDPOINT).and_then(read_address) {
        held.set_endpoint(&peer, endpoint);
    }
    if flags & REPLACE_ALLOWED != 0 {
        held.disallow_all(&peer);
    }
    let allowed = attributes.nested(peer::ALLOWED);
    for item in allowed.iter().flat_map(|allowed| allowed.list()) {
        let item = item?;
        let prefix = prefix(&item)?.ok_or(Errno::EINVAL)?;
        match item.u32(allowed::FLAGS)?.unwrap_or(0) & REMOVE_ADDRESS {
            0 => held.allow(&peer, prefix)?,
            _ => held.disallow(&peer, prefix),
        }
        sched::reschedule_if_needed();
    }
    if let Some(seconds) = attributes.u16(peer::KEEPALIVE_INTERVAL)? {
        held.set_interval(&peer, seconds);
    }
    held.send_staged(&peer);
    Ok(())
}

/// The addresses that `attributes` are about, if they say so in full.
fn prefix(attributes: &Attributes) -> Result<Option<Prefix>> {
    let family = attributes.u16(allowed::FAMILY)?;
    let mask = attributes.u8(allowed::MASK)?;
    let (Some(family), Some(mask), Some(address)) =
        (family, mask, attributes.get(allowed::ADDRESS))
    else {
        return Ok(None);
    };
    let address = match u32::from(family) {
        AF_INET => <[u8; 4]>::try_from(address).ok().map(IpAddr::from),
        AF_INET6 => <[u8; 16]>::try_from(address).ok().map(IpAddr::from),
        _ => None,
    };
    Ok(address.and_then(|address| Prefix::new(address, mask)))
}

/// The address of a `struct sockaddr_in` or `sockaddr_in6`, and none of
/// anything else.
fn read_address(bytes: &[u8]) -> Option<SocketAddr> {
    let (family, rest) = bytes.split_first_chunk()?;
    let (port, rest) = rest.split_first_chunk()?;
    let port = u16::from_be_bytes(*port);
    match (u32::from(u16::from_ne_bytes(*family)), bytes.len()) {
        (AF_INET, SOCKADDR_IN) => {
            let address: Ipv4Addr = (*rest.first_chunk::<4>()?).into();
            Some((address, port).into())
        }
        (AF_INET6, SOCKADDR_IN6) => {
            let (flow, rest) = rest.split_first_chunk()?;
            let (address, rest) = rest.split_first_chunk::<16>()?;
            let scope = u32::from_ne_bytes(*rest.first_chunk()?);
            let flow = u32::from_be_bytes(*flow);
            let address = Ipv6Addr::from(*address);
            Some(SocketAddrV6::new(address, port, flow, scope).into())
        }
        _ => None,
    }
}

fn put_address(out: &mut AttributeWriter, kind: u16, address: SocketAddr) {
    let mut bytes = [0; SOCKADDR_IN6];
    bytes[2..4].copy_from_slice(&address.port().to_be_bytes());
    let (family, len) = match address {
        SocketAddr::V4(v4) => {
            bytes[4..8].copy_from_slice(&v4.ip().octets());
            (AF_INET, SOCKADDR_IN)
        }
        SocketAddr::V6(v6) => {
            bytes[4..8].copy_from_slice(&v6.flowinfo().to_be_bytes());
            bytes[8..24].copy_from_slice(&v6.ip().octets());
            bytes[24..].copy_from_slice(&v6.scope_id().to_ne_bytes());
            (AF_INET6, SOCKADDR_IN6)
        }
    };
    bytes[..2].copy_from_slice(&(family as u16).to_ne_bytes());
    out.bytes(kind, &bytes[..len]);
}

/// How far a dump got.
#[derive(Clone, Copy, Default)]
struct Place {
    /// The interface was told of.
    begun: bool,
    /// The id of the next peer.
    peer: u64,
    /// The place of the next of its addresses, if the last message told of
    /// others, and of what else there is.
    allowed: Option<u64>,
    /// How often the settings had been changed.
    changes: u32,
}

/// The bytes of an attribute of `len` bytes, or of one that holds such.
const fn attribute(len: usize) -> usize {
    4 + len.next_multiple_of(4)
}

const HEADERS: usize = 16 + 4;
/// The attributes of an interface at the most, with the head of its peers.
const OF_DEVICE: usize = attribute(2)
    + 2 * attribute(4)
    + attribute(INTERFACE_NAME + 1)
    + 2 * attribute(KEY)
    + attribute(0);

fn size_of_peer(told: &Told, continued: bool) -> usize {
    // Itself, the head of its addresses and its key.
    let least = 2 * attribute(0) + attribute(KEY);
    if continued {
        return least;
    }
    let endpoint = told.endpoint.map_or(0, |endpoint| match endpoint {
        SocketAddr::V4(_) => attribute(SOCKADDR_IN),
        SocketAddr::V6(_) => attribute(SOCKADDR_IN6),
    });
    let numbers = attribute(16) + attribute(2) + 2 * attribute(8) + attribute(4);
    least + attribute(KEY) + numbers + endpoint
}

fn size_of_allowed(prefix: &Prefix) -> usize {
    let address = if prefix.address().is_ipv6() { 16 } else { 4 };
    attribute(attribute(1) + attribute(2) + attribute(address))
}

/// Writes one message with as much of the interface from `from` on as fits,
/// and says where the next one begins. A peer with many addresses goes on in
/// the next, where only its key comes with them.
///
/// The settings are free between two messages. The first message after a
/// change says that there was one, for the program to start again.
fn tell(writer: &mut Writer, header: Header, interface: &Interface, from: Place) -> Option<Place> {
    let body = GenericBody {
        command: GET_DEVICE,
        version: VERSION,
    };
    let held = devices::of(&interface.port)?.hold().ok()?;
    let changes = held.changes();
    if changes != from.changes {
        writer.mark(nlm::DUMP_INTR);
    }
    let mut room = writer.room().saturating_sub(HEADERS + OF_DEVICE);
    let mut next = None;
    writer.message(header, &body, |out| {
        if !from.begun {
            tell_device(out, interface, &held);
        }
        if held.peers(from.peer).next().is_none() {
            return;
        }
        out.nested(device::PEERS | NESTED, |out| {
            next = tell_peers(out, &mut room, &held, from);
        });
    });
    next.map(|(peer, allowed)| Place {
        begun: true,
        peer,
        allowed,
        changes,
    })
}

fn tell_device(out: &mut AttributeWriter, interface: &Interface, held: &Held) {
    let shown = held.shown();
    out.u16(device::LISTEN_PORT, shown.port);
    out.u32(device::FWMARK, shown.mark);
    out.u32(device::IFINDEX, interface.index);
    out.string(device::IFNAME, interface.name.as_bytes());
    if let Some((private, public)) = &shown.keys {
        out.bytes(device::PRIVATE_KEY, &private[..]);
        out.bytes(device::PUBLIC_KEY, public);
    }
}

/// Writes peers for as long as there is room. Returns the id of the one to go
/// on with, and the place of its next address if others were told.
fn tell_peers(
    out: &mut AttributeWriter,
    room: &mut usize,
    held: &Held,
    from: Place,
) -> Option<(u64, Option<u64>)> {
    for peer in held.peers(from.peer) {
        let continued = from.allowed.filter(|_| peer.id == from.peer);
        let told = peer.told();
        let Some(mut left) = room.checked_sub(size_of_peer(&told, continued.is_some())) else {
            return Some((peer.id, continued));
        };
        let start = continued.unwrap_or(0);
        let mut fitting = 0;
        let mut rest = held.allowed(peer, start);
        let next = rest.find(|(_, prefix)| {
            let after = left.checked_sub(size_of_allowed(prefix));
            left = after.unwrap_or(left);
            fitting += usize::from(after.is_some());
            after.is_none()
        });
        *room = left;
        out.nested(NESTED, |out| {
            out.bytes(peer::PUBLIC_KEY, &peer.key);
            if continued.is_none() {
                tell_peer(out, peer, &told);
            }
            if fitting != 0 {
                out.nested(peer::ALLOWED | NESTED, |out| {
                    for (_, prefix) in held.allowed(peer, start).take(fitting) {
                        out.nested(NESTED, |out| tell_allowed(out, &prefix));
                    }
                });
            }
        });
        if let Some((place, _)) = next {
            return Some((peer.id, Some(place)));
        }
    }
    None
}

/// Writes what there is of `peer` besides its key and its addresses.
fn tell_peer(out: &mut AttributeWriter, peer: &Peer, told: &Told) {
    let last = told.last_handshake;
    let mut time = [0; 16];
    time[..8].copy_from_slice(&last.as_secs().to_ne_bytes());
    time[8..].copy_from_slice(&u64::from(last.subsec_nanos()).to_ne_bytes());
    let interval = told.interval.map_or(0, |interval| interval.as_secs());
    out.bytes(peer::PRESHARED_KEY, &peer.preshared()[..]);
    out.bytes(peer::LAST_HANDSHAKE, &time);
    out.u16(peer::KEEPALIVE_INTERVAL, interval as u16);
    out.bytes(peer::TX_BYTES, &told.sent.to_ne_bytes());
    out.bytes(peer::RX_BYTES, &told.received.to_ne_bytes());
    out.u32(peer::PROTOCOL_VERSION, PROTOCOL);
    if let Some(endpoint) = told.endpoint {
        put_address(out, peer::ENDPOINT, endpoint);
    }
}

fn tell_allowed(out: &mut AttributeWriter, prefix: &Prefix) {
    let family = match prefix.address() {
        IpAddr::V4(_) => AF_INET,
        IpAddr::V6(_) => AF_INET6,
    };
    out.u8(allowed::MASK, prefix.bits());
    out.u16(allowed::FAMILY, family as u16);
    out.ip(allowed::ADDRESS, prefix.address());
}
