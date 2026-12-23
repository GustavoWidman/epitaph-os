//! The requests of the family `AF_BRIDGE`: the ports of bridges and their
//! VLANs, and the stations heard, as `bridge link`, `bridge vlan` and `bridge
//! fdb` read and change them.

use alloc::{sync::Arc, vec::Vec};
use core::iter;

use abi::{socket::AF_BRIDGE, Errno};
use net::{
    bridge::{Origin as Came, Station, Vlans, LAST_VLAN},
    netlink::{
        flags as nlm, group, ifla, ifla_bridge, ifla_brport, kind, nda, AttributeWriter,
        Attributes, Body, Header, LinkBody, Message, NeighborBody, Writer,
    },
    wire::ethernet::Mac,
};

use super::{
    info,
    link::numbered,
    request::{check_filter, parse, parse_filter, refuse, with, Answer, Dump, Result},
    tell,
};
use crate::{
    inet,
    namespace::Net,
    netdev::{
        above::bridge_of,
        bridge::{Bridge, SHARDS},
        config::{Config, Link},
        Interface, Port,
    },
    walk::{ByKey, Walk, MOST},
};

/// `NTF_*`: the entry is of the device itself, of its bridge, and stays where
/// it is.
const SELF: u8 = 0x02;
const MASTER: u8 = 0x04;
const STICKY: u8 = 0x40;

const NUD_REACHABLE: u16 = 0x02;
const NUD_STALE: u16 = 0x04;
const NUD_NOARP: u16 = 0x40;
const NUD_PERMANENT: u16 = 0x80;

/// `RTEXT_FILTER_BRVLAN`, and the same with ranges as two entries.
const WITH_VLANS: u32 = 1 << 1;
const WITH_VLAN_RANGES: u32 = 1 << 2;

/// The nesting flag, which tells the settings of a port from its state alone.
const NESTED: u16 = 0x8000;

/// Writes the VLANs of a port: each, or each run of those that are alike.
fn vlans(out: &mut AttributeWriter, vlans: &Vlans, ranges: bool) {
    let flags = |vid| {
        let pvid = if vlans.pvid == vid {
            ifla_bridge::VLAN_PVID
        } else {
            0
        };
        let untagged = if vlans.untagged(vid) {
            ifla_bridge::VLAN_UNTAGGED
        } else {
            0
        };
        pvid | untagged
    };
    let mut put = |flags: u16, vid: u16| {
        let [a, b] = flags.to_ne_bytes();
        let [c, d] = vid.to_ne_bytes();
        out.bytes(ifla_bridge::VLAN_INFO, &[a, b, c, d]);
    };
    let mut held = vlans.iter().peekable();
    while let Some(first) = held.next() {
        let mut last = first;
        while let Some(next) = held.next_if(|&next| {
            ranges && next == last + 1 && flags(next) == flags(first) && vlans.pvid != next
        }) {
            last = next;
        }
        if last == first {
            put(flags(first), first);
        } else {
            put(flags(first) | ifla_bridge::VLAN_RANGE_BEGIN, first);
            put(flags(first) | ifla_bridge::VLAN_RANGE_END, last);
        }
    }
}

/// Writes the message about `link` as a port of `master`, or as the
/// interface of a bridge.
fn message(
    writer: &mut Writer,
    header: Header,
    link: &Link,
    master: Option<&Interface>,
    filter: u32,
) -> bool {
    let interface = &link.interface;
    let Some(bridge) = master.map_or_else(|| bridge_of(interface), |master| bridge_of(master))
    else {
        return true;
    };
    let layout = bridge.layout();
    let held = match (master, layout.find(interface)) {
        (None, _) => &layout.switch.own,
        (Some(_), Some(at)) => &layout.switch.ports[at].vlans,
        (Some(_), None) => return true,
    };
    let body = LinkBody {
        family: AF_BRIDGE as u8,
        hardware: interface.kind.hardware_type(),
        index: link.index() as i32,
        flags: link.all_flags(),
        change: 0,
    };
    writer.message(header, &body, |out| {
        out.string(ifla::IFNAME, interface.name.as_bytes());
        let of = master.map_or(link.index(), |master| master.index);
        out.u32(ifla::MASTER, of);
        out.u32(ifla::MTU, link.mtu as u32);
        out.u8(ifla::OPERSTATE, link.operational_state());
        out.bytes(ifla::ADDRESS, &interface.mac.0);
        if master.is_some() {
            out.nested(ifla::PROTINFO | NESTED, |out| {
                info::port_data(out, bridge, &layout, interface);
            });
        }
        if filter & (WITH_VLANS | WITH_VLAN_RANGES) != 0 {
            out.nested(ifla::AF_SPEC, |out| {
                vlans(out, held, filter & WITH_VLAN_RANGES != 0);
            });
        }
    })
}

/// The interface of the bridge `link` is a port of.
fn master_of(config: &Config, link: &Link) -> Option<Arc<Interface>> {
    let master = config.link(link.master)?;
    Some(master.interface.clone())
}

pub(super) fn dump_links(strict: bool, request: &Message, header: Header) -> Result<Dump> {
    let (body, attributes) = parse_filter::<LinkBody>(request, strict)?;
    check_filter(&attributes, &[ifla::EXT_MASK], strict)?;
    if strict && (body.hardware, body.flags, body.change, body.index) != (0, 0, 0, 0) {
        let why = "Invalid values in header for bridge link dump request";
        return refuse(Errno::EINVAL, why);
    }
    let filter = attributes.u32(ifla::EXT_MASK)?.unwrap_or(0);
    let mut walk = Walk::default();
    let fill = move |net: &Net, writer: &mut Writer, header: Header| {
        let config = net.config();
        let header = with(header, kind::NEW_LINK);
        // A port of a bridge, and a bridge itself.
        let of = |link| {
            let port = master_of(&config, link).map(|master| (link, Some(master)));
            port.into_iter().chain(Some((link, None)))
        };
        walk.over(numbered(&config), of, |(link, master)| {
            let shown = master.is_some() || bridge_of(&link.interface).is_some();
            !shown || message(writer, header, link, master.as_deref(), filter)
        })
    };
    Ok(Dump::streaming(header, fill))
}

/// The VLANs a request adds or removes, with their flags: single ones, and
/// ranges from one entry to the next.
fn vlan_ranges(spec: &Attributes) -> Result<Vec<(u16, u16, u16)>> {
    let mut ranges = Vec::new();
    let mut begun: Option<u16> = None;
    for (attribute, bytes) in spec.iter() {
        if attribute != ifla_bridge::VLAN_INFO {
            continue;
        }
        let [a, b, c, d] = bytes.try_into().map_err(|_| Errno::EINVAL)?;
        let (flags, vid) = (u16::from_ne_bytes([a, b]), u16::from_ne_bytes([c, d]));
        if !(1..=LAST_VLAN).contains(&vid) {
            return refuse(Errno::EINVAL, "Invalid vlan id");
        }
        if flags & ifla_bridge::VLAN_RANGE_BEGIN != 0 {
            if begun.is_some() || flags & ifla_bridge::VLAN_PVID != 0 {
                return Err(Errno::EINVAL.into());
            }
            begun = Some(vid);
            continue;
        }
        let first = match begun.take() {
            Some(first) if flags & ifla_bridge::VLAN_RANGE_END == 0 || vid <= first => {
                return Err(Errno::EINVAL.into())
            }
            Some(_) if flags & ifla_bridge::VLAN_PVID != 0 => return Err(Errno::EINVAL.into()),
            Some(first) => first,
            None => vid,
        };
        ranges.push((first, vid, flags));
    }
    match begun {
        Some(_) => Err(Errno::EINVAL.into()),
        None => Ok(ranges),
    }
}

/// `RTM_SETLINK` and, for VLANs, `RTM_DELLINK`.
pub(super) fn change_link(net: &Net, request: &Message) -> Result<()> {
    let (body, attributes) = parse::<LinkBody>(request)?;
    let index = u32::try_from(body.index).map_err(|_| Errno::ENODEV)?;
    let config = net.config();
    let Some(link) = config.link(index) else {
        return refuse(Errno::ENODEV, "unknown ifindex");
    };
    let interface = &link.interface;
    let spec = attributes.nested(ifla::AF_SPEC);
    let of = match &spec {
        Some(spec) => spec.u16(ifla_bridge::FLAGS)?.unwrap_or(0),
        None => 0,
    };
    let own = of & ifla_bridge::FLAGS_SELF != 0;
    let deletes = request.header.kind == kind::DEL_LINK;
    let ranges = spec.as_ref().map_or(Ok(Vec::new()), vlan_ranges)?;
    let edit = |vlans: &mut Vlans| {
        for &(first, last, flags) in &ranges {
            for vid in first..=last {
                if deletes {
                    vlans.remove(vid);
                } else {
                    let untagged = flags & ifla_bridge::VLAN_UNTAGGED != 0;
                    vlans.add(vid, untagged, flags & ifla_bridge::VLAN_PVID != 0);
                }
            }
        }
    };
    if of == 0 || of & ifla_bridge::FLAGS_MASTER != 0 {
        let held = interface.bridge();
        if held.is_none() && !own {
            return Err(Errno::EOPNOTSUPP.into());
        }
        if let Some((master, _)) = held {
            if let Some(settings) = attributes.get(ifla::PROTINFO).filter(|_| !deletes) {
                match settings {
                    // The state alone, as older programs send it.
                    [state] => info::change_port(
                        &master,
                        interface,
                        &Attributes::new(&[5, 0, ifla_brport::STATE as u8, 0, *state, 0, 0, 0]),
                    )?,
                    settings => {
                        info::change_port(&master, interface, &Attributes::new(settings))?;
                    }
                }
            }
            let bridge = bridge_of(&master).ok_or(Errno::EOPNOTSUPP)?;
            if !ranges.is_empty() {
                bridge.change(|layout| {
                    let at = layout.find(interface).ok_or(Errno::EINVAL)?;
                    edit(&mut layout.switch.ports[at].vlans);
                    Ok(())
                })?;
            }
        }
    }
    if own {
        let bridge = bridge_of(interface).ok_or(Errno::EOPNOTSUPP)?;
        bridge.change(|layout| {
            edit(&mut layout.switch.own);
            Ok(())
        })?;
    }
    interface.announce();
    Ok(())
}

/// An entry of a bridge's table to tell of: the index of the interface it is
/// behind and of the bridge's own, the address and the VLAN.
struct Entry {
    index: u32,
    master: u32,
    mac: Mac,
    vid: u16,
    station: Station,
    expired: bool,
}

impl Entry {
    /// The entry of `bridge`, whose interface is `own`, if the port it is
    /// behind is still there.
    fn new(
        bridge: &Bridge,
        own: &Interface,
        (mac, vid): (Mac, u16),
        station: Station,
    ) -> Option<Entry> {
        let layout = bridge.layout();
        let index = match station.port {
            0 => own.index,
            number => {
                let at = layout.switch.place(number)?;
                layout.members[at].port.interface()?.index
            }
        };
        Some(Entry {
            index,
            master: own.index,
            mac,
            vid,
            station,
            expired: station.expired(inet::now(), layout.ageing()),
        })
    }

    fn state(&self) -> u16 {
        match self.station.origin {
            Came::Local => NUD_PERMANENT,
            Came::Static => NUD_NOARP,
            _ if self.expired => NUD_STALE,
            _ => NUD_REACHABLE,
        }
    }

    fn message(&self, writer: &mut Writer, header: Header) -> bool {
        let body = NeighborBody {
            family: AF_BRIDGE as u8,
            index: self.index as i32,
            state: self.state(),
            flags: if self.station.sticky { STICKY } else { 0 },
            kind: 0,
        };
        writer.message(header, &body, |out| {
            out.bytes(nda::LLADDR, &self.mac.0);
            out.u32(nda::MASTER, self.master);
            let now = inet::now();
            let ago = |then| (now.since(then).as_millis() / 10) as u32;
            let (used, updated) = (ago(self.station.used), ago(self.station.updated));
            out.words(nda::CACHEINFO, &[updated, used, updated, 0]);
            if self.vid != 0 {
                out.u16(nda::VLAN, self.vid);
            }
        })
    }
}

/// Tells who listens that a station of `bridge` came or moved, or that it
/// went.
pub fn station_changed(bridge: &Bridge, own: &Port, at: (Mac, u16), station: &Station, here: bool) {
    let Some(own) = own.interface() else {
        return;
    };
    if let Some(entry) = Entry::new(bridge, &own, at, *station) {
        let mut writer = Writer::new(usize::MAX);
        let kind = match here {
            true => kind::NEW_NEIGHBOR,
            false => kind::DEL_NEIGHBOR,
        };
        entry.message(&mut writer, with(Header::default(), kind));
        tell(&own.net, writer.into_bytes(), group::NEIGHBOR);
    }
}

/// How far a dump of the stations of bridges got.
#[derive(Default)]
struct Reached {
    /// The index of the bridge.
    bridge: usize,
    walk: ByKey<(Mac, u16)>,
    /// The station that it is at, and how many of its entries it had.
    station: Option<(Mac, u16)>,
    entries: usize,
}

impl Reached {
    /// Goes on through the entries of the bridge whose interface is `own`, as
    /// a [`Walk`] does. An address of this machine is so in each VLAN of its
    /// port.
    fn on(
        &mut self,
        own: &Interface,
        mut visit: impl FnMut(Entry) -> bool,
    ) -> core::result::Result<bool, Errno> {
        let Some(bridge) = bridge_of(own) else {
            return Ok(true);
        };
        let layout = bridge.layout();
        let list = |shard, from| Ok(bridge.some_stations(shard, from, MOST));
        let shards = (0..SHARDS).enumerate();
        let (at, reached) = (&mut self.station, &mut self.entries);
        self.walk.on(shards, list, |_, (mac, vid), station| {
            if at.replace((mac, vid)) != Some((mac, vid)) {
                *reached = 0;
            }
            let vlans = match layout.switch.place(station.port) {
                Some(at) => &layout.switch.ports[at].vlans,
                None => &layout.switch.own,
            };
            let others = station.automatic.then(|| vlans.iter());
            let vids = iter::once(vid).chain(others.into_iter().flatten());
            for vid in vids.skip(*reached) {
                let entry = Entry::new(bridge, own, (mac, vid), station);
                if entry.is_some_and(|entry| !visit(entry)) {
                    return false;
                }
                *reached += 1;
            }
            true
        })
    }
}

pub(super) fn dump_stations(
    net: &Net,
    strict: bool,
    request: &Message,
    mut header: Header,
) -> Result<Dump> {
    // Older programs send the body of a link, with the bridge as its master.
    let length = request.body().len();
    let (of, master) = if !strict && length >= LinkBody::LEN && length != NeighborBody::LEN + 8 {
        let (body, attributes) = parse::<LinkBody>(request)?;
        (body.index, attributes.u32(ifla::MASTER)?)
    } else {
        let (body, attributes) = parse_filter::<NeighborBody>(request, strict)?;
        check_filter(&attributes, &[nda::IFINDEX, nda::MASTER], strict)?;
        if strict && (body.state, body.flags, body.kind) != (0, 0, 0) {
            let why = "Invalid values in header for fdb dump request";
            return refuse(Errno::EINVAL, why);
        }
        let of = attributes.u32(nda::IFINDEX)?.map(|index| index as i32);
        (of.unwrap_or(body.index), attributes.u32(nda::MASTER)?)
    };
    let master = master.unwrap_or(0);
    if master != 0 && net.config().link(master).is_none() {
        return Err(Errno::ENODEV.into());
    }
    if master != 0 || of != 0 {
        header.flags |= nlm::DUMP_FILTERED;
    }
    let mut reached = Reached::default();
    let fill = move |net: &Net, writer: &mut Writer, header: Header| {
        let config = net.config();
        let header = with(header, kind::NEW_NEIGHBOR);
        for (index, link) in numbered(&config) {
            if index < reached.bridge || master != 0 && index != master as usize {
                continue;
            }
            if index != reached.bridge {
                reached = Reached {
                    bridge: index,
                    ..Reached::default()
                };
            }
            let all = reached.on(&link.interface, |entry| {
                of != 0 && entry.index as i32 != of || entry.message(writer, header)
            })?;
            if !all {
                return Ok(false);
            }
            reached = Reached {
                bridge: index + 1,
                ..Reached::default()
            };
        }
        Ok(true)
    };
    Ok(Dump::of_one(header, fill))
}

/// The address and VLAN a request names.
fn station_named(attributes: &Attributes) -> Result<(Mac, u16)> {
    let mac = match attributes.get(nda::LLADDR) {
        Some(bytes) if bytes.len() == 6 => Mac::from_slice(bytes),
        _ => return refuse(Errno::EINVAL, "invalid address"),
    };
    Ok((mac, vlan_named(attributes)?))
}

fn vlan_named(attributes: &Attributes) -> Result<u16> {
    match attributes.get(nda::VLAN) {
        None => Ok(0),
        Some(bytes) => match bytes.try_into().map(u16::from_ne_bytes) {
            Ok(vid) if (1..=LAST_VLAN).contains(&vid) => Ok(vid),
            Ok(_) => refuse(Errno::EINVAL, "invalid vlan id"),
            Err(_) => refuse(Errno::EINVAL, "invalid vlan attribute size"),
        },
    }
}

/// The bridge a request about `interface` is for, the number of its port
/// there, zero for the bridge itself, and the VLANs of that port.
fn table_of(interface: &Interface, flags: u8) -> Result<(Arc<Port>, u16, Vlans)> {
    let held = interface.bridge();
    let held = held.filter(|_| flags == 0 || flags & MASTER != 0);
    let (port, number) = match held {
        Some(held) => held,
        None if bridge_of(interface).is_some() && flags & SELF != 0 => (interface.port.clone(), 0),
        None => return Err(Errno::EOPNOTSUPP.into()),
    };
    let layout = bridge_of(&port).ok_or(Errno::EOPNOTSUPP)?.layout();
    let vlans = match layout.switch.place(number) {
        Some(at) => layout.switch.ports[at].vlans.clone(),
        None => layout.switch.own.clone(),
    };
    Ok((port, number, vlans))
}

/// `RTM_NEWNEIGH` and `RTM_DELNEIGH`.
pub(super) fn change_station(net: &Net, request: &Message) -> Result<()> {
    let (body, attributes) = parse::<NeighborBody>(request)?;
    let config = net.config();
    if body.index == 0 {
        return refuse(Errno::EINVAL, "invalid ifindex");
    }
    let Some(link) = config.link(body.index as u32) else {
        return refuse(Errno::ENODEV, "unknown ifindex");
    };
    let deletes = request.header.kind == kind::DEL_NEIGHBOR;
    if deletes && request.header.flags & nlm::BULK != 0 {
        return flush(link, &body, &attributes);
    }
    let (mac, vid) = station_named(&attributes)?;
    let (own, number, vlans) = table_of(&link.interface, body.flags & (SELF | MASTER))?;
    let bridge = bridge_of(&own).ok_or(Errno::EOPNOTSUPP)?;
    // Without a VLAN, the entry is for all of the port's.
    let vids: Vec<u16> = match vid {
        0 => core::iter::once(0).chain(vlans.iter()).collect(),
        vid => alloc::vec![vid],
    };
    if deletes {
        let is = |held: Mac, at: u16, station: &Station| {
            held == mac && vids.contains(&at) && station.port == number
        };
        return match bridge.sweep(is) {
            0 => Err(Errno::ENOENT.into()),
            _ => Ok(()),
        };
    }
    if vid != 0 && !vlans.has(vid) {
        return refuse(Errno::EINVAL, "RTM_NEWNEIGH with unconfigured vlan");
    }
    if mac.is_zero() || mac.is_multicast() {
        return refuse(Errno::EINVAL, "invalid address");
    }
    let origin = match body.state {
        state if state & NUD_PERMANENT != 0 => Came::Local,
        state if state & NUD_NOARP != 0 => Came::Static,
        state if state & NUD_REACHABLE != 0 => Came::Added,
        _ => return refuse(Errno::EINVAL, "FDB entry has invalid state"),
    };
    let sticky = body.flags & STICKY != 0;
    if sticky && origin == Came::Local {
        return Err(Errno::EINVAL.into());
    }
    let flags = request.header.flags;
    let how = (flags & nlm::CREATE != 0, flags & nlm::EXCL != 0);
    for vid in vids {
        let mut station = Station::new(number, origin, inet::now());
        station.sticky = sticky;
        bridge.put(mac, vid, station, how)?;
    }
    Ok(())
}

/// Forgets every station of a bridge, or of a port, that is not this machine.
fn flush(link: &Link, body: &NeighborBody, attributes: &Attributes) -> Result<()> {
    let known = [nda::VLAN, nda::IFINDEX];
    if attributes.iter().any(|(kind, _)| !known.contains(&kind)) {
        return refuse(Errno::EOPNOTSUPP, "Unsupported attribute in flush request");
    }
    let vid = vlan_named(attributes)?;
    let (own, mut number, _) = table_of(&link.interface, body.flags & (SELF | MASTER))?;
    let bridge = bridge_of(&own).ok_or(Errno::EOPNOTSUPP)?;
    if let Some(index) = attributes.u32(nda::IFINDEX)? {
        let config = link.interface.net.config();
        let port = config.link(index).and_then(|link| link.interface.bridge());
        let there = port.filter(|(held, _)| Arc::ptr_eq(held, &own));
        number = there.ok_or(Errno::EINVAL)?.1;
    }
    bridge.sweep(|_, at, station| {
        !station.is_local() && (vid == 0 || vid == at) && (number == 0 || station.port == number)
    });
    Ok(())
}

/// `RTM_GETNEIGH` for one station.
pub(super) fn get_station(net: &Net, request: &Message, reply: Header) -> Result<Answer> {
    let (body, attributes) = parse::<NeighborBody>(request)?;
    let (mac, vid) = station_named(&attributes)?;
    let config = net.config();
    let master = attributes.u32(nda::MASTER)?;
    let Some(link) = config.link(master.unwrap_or(body.index as u32)) else {
        return refuse(Errno::ENODEV, "Unknown device ifindex");
    };
    let own = match (bridge_of(&link.interface), link.master) {
        (Some(_), _) => link.interface.clone(),
        (None, master) => config.link(master).ok_or(Errno::EINVAL)?.interface.clone(),
    };
    let bridge = bridge_of(&own).ok_or(Errno::EOPNOTSUPP)?;
    let found = bridge.station(mac, vid);
    let entry = found.and_then(|station| Entry::new(bridge, &own, (mac, vid), station));
    let Some(entry) = entry else {
        return refuse(Errno::ENOENT, "Fdb entry not found");
    };
    let mut writer = Writer::new(usize::MAX);
    entry.message(&mut writer, with(reply, kind::NEW_NEIGHBOR));
    Ok(Answer::Reply(writer.into_bytes()))
}
