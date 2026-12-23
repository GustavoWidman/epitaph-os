//! What only links of one kind have, `IFLA_LINKINFO`: making a link of a
//! kind, changing what is particular to it, and telling it.

use alloc::{sync::Arc, vec::Vec};

use abi::Errno;
use cred::Capability;
use net::{
    netlink::{
        ifla, ifla_br, ifla_brport, ifla_macvlan, ifla_tun, ifla_vlan, info, AttributeWriter,
        Attributes, LinkBody,
    },
    tun::flags,
    wire::ethernet::{ethertype, Mac},
};

use super::{
    link::{wanted, Wants},
    request::{refuse, Result},
    tunnel,
};
use crate::{
    namespace::Net,
    netdev::{
        self,
        above::bridge_of,
        bridge::{self, Bridge, Layout, Setting, PORT_SETTINGS, SETTINGS, SWITCHES},
        config::{Link, Origin},
        dummy, links,
        macvlan::{self, mode, Macvlan},
        tun::Tun,
        tunnel::Flavor,
        veth,
        vlan::{self, Vlan},
        wireguard, Interface, Kind, Port, What, ETHERNET_MTU,
    },
    process::cred,
};

/// The number in `bytes`, of `size` bytes: `ERANGE` if it is shorter.
fn number(bytes: &[u8], size: usize) -> Result<u64> {
    let bytes = bytes.get(..size).ok_or(Errno::ERANGE)?;
    let mut whole = [0; 8];
    match cfg!(target_endian = "little") {
        true => whole[..size].copy_from_slice(bytes),
        false => whole[8 - size..].copy_from_slice(bytes),
    }
    Ok(u64::from_ne_bytes(whole))
}

fn put(out: &mut AttributeWriter, setting: &Setting, value: u64) {
    match setting.size {
        1 => out.u8(setting.kind, value as u8),
        2 => out.u16(setting.kind, value as u16),
        4 => out.u32(setting.kind, value as u32),
        _ => out.bytes(setting.kind, &value.to_ne_bytes()),
    }
}

/// The interface `IFLA_LINK` names, which a new one stands on.
fn lower(net: &Net, attributes: &Attributes) -> Result<Link> {
    let Some(index) = attributes.u32(ifla::LINK)? else {
        return refuse(Errno::EINVAL, "link not specified");
    };
    match net.config().link(index) {
        Some(link) => Ok(link.clone()),
        None => refuse(Errno::ENODEV, "link does not exist"),
    }
}

/// Makes a link of `kind` in `place`, as a request in `net` describes it.
/// `EOPNOTSUPP` for a kind there is not.
pub(super) fn create(
    (net, place): (&Net, &Net),
    body: &LinkBody,
    attributes: &Attributes,
    kind: &[u8],
    origin: Origin,
) -> Result<Arc<Interface>> {
    let linkinfo = attributes.nested(ifla::LINKINFO);
    let data = linkinfo.and_then(|linkinfo| linkinfo.nested(info::DATA));
    let usual = |name, mac, mtu| Wants { name, mac, mtu };
    let (port, wanted) = match kind {
        b"dummy" => {
            let usual = usual(b"dummy%d", veth::random_mac(), ETHERNET_MTU);
            (dummy::port(), wanted(body, attributes, usual)?)
        }
        b"bridge" => {
            let chosen = attributes.get(ifla::ADDRESS).is_some();
            let usual = usual(b"bridge%d", veth::random_mac(), ETHERNET_MTU);
            let port = bridge::port(chosen);
            if let (Some(data), Some(bridge)) = (&data, bridge_of(&port)) {
                change_bridge(bridge, data)?;
            }
            (port, wanted(body, attributes, usual)?)
        }
        b"vlan" => {
            let Some(data) = data else {
                return refuse(Errno::EINVAL, "VLAN properties not specified");
            };
            let Some(id) = data.u16(ifla_vlan::ID)? else {
                return refuse(Errno::EINVAL, "VLAN id not specified");
            };
            if id > 4094 {
                return refuse(Errno::ERANGE, "Invalid VLAN id");
            }
            let protocol = data.array(ifla_vlan::PROTOCOL)?.map(u16::from_be_bytes);
            let protocol = protocol.unwrap_or(ethertype::VLAN);
            if !matches!(protocol, ethertype::VLAN | ethertype::QINQ) {
                return refuse(Errno::EPROTONOSUPPORT, "Invalid VLAN protocol");
            }
            let lower = lower(net, attributes)?;
            if lower.interface.kind != Kind::Ethernet {
                return refuse(Errno::EOPNOTSUPP, "VLANs not supported on device");
            }
            let own_mac = attributes
                .get(ifla::ADDRESS)
                .is_some_and(|mac| Mac::from_slice(mac) != lower.interface.mac);
            let flags = vlan_flags(&data)?.map_or(vlan::REORDER_HEADER, |(flags, mask)| {
                vlan::REORDER_HEADER & !mask | flags & mask
            });
            let usual = usual(b"vlan%d", lower.interface.mac, lower.mtu);
            let port = vlan::port(&lower.interface.port, protocol, id, flags, own_mac);
            (port, wanted(body, attributes, usual)?)
        }
        b"macvlan" => {
            let lower = lower(net, attributes)?;
            let wants = match &data {
                Some(data) => macvlan_mode(data)?,
                None => None,
            };
            let wants = wants.unwrap_or(mode::VEPA);
            // One on another is a station of the same link.
            let below = match lower.interface.what() {
                What::Macvlan(macvlan) => macvlan.lower.clone(),
                _ => lower.interface.port.clone(),
            };
            if below.kind != Kind::Ethernet {
                return Err(Errno::EINVAL.into());
            }
            let mac = match wants {
                mode::PASSTHRU => lower.interface.mac,
                _ => veth::random_mac(),
            };
            let usual = usual(b"macvlan%d", mac, lower.mtu);
            (
                macvlan::port(&below, wants),
                wanted(body, attributes, usual)?,
            )
        }
        // Its sockets stay in `net`, wherever the link goes.
        b"wireguard" => {
            let usual = usual(b"wireguard%d", Mac::ZERO, wireguard::MTU);
            wireguard::settings::asked()?;
            (wireguard::port(net)?, wanted(body, attributes, usual)?)
        }
        b"tun" => {
            let why = "tun/tap creation via rtnetlink is not supported.";
            return refuse(Errno::EOPNOTSUPP, why);
        }
        _ => return refuse(Errno::EOPNOTSUPP, "Unknown device type"),
    };
    match links::add(place, &port, &wanted, Some(origin)) {
        Err(Errno::EEXIST) if kind == b"vlan" && place.config().free_name(wanted.name).is_ok() => {
            refuse(Errno::EEXIST, "VLAN device already exists")
        }
        added => Ok(added?),
    }
}

/// Makes a tunnel in `place`, whose outer packets are those of `below`.
pub(super) fn create_tunnel(
    (below, place): (&Net, &Net),
    body: &LinkBody,
    attributes: &Attributes,
    flavor: Flavor,
    origin: Origin,
) -> Result<Arc<Interface>> {
    let linkinfo = attributes.nested(ifla::LINKINFO);
    let data = linkinfo.and_then(|linkinfo| linkinfo.nested(info::DATA));
    let settings = tunnel::settings(flavor, data.as_ref(), None)?;
    let port = netdev::tunnel::port(below, flavor, settings);
    let mtu = match port.what() {
        What::Tunnel(tunnel) => tunnel.usual_mtu(),
        _ => ETHERNET_MTU,
    };
    let usual = Wants {
        name: flavor.pattern(),
        mac: match port.kind {
            Kind::Ethernet => veth::random_mac(),
            _ => Mac::ZERO,
        },
        mtu,
    };
    let mut wanted = wanted(body, attributes, usual)?;
    wanted.mtu = wanted.mtu.clamp(port.min_mtu(), port.max_mtu);
    Ok(links::add(place, &port, &wanted, Some(origin))?)
}

/// `struct ifla_vlan_flags`: the flags and which of them count.
fn vlan_flags(data: &Attributes) -> Result<Option<(u32, u32)>> {
    if data.get(ifla_vlan::EGRESS_QOS).is_some() || data.get(ifla_vlan::INGRESS_QOS).is_some() {
        return Err(Errno::EOPNOTSUPP.into());
    }
    let Some([a, b, c, d, rest @ ..]) = data.array::<8>(ifla_vlan::FLAGS)? else {
        return Ok(None);
    };
    let (flags, mask) = (u32::from_ne_bytes([a, b, c, d]), u32::from_ne_bytes(rest));
    if !flags & mask & vlan::REORDER_HEADER != 0 {
        return refuse(Errno::EOPNOTSUPP, "Packet sockets see no VLAN tags");
    }
    if flags & mask & !vlan::SETTABLE != 0 {
        return refuse(Errno::EINVAL, "Invalid VLAN flags");
    }
    Ok(Some((flags, mask)))
}

fn macvlan_mode(data: &Attributes) -> Result<Option<u32>> {
    let flags = data.u16(ifla_macvlan::FLAGS)?;
    let known = [ifla_macvlan::MODE, ifla_macvlan::FLAGS];
    let other = data.iter().any(|(kind, _)| !known.contains(&kind));
    if other || flags.is_some_and(|flags| flags != 0) {
        return Err(Errno::EOPNOTSUPP.into());
    }
    match data.u32(ifla_macvlan::MODE)? {
        Some(mode::PRIVATE | mode::VEPA | mode::BRIDGE | mode::PASSTHRU) | None => {}
        Some(_) => return Err(Errno::EINVAL.into()),
    }
    Ok(data.u32(ifla_macvlan::MODE)?)
}

/// Changes what is particular to the kind of `interface`: `EOPNOTSUPP` for a
/// kind that has nothing to change, or that it is not.
pub(super) fn change(interface: &Interface, linkinfo: &Attributes) -> Result<()> {
    if let Some(data) = linkinfo.nested(info::DATA) {
        let kind = linkinfo.string(info::KIND);
        if kind.is_none() || kind != interface.what().name().map(str::as_bytes) {
            return Err(Errno::EOPNOTSUPP.into());
        }
        match interface.what() {
            What::Bridge(bridge) => change_bridge(bridge, &data)?,
            What::Vlan(vlan) => {
                if let Some((flags, mask)) = vlan_flags(&data)? {
                    vlan.set_flags(flags, mask);
                }
            }
            What::Tunnel(held) => {
                held.net.require(Capability::NetAdmin)?;
                let next = tunnel::settings(held.flavor, Some(&data), Some(&held.settings()))?;
                tunnel::change_tunnel(interface, held, next)?;
            }
            What::Macvlan(macvlan) => {
                let alone = |mode| mode == mode::PASSTHRU;
                match macvlan_mode(&data)? {
                    Some(mode) if alone(mode) != alone(macvlan.mode()) => {
                        return Err(Errno::EINVAL.into())
                    }
                    Some(mode) => macvlan.set_mode(mode),
                    None => {}
                }
            }
            _ => return Err(Errno::EOPNOTSUPP.into()),
        }
    }
    if let Some(data) = linkinfo.nested(info::SLAVE_DATA) {
        let (bridge, _) = interface.bridge().ok_or(Errno::EOPNOTSUPP)?;
        let kind = linkinfo.string(info::SLAVE_KIND);
        if kind.is_some_and(|kind| kind != b"bridge") {
            return Err(Errno::EOPNOTSUPP.into());
        }
        change_port(&bridge, interface, &data)?;
    }
    Ok(())
}

fn change_bridge(bridge: &Bridge, data: &Attributes) -> Result<()> {
    if data.get(ifla_br::FDB_FLUSH).is_some() {
        bridge.sweep(|_, _, station| !station.stays());
    }
    if data.iter().all(|(kind, _)| kind == ifla_br::FDB_FLUSH) {
        return Ok(());
    }
    let mut values = Vec::new();
    for (kind, bytes) in data.iter() {
        if kind == ifla_br::FDB_FLUSH {
            continue;
        }
        let setting = SETTINGS.iter().find(|setting| setting.kind == kind);
        let setting = setting.ok_or(Errno::EOPNOTSUPP)?;
        let value = match kind {
            ifla_br::VLAN_PROTOCOL => {
                let bytes = bytes.first_chunk().ok_or(Errno::ERANGE)?;
                u64::from(u16::from_be_bytes(*bytes))
            }
            _ => number(bytes, setting.size)?,
        };
        values.push((kind, value));
    }
    // Whatever order the request has them in: some depend on others.
    let place = |kind| SETTINGS.iter().position(|setting| setting.kind == kind);
    values.sort_by_key(|&(kind, _)| place(kind));
    // The mode may change in the request that stops the protocol.
    let stops = values.contains(&(ifla_br::STP_STATE, 0));
    bridge.change(|layout| {
        if stops {
            layout.set(ifla_br::STP_STATE, 0)?;
        }
        for (kind, value) in &values {
            layout.set(*kind, *value)?;
        }
        Ok(())
    })?;
    Ok(())
}

/// Changes the port `port` of the bridge `bridge` as `IFLA_BRPORT_*` say.
pub(super) fn change_port(bridge: &Port, port: &Port, data: &Attributes) -> Result<()> {
    let bridge = bridge_of(bridge).ok_or(Errno::EOPNOTSUPP)?;
    let (_, number_there) = port.bridge().ok_or(Errno::EINVAL)?;
    let mut values = Vec::new();
    for (kind, bytes) in data.iter() {
        let size = match PORT_SETTINGS.iter().find(|setting| setting.kind == kind) {
            Some(setting) => setting.size,
            None if kind == ifla_brport::FLUSH => {
                bridge.sweep(|_, _, s| s.port == number_there && !s.stays());
                continue;
            }
            None => 1,
        };
        values.push((kind, number(bytes, size)?));
    }
    bridge.change(|layout| {
        let at = layout.find(port).ok_or(Errno::EINVAL)?;
        for (kind, value) in &values {
            if *kind == ifla_brport::STATE {
                layout.set_state(at, *value as u8)?;
            } else {
                layout.set_port(at, *kind, *value)?;
            }
        }
        Ok(())
    })?;
    port.announce();
    Ok(())
}

/// Writes `IFLA_LINKINFO`: the kind of `interface` and what is particular to
/// it, and to a port of the bridge it is one of.
pub(super) fn describe(out: &mut AttributeWriter, interface: &Interface) {
    let what = interface.what();
    let master = interface.bridge();
    if what.name().is_none() && master.is_none() {
        return;
    }
    out.nested(ifla::LINKINFO, |out| {
        if let Some(name) = what.name() {
            out.string(info::KIND, name.as_bytes());
        }
        match what {
            What::Bridge(bridge) => out.nested(info::DATA, |out| bridge_data(out, bridge)),
            What::Vlan(vlan) => out.nested(info::DATA, |out| vlan_data(out, vlan)),
            What::Macvlan(macvlan) => out.nested(info::DATA, |out| macvlan_data(out, macvlan)),
            What::Tun(tun) => out.nested(info::DATA, |out| tun_data(out, tun)),
            What::Tunnel(held) => out.nested(info::DATA, |out| tunnel::describe(out, held)),
            _ => {}
        }
        if let Some((bridge, _)) = &master {
            if let Some(bridge) = bridge_of(bridge) {
                out.string(info::SLAVE_KIND, b"bridge");
                out.nested(info::SLAVE_DATA, |out| {
                    port_data(out, bridge, &bridge.layout(), interface);
                });
            }
        }
    });
}

fn vlan_data(out: &mut AttributeWriter, vlan: &Vlan) {
    out.bytes(ifla_vlan::PROTOCOL, &vlan.protocol.to_be_bytes());
    out.u16(ifla_vlan::ID, vlan.id);
    out.words(ifla_vlan::FLAGS, &[vlan.flags(), u32::MAX]);
}

fn macvlan_data(out: &mut AttributeWriter, macvlan: &Macvlan) {
    out.u32(ifla_macvlan::MODE, macvlan.mode());
    out.u16(ifla_macvlan::FLAGS, 0);
}

fn tun_data(out: &mut AttributeWriter, tun: &Tun) {
    let set = tun.flags();
    let has = |flag| u8::from(set & flag != 0);
    let names = cred().user_ns.clone();
    out.u8(ifla_tun::TYPE, tun.mode() as u8);
    if let Some(owner) = tun.owner() {
        out.u32(ifla_tun::OWNER, names.shown_uid(owner));
    }
    if let Some(group) = tun.group() {
        out.u32(ifla_tun::GROUP, names.shown_gid(group));
    }
    out.u8(ifla_tun::PI, u8::from(set & flags::NO_PI == 0));
    out.u8(ifla_tun::VNET_HDR, has(flags::VNET_HDR));
    out.u8(ifla_tun::PERSIST, has(flags::PERSIST));
    out.u8(ifla_tun::MULTI_QUEUE, has(flags::MULTI_QUEUE));
    if set & flags::MULTI_QUEUE != 0 {
        let (enabled, disabled) = tun.count_queues();
        out.u32(ifla_tun::NUM_QUEUES, enabled as u32);
        out.u32(ifla_tun::NUM_DISABLED_QUEUES, disabled as u32);
    }
}

fn bridge_data(out: &mut AttributeWriter, bridge: &Bridge) {
    let layout = bridge.layout();
    for setting in &SETTINGS {
        match setting.kind {
            ifla_br::VLAN_PROTOCOL => {
                let protocol = layout.get(setting.kind) as u16;
                out.bytes(setting.kind, &protocol.to_be_bytes());
            }
            kind => put(out, setting, bridge.shown(&layout, kind)),
        }
    }
    let report = bridge.report(&layout);
    out.bytes(ifla_br::ROOT_ID, &report.root);
    out.bytes(ifla_br::BRIDGE_ID, &layout.id());
    out.u16(ifla_br::ROOT_PORT, report.root_port);
    out.u32(ifla_br::ROOT_PATH_COST, report.cost);
    out.u8(ifla_br::TOPOLOGY_CHANGE, report.change.into());
    out.u8(ifla_br::TOPOLOGY_CHANGE_DETECTED, report.detected.into());
    for (timer, left) in [
        (ifla_br::HELLO_TIMER, report.hello),
        (ifla_br::TCN_TIMER, report.notice),
        (ifla_br::TOPOLOGY_CHANGE_TIMER, report.settled),
        (ifla_br::GC_TIMER, 0),
    ] {
        out.bytes(timer, &left.to_ne_bytes());
    }
    out.bytes(ifla_br::GROUP_ADDR, &bridge::GROUP_ADDRESS.0);
    out.u32(ifla_br::FDB_N_LEARNED, bridge.count_learned() as u32);
}

/// Writes the `IFLA_BRPORT_*` of `port`.
pub(super) fn port_data(out: &mut AttributeWriter, bridge: &Bridge, layout: &Layout, port: &Port) {
    let Some(at) = layout.find(port) else {
        return;
    };
    let (held, member) = (&layout.switch.ports[at], &layout.members[at]);
    out.u8(ifla_brport::STATE, held.state as u8);
    for setting in &PORT_SETTINGS {
        put(out, setting, member.get(setting.kind));
    }
    for (flag, kind, _) in SWITCHES {
        out.u8(kind, held.flags.has(flag).into());
    }
    let report = bridge.port_report(layout, at);
    out.bytes(ifla_brport::ROOT_ID, &report.root);
    out.bytes(ifla_brport::BRIDGE_ID, &report.bridge);
    out.u16(ifla_brport::DESIGNATED_PORT, report.port);
    out.u16(ifla_brport::DESIGNATED_COST, report.cost as u16);
    out.u16(ifla_brport::ID, member.id(held.number));
    out.u16(ifla_brport::NO, held.number);
    out.u8(ifla_brport::TOPOLOGY_CHANGE_ACK, report.acknowledge.into());
    out.u8(ifla_brport::CONFIG_PENDING, report.pending.into());
    for (timer, left) in [
        (ifla_brport::MESSAGE_AGE_TIMER, report.aged),
        (ifla_brport::FORWARD_DELAY_TIMER, report.forward),
        (ifla_brport::HOLD_TIMER, report.hold),
    ] {
        out.bytes(timer, &left.to_ne_bytes());
    }
}
