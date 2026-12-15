//! The requests about links: reading, changing, making, moving and deleting
//! them.

use alloc::{sync::Arc, vec::Vec};

use abi::{
    socket::{AF_INET6, AF_UNSPEC},
    Errno,
};
use net::{
    conf::{Whose, V6},
    netlink::{
        flags as nlm, ifla, info as info_kind, kind, AttributeWriter, Attributes, Body, Header,
        LinkBody, Message, Writer,
    },
    wire::ethernet::Mac,
};

use super::{
    info,
    request::{check_filter, parse, parse_filter, refuse, unsupported, with, Answer, Dump, Result},
    Rights,
};
use crate::{
    fs::nsfs::NsFile,
    namespace::{Namespace, Net, NetNs},
    netdev::{
        config::{Config, Draft, Link, Origin, MOST_ALIAS, QUEUE_LEN},
        flags,
        links::{self, Wanted},
        veth, Interface, Kind, What, ETHERNET_MTU, MIN_MTU, NAME_SIZE,
    },
    process::{self, current, Pid},
};

/// `IF_OPER_*`.
const OPER_UNKNOWN: u8 = 0;
const OPER_DOWN: u8 = 2;
const OPER_UP: u8 = 6;

/// The largest super-segment a link takes, and the most segments in one.
const LARGEST_SEGMENT: u32 = 65536;
const MOST_SEGMENTS: u32 = 65535;

/// The attributes this kernel has a meaning for.
const KNOWN: [u16; 16] = [
    ifla::ADDRESS,
    ifla::IFNAME,
    ifla::MTU,
    ifla::LINK,
    ifla::MASTER,
    ifla::TXQLEN,
    ifla::LINKINFO,
    ifla::NET_NS_PID,
    ifla::NET_NS_FD,
    ifla::IFALIAS,
    ifla::AF_SPEC,
    ifla::EXT_MASK,
    ifla::GROUP,
    // One queue does here what more do elsewhere.
    ifla::NUM_TX_QUEUES,
    ifla::NUM_RX_QUEUES,
    ifla::BROADCAST,
];

fn check(attributes: &Attributes) -> Result<()> {
    let unknown = |(kind, _)| !KNOWN.contains(&kind);
    let broadcast = attributes.get(ifla::BROADCAST);
    if attributes.iter().any(unknown) || broadcast.is_some_and(|mac| mac != Mac::BROADCAST.0) {
        return Err(Errno::EOPNOTSUPP.into());
    }
    Ok(())
}

/// `IFLA_INET6_*` in the part of `IFLA_AF_SPEC` that is IPv6's.
const INET6_FLAGS: u16 = 1;
const INET6_ADDR_GEN_MODE: u16 = 8;
/// `IF_READY`.
const INET6_READY: u32 = 0x8000_0000;

/// How IPv6 addresses form on the link, if `IFLA_AF_SPEC` says it, which is
/// all of it that can be set.
fn address_mode(attributes: &Attributes) -> Result<Option<i32>> {
    let Some(spec) = attributes.nested(ifla::AF_SPEC) else {
        return Ok(None);
    };
    let Some(v6) = spec.nested(AF_INET6 as u16) else {
        return match spec.iter().next() {
            Some(_) => Err(Errno::EOPNOTSUPP.into()),
            None => Ok(None),
        };
    };
    if v6.iter().any(|(kind, _)| kind != INET6_ADDR_GEN_MODE) {
        return Err(Errno::EOPNOTSUPP.into());
    }
    Ok(v6.u8(INET6_ADDR_GEN_MODE)?.map(i32::from))
}

/// The name `IFLA_IFNAME` gives, if it gives one.
fn name<'a>(attributes: &Attributes<'a>) -> Result<Option<&'a [u8]>> {
    match attributes.string(ifla::IFNAME) {
        Some(name) if name.len() >= NAME_SIZE => Err(Errno::ERANGE.into()),
        name => Ok(name.filter(|name| !name.is_empty())),
    }
}

fn mac(attributes: &Attributes) -> Result<Option<Mac>> {
    match attributes.get(ifla::ADDRESS) {
        None => Ok(None),
        Some(bytes) if bytes.len() < 6 => Err(Errno::EINVAL.into()),
        Some(bytes) => Ok(Some(Mac::from_slice(bytes))),
    }
}

/// The link `index` names, or the attribute `IFLA_IFNAME` when it is not
/// positive: `EINVAL` when neither does.
fn find<'a>(
    config: &'a Config,
    index: i32,
    attributes: &Attributes,
) -> core::result::Result<&'a Link, Errno> {
    if index > 0 {
        return config.link(index as u32).ok_or(Errno::ENODEV);
    }
    let name = attributes.string(ifla::IFNAME).ok_or(Errno::EINVAL)?;
    if name.len() >= NAME_SIZE {
        return Err(Errno::ERANGE);
    }
    config.link_named(name).ok_or(Errno::ENODEV)
}

/// The namespace a link goes to, by a process in it or by a descriptor of
/// it, for who has `rights` over it.
fn destination(rights: &Rights, attributes: &Attributes) -> Result<Option<NetNs>> {
    let net = if let Some(pid) = attributes.u32(ifla::NET_NS_PID)? {
        let process = process::find_here(pid as Pid).ok_or(Errno::ESRCH)?;
        let net = process.with_threads(|threads| {
            let namespaces = threads.first()?.user()?.live_namespaces()?;
            Some(namespaces.net.clone())
        });
        net.ok_or(Errno::ESRCH)?
    } else if let Some(fd) = attributes.u32(ifla::NET_NS_FD)? {
        let file = current().thread().files().get(fd as i32)?;
        let file = file.ops_as::<NsFile>().ok_or(Errno::EINVAL)?;
        match file.namespace() {
            Namespace::Net(net) => net.clone(),
            _ => return Err(Errno::EINVAL.into()),
        }
    } else {
        return Ok(None);
    };
    if !rights.over(&net) {
        return Err(Errno::EPERM.into());
    }
    Ok(Some(net))
}

pub(super) fn get(net: &Net, request: &Message, reply: Header) -> Result<Answer> {
    let (body, attributes) = parse::<LinkBody>(request)?;
    let config = net.config();
    let found = find(&config, body.index, &attributes)?;
    let mut writer = Writer::new(usize::MAX);
    let header = Header {
        kind: kind::NEW_LINK,
        ..reply
    };
    message(&mut writer, header, found, 0);
    Ok(Answer::Reply(writer.into_bytes()))
}

/// Writes the message `header` names about `link`.
pub(super) fn message(writer: &mut Writer, header: Header, link: &Link, change: u32) -> bool {
    let interface = &link.interface;
    let body = LinkBody {
        family: AF_UNSPEC as u8,
        hardware: interface.kind.hardware_type(),
        index: link.index() as i32,
        flags: link.all_flags(),
        change,
    };
    writer.message(header, &body, |out| {
        out.string(ifla::IFNAME, interface.name.as_bytes());
        out.u32(ifla::TXQLEN, link.queue_len);
        out.u8(ifla::OPERSTATE, operational_state(link));
        out.u8(ifla::LINKMODE, 0);
        out.u32(ifla::MTU, link.mtu as u32);
        // `lo` takes any MTU, which Linux shows as no bounds.
        let (least, most) = match interface.kind {
            Kind::Loopback => (0, 0),
            _ => (MIN_MTU as u32, interface.max_mtu as u32),
        };
        out.u32(ifla::MIN_MTU, least);
        out.u32(ifla::MAX_MTU, most);
        out.u32(ifla::GROUP, link.group);
        out.u32(ifla::PROMISCUITY, link.promiscuity);
        out.u32(ifla::ALLMULTI, link.all_multicast);
        out.u32(ifla::NUM_TX_QUEUES, 1);
        out.u32(ifla::GSO_MAX_SEGS, MOST_SEGMENTS);
        out.u32(ifla::GSO_MAX_SIZE, LARGEST_SEGMENT);
        out.u32(ifla::NUM_RX_QUEUES, 1);
        out.u8(ifla::CARRIER, interface.carrier().into());
        out.string(ifla::QDISC, b"noqueue");
        if link.master != 0 {
            out.u32(ifla::MASTER, link.master);
        }
        if !link.alias.is_empty() {
            out.string(ifla::IFALIAS, &link.alias);
        }
        match interface.kind {
            Kind::Bare => {}
            kind => {
                let everybody = match kind {
                    Kind::Loopback => Mac::ZERO,
                    _ => Mac::BROADCAST,
                };
                out.bytes(ifla::ADDRESS, &interface.mac.0);
                out.bytes(ifla::BROADCAST, &everybody.0);
            }
        }
        let other = match interface.what() {
            What::Vlan(vlan) => vlan.lower.interface(),
            What::Macvlan(macvlan) => macvlan.lower.interface(),
            _ => interface.peer().and_then(|peer| peer.interface()),
        };
        if let Some(other) = other {
            out.u32(ifla::LINK, other.index);
            if other.net != interface.net {
                out.u32(ifla::LINK_NETNSID, interface.net.number_of(&other.net));
            }
        }
        info::describe(out, interface);
        stats(out, link);
        out.nested(ifla::AF_SPEC, |out| {
            out.nested(AF_INET6 as u16, |out| {
                let ready = if link.is_up() { INET6_READY } else { 0 };
                out.u32(INET6_FLAGS, ready);
                let mode = link.conf6.get(V6::AddrGenMode);
                out.u8(INET6_ADDR_GEN_MODE, mode as u8);
            });
        });
    })
}

/// `IFLA_OPERSTATE`.
pub(super) fn operational_state(link: &Link) -> u8 {
    match link.interface.what() {
        // Those that know nothing of a link say nothing of it.
        _ if link.interface.kind == Kind::Loopback => OPER_UNKNOWN,
        What::Dummy if link.is_up() => OPER_UNKNOWN,
        _ if !link.is_up() || !link.interface.carrier() => OPER_DOWN,
        _ => OPER_UP,
    }
}

/// `struct rtnl_link_stats64`, and the same in 32 bits.
fn stats(out: &mut AttributeWriter, link: &Link) {
    let stats = link.interface.stats();
    let mut counts = [0u64; 25];
    counts[..9].copy_from_slice(&[
        stats.rx_packets,
        stats.tx_packets,
        stats.rx_bytes,
        stats.tx_bytes,
        stats.rx_errors,
        stats.tx_errors,
        stats.rx_dropped,
        stats.tx_dropped,
        stats.rx_multicast,
    ]);
    let bytes: Vec<u8> = counts.iter().flat_map(|c| c.to_ne_bytes()).collect();
    out.bytes(ifla::STATS64, &bytes);
    let words: Vec<u32> = counts[..24].iter().map(|&c| c as u32).collect();
    out.words(ifla::STATS, &words);
}

pub(super) fn dump(net: &Net, strict: bool, request: &Message, mut header: Header) -> Result<Dump> {
    let (body, attributes) = parse_filter::<LinkBody>(request, strict)?;
    let known = [ifla::EXT_MASK, ifla::MASTER, ifla::LINKINFO];
    check_filter(&attributes, &known, strict)?;
    if strict && (body.hardware, body.flags, body.change) != (0, 0, 0) {
        let why = "Invalid values in header for link dump request";
        return refuse(Errno::EINVAL, why);
    }
    if strict && body.index != 0 {
        let why = "Filter by device index not supported for link dumps";
        return refuse(Errno::EINVAL, why);
    }
    let master = attributes.u32(ifla::MASTER)?.unwrap_or(0);
    let of_kind = attributes.nested(ifla::LINKINFO);
    let of_kind = of_kind.and_then(|of| of.string(info_kind::KIND));
    if master != 0 || of_kind.is_some() {
        header.flags |= nlm::DUMP_FILTERED;
    }
    let mut links = net.config().links.clone();
    links.retain(|link| {
        let what = link.interface.what().name().map(str::as_bytes);
        (master == 0 || link.master == master) && (of_kind.is_none() || what == of_kind)
    });
    Ok(Dump::new(header, links, |writer, header, link| {
        message(writer, with(header, kind::NEW_LINK), link, 0)
    }))
}

/// Sets the flags of link `index` as `body` asks.
fn set_flags(draft: &mut Draft, index: u32, body: &LinkBody) -> Result<()> {
    if body.flags == 0 && body.change == 0 {
        return Ok(());
    }
    let held = draft.config().link(index).map_or(0, |link| link.flags);
    let mask = match body.change {
        0 => u32::MAX,
        mask => mask,
    };
    let wanted = body.flags & mask | held & !mask;
    Ok(draft.set_flags(index, wanted & flags::SETTABLE)?)
}

/// What a request changes of a link beside its flags, its master and what
/// only its kind has.
struct Edit<'a> {
    name: Option<&'a [u8]>,
    mac: Option<Mac>,
    mtu: Option<u32>,
    group: Option<u32>,
    alias: Option<&'a [u8]>,
    queue_len: Option<u32>,
    address_mode: Option<i32>,
}

impl<'a> Edit<'a> {
    fn new(attributes: &Attributes<'a>) -> Result<Edit<'a>> {
        check(attributes)?;
        Ok(Edit {
            name: name(attributes)?,
            mac: mac(attributes)?,
            mtu: attributes.u32(ifla::MTU)?,
            group: attributes.u32(ifla::GROUP)?,
            alias: attributes.string(ifla::IFALIAS),
            queue_len: attributes.u32(ifla::TXQLEN)?,
            address_mode: address_mode(attributes)?,
        })
    }

    fn apply(&self, draft: &mut Draft, index: u32) -> Result<()> {
        if let Some(mac) = self.mac {
            draft.set_mac(index, mac)?;
        }
        if let Some(mtu) = self.mtu {
            draft.set_mtu(index, mtu as usize)?;
        }
        if let Some(group) = self.group {
            draft.set_group(index, group)?;
        }
        if let Some(name) = self.name {
            draft.rename(index, name)?;
        }
        if let Some(alias) = self.alias {
            draft.set_alias(index, alias)?;
        }
        if let Some(len) = self.queue_len {
            draft.set_queue_len(index, len)?;
        }
        if let Some(mode) = self.address_mode {
            draft.configure_v6(Whose::Interface(index), V6::AddrGenMode, mode)?;
        }
        Ok(())
    }
}

/// `RTM_SETLINK`, and `RTM_NEWLINK`, which makes a link that is not there.
pub(super) fn set(net: &Net, rights: &Rights, request: &Message, origin: Origin) -> Result<()> {
    let (body, attributes) = parse::<LinkBody>(request)?;
    if body.index < 0 {
        return Err(Errno::EINVAL.into());
    }
    let config = net.config();
    let asked = request.header.flags;
    let new = request.header.kind == kind::NEW_LINK;
    let found = match find(&config, body.index, &attributes) {
        Err(Errno::ENODEV | Errno::EINVAL) if new && asked & nlm::CREATE != 0 => {
            return create(net, rights, &body, &attributes, origin)
        }
        Err(Errno::EINVAL) if new => {
            let group = attributes.u32(ifla::GROUP)?.ok_or(Errno::ENODEV)?;
            return set_group(net, &config, group, &body, &attributes, origin);
        }
        found => found?,
    };
    if new && asked & nlm::EXCL != 0 {
        return Err(Errno::EEXIST.into());
    }
    if new && asked & nlm::REPLACE != 0 {
        return Err(Errno::EOPNOTSUPP.into());
    }
    let edit = Edit::new(&attributes)?;
    if let Some(linkinfo) = attributes.nested(ifla::LINKINFO).filter(|_| new) {
        info::change(&found.interface, &linkinfo)?;
    }
    let mut interface = found.interface.clone();
    let target = destination(rights, &attributes)?;
    let mut net = net;
    if let Some(target) = target.as_deref().filter(|target| **target != *net) {
        interface = links::relocate(&interface, target, edit.name, origin)?;
        net = target;
    }
    let index = interface.index;
    net.change_from(Some(origin), |draft| edit.apply(draft, index))?;
    if let Some(master) = attributes.u32(ifla::MASTER)? {
        join(net, &interface, master)?;
    }
    net.change_from(Some(origin), |draft| set_flags(draft, index, &body))
}

/// Makes `interface` a port of the bridge `master`, or of none for zero.
fn join(net: &Net, interface: &Interface, master: u32) -> Result<()> {
    if master == 0 {
        links::release(interface);
        return Ok(());
    }
    let config = net.config();
    let master = config.link(master).ok_or(Errno::EINVAL)?;
    match links::enslave(interface, &master.interface) {
        Err(Errno::ELOOP) => refuse(Errno::ELOOP, "Can not enslave a bridge to a bridge"),
        joined => Ok(joined?),
    }
}

/// Changes every link of `group` alike.
fn set_group(
    net: &Net,
    config: &Config,
    group: u32,
    body: &LinkBody,
    attributes: &Attributes,
    origin: Origin,
) -> Result<()> {
    let mut edit = Edit::new(attributes)?;
    (edit.group, edit.name) = (None, None);
    let master = attributes.u32(ifla::MASTER)?;
    for link in config.links.iter().filter(|link| link.group == group) {
        let index = link.index();
        net.change_from(Some(origin), |draft| edit.apply(draft, index))?;
        if let Some(master) = master {
            join(net, &link.interface, master)?;
        }
        net.change_from(Some(origin), |draft| set_flags(draft, index, body))?;
    }
    Ok(())
}

/// What a new link of some kind is like where its request says nothing.
pub(super) struct Wants<'a> {
    pub name: &'a [u8],
    pub mac: Mac,
    pub mtu: usize,
}

/// What `body` and `attributes` want a new link to be like.
pub(super) fn wanted<'a>(
    body: &LinkBody,
    attributes: &Attributes<'a>,
    usual: Wants<'a>,
) -> Result<Wanted<'a>> {
    let edit = Edit::new(attributes)?;
    if edit.mac.is_some_and(|mac| !mac.is_unicast()) {
        return Err(Errno::EADDRNOTAVAIL.into());
    }
    let alias = edit.alias.unwrap_or_default();
    if alias.len() >= MOST_ALIAS {
        return Err(Errno::EINVAL.into());
    }
    Ok(Wanted {
        name: edit.name.unwrap_or(usual.name),
        index: (body.index > 0).then_some(body.index as u32),
        mac: edit.mac.unwrap_or(usual.mac),
        mtu: edit.mtu.map_or(usual.mtu, |mtu| mtu as usize),
        group: edit.group.unwrap_or(0),
        alias,
        queue_len: edit.queue_len.unwrap_or(QUEUE_LEN),
    })
}

/// Makes a link of the kind the request names, and does the rest of what it
/// asks; a link that cannot be as asked is not made.
fn create(
    net: &Net,
    rights: &Rights,
    body: &LinkBody,
    attributes: &Attributes,
    origin: Origin,
) -> Result<()> {
    let linkinfo = attributes.nested(ifla::LINKINFO);
    let Some(kind) = linkinfo.and_then(|linkinfo| linkinfo.string(info_kind::KIND)) else {
        return refuse(Errno::EOPNOTSUPP, "Unknown device type");
    };
    let target = destination(rights, attributes)?;
    let place = target.as_deref().unwrap_or(net);
    let made = match kind {
        b"veth" => create_veth(net, place, rights, body, attributes, origin)?,
        kind => info::create((net, place), body, attributes, kind, origin)?,
    };
    let finish = || {
        if let Some(mode) = address_mode(attributes)? {
            let whose = Whose::Interface(made.index);
            place.change(|draft| draft.configure_v6(whose, V6::AddrGenMode, mode))?;
        }
        place.change(|draft| set_flags(draft, made.index, body))?;
        match attributes.u32(ifla::MASTER)? {
            Some(master) if master != 0 => join(place, &made, master),
            _ => Ok(()),
        }
    };
    finish().inspect_err(|_| {
        let _ = links::delete(&made, None);
    })
}

/// Makes a `veth`, whose attributes hold a body and attributes for the other
/// end.
fn create_veth(
    net: &Net,
    place: &Net,
    rights: &Rights,
    body: &LinkBody,
    attributes: &Attributes,
    origin: Origin,
) -> Result<Arc<Interface>> {
    let usual = || Wants {
        name: b"veth%d",
        mac: veth::random_mac(),
        mtu: ETHERNET_MTU,
    };
    let one = wanted(body, attributes, usual())?;
    let linkinfo = attributes.nested(ifla::LINKINFO);
    let data = linkinfo.and_then(|linkinfo| linkinfo.nested(info_kind::DATA));
    let (peer_body, peer) = match data.and_then(|data| data.get(info_kind::PEER)) {
        None => (LinkBody::default(), &[][..]),
        Some(end) if end.len() < LinkBody::LEN => return Err(Errno::EINVAL.into()),
        Some(end) => (LinkBody::parse(end), &end[LinkBody::LEN..]),
    };
    let peer = Attributes::new(peer);
    unsupported(&peer, &[ifla::LINKINFO, ifla::MASTER])?;
    let other = wanted(&peer_body, &peer, usual())?;
    let peer_target = destination(rights, &peer)?;
    let peer_place = peer_target.as_deref().unwrap_or(net);
    let made = links::add_veth((place, one), (peer_place, other), origin)?;
    if let (Some(end), true) = (made.peer(), peer_body.flags & flags::UP != 0) {
        if let Some(end) = end.interface() {
            peer_place.change(|draft| set_flags(draft, end.index, &peer_body))?;
        }
    }
    Ok(made)
}

/// `RTM_DELLINK`.
pub(super) fn delete(net: &Net, request: &Message, origin: Origin) -> Result<()> {
    let (body, attributes) = parse::<LinkBody>(request)?;
    let config = net.config();
    if body.index <= 0 && attributes.get(ifla::IFNAME).is_none() {
        let group = attributes.u32(ifla::GROUP)?.ok_or(Errno::EINVAL)?;
        return delete_group(&config, group, origin);
    }
    let found = find(&config, body.index, &attributes)?;
    Ok(links::delete(&found.interface, Some(origin))?)
}

/// Deletes every link of `group`, or none if one of them cannot be.
fn delete_group(config: &Config, group: u32, origin: Origin) -> Result<()> {
    let links = config.links.iter().filter(|link| link.group == group);
    if links.clone().next().is_none() {
        return Err(Errno::ENODEV.into());
    }
    if links
        .clone()
        .any(|link| matches!(link.interface.what(), What::Card))
    {
        return Err(Errno::EOPNOTSUPP.into());
    }
    for link in links {
        // One may have gone with another.
        let _ = links::delete(&link.interface, Some(origin));
    }
    Ok(())
}
