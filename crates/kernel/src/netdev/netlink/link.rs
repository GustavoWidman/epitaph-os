//! The requests about links: reading, changing, making, moving and deleting
//! them.

use alloc::sync::Arc;

use abi::{
    socket::{AF_INET6, AF_UNSPEC},
    Errno,
};
use net::{
    conf::{Whose, V6},
    netlink::{
        flags as nlm, ifla, info as info_kind, kind, Attributes, Body, Header, LinkBody, Message,
        Writer,
    },
    wire::ethernet::Mac,
};

use super::{
    info, namespace,
    request::{check_filter, parse, parse_filter, refuse, unsupported, with, Answer, Dump, Result},
    stats, tunnel, Rights,
};
use crate::{
    namespace::{Net, NetNs},
    netdev::{
        config::{Config, Draft, Link, Origin, MOST_ALIAS, QUEUE_LEN},
        flags,
        links::{self, Wanted},
        veth, Interface, Kind, What, ETHERNET_MTU, NAME_SIZE,
    },
    walk::Walk,
};

/// The largest super-segment a link takes, and the most segments in one.
const LARGEST_SEGMENT: u32 = 65536;
const MOST_SEGMENTS: u32 = 65535;
/// The most that Linux lets the size be, on some kinds of link.
const LARGEST_EVER: u32 = 8 * MOST_SEGMENTS;

/// The limits of super-segments that a request can name: the attribute, its
/// value on every link, and the most that is no mistake.
const LIMITS: [(u16, u32, u32); 5] = [
    (ifla::GSO_MAX_SEGS, MOST_SEGMENTS, MOST_SEGMENTS),
    (ifla::GSO_MAX_SIZE, LARGEST_SEGMENT, LARGEST_EVER),
    (ifla::GRO_MAX_SIZE, LARGEST_SEGMENT, LARGEST_EVER),
    (ifla::GSO_IPV4_MAX_SIZE, LARGEST_SEGMENT, LARGEST_EVER),
    (ifla::GRO_IPV4_MAX_SIZE, LARGEST_SEGMENT, LARGEST_EVER),
];

/// The attributes this kernel has a meaning for.
const KNOWN: [u16; 17] = [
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
    ifla::LINK_NETNSID,
];

/// Refuses what this kernel cannot do. A limit of super-segments may be named
/// as it is, which who makes a link again from a report of it does.
fn check(attributes: &Attributes) -> Result<()> {
    for (kind, value, most) in LIMITS {
        match attributes.u32(kind)? {
            Some(asked) if asked > most => return Err(Errno::EINVAL.into()),
            Some(asked) if asked != value => return Err(Errno::EOPNOTSUPP.into()),
            _ => {}
        }
    }
    let limit = |kind| LIMITS.iter().any(|limit| limit.0 == kind);
    let unknown = |(kind, _)| !KNOWN.contains(&kind) && !limit(kind);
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

/// The link by index, then by name. Linux looks up both name attributes
/// in the same namespace, even on links with only a primary name.
fn find<'a>(
    config: &'a Config,
    index: i32,
    attributes: &Attributes,
) -> core::result::Result<&'a Link, Errno> {
    if index > 0 {
        return config.link(index as u32).ok_or(Errno::ENODEV);
    }
    let (name, limit) = if let Some(name) = attributes.string(ifla::IFNAME) {
        (name, NAME_SIZE)
    } else {
        const ALTIFNAMSIZ: usize = 128;
        (
            attributes.string(ifla::ALT_IFNAME).ok_or(Errno::EINVAL)?,
            ALTIFNAMSIZ,
        )
    };
    if name.len() >= limit {
        return Err(Errno::ERANGE);
    }
    config.link_named(name).ok_or(Errno::ENODEV)
}

/// The namespace a link goes to, for who has `rights` over it.
fn destination(rights: &Rights, attributes: &Attributes) -> Result<Option<NetNs>> {
    let net = namespace::named(attributes, ifla::NET_NS_PID, ifla::NET_NS_FD)?;
    if net.as_ref().is_some_and(|net| !rights.over(net)) {
        return Err(Errno::EPERM.into());
    }
    Ok(net)
}

/// RTEXT_FILTER_NAME_ONLY limits the reply to names and the link header.
fn names_only(attributes: &Attributes) -> Result<bool> {
    Ok(attributes.u32(ifla::EXT_MASK)?.unwrap_or(0) & (1 << 8) != 0)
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
    describe(&mut writer, header, found, 0, names_only(&attributes)?);
    Ok(Answer::Reply(writer.into_bytes()))
}

/// Writes the message `header` names about `link`.
pub(super) fn message(writer: &mut Writer, header: Header, link: &Link, change: u32) -> bool {
    describe(writer, header, link, change, false)
}

fn describe(
    writer: &mut Writer,
    header: Header,
    link: &Link,
    change: u32,
    names_only: bool,
) -> bool {
    let interface = &link.interface;
    let body = LinkBody {
        family: AF_UNSPEC as u8,
        hardware: interface.hardware_type(),
        index: link.index() as i32,
        flags: link.all_flags(),
        change,
    };
    writer.message(header, &body, |out| {
        out.string(ifla::IFNAME, interface.name.as_bytes());
        if names_only {
            return;
        }
        out.u32(ifla::TXQLEN, link.queue_len);
        out.u8(ifla::OPERSTATE, link.operational_state());
        out.u8(ifla::LINKMODE, 0);
        out.u32(ifla::MTU, link.mtu as u32);
        // `lo` takes any MTU, which Linux shows as no bounds.
        let (least, most) = match interface.kind {
            Kind::Loopback => (0, 0),
            _ => (interface.min_mtu() as u32, interface.max_mtu as u32),
        };
        out.u32(ifla::MIN_MTU, least);
        out.u32(ifla::MAX_MTU, most);
        out.u32(ifla::GROUP, link.group);
        out.u32(ifla::PROMISCUITY, link.promiscuity);
        out.u32(ifla::ALLMULTI, link.all_multicast);
        out.u32(ifla::NUM_TX_QUEUES, interface.tx_queues() as u32);
        for (kind, value, _) in LIMITS {
            out.u32(kind, value);
        }
        out.u32(ifla::TSO_MAX_SIZE, LARGEST_SEGMENT);
        out.u32(ifla::TSO_MAX_SEGS, MOST_SEGMENTS);
        out.u32(ifla::NUM_RX_QUEUES, interface.tx_queues() as u32);
        out.u8(ifla::CARRIER, interface.carrier().into());
        let (up, down) = interface.carrier_changes();
        out.u32(ifla::CARRIER_CHANGES, up.wrapping_add(down));
        out.u32(ifla::CARRIER_UP_COUNT, up);
        out.u32(ifla::CARRIER_DOWN_COUNT, down);
        out.string(ifla::QDISC, interface.qdisc_name(link.is_up()).as_bytes());
        if link.master != 0 {
            out.u32(ifla::MASTER, link.master);
        }
        if !link.alias.is_empty() {
            out.string(ifla::IFALIAS, &link.alias);
        }
        match interface.kind {
            Kind::Bare => {
                if let What::Tunnel(tunnel) = interface.what() {
                    let [local, remote] = tunnel.addresses();
                    out.bytes(ifla::ADDRESS, local.as_bytes());
                    out.bytes(ifla::BROADCAST, remote.as_bytes());
                }
            }
            kind => {
                let everybody = match kind {
                    Kind::Loopback => Mac::ZERO,
                    _ => Mac::BROADCAST,
                };
                out.bytes(ifla::ADDRESS, &interface.mac.0);
                out.bytes(ifla::BROADCAST, &everybody.0);
                if let Some(permanent) = interface.permanent_mac() {
                    out.bytes(ifla::PERM_ADDRESS, &permanent.0);
                }
            }
        }
        let other = match interface.what() {
            // Told even if there is none, as zero.
            What::Tunnel(tunnel) => Some((tunnel.settings().ends.link, tunnel.net.clone())),
            _ => interface
                .counterpart()
                .map(|other| (other.index, other.net.clone())),
        };
        if let Some((index, net)) = other {
            out.u32(ifla::LINK, index);
            if net != interface.net {
                out.u32(ifla::LINK_NETNSID, interface.net.number_of(&net));
            }
        }
        info::describe(out, interface);
        stats::describe(out, link);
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

pub(super) fn dump(strict: bool, request: &Message, mut header: Header) -> Result<Dump> {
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
    // No kind has a name as long as that of an interface.
    let of_kind = of_kind.map(|kind| kind[..kind.len().min(NAME_SIZE)].to_vec());
    let wanted = move |link: &Link| {
        let what = link.interface.what().name().map(str::as_bytes);
        (master == 0 || link.master == master) && (of_kind.is_none() || what == of_kind.as_deref())
    };
    let names = names_only(&attributes)?;
    let mut walk = Walk::default();
    let fill = move |_: &Net, config: &Config, writer: &mut Writer, header: Header| {
        let header = with(header, kind::NEW_LINK);
        Ok(walk.over(numbered(config), Some, |link| {
            !wanted(link) || describe(writer, header, link, 0, names)
        }))
    };
    Ok(Dump::of_config(header, |config| config.link_changes, fill))
}

/// The links of `config` with their indices, for a [`Walk`].
pub(super) fn numbered(config: &Config) -> impl Iterator<Item = (usize, &Link)> {
    let links = config.links.iter();
    links.map(|link| (link.index() as usize, link))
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

    /// Changes link `index` of `net`.
    fn make(&self, net: &Net, index: u32, origin: Origin) -> Result<()> {
        let edit = |draft: &mut Draft| self.apply(draft, index);
        match self.mac {
            Some(mac) => links::set_mac(net, index, mac, Some(origin), edit),
            None => net.change_from(Some(origin), edit),
        }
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
    unsupported(&attributes, &[ifla::LINK_NETNSID])?;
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
    edit.make(net, index, origin)?;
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
        edit.make(net, index, origin)?;
        if let Some(master) = master {
            join(net, &link.interface, master)?;
        }
        net.change_from(Some(origin), |draft| set_flags(draft, index, body))?;
        links::rest();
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
        not: &[],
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
        b"veth" => {
            unsupported(attributes, &[ifla::LINK_NETNSID])?;
            create_veth(net, place, rights, body, attributes, origin)?
        }
        kind => match tunnel::flavor(kind) {
            Some(flavor) => {
                let below = below(place, rights, attributes)?;
                let below = below.as_deref().unwrap_or(place);
                info::create_tunnel((below, place), body, attributes, flavor, origin)?
            }
            None => {
                unsupported(attributes, &[ifla::LINK_NETNSID])?;
                info::create((net, place), body, attributes, kind, origin)?
            }
        },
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

/// The namespace that `IFLA_LINK_NETNSID` names by its number in `place`, for
/// who has `rights` over it.
fn below(place: &Net, rights: &Rights, attributes: &Attributes) -> Result<Option<NetNs>> {
    let Some(number) = attributes.u32(ifla::LINK_NETNSID)? else {
        return Ok(None);
    };
    match namespace::numbered(place, number) {
        None => refuse(Errno::EINVAL, "Unknown network namespace id"),
        Some(net) if !rights.over(&net) => Err(Errno::EPERM.into()),
        net => Ok(net),
    }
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
    // It is a veth whatever its own IFLA_LINKINFO says, as netavark's does.
    unsupported(&peer, &[ifla::MASTER])?;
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
        links::rest();
    }
    Ok(())
}
