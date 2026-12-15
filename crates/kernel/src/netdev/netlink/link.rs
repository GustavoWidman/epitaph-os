//! The requests about links: reading, changing, making, moving and deleting
//! them.

use alloc::vec::Vec;

use abi::{socket::AF_UNSPEC, Errno};
use net::{
    netlink::{
        flags as nlm, ifla, info, kind, AttributeWriter, Attributes, Body, Header, LinkBody,
        Message, Writer,
    },
    wire::ethernet::Mac,
};

use super::{
    request::{check_filter, parse, parse_filter, refuse, unsupported, with, Answer, Dump, Result},
    Rights,
};
use crate::{
    fs::nsfs::NsFile,
    namespace::{Namespace, Net, NetNs},
    netdev::{
        config::{Config, Draft, Link, Origin},
        flags, ioctl,
        links::{self, Wanted},
        Kind, MIN_MTU, NAME_SIZE,
    },
    process::{self, current, Pid},
};

/// `IF_OPER_*`.
const OPER_UNKNOWN: u8 = 0;
const OPER_DOWN: u8 = 2;
const OPER_UP: u8 = 6;

/// The attributes this kernel has a meaning for.
const KNOWN: [u16; 8] = [
    ifla::ADDRESS,
    ifla::IFNAME,
    ifla::MTU,
    ifla::LINKINFO,
    ifla::NET_NS_PID,
    ifla::NET_NS_FD,
    ifla::EXT_MASK,
    ifla::GROUP,
];

fn check(attributes: &Attributes) -> Result<()> {
    let unknown = |(kind, _)| !KNOWN.contains(&kind);
    let group = attributes.u32(ifla::GROUP)?;
    if attributes.iter().any(unknown) || group.is_some_and(|group| group != 0) {
        return Err(Errno::EOPNOTSUPP.into());
    }
    Ok(())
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
    let (state, broadcast) = match interface.kind {
        Kind::Loopback => (OPER_UNKNOWN, Mac::ZERO),
        Kind::Ethernet if link.is_up() && interface.carrier() => (OPER_UP, Mac::BROADCAST),
        Kind::Ethernet => (OPER_DOWN, Mac::BROADCAST),
    };
    let peer = interface.peer();
    writer.message(header, &body, |out| {
        out.string(ifla::IFNAME, interface.name.as_bytes());
        out.u32(ifla::TXQLEN, ioctl::TX_QUEUE_LEN as u32);
        out.u8(ifla::OPERSTATE, state);
        out.u8(ifla::LINKMODE, 0);
        out.u32(ifla::MTU, link.mtu as u32);
        // `lo` takes any MTU, which Linux shows as no bounds.
        let (least, most) = match interface.kind {
            Kind::Loopback => (0, 0),
            Kind::Ethernet => (MIN_MTU as u32, interface.max_mtu as u32),
        };
        out.u32(ifla::MIN_MTU, least);
        out.u32(ifla::MAX_MTU, most);
        out.u32(ifla::GROUP, link.group);
        out.u32(ifla::PROMISCUITY, link.promiscuity);
        out.u32(ifla::ALLMULTI, link.all_multicast);
        out.u32(ifla::NUM_TX_QUEUES, 1);
        out.u32(ifla::NUM_RX_QUEUES, 1);
        out.u8(ifla::CARRIER, interface.carrier().into());
        out.string(ifla::QDISC, b"noqueue");
        out.bytes(ifla::ADDRESS, &interface.mac.0);
        out.bytes(ifla::BROADCAST, &broadcast.0);
        if let Some(peer) = &peer {
            if let Some(end) = peer.interface() {
                out.u32(ifla::LINK, end.index);
                if end.net != interface.net {
                    out.u32(ifla::LINK_NETNSID, interface.net.number_of(&end.net));
                }
            }
            out.nested(ifla::LINKINFO, |info| info.string(info::KIND, b"veth"));
        }
        stats(out, link);
    })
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

pub(super) fn dump(net: &Net, strict: bool, request: &Message, header: Header) -> Result<Dump> {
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
    let links = net.config().links.clone();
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
        Err(Errno::EINVAL) if new => return Err(Errno::ENODEV.into()),
        found => found?,
    };
    if new && asked & nlm::EXCL != 0 {
        return Err(Errno::EEXIST.into());
    }
    let info = Attributes::new(attributes.get(ifla::LINKINFO).unwrap_or_default());
    if (new && asked & nlm::REPLACE != 0) || info.get(info::DATA).is_some() {
        return Err(Errno::EOPNOTSUPP.into());
    }
    check(&attributes)?;
    let (name, mac) = (name(&attributes)?, mac(&attributes)?);
    let mtu = attributes.u32(ifla::MTU)?;
    let mut index = found.index();
    let target = destination(rights, &attributes)?;
    let net = match &target {
        Some(target) if **target != *net => {
            let moved = links::relocate(&found.interface, target, name, origin)?;
            index = moved.index;
            target
        }
        _ => net,
    };
    net.change_from(Some(origin), |draft| {
        if let Some(mac) = mac {
            draft.set_mac(index, mac)?;
        }
        if let Some(mtu) = mtu {
            draft.set_mtu(index, mtu as usize)?;
        }
        if let Some(name) = name {
            draft.rename(index, name)?;
        }
        set_flags(draft, index, &body)
    })
}

/// What `body` and `attributes` want a new end of a `veth` to be like.
fn wanted<'a>(body: &LinkBody, attributes: &Attributes<'a>) -> Result<Wanted<'a>> {
    check(attributes)?;
    let usual = links::unspecified();
    let given = mac(attributes)?;
    if given.is_some_and(|mac| mac.is_multicast() || mac.is_zero()) {
        return Err(Errno::EADDRNOTAVAIL.into());
    }
    let mtu = attributes.u32(ifla::MTU)?;
    Ok(Wanted {
        name: name(attributes)?.unwrap_or(usual.name),
        index: (body.index > 0).then_some(body.index as u32),
        mac: given.unwrap_or(usual.mac),
        mtu: mtu.map_or(usual.mtu, |mtu| mtu as usize),
    })
}

/// Makes a `veth`, the only kind of link there is to make. Its attributes
/// hold a body and attributes for the other end.
fn create(
    net: &Net,
    rights: &Rights,
    body: &LinkBody,
    attributes: &Attributes,
    origin: Origin,
) -> Result<()> {
    let info = Attributes::new(attributes.get(ifla::LINKINFO).unwrap_or_default());
    if info.string(info::KIND) != Some(b"veth") {
        return Err(Errno::EOPNOTSUPP.into());
    }
    let one = wanted(body, attributes)?;
    let data = Attributes::new(info.get(info::DATA).unwrap_or_default());
    let (peer_body, peer) = match data.get(info::PEER) {
        None => (LinkBody::default(), &[][..]),
        Some(end) if end.len() < LinkBody::LEN => return Err(Errno::EINVAL.into()),
        Some(end) => (LinkBody::parse(end), &end[LinkBody::LEN..]),
    };
    let peer = Attributes::new(peer);
    unsupported(&peer, &[ifla::LINKINFO])?;
    let other = wanted(&peer_body, &peer)?;
    let target = destination(rights, attributes)?;
    let peer_target = destination(rights, &peer)?;
    let place = target.as_deref().unwrap_or(net);
    let peer_place = peer_target.as_deref().unwrap_or(net);
    let made = links::add_veth((place, one), (peer_place, other), origin)?;
    place.change(|draft| set_flags(draft, made.index, body))
}

/// `RTM_DELLINK`.
pub(super) fn delete(net: &Net, request: &Message, origin: Origin) -> Result<()> {
    let (body, attributes) = parse::<LinkBody>(request)?;
    let config = net.config();
    let found = find(&config, body.index, &attributes)?;
    Ok(links::delete(&found.interface, origin)?)
}
