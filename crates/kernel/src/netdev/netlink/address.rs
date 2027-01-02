//! The requests about addresses.

use core::{net::IpAddr, time::Duration};

use abi::Errno;
use net::{
    netlink::{flags as nlm, group, ifa, kind, AddressBody, Attributes, Header, Message, Writer},
    Instant,
};

use super::{
    link::numbered,
    request::{
        check_filter, family_of, is_v6, lists, parse, parse_filter, refuse, width, with, Answer,
        Dump, Result,
    },
};
use crate::{
    inet,
    namespace::Net,
    netdev::{
        config::{address_flags, Address, Config, Link, Origin},
        proc, Name, LOOPBACK,
    },
    walk::{ByKey, Walk},
};

/// The whole seconds from now until `at`; all ones when it never comes.
fn seconds_until(at: Option<Instant>) -> u32 {
    at.map_or(u32::MAX, |at| at.since(inet::now()).as_secs() as u32)
}

pub(super) fn message(writer: &mut Writer, header: Header, address: &Address) -> bool {
    let v4 = address.addr.is_ipv4();
    let body = AddressBody {
        family: family_of(address.addr),
        prefix_len: address.prefix_len,
        flags: address.flags as u8,
        scope: address.scope,
        index: address.ifindex,
    };
    let preferred = if address.flags & address_flags::DEPRECATED != 0 {
        0
    } else {
        seconds_until(address.preferred_until)
    };
    let valid = seconds_until(address.valid_until);
    writer.message(header, &body, |out| {
        out.ip(ifa::ADDRESS, address.peer.unwrap_or(address.addr));
        if v4 || address.peer.is_some() {
            out.ip(ifa::LOCAL, address.addr);
        }
        if let Some(broadcast) = address.broadcast {
            out.ip(ifa::BROADCAST, broadcast.into());
        }
        if v4 {
            out.string(ifa::LABEL, address.label.as_bytes());
        }
        if address.protocol != 0 {
            out.u8(ifa::PROTO, address.protocol);
        }
        if address.metric != 0 {
            out.u32(ifa::RT_PRIORITY, address.metric);
        }
        out.u32(ifa::FLAGS, address.flags);
        // When the address was made and last changed is not kept.
        out.words(ifa::CACHEINFO, &[preferred, valid, 0, 0]);
    })
}

pub(super) fn dump(
    net: &Net,
    strict: bool,
    family: u8,
    request: &Message,
    mut header: Header,
) -> Result<Dump> {
    let (body, attributes) = parse_filter::<AddressBody>(request, strict)?;
    check_filter(&attributes, &[], strict)?;
    let mut only = 0;
    if strict {
        if (body.prefix_len, body.flags, body.scope) != (0, 0, 0) {
            let why = "ipv4: Invalid values in header for address dump request";
            return refuse(Errno::EINVAL, why);
        }
        only = body.index;
        if only != 0 {
            net.config().link(only).ok_or(Errno::ENODEV)?;
            header.flags |= nlm::DUMP_FILTERED;
        }
    }
    let wanted = move |a: &Address| lists(family, a.addr) && (only == 0 || a.ifindex == only);
    let mut walk = Walk::default();
    let fill = move |_: &Net, config: &Config, writer: &mut Writer, header: Header| {
        let header = with(header, kind::NEW_ADDRESS);
        let of = |v6| {
            config
                .addresses
                .iter()
                .filter(move |a| a.addr.is_ipv6() == v6)
        };
        let families = [false, true].into_iter().enumerate();
        Ok(walk.over(families, of, |address| {
            !wanted(address) || message(writer, header, address)
        }))
    };
    Ok(Dump::of_config(header, changes, fill))
}

/// How often what a dump of addresses tells of came or went.
fn changes(config: &Config) -> u64 {
    config.link_changes + config.address_changes
}

/// Answers `RTM_GETMULTICAST`.
pub(super) fn multicast(
    net: &Net,
    strict: bool,
    family: u8,
    request: &Message,
    mut header: Header,
) -> Result<Dump> {
    let (body, attributes) = parse_filter::<AddressBody>(request, strict)?;
    check_filter(&attributes, &[], strict)?;
    let only = if strict { body.index } else { 0 };
    if only != 0 {
        net.config().link(only).ok_or(Errno::ENODEV)?;
        header.flags |= nlm::DUMP_FILTERED;
    }
    let mut walk = ByKey::default();
    let fill = move |net: &Net, config: &Config, writer: &mut Writer, header: Header| {
        // Linux uses GET for each dump record and NEW for notifications.
        let header = with(header, kind::GET_MULTICAST);
        let links = numbered(config);
        let links = links.filter(|(index, _)| only == 0 || only as usize == *index);
        let list = |link: &Link, from| proc::groups(net, config, link, from);
        walk.on(links, list, |link, group, users| {
            !lists(family, group) || group_message(writer, header, link.index(), group, users)
        })
    };
    Ok(Dump::of_config(header, changes, fill))
}

fn group_message(
    writer: &mut Writer,
    header: Header,
    index: u32,
    group: IpAddr,
    users: usize,
) -> bool {
    let body = AddressBody {
        family: family_of(group),
        prefix_len: width(group.is_ipv6()),
        flags: address_flags::PERMANENT as u8,
        scope: 0,
        index,
    };
    writer.message(header, &body, |out| {
        out.ip(ifa::MULTICAST, group);
        out.u32(ifa::MC_USERS, users as u32);
        out.words(ifa::CACHEINFO, &[u32::MAX, u32::MAX, 0, 0]);
    })
}

/// Tells who listens that link `index` takes the traffic of `group`, or no
/// longer does.
pub fn group_changed(net: &Net, index: u32, group: IpAddr, joined: bool) {
    let mut writer = Writer::new(256);
    let kind = if joined {
        kind::NEW_MULTICAST
    } else {
        kind::DEL_MULTICAST
    };
    let header = with(Header::default(), kind);
    group_message(&mut writer, header, index, group, usize::from(joined));
    let listeners = match group.is_ipv6() {
        true => group::IPV6_MULTICAST,
        false => group::IPV4_MULTICAST,
    };
    super::tell(net, writer.into_bytes(), listeners);
}

/// The lifetimes of an `IFA_CACHEINFO`: when the address is deprecated and
/// when it ends, `EINVAL` for one that has ended or is preferred for longer
/// than it is valid.
fn lifetimes(attributes: &Attributes, v6: bool) -> Result<(u32, u32)> {
    let Some(info) = attributes.array::<16>(ifa::CACHEINFO)? else {
        return Ok((u32::MAX, u32::MAX));
    };
    let [p0, p1, p2, p3, v0, v1, v2, v3, ..] = info;
    let preferred = u32::from_ne_bytes([p0, p1, p2, p3]);
    let valid = u32::from_ne_bytes([v0, v1, v2, v3]);
    if valid == 0 || preferred > valid {
        let why = match (v6, valid) {
            (true, _) => "address lifetime invalid",
            (_, 0) => "ipv4: valid_lft is zero",
            _ => "ipv4: preferred_lft is greater than valid_lft",
        };
        return refuse(Errno::EINVAL, why);
    }
    Ok((preferred, valid))
}

pub(super) fn add(net: &Net, request: &Message, origin: Origin) -> Result<()> {
    let (body, attributes) = parse::<AddressBody>(request)?;
    let v6 = is_v6(body.family)?;
    let ip = |kind| attributes.ip(kind, v6);
    let (local, prefix) = (ip(ifa::LOCAL)?, ip(ifa::ADDRESS)?);
    // An IPv6 request may name the address as the prefix alone.
    let addr = if v6 { local.or(prefix) } else { local };
    if body.prefix_len > width(v6) {
        let why = if v6 {
            "IPv6 address prefix length larger than 128"
        } else {
            "ipv4: Invalid prefix length"
        };
        return refuse(Errno::EINVAL, why);
    }
    let Some(addr) = addr else {
        return refuse(Errno::EINVAL, "ipv4: Local address is not supplied");
    };
    let (preferred, valid) = lifetimes(&attributes, v6)?;
    let config = net.config();
    let Some(link) = config.link(body.index) else {
        return refuse(Errno::ENODEV, "ipv4: Device not found");
    };
    let label = match attributes.string(ifa::LABEL) {
        Some(label) if !v6 => Name::new(label).ok_or(Errno::ERANGE)?,
        _ => link.interface.name,
    };
    if addr.is_unspecified() && !v6 {
        // Linux takes the request and adds nothing.
        return Ok(());
    }
    let loopback = link.index() == LOOPBACK;
    if v6 && (addr.is_unspecified() || addr.is_multicast() || (addr.is_loopback() && !loopback)) {
        return refuse(Errno::EADDRNOTAVAIL, "Cannot assign requested address");
    }
    if v6 && link.conf6.disabled() {
        return refuse(Errno::EACCES, "IPv6 is disabled on this device");
    }
    let asked = attributes.u32(ifa::FLAGS)?.unwrap_or(body.flags.into());
    let mut flags = asked & address_flags::NOPREFIXROUTE;
    if v6 {
        flags |= asked
            & (address_flags::NODAD | address_flags::MANAGETEMPADDR | address_flags::HOMEADDRESS);
        if config.optimistic(link) && asked & address_flags::OPTIMISTIC != 0 {
            if flags & address_flags::NODAD != 0 {
                return Err(Errno::EINVAL.into());
            }
            flags |= address_flags::OPTIMISTIC;
        }
        if flags & address_flags::MANAGETEMPADDR != 0 && body.prefix_len != 64 {
            return refuse(Errno::EINVAL, "mngtmpaddr requires a prefix length of 64");
        }
    }
    if valid == u32::MAX {
        flags |= address_flags::PERMANENT;
    }
    if preferred == 0 {
        flags |= address_flags::DEPRECATED;
    }
    let now = inet::now();
    let after =
        |seconds: u32| (seconds != u32::MAX).then(|| now + Duration::from_secs(u64::from(seconds)));
    let mut address = Address::permanent(body.index, label, addr, body.prefix_len);
    address.peer = prefix.filter(|peer| *peer != addr && !peer.is_unspecified());
    if !v6 {
        address.scope = body.scope;
        address.broadcast = match ip(ifa::BROADCAST)? {
            Some(IpAddr::V4(broadcast)) if !broadcast.is_unspecified() => Some(broadcast),
            _ => None,
        };
    }
    address.flags = flags;
    address.metric = attributes.u32(ifa::RT_PRIORITY)?.unwrap_or(0);
    address.protocol = attributes.u8(ifa::PROTO)?.unwrap_or(0);
    address.valid_until = after(valid);
    address.preferred_until = after(preferred);
    let header = request.header.flags;
    let replace = header & nlm::REPLACE != 0 && header & nlm::EXCL == 0;
    net.change_from(Some(origin), |draft| match draft.add_address(address) {
        Err(Errno::EEXIST) if replace => Ok(draft.update_address(address)?),
        Err(Errno::EEXIST) if v6 => refuse(Errno::EEXIST, "address already assigned"),
        Err(Errno::EEXIST) => refuse(Errno::EEXIST, "ipv4: Address already assigned"),
        result => Ok(result?),
    })
}

pub(super) fn delete(net: &Net, request: &Message, origin: Origin) -> Result<()> {
    let (body, attributes) = parse::<AddressBody>(request)?;
    let v6 = is_v6(body.family)?;
    let ip = |kind| attributes.ip(kind, v6);
    let (local, prefix) = (ip(ifa::LOCAL)?, ip(ifa::ADDRESS)?);
    if v6 && (body.prefix_len > 128 || local.or(prefix).is_none()) {
        return Err(Errno::EINVAL.into());
    }
    let label = attributes.string(ifa::LABEL);
    // Of an IPv4 address, each thing the request names must match.
    let matches = |a: &&Address| {
        if v6 {
            return Some(a.addr) == local.or(prefix) && a.prefix_len == body.prefix_len;
        }
        a.addr.is_ipv4()
            && local.is_none_or(|local| local == a.addr)
            && label.is_none_or(|label| label == a.label.as_bytes())
            && prefix
                .is_none_or(|prefix| body.prefix_len == a.prefix_len && a.prefix().contains(prefix))
    };
    if let Some(address) = net.config().addresses_of(body.index).find(matches) {
        net.thin_secondaries(address, Some(origin));
    }
    net.change_from(Some(origin), |draft| {
        let config = draft.config();
        if config.link(body.index).is_none() {
            return refuse(Errno::ENODEV, "ipv4: Device not found");
        }
        let Some(&address) = config.addresses_of(body.index).find(matches) else {
            return refuse(Errno::EADDRNOTAVAIL, "ipv4: Address not found");
        };
        Ok(draft.remove_address(&address)?)
    })
}

/// One address: Linux looks up IPv6 ones only.
pub(super) fn get(net: &Net, request: &Message, reply: Header) -> Result<Answer> {
    let (body, attributes) = parse::<AddressBody>(request)?;
    if !is_v6(body.family)? {
        return Err(Errno::EOPNOTSUPP.into());
    }
    let ip = |kind| attributes.ip(kind, true);
    let addr = ip(ifa::LOCAL)?.or(ip(ifa::ADDRESS)?).ok_or(Errno::EINVAL)?;
    let config = net.config();
    let found = config
        .addresses
        .iter()
        .find(|a| a.addr == addr && (body.index == 0 || a.ifindex == body.index))
        .ok_or(Errno::EADDRNOTAVAIL)?;
    let mut writer = Writer::new(usize::MAX);
    message(&mut writer, with(reply, kind::NEW_ADDRESS), found);
    Ok(Answer::Reply(writer.into_bytes()))
}
