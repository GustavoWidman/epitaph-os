//! The requests about nexthop objects, with the checks and errors of
//! Linux's `nexthop.c`, which reads each of them as strictly as others under
//! `NETLINK_GET_STRICT_CHK`.
//!
//! There are no resilient groups, whose buckets are asked for on their own,
//! no nexthops of a VXLAN's stations and no encapsulation: who asks to make
//! one gets `EOPNOTSUPP`. Nor are the packets of a group's members counted.

use alloc::{collections::BTreeSet, sync::Arc, vec::Vec};
use core::net::IpAddr;

use abi::{
    socket::{AF_INET, AF_INET6},
    Errno,
};
use net::{
    netlink::{flags as nlm, kind, nha, Attributes, Header, Message, NexthopBody, Writer},
    nexthop::{Error, Member, Nexthop, Way},
    route::{scope, table, Hop, MOST_HOPS},
};

use super::{
    request::{parse, refuse, with, Answer, Dump, Refused, Result},
    route::{check_v4, check_v6},
};
use crate::{
    namespace::Net,
    netdev::{
        config::{Config, Origin},
        LOOPBACK,
    },
};

/// `RTNH_F_ONLINK`, the one flag a request may set.
const ON_LINK: u32 = 4;
/// The length of a `struct nexthop_grp`.
const MEMBER: usize = 8;

/// The body and attributes of `request`, which has none but `known`.
fn read<'a>(request: &Message<'a>, known: &[u16]) -> Result<(NexthopBody, Attributes<'a>)> {
    let Ok((body, attributes)) = parse(request) else {
        return refuse(Errno::EINVAL, "Invalid header length");
    };
    if attributes.iter().any(|(kind, _)| !known.contains(&kind)) {
        return refuse(Errno::EINVAL, "Unknown attribute type");
    }
    let flags = attributes.u32(nha::OP_FLAGS)?.unwrap_or(0);
    if flags & !nha::KNOWN_OP_FLAGS != 0 {
        return refuse(Errno::EINVAL, "reserved bit set");
    }
    Ok((body, attributes))
}

/// Whether the body says no more than a family.
fn is_plain(body: &NexthopBody) -> bool {
    (body.scope, body.protocol, body.reserved, body.flags) == (0, 0, 0, 0)
}

/// The id of the nexthop `request` is about, and its attributes.
fn named<'a>(request: &Message<'a>, known: &[u16]) -> Result<(u32, Attributes<'a>)> {
    let (body, attributes) = read(request, known)?;
    if !is_plain(&body) {
        return refuse(Errno::EINVAL, "Invalid values in header");
    }
    match attributes.u32(nha::ID)? {
        None => refuse(Errno::EINVAL, "Nexthop id is missing"),
        Some(0) => refuse(Errno::EINVAL, "Invalid nexthop id"),
        Some(id) => Ok((id, attributes)),
    }
}

pub(super) fn message(writer: &mut Writer, header: Header, nexthop: &Nexthop) -> bool {
    let mut body = NexthopBody {
        protocol: nexthop.protocol,
        ..NexthopBody::default()
    };
    if !nexthop.is_group() {
        body.family = if nexthop.v6 { AF_INET6 } else { AF_INET } as u8;
    }
    if let Way::Hop(hop) = nexthop.way {
        body.flags = if hop.onlink { ON_LINK } else { 0 };
        body.scope = match hop.gateway {
            None if !nexthop.v6 => scope::HOST,
            _ => scope::LINK,
        };
    }
    writer.message(header, &body, |out| {
        out.u32(nha::ID, nexthop.id);
        match &nexthop.way {
            Way::Hop(hop) => {
                out.u32(nha::OIF, hop.oif);
                if let Some(gateway) = hop.gateway {
                    out.ip(nha::GATEWAY, gateway);
                }
            }
            Way::Blackhole => out.bytes(nha::BLACKHOLE, &[]),
            Way::Group(members) => {
                let bytes = members.iter().flat_map(|member| {
                    let [low, high] = (member.weight - 1).to_le_bytes();
                    let [a, b, c, d] = member.id.to_ne_bytes();
                    [a, b, c, d, low, high, 0, 0]
                });
                out.u16(nha::GROUP_TYPE, 0);
                out.bytes(nha::GROUP, &bytes.collect::<Vec<u8>>());
                out.u32(nha::OP_FLAGS, nha::RESERVED_ZERO);
            }
        }
    })
}

pub(super) fn get(net: &Net, request: &Message, reply: Header) -> Result<Answer> {
    let (id, _) = named(request, &[nha::ID, nha::OP_FLAGS])?;
    let config = net.config();
    let nexthop = config.nexthops.get(id).ok_or(Errno::ENOENT)?;
    let mut writer = Writer::new(usize::MAX);
    message(&mut writer, with(reply, kind::NEW_NEXTHOP), nexthop);
    Ok(Answer::Reply(writer.into_bytes()))
}

pub(super) fn delete(net: &Net, request: &Message, origin: Origin) -> Result<()> {
    let (id, _) = named(request, &[nha::ID])?;
    net.change_from(Some(origin), |draft| Ok(draft.delete_nexthop(id)?))
}

/// Why there are no buckets of `id`.
fn no_buckets<T>(net: &Net, id: u32) -> Result<T> {
    match net.config().nexthops.get(id) {
        None => Err(Errno::ENOENT.into()),
        Some(nexthop) if nexthop.is_group() => {
            refuse(Errno::EINVAL, "Nexthop group not of type resilient")
        }
        Some(_) => refuse(Errno::EINVAL, "Not a nexthop group"),
    }
}

/// The bucket of a resilient group of nexthops.
pub(super) fn find_bucket(net: &Net, request: &Message) -> Result<()> {
    let (id, attributes) = named(request, &[nha::ID, nha::RES_BUCKET])?;
    let Some(bucket) = attributes.nested(nha::RES_BUCKET) else {
        return refuse(Errno::EINVAL, "Bucket information is missing");
    };
    if bucket.u16(nha::BUCKET_INDEX)?.is_none() {
        return refuse(Errno::EINVAL, "Bucket index is missing");
    }
    no_buckets(net, id)
}

/// The interface and the master that a dump of nexthops, or of their
/// buckets, is to list those of; zero for any.
fn filter(body: &NexthopBody, attributes: &Attributes) -> Result<(u32, u32)> {
    let index = |kind, why| {
        let index = attributes.u32(kind)?.unwrap_or(0);
        match i32::try_from(index) {
            Ok(_) => Ok(index),
            Err(_) => refuse(Errno::EINVAL, why),
        }
    };
    let oif = index(nha::OIF, "Invalid device index")?;
    let master = index(nha::MASTER, "Invalid master device index")?;
    if !is_plain(body) {
        let why = "Invalid values in header for nexthop dump request";
        return refuse(Errno::EINVAL, why);
    }
    Ok((oif, master))
}

pub(super) fn dump(request: &Message, header: Header) -> Result<Dump> {
    let known = [nha::OIF, nha::GROUPS, nha::MASTER, nha::FDB, nha::OP_FLAGS];
    let (body, attributes) = read(request, &known)?;
    let (oif, master) = filter(&body, &attributes)?;
    let groups = attributes.get(nha::GROUPS).is_some();
    let family = u32::from(body.family);
    let wanted = move |config: &Config, nexthop: &Nexthop| {
        if groups && !nexthop.is_group() {
            return false;
        }
        if (oif, master, family) == (0, 0, 0) {
            return true;
        }
        let own = if nexthop.v6 { AF_INET6 } else { AF_INET };
        // A black hole is one of `lo`.
        let by = nexthop.oif().unwrap_or(LOOPBACK);
        !nexthop.is_group()
            && (family == 0 || family == own)
            && (oif == 0 || oif == by)
            && (master == 0 || config.link(by).is_some_and(|link| link.master == master))
    };
    // The first id that is not written, if there can be more.
    let mut next = Some(0);
    Ok(Dump::streaming(header, move |net, writer, header| {
        let Some(from) = next else {
            return true;
        };
        let header = with(header, kind::NEW_NEXTHOP);
        let config = net.config();
        config.nexthops.each(from, |nexthop| {
            let fits = !wanted(&config, nexthop) || message(writer, header, nexthop);
            if fits {
                next = nexthop.id.checked_add(1);
            }
            fits
        })
    }))
}

pub(super) fn dump_buckets(net: &Net, request: &Message, header: Header) -> Result<Dump> {
    let known = [nha::ID, nha::OIF, nha::MASTER, nha::RES_BUCKET];
    let (body, attributes) = read(request, &known)?;
    let id = attributes.u32(nha::ID)?;
    let bucket = attributes.nested(nha::RES_BUCKET);
    let of = bucket.map_or(Ok(None), |bucket| bucket.u32(nha::BUCKET_NEXTHOP))?;
    if id == Some(0) || of == Some(0) {
        return refuse(Errno::EINVAL, "Invalid nexthop id");
    }
    filter(&body, &attributes)?;
    match id {
        Some(id) => no_buckets(net, id),
        None => Ok(Dump::new(header, Vec::<()>::new(), |_, _, ()| true)),
    }
}

/// The members a request names for a group.
fn members(bytes: &[u8]) -> Result<Arc<[Member]>> {
    let (entries, rest) = bytes.as_chunks::<MEMBER>();
    if entries.is_empty() || !rest.is_empty() {
        let why = "Invalid length for nexthop group attribute";
        return refuse(Errno::EINVAL, why);
    }
    if entries.len() > MOST_HOPS {
        return refuse(Errno::EINVAL, "Too many nexthops in a group");
    }
    let mut ids = BTreeSet::new();
    let mut members = Vec::with_capacity(entries.len());
    for &[a, b, c, d, low, high, x, y] in entries {
        if [x, y] != [0, 0] {
            let why = "Reserved field in nexthop_grp must be 0";
            return refuse(Errno::EINVAL, why);
        }
        let Some(weight) = u16::from_le_bytes([low, high]).checked_add(1) else {
            return refuse(Errno::EINVAL, "Invalid value for weight");
        };
        let id = u32::from_ne_bytes([a, b, c, d]);
        if !ids.insert(id) {
            let why = "Nexthop id can not be used twice in a group";
            return refuse(Errno::EINVAL, why);
        }
        members.push(Member { id, weight });
    }
    Ok(members.into())
}

/// What a request to add a nexthop says of its way, whose interface and
/// gateway are yet to be checked.
fn way(body: &NexthopBody, attributes: &Attributes) -> Result<Way> {
    let has = |kind| attributes.get(kind).is_some();
    let encapsulated = has(nha::ENCAP) || has(nha::ENCAP_TYPE);
    if has(nha::FDB) {
        if has(nha::OIF) || has(nha::BLACKHOLE) || encapsulated {
            let why = "Fdb attribute can not be used with encap, oif or blackhole";
            return refuse(Errno::EINVAL, why);
        }
        return refuse(Errno::EOPNOTSUPP, "Fdb nexthops are not supported");
    }
    if let Some(group) = attributes.get(nha::GROUP) {
        if body.family != 0 {
            return refuse(Errno::EINVAL, "Invalid family for group");
        }
        let kind = attributes.u16(nha::GROUP_TYPE)?.unwrap_or(0);
        if kind > nha::RESILIENT {
            return refuse(Errno::EINVAL, "Invalid group type");
        }
        let members = members(group)?;
        let single = [nha::BLACKHOLE, nha::OIF, nha::GATEWAY];
        let resilient = kind == nha::RESILIENT;
        if single.into_iter().any(has) || encapsulated || has(nha::RES_GROUP) && !resilient {
            let why = "No other attributes can be set in nexthop groups";
            return refuse(Errno::EINVAL, why);
        }
        if resilient {
            return refuse(Errno::EOPNOTSUPP, "Resilient groups are not supported");
        }
        return Ok(Way::Group(members));
    }
    if has(nha::BLACKHOLE) {
        if has(nha::GATEWAY) || has(nha::OIF) || encapsulated {
            let why = "Blackhole attribute can not be used with gateway, oif, encap or fdb";
            return refuse(Errno::EINVAL, why);
        }
        return Ok(Way::Blackhole);
    }
    let Some(oif) = attributes.u32(nha::OIF)? else {
        let why = "Device attribute required for non-blackhole and non-fdb nexthops";
        return refuse(Errno::EINVAL, why);
    };
    let onlink = body.flags & ON_LINK != 0;
    let gateway = match attributes.get(nha::GATEWAY) {
        Some(bytes) => {
            let v6 = u32::from(body.family) == AF_INET6;
            let whole = bytes.len() == if v6 { 16 } else { 4 };
            match attributes.ip(nha::GATEWAY, v6)?.filter(|_| whole) {
                Some(gateway) => Some(gateway).filter(|to: &IpAddr| !to.is_unspecified()),
                None => return refuse(Errno::EINVAL, "Invalid gateway"),
            }
        }
        None if onlink => {
            let why = "ONLINK flag can not be set for nexthop without a gateway";
            return refuse(Errno::EINVAL, why);
        }
        None => None,
    };
    if encapsulated {
        return refuse(Errno::EOPNOTSUPP, "Encapsulation is not supported");
    }
    if has(nha::HW_STATS_ENABLE) {
        let why = "Cannot enable nexthop hardware statistics for non-group nexthops";
        return refuse(Errno::EINVAL, why);
    }
    Ok(Way::Hop(Hop {
        gateway,
        oif,
        onlink,
        weight: 1,
    }))
}

/// Checks a nexthop's interface, and finds that of its gateway.
fn check_hop(config: &Config, v6: bool, hop: &mut Hop) -> Result<()> {
    match config.link(hop.oif) {
        None => return refuse(Errno::EINVAL, "Invalid device index"),
        Some(link) if !link.is_up() => {
            return refuse(Errno::ENETDOWN, "Nexthop device is not up");
        }
        Some(link) if !link.interface.carrier() => {
            return refuse(Errno::ENETDOWN, "Carrier for nexthop device is down");
        }
        Some(_) => {}
    }
    if v6 {
        check_v6(config, table::MAIN, hop)
    } else {
        check_v4(config, table::MAIN, scope::UNIVERSE, hop)
    }
}

/// Fails if a route of `scope`, of IPv6 or not, may not name nexthop `id`.
pub(super) fn suits(config: &Config, id: u32, v6: bool, scope: u8) -> Result<()> {
    let Some(nexthop) = config.nexthops.get(id) else {
        return refuse(Errno::EINVAL, "Nexthop id does not exist");
    };
    if v6 {
        if !config.nexthops.suits_v6(id) {
            let why = "IPv6 routes can not use an IPv4 nexthop";
            return refuse(Errno::EINVAL, why);
        }
        return Ok(());
    }
    // All of a group are taken to be of the scope of the first.
    let first = match &nexthop.way {
        Way::Group(_) if scope == scope::HOST => {
            let why = "Route with host scope can not have multiple nexthops";
            return refuse(Errno::EINVAL, why);
        }
        Way::Group(members) => members.first().and_then(|m| config.nexthops.get(m.id)),
        _ => Some(nexthop),
    };
    if let Some(Way::Hop(hop)) = first.map(|first| &first.way) {
        if scope == scope::HOST && hop.gateway.is_some() {
            let why = "Route with host scope can not have a gateway";
            return refuse(Errno::EINVAL, why);
        }
        if hop.onlink && scope >= scope::LINK {
            return refuse(Errno::EINVAL, "Scope mismatch with nexthop");
        }
    }
    Ok(())
}

impl From<Error> for Refused {
    fn from(error: Error) -> Refused {
        let (errno, why) = match error {
            Error::Exists => return Errno::EEXIST.into(),
            Error::NotFound => (
                Errno::ENOENT,
                "Replace specified without create and no entry exists",
            ),
            Error::NoMember => (Errno::EINVAL, "Invalid nexthop id"),
            Error::Nested => (
                Errno::EINVAL,
                "Hash-threshold group can not be a nexthop within a group",
            ),
            Error::Blackhole => (
                Errno::EINVAL,
                "Blackhole nexthop can not be used in a group with more than 1 path",
            ),
            Error::BecomesBlackhole => (
                Errno::EINVAL,
                "Blackhole nexthop can not be a member of a group with more than one path",
            ),
            Error::BecomesGroup => (
                Errno::EINVAL,
                "Can not replace a nexthop with a nexthop group.",
            ),
            Error::BecomesSingle => (
                Errno::EINVAL,
                "Can not replace a nexthop group with a nexthop.",
            ),
        };
        Refused {
            errno,
            why: Some(why),
            offset: None,
        }
    }
}

pub(super) fn add(net: &Net, request: &Message, origin: Origin) -> Result<()> {
    let known = [
        nha::ID,
        nha::GROUP,
        nha::GROUP_TYPE,
        nha::BLACKHOLE,
        nha::OIF,
        nha::GATEWAY,
        nha::ENCAP_TYPE,
        nha::ENCAP,
        nha::FDB,
        nha::RES_GROUP,
        nha::HW_STATS_ENABLE,
    ];
    let (body, attributes) = read(request, &known)?;
    if (body.reserved, body.scope) != (0, 0) {
        return refuse(Errno::EINVAL, "Invalid values in ancillary header");
    }
    if body.flags & !ON_LINK != 0 {
        let why = "Invalid nexthop flags in ancillary header";
        return refuse(Errno::EINVAL, why);
    }
    let v6 = match u32::from(body.family) {
        AF_INET => false,
        AF_INET6 => true,
        0 if attributes.get(nha::GROUP).is_some() => false,
        _ => return refuse(Errno::EINVAL, "Invalid address family"),
    };
    let way = way(&body, &attributes)?;
    let id = attributes.u32(nha::ID)?.unwrap_or(0);
    let flags = request.header.flags;
    let replace = flags & nlm::REPLACE != 0;
    if replace && id == 0 {
        return refuse(Errno::EINVAL, "Replace requires nexthop id");
    }
    net.change_from(Some(origin), |draft| {
        let mut nexthop = Nexthop {
            id,
            v6,
            protocol: body.protocol,
            way: way.clone(),
        };
        if let Way::Hop(hop) = &mut nexthop.way {
            check_hop(draft.config(), v6, hop)?;
        }
        if id == 0 {
            nexthop.id = draft.take_nexthop_id();
        }
        let create = flags & nlm::CREATE != 0;
        // The routes that name it, or a group it is in, have to agree.
        draft.add_nexthop(nexthop, create, replace, |config, route| {
            let v6 = route.dst.addr().is_ipv6();
            suits(config, route.nexthop(), v6, route.scope)
        })
    })
}
