//! The requests about neighbors, and about those this machine answers for.

use core::net::IpAddr;

use abi::Errno;
use net::{
    neighbor::{Neighbor, State},
    netlink::{flags as nlm, group, kind, nda, Attributes, Header, Message, NeighborBody, Writer},
    route::Kind as RouteKind,
    wire::ethernet::Mac,
};

use super::{
    request::{
        check_filter, family_of, is_v6, lists, parse, parse_filter, refuse, with, Answer, Dump,
        Result,
    },
    tell,
};
use crate::{
    namespace::Net,
    netdev::{
        config::{Config, Origin},
        neighbor::{self, SHARDS},
    },
    walk::{ByKey, Walk, MOST},
};

/// `NTF_*`: resolve it, this machine answers for it, and it is a router.
const USE: u8 = 0x01;
const PROXY: u8 = 0x08;
const ROUTER: u8 = 0x80;

/// A neighbor, or with nothing but its name one this machine answers for.
enum Entry {
    Known(Neighbor),
    Proxied(u32, IpAddr),
}

fn message(writer: &mut Writer, header: Header, entry: &Entry) -> bool {
    let (index, addr, state, flags, mac) = match entry {
        Entry::Known(n) => {
            let flags = if n.router { ROUTER } else { 0 };
            (n.key.ifindex, n.key.addr, n.state.nud(), flags, n.mac)
        }
        Entry::Proxied(index, addr) => (*index, *addr, 0, PROXY, None),
    };
    let body = NeighborBody {
        family: family_of(addr),
        index: index as i32,
        state,
        flags,
        kind: RouteKind::Unicast.rtm(),
    };
    writer.message(header, &body, |out| {
        out.ip(nda::DST, addr);
        if let Some(mac) = mac {
            out.bytes(nda::LLADDR, &mac.0);
        }
    })
}

pub(super) fn dump(
    strict: bool,
    family: u8,
    request: &Message,
    mut header: Header,
) -> Result<Dump> {
    let (body, attributes) = parse_filter::<NeighborBody>(request, strict)?;
    check_filter(&attributes, &[nda::IFINDEX, nda::MASTER], strict)?;
    if strict {
        if (body.index, body.state, body.kind) != (0, 0, 0) {
            let why = "Invalid values in header for neighbor dump request";
            return refuse(Errno::EINVAL, why);
        }
        if body.flags & !PROXY != 0 {
            let why = "Invalid flags in header for neighbor dump request";
            return refuse(Errno::EINVAL, why);
        }
    }
    let only = attributes.u32(nda::IFINDEX)?.unwrap_or(0);
    let master = attributes.u32(nda::MASTER)?.unwrap_or(0);
    if only != 0 || master != 0 {
        header.flags |= nlm::DUMP_FILTERED;
    }
    let wanted = move |config: &Config, index: u32, addr| {
        lists(family, addr)
            && (only == 0 || only == index)
            && (master == 0 || config.link(index).is_some_and(|l| l.master == master))
    };
    if body.flags & PROXY != 0 {
        let mut walk = Walk::default();
        let fill = move |net: &Net, writer: &mut Writer, header: Header| {
            let config = net.config();
            let header = with(header, kind::NEW_NEIGHBOR);
            let of = |v6| {
                let proxies = config.proxies.iter().copied();
                proxies.filter(move |(_, addr)| addr.is_ipv6() == v6)
            };
            walk.over(
                [false, true].into_iter().enumerate(),
                of,
                |(index, addr)| {
                    !wanted(&config, index, addr)
                        || message(writer, header, &Entry::Proxied(index, addr))
                },
            )
        };
        return Ok(Dump::streaming(header, fill));
    }
    let mut walk = ByKey::default();
    let fill = move |net: &Net, writer: &mut Writer, header: Header| {
        let config = net.config();
        let header = with(header, kind::NEW_NEIGHBOR);
        // Every shard for IPv4, then again for IPv6.
        let shards = [false, true].map(|v6| (0..SHARDS).map(move |shard| (v6, shard)));
        let sections = shards.into_iter().flatten().enumerate();
        let list = |(_, shard), from| Ok(neighbor::some(net, shard, from, MOST));
        walk.on(sections, list, |(v6, _), key, neighbor| {
            key.addr.is_ipv6() != v6
                || !wanted(&config, key.ifindex, key.addr)
                || message(writer, header, &Entry::Known(neighbor))
        })
    };
    Ok(Dump::of_one(header, fill))
}

/// The neighbor a request names, and what else it says.
fn named<'a>(
    net: &Net,
    request: &Message<'a>,
) -> Result<(NeighborBody, Attributes<'a>, u32, IpAddr)> {
    let (body, attributes) = parse::<NeighborBody>(request)?;
    let v6 = is_v6(body.family).map_err(|_| Errno::EAFNOSUPPORT)?;
    if attributes.get(nda::DST).is_none() {
        return refuse(Errno::EINVAL, "Network address not specified");
    }
    let Ok(Some(addr)) = attributes.ip(nda::DST, v6) else {
        return refuse(Errno::EINVAL, "Invalid network address");
    };
    let index = u32::try_from(body.index).map_err(|_| Errno::ENODEV)?;
    if index != 0 {
        net.config().link(index).ok_or(Errno::ENODEV)?;
    }
    Ok((body, attributes, index, addr))
}

pub(super) fn get(net: &Net, request: &Message, reply: Header) -> Result<Answer> {
    let (body, _, index, addr) = named(net, request)?;
    if index == 0 {
        return refuse(Errno::EINVAL, "No device specified");
    }
    let entry = if body.flags & PROXY != 0 {
        if !net.config().proxies.contains(&(index, addr)) {
            return refuse(Errno::ENOENT, "Proxy neighbour entry not found");
        }
        Entry::Proxied(index, addr)
    } else {
        match neighbor::entry(net, index, addr) {
            Some(entry) => Entry::Known(entry),
            None => return refuse(Errno::ENOENT, "Neighbour entry not found"),
        }
    };
    let mut writer = Writer::new(usize::MAX);
    message(&mut writer, with(reply, kind::NEW_NEIGHBOR), &entry);
    Ok(Answer::Reply(writer.into_bytes()))
}

/// Tells who listens what became of a neighbor.
fn announce(net: &Net, kind: u16, entry: &Entry, origin: Origin) {
    let mut writer = Writer::new(usize::MAX);
    let header = Header {
        kind,
        flags: 0,
        seq: origin.seq,
        port: origin.port,
    };
    message(&mut writer, header, entry);
    tell(net, writer.into_bytes(), group::NEIGHBOR);
}

pub(super) fn add(net: &Net, request: &Message, origin: Origin) -> Result<()> {
    let (body, attributes, index, addr) = named(net, request)?;
    let given = attributes.get(nda::LLADDR);
    if given.is_some_and(|mac| mac.len() < 6) {
        return refuse(Errno::EINVAL, "Invalid link address");
    }
    if index == 0 {
        return refuse(Errno::EINVAL, "Device not specified");
    }
    let flags = request.header.flags;
    if body.flags & PROXY != 0 {
        return Ok(net.change(|draft| draft.add_proxy(index, addr))?);
    }
    let held = neighbor::entry(net, index, addr);
    match &held {
        None if flags & nlm::CREATE == 0 => return Err(Errno::ENOENT.into()),
        Some(_) if flags & nlm::EXCL != 0 => return Err(Errno::EEXIST.into()),
        _ => {}
    }
    let config = net.config();
    let link = config.link(index).ok_or(Errno::ENODEV)?;
    if body.flags & USE != 0 {
        neighbor::probe(&link.interface, addr);
        return Ok(());
    }
    let given = given.map(Mac::from_slice);
    let known = held.and_then(|held| held.mac);
    let mac = match (given, known) {
        // A different address takes a replace.
        (Some(given), Some(known)) if given != known && flags & nlm::REPLACE == 0 => known,
        (given, known) => match given.or(known) {
            Some(mac) => mac,
            None => Mac::ZERO,
        },
    };
    let state = State::from_nud(body.state).unwrap_or(State::Failed);
    let known = given.is_some() || known.is_some();
    if !known && !matches!(state, State::Incomplete | State::Failed) {
        return refuse(Errno::EINVAL, "No link layer address given");
    }
    neighbor::set(&link.interface, addr, mac, state);
    if let Some(entry) = neighbor::entry(net, index, addr) {
        announce(net, kind::NEW_NEIGHBOR, &Entry::Known(entry), origin);
    }
    Ok(())
}

pub(super) fn delete(net: &Net, request: &Message, origin: Origin) -> Result<()> {
    let (body, _, index, addr) = named(net, request)?;
    if index == 0 {
        return Err(Errno::EINVAL.into());
    }
    if body.flags & PROXY != 0 {
        return Ok(net.change(|draft| draft.remove_proxy(index, addr))?);
    }
    let held = neighbor::entry(net, index, addr);
    let Some(entry) = held.filter(|_| neighbor::remove(net, index, addr)) else {
        return Err(Errno::ENOENT.into());
    };
    let entry = Entry::Known(Neighbor {
        state: State::Failed,
        mac: None,
        ..entry
    });
    announce(net, kind::DEL_NEIGHBOR, &entry, origin);
    Ok(())
}
