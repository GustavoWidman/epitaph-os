//! `IFLA_INFO_DATA` of the tunnels.

use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use abi::Errno;
use net::{
    netlink::{ifla_gre as gre, ifla_iptun as ip, AttributeWriter, Attributes},
    tunnel::{self, Embedding, Ends, Given, Wrapping},
    wire::protocol,
};

use super::request::{refuse, Result};
use crate::{
    inet::Family,
    netdev::{
        tunnel::{ip6_flags, Flavor, Gre, Settings, Tunnel, Udp},
        Interface,
    },
};

/// The bit of a class that stands for the one of the packet inside.
const INHERIT: u8 = 1;

/// The flag of a tunnel whose ends are found by RFC 5214.
const ISATAP: u16 = 1;

/// The numbers of the attributes that tunnels with a header of GRE and those
/// without have in common.
struct Numbers {
    link: u16,
    local: u16,
    remote: u16,
    ttl: u16,
    class: u16,
    discover: u16,
    limit: u16,
    flow_info: u16,
    flags: u16,
    mark: u16,
    external: u16,
    /// The type of the header of UDP, its ports, and flags.
    encapsulation: [u16; 4],
}

const WITHOUT: Numbers = Numbers {
    link: ip::LINK,
    local: ip::LOCAL,
    remote: ip::REMOTE,
    ttl: ip::TTL,
    class: ip::TOS,
    discover: ip::PMTUDISC,
    limit: ip::ENCAP_LIMIT,
    flow_info: ip::FLOWINFO,
    flags: ip::FLAGS,
    mark: ip::FWMARK,
    external: ip::COLLECT_METADATA,
    encapsulation: [
        ip::ENCAP_TYPE,
        ip::ENCAP_SPORT,
        ip::ENCAP_DPORT,
        ip::ENCAP_FLAGS,
    ],
};

const WITH_GRE: Numbers = Numbers {
    link: gre::LINK,
    local: gre::LOCAL,
    remote: gre::REMOTE,
    ttl: gre::TTL,
    class: gre::TOS,
    discover: gre::PMTUDISC,
    limit: gre::ENCAP_LIMIT,
    flow_info: gre::FLOWINFO,
    flags: gre::FLAGS,
    mark: gre::FWMARK,
    external: gre::COLLECT_METADATA,
    encapsulation: [
        gre::ENCAP_TYPE,
        gre::ENCAP_SPORT,
        gre::ENCAP_DPORT,
        gre::ENCAP_FLAGS,
    ],
};

fn numbers(flavor: Flavor) -> &'static Numbers {
    match flavor.is_gre() {
        true => &WITH_GRE,
        false => &WITHOUT,
    }
}

/// The kind of tunnel that `ip link` calls `kind`.
pub(super) fn flavor(kind: &[u8]) -> Option<Flavor> {
    let mut all = Flavor::ALL.into_iter();
    all.find(|flavor| flavor.name().as_bytes() == kind)
}

/// The settings that `data` has a tunnel of `flavor` have. What it does not
/// say is as usual, but for a few over IPv4 that are those of `held`.
pub(super) fn settings(
    flavor: Flavor,
    data: Option<&Attributes>,
    held: Option<&Settings>,
) -> Result<Settings> {
    let none = Attributes::new(&[]);
    let data = data.unwrap_or(&none);
    let at = numbers(flavor);
    let v6 = flavor.is_over_v6();
    if data.get(at.external).is_some() {
        let why = "Tunnels with external control are not supported";
        return refuse(Errno::EOPNOTSUPP, why);
    }
    if flavor == Flavor::Sit && data.u16(ip::FLAGS)?.unwrap_or(0) & ISATAP != 0 {
        return refuse(Errno::EOPNOTSUPP, "ISATAP is not supported");
    }
    let any = if v6 { Family::V6 } else { Family::V4 }.any();
    let remote = data.ip(at.remote, v6)?;
    let mut protocol = 0;
    let mut headers = Gre::default();
    if flavor.is_gre() {
        check_remote(flavor, remote)?;
        headers = headers_of(data)?;
    } else {
        protocol = protocol_of(flavor, data)?;
    }
    let key = match v6 {
        true => Some(headers.key_in),
        false => (headers.flags_in & tunnel::GRE_KEY != 0).then_some(headers.key_in),
    };
    let flags = match v6 {
        true => data.u32(at.flags)?.unwrap_or(0),
        false => 0,
    };
    let mark = data.u32(at.mark)?;
    let kept = held.filter(|_| !v6);
    Ok(Settings {
        ends: Ends {
            sort: flavor.sort(),
            remote: remote.unwrap_or(any),
            local: data.ip(at.local, v6)?.unwrap_or(any),
            key: tunnel::key(key, v6),
            link: data.u32(at.link)?.unwrap_or(0),
        },
        wrapping: match v6 {
            true => wrapping_v6(data, at, flags)?,
            false => wrapping(flavor, data, at, kept)?,
        },
        mark: mark.unwrap_or(kept.map_or(0, |held| held.mark)),
        protocol,
        embedding: match flavor {
            Flavor::Sit => embedding(data, held)?,
            _ => Embedding::default(),
        },
        flags,
        gre: headers,
        udp: udp(data, at, held)?,
    })
}

/// The header of UDP that `data` asks for: what it does not say is zero, or as
/// `held` has it if it says nothing at all.
fn udp(data: &Attributes, at: &Numbers, held: Option<&Settings>) -> Result<Udp> {
    let [kind, source, destination, flags] = at.encapsulation;
    if at
        .encapsulation
        .iter()
        .all(|&kind| data.get(kind).is_none())
    {
        return Ok(held.map_or_else(Udp::default, |held| held.udp));
    }
    let port = |kind| {
        data.array(kind)
            .map(|port| port.map_or(0, u16::from_be_bytes))
    };
    let udp = Udp {
        kind: data.u16(kind)?.unwrap_or(0),
        source: port(source)?,
        destination: port(destination)?,
        flags: data.u16(flags)?.unwrap_or(0),
    };
    match udp.kind {
        0 | Udp::DIRECT => Ok(udp),
        Udp::GUE => refuse(Errno::EOPNOTSUPP, "GUE is not supported"),
        _ => Err(Errno::EINVAL.into()),
    }
}

/// The protocol that a tunnel of `flavor` without GRE is to carry.
fn protocol_of(flavor: Flavor, data: &Attributes) -> Result<u8> {
    let protocol = data.u8(ip::PROTO)?.unwrap_or(flavor.usual_protocol());
    match protocol {
        0 | protocol::IPIP => Ok(protocol),
        protocol::IPV6 if flavor != Flavor::Ipip => Ok(protocol),
        protocol::MPLS if !flavor.is_over_v6() => {
            refuse(Errno::EOPNOTSUPP, "MPLS in a tunnel is not supported")
        }
        _ => Err(Errno::EINVAL.into()),
    }
}

/// Whether a tunnel of `flavor` with GRE can lead to `remote`. Linux finds the
/// other end for a packet among neighbors with addresses of IP for those of a
/// link if there is none, and has groups as links for a broadcast.
fn check_remote(flavor: Flavor, remote: Option<IpAddr>) -> Result<()> {
    if flavor.carries_frames() {
        return match remote.is_some_and(|remote| remote.is_unspecified()) {
            true => Err(Errno::EINVAL.into()),
            false => Ok(()),
        };
    }
    match remote.filter(|remote| !remote.is_unspecified()) {
        None => refuse(
            Errno::EOPNOTSUPP,
            "GRE tunnels without a remote address are not supported",
        ),
        Some(IpAddr::V4(group)) if group.is_multicast() => refuse(
            Errno::EOPNOTSUPP,
            "GRE tunnels to a multicast group are not supported",
        ),
        Some(_) => Ok(()),
    }
}

/// What the headers of GRE have: `EINVAL` for source routes and versions.
fn headers_of(data: &Attributes) -> Result<Gre> {
    let flags = |kind| {
        data.array(kind)
            .map(|flags| flags.map_or(0, u16::from_be_bytes))
    };
    let key = |kind| {
        data.array(kind)
            .map(|key| key.map_or(0, u32::from_be_bytes))
    };
    let headers = Gre {
        flags_in: flags(gre::IFLAGS)?,
        flags_out: flags(gre::OFLAGS)?,
        key_in: key(gre::IKEY)?,
        key_out: key(gre::OKEY)?,
    };
    match (headers.flags_in | headers.flags_out) & tunnel::GRE_REFUSED {
        0 => Ok(headers),
        _ => Err(Errno::EINVAL.into()),
    }
}

/// How a tunnel over IPv4 wraps packets.
fn wrapping(
    flavor: Flavor,
    data: &Attributes,
    at: &Numbers,
    held: Option<&Settings>,
) -> Result<Wrapping> {
    let ttl = data.u8(at.ttl)?.unwrap_or(flavor.usual_ttl());
    let class = data.u8(at.class)?.unwrap_or(0);
    let discover = data.u8(at.discover)?.is_none_or(|on| on != 0);
    let mut ignore_df = false;
    if flavor.is_gre() {
        // Who ignores what the packet inside says cannot ask for more.
        let ignored = held.is_some_and(|held| held.wrapping.ignore_df);
        ignore_df = data.u8(gre::IGNORE_DF)?.map_or(ignored, |on| on != 0);
        if discover && (ignored || ignore_df) {
            return Err(Errno::EINVAL.into());
        }
    }
    Ok(Wrapping {
        ttl,
        class: Given {
            value: class & !INHERIT,
            inherit: class & INHERIT != 0,
        },
        flow_label: Given::default(),
        dont_fragment: discover || ttl != 0 && !flavor.is_gre(),
        ignore_df,
        limit: None,
    })
}

/// How a tunnel over IPv6 with `flags` wraps packets.
fn wrapping_v6(data: &Attributes, at: &Numbers, flags: u32) -> Result<Wrapping> {
    let has = |flag: u32| flags & flag != 0;
    let limit = data.u8(at.limit)?.unwrap_or(0);
    // The low 28 bits of the first word of a header.
    let info = data.array(at.flow_info)?.map_or(0, u32::from_be_bytes);
    Ok(Wrapping {
        ttl: data.u8(at.ttl)?.unwrap_or(0),
        class: Given {
            value: (info >> 20) as u8,
            inherit: has(ip6_flags::INHERIT_CLASS),
        },
        flow_label: Given {
            value: info & 0xfffff,
            inherit: has(ip6_flags::INHERIT_FLOW_LABEL),
        },
        dont_fragment: false,
        ignore_df: false,
        limit: (!has(ip6_flags::IGNORE_LIMIT)).then_some(limit),
    })
}

/// Where addresses of IPv6 have those of other ends, if `data` says so:
/// `EINVAL` if that cannot be.
fn embedding(data: &Attributes, held: Option<&Settings>) -> Result<Embedding> {
    let prefix = data.ip(ip::RD_PREFIX, true)?;
    let prefix_len = data.u16(ip::RD_PREFIX_LEN)?;
    let relay = data.ip(ip::RD_RELAY_PREFIX, false)?;
    let relay_len = data.u16(ip::RD_RELAY_PREFIX_LEN)?;
    if (prefix, prefix_len, relay, relay_len) == (None, None, None, None) {
        return Ok(held.map_or_else(Embedding::default, |held| held.embedding));
    }
    let prefix = match prefix {
        Some(IpAddr::V6(prefix)) => prefix,
        _ => Ipv6Addr::UNSPECIFIED,
    };
    let relay = match relay {
        Some(IpAddr::V4(relay)) => relay,
        _ => Ipv4Addr::UNSPECIFIED,
    };
    let embedding = Embedding::new(
        prefix,
        prefix_len.unwrap_or(0),
        relay,
        relay_len.unwrap_or(0),
    );
    Ok(embedding.ok_or(Errno::EINVAL)?)
}

/// [`settings`] of `data` for a call that takes no attributes.
pub fn tunnel_settings(
    flavor: Flavor,
    data: &Attributes,
    held: Option<&Settings>,
) -> core::result::Result<Settings, Errno> {
    settings(flavor, Some(data), held).map_err(|refused| refused.errno)
}

/// Changes `tunnel`, that of `interface`, to `next`: `EEXIST` if another one
/// has the ends, or `EINVAL` if it would lead to one other end and did not, or
/// the other way round.
pub fn change_tunnel(
    interface: &Interface,
    tunnel: &Tunnel,
    next: Settings,
) -> core::result::Result<(), Errno> {
    let flavor = tunnel.flavor;
    let held = tunnel.settings();
    let leads = |remote: IpAddr| !remote.is_unspecified();
    let is_told = !flavor.is_over_v6() && !flavor.carries_frames();
    if is_told && leads(held.ends.remote) != leads(next.ends.remote) {
        return Err(Errno::EINVAL);
    }
    tunnel.change(next)?;
    if let Some(mtu) = tunnel.mtu_after(&held, interface) {
        // The tunnel has its new settings by now: whatever the way is like,
        // the interface gets the closest MTU that it takes.
        let mtu = mtu.max(tunnel.min_mtu()).min(interface.max_mtu);
        let net = &interface.net;
        let _ = net.change(|draft| draft.set_mtu(interface.index, mtu));
    }
    interface.announce();
    Ok(())
}

pub(super) fn describe(out: &mut AttributeWriter, tunnel: &Tunnel) {
    let flavor = tunnel.flavor;
    let at = numbers(flavor);
    let settings = tunnel.settings();
    let Settings {
        ends,
        wrapping,
        mark,
        protocol,
        embedding,
        gre: headers,
        ..
    } = settings;
    out.u32(at.link, ends.link);
    out.ip(at.local, ends.local);
    out.ip(at.remote, ends.remote);
    out.u8(at.ttl, wrapping.ttl);
    if flavor.is_over_v6() {
        out.u8(at.limit, wrapping.limit.unwrap_or(0));
        out.bytes(at.flow_info, &settings.flow_info().to_be_bytes());
        out.u32(at.flags, settings.told_flags());
    } else {
        out.u8(at.class, settings.class_byte());
        out.u8(at.discover, wrapping.dont_fragment.into());
    }
    out.u32(at.mark, mark);
    if flavor.is_gre() {
        out.bytes(gre::IFLAGS, &headers.flags_in.to_be_bytes());
        out.bytes(gre::OFLAGS, &headers.flags_out.to_be_bytes());
        out.bytes(gre::IKEY, &headers.key_in.to_be_bytes());
        out.bytes(gre::OKEY, &headers.key_out.to_be_bytes());
        if !flavor.is_over_v6() {
            out.u8(gre::IGNORE_DF, wrapping.ignore_df.into());
        }
    } else {
        out.u8(ip::PROTO, protocol);
    }
    if flavor == Flavor::Sit {
        let ((prefix, prefix_len), (relay, relay_len)) = (embedding.prefix(), embedding.relay());
        out.u16(ip::FLAGS, 0);
        out.ip(ip::RD_PREFIX, prefix.into());
        out.ip(ip::RD_RELAY_PREFIX, relay.into());
        out.u16(ip::RD_PREFIX_LEN, prefix_len);
        out.u16(ip::RD_RELAY_PREFIX_LEN, relay_len);
    }
    let [kind, source, destination, flags] = at.encapsulation;
    out.u16(kind, settings.udp.kind);
    out.bytes(source, &settings.udp.source.to_be_bytes());
    out.bytes(destination, &settings.udp.destination.to_be_bytes());
    out.u16(flags, settings.udp.flags);
}
