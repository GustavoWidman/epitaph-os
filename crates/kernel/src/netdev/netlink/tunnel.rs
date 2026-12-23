//! `IFLA_INFO_DATA` of the tunnels.

use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use abi::Errno;
use net::{
    netlink::{ifla_iptun as ip, AttributeWriter, Attributes},
    tunnel::{self, Embedding, Ends, Given, Wrapping},
    wire::protocol,
};

use super::request::{refuse, Result};
use crate::{
    inet::Family,
    netdev::{
        tunnel::{ip6_flags, Flavor, Settings, Tunnel},
        Interface,
    },
};

/// The bit of a class that stands for the one of the packet inside.
const INHERIT: u8 = 1;

/// The flag of a tunnel whose ends are found by RFC 5214.
const ISATAP: u16 = 1;

/// The type of a header of UDP, its ports, and flags.
const ENCAPSULATION: [u16; 4] = [
    ip::ENCAP_TYPE,
    ip::ENCAP_SPORT,
    ip::ENCAP_DPORT,
    ip::ENCAP_FLAGS,
];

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
    let v6 = flavor.is_over_v6();
    if data.get(ip::COLLECT_METADATA).is_some() {
        let why = "Tunnels with external control are not supported";
        return refuse(Errno::EOPNOTSUPP, why);
    }
    if flavor == Flavor::Sit && data.u16(ip::FLAGS)?.unwrap_or(0) & ISATAP != 0 {
        return refuse(Errno::EOPNOTSUPP, "ISATAP is not supported");
    }
    if data.u16(ip::ENCAP_TYPE)?.is_some_and(|kind| kind != 0) {
        return refuse(Errno::EOPNOTSUPP, "Tunnels in UDP are not supported");
    }
    let any = if v6 { Family::V6 } else { Family::V4 }.any();
    let remote = data.ip(ip::REMOTE, v6)?;
    let flags = match v6 {
        true => data.u32(ip::FLAGS)?.unwrap_or(0),
        false => 0,
    };
    let mark = data.u32(ip::FWMARK)?;
    let kept = held.filter(|_| !v6);
    Ok(Settings {
        ends: Ends {
            sort: flavor.sort(),
            remote: remote.unwrap_or(any),
            local: data.ip(ip::LOCAL, v6)?.unwrap_or(any),
            key: tunnel::key(None, v6),
            link: data.u32(ip::LINK)?.unwrap_or(0),
        },
        wrapping: match v6 {
            true => wrapping_v6(data, flags)?,
            false => wrapping(flavor, data)?,
        },
        mark: mark.unwrap_or(kept.map_or(0, |held| held.mark)),
        protocol: protocol_of(flavor, data)?,
        embedding: match flavor {
            Flavor::Sit => embedding(data, held)?,
            _ => Embedding::default(),
        },
        flags,
    })
}

/// The protocol that a tunnel of `flavor` is to carry.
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

/// How a tunnel over IPv4 wraps packets.
fn wrapping(flavor: Flavor, data: &Attributes) -> Result<Wrapping> {
    let ttl = data.u8(ip::TTL)?.unwrap_or(flavor.usual_ttl());
    let class = data.u8(ip::TOS)?.unwrap_or(0);
    let discover = data.u8(ip::PMTUDISC)?.is_none_or(|on| on != 0);
    Ok(Wrapping {
        ttl,
        class: Given {
            value: class & !INHERIT,
            inherit: class & INHERIT != 0,
        },
        flow_label: Given::default(),
        dont_fragment: discover || ttl != 0,
        ignore_df: false,
        limit: None,
    })
}

/// How a tunnel over IPv6 with `flags` wraps packets.
fn wrapping_v6(data: &Attributes, flags: u32) -> Result<Wrapping> {
    let has = |flag: u32| flags & flag != 0;
    let limit = data.u8(ip::ENCAP_LIMIT)?.unwrap_or(0);
    // The low 28 bits of the first word of a header.
    let info = data.array(ip::FLOWINFO)?.map_or(0, u32::from_be_bytes);
    Ok(Wrapping {
        ttl: data.u8(ip::TTL)?.unwrap_or(0),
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

/// Changes `tunnel`, that of `interface`, to `next`: `EEXIST` if another one
/// has the ends, or `EINVAL` if it would lead to one other end and did not, or
/// the other way round.
pub(super) fn change_tunnel(interface: &Interface, tunnel: &Tunnel, next: Settings) -> Result<()> {
    let flavor = tunnel.flavor;
    let held = tunnel.settings();
    let leads = |remote: IpAddr| !remote.is_unspecified();
    let is_told = !flavor.is_over_v6();
    if is_told && leads(held.ends.remote) != leads(next.ends.remote) {
        return Err(Errno::EINVAL.into());
    }
    tunnel.change(next)?;
    if let Some(mtu) = tunnel.mtu_after(&held) {
        let net = &interface.net;
        net.change(|draft| draft.set_mtu(interface.index, mtu))?;
    }
    interface.announce();
    Ok(())
}

pub(super) fn describe(out: &mut AttributeWriter, tunnel: &Tunnel) {
    let flavor = tunnel.flavor;
    let settings = tunnel.settings();
    let Settings {
        ends,
        wrapping,
        mark,
        protocol,
        embedding,
        ..
    } = settings;
    out.u32(ip::LINK, ends.link);
    out.ip(ip::LOCAL, ends.local);
    out.ip(ip::REMOTE, ends.remote);
    out.u8(ip::TTL, wrapping.ttl);
    if flavor.is_over_v6() {
        out.u8(ip::ENCAP_LIMIT, wrapping.limit.unwrap_or(0));
        out.bytes(ip::FLOWINFO, &settings.flow_info().to_be_bytes());
        out.u32(ip::FLAGS, settings.told_flags());
    } else {
        out.u8(ip::TOS, settings.class_byte());
        out.u8(ip::PMTUDISC, wrapping.dont_fragment.into());
    }
    out.u32(ip::FWMARK, mark);
    out.u8(ip::PROTO, protocol);
    if flavor == Flavor::Sit {
        let ((prefix, prefix_len), (relay, relay_len)) = (embedding.prefix(), embedding.relay());
        out.u16(ip::FLAGS, 0);
        out.ip(ip::RD_PREFIX, prefix.into());
        out.ip(ip::RD_RELAY_PREFIX, relay.into());
        out.u16(ip::RD_PREFIX_LEN, prefix_len);
        out.u16(ip::RD_RELAY_PREFIX_LEN, relay_len);
    }
    for kind in ENCAPSULATION {
        out.u16(kind, 0);
    }
}
