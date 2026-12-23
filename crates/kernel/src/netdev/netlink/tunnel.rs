//! `IFLA_INFO_DATA` of the tunnels.

use core::net::{IpAddr, Ipv4Addr};

use abi::Errno;
use net::{
    netlink::{ifla_iptun as ip, AttributeWriter, Attributes},
    tunnel::{Ends, Given, Wrapping},
    wire::protocol,
};

use super::request::{refuse, Result};
use crate::netdev::{
    tunnel::{Flavor, Settings, Tunnel},
    Interface,
};

/// The bit of a class that stands for the one of the packet inside.
const INHERIT: u8 = 1;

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
/// say is as usual, but for a few that are those of `held`.
pub(super) fn settings(
    flavor: Flavor,
    data: Option<&Attributes>,
    held: Option<&Settings>,
) -> Result<Settings> {
    let none = Attributes::new(&[]);
    let data = data.unwrap_or(&none);
    if data.get(ip::COLLECT_METADATA).is_some() {
        let why = "Tunnels with external control are not supported";
        return refuse(Errno::EOPNOTSUPP, why);
    }
    if data.u16(ip::ENCAP_TYPE)?.is_some_and(|kind| kind != 0) {
        return refuse(Errno::EOPNOTSUPP, "Tunnels in UDP are not supported");
    }
    let any = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
    let mark = data.u32(ip::FWMARK)?;
    Ok(Settings {
        ends: Ends {
            sort: flavor.sort(),
            remote: data.ip(ip::REMOTE, false)?.unwrap_or(any),
            local: data.ip(ip::LOCAL, false)?.unwrap_or(any),
            key: None,
            link: data.u32(ip::LINK)?.unwrap_or(0),
        },
        wrapping: wrapping(flavor, data)?,
        mark: mark.unwrap_or(held.map_or(0, |held| held.mark)),
        protocol: protocol_of(flavor, data)?,
    })
}

/// The protocol that a tunnel of `flavor` is to carry.
fn protocol_of(flavor: Flavor, data: &Attributes) -> Result<u8> {
    let protocol = data.u8(ip::PROTO)?.unwrap_or(flavor.usual_protocol());
    match protocol {
        0 | protocol::IPIP => Ok(protocol),
        protocol::MPLS => refuse(Errno::EOPNOTSUPP, "MPLS in a tunnel is not supported"),
        _ => Err(Errno::EINVAL.into()),
    }
}

/// How a tunnel of `flavor` wraps packets.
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

/// Changes `tunnel`, that of `interface`, to `next`: `EEXIST` if another one
/// has the ends, or `EINVAL` if it would lead to one other end and did not, or
/// the other way round.
pub(super) fn change_tunnel(interface: &Interface, tunnel: &Tunnel, next: Settings) -> Result<()> {
    let held = tunnel.settings();
    let leads = |remote: IpAddr| !remote.is_unspecified();
    if leads(held.ends.remote) != leads(next.ends.remote) {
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
    let settings = tunnel.settings();
    let Settings {
        ends,
        wrapping,
        mark,
        protocol,
    } = settings;
    out.u32(ip::LINK, ends.link);
    out.ip(ip::LOCAL, ends.local);
    out.ip(ip::REMOTE, ends.remote);
    out.u8(ip::TTL, wrapping.ttl);
    out.u8(ip::TOS, settings.class_byte());
    out.u8(ip::PMTUDISC, wrapping.dont_fragment.into());
    out.u32(ip::FWMARK, mark);
    out.u8(ip::PROTO, protocol);
    for kind in ENCAPSULATION {
        out.u16(kind, 0);
    }
}
