//! The calls of `linux/if_tunnel.h`, which `ip tunnel` makes, with `struct
//! ip_tunnel_parm` and `struct ip6_tnl_parm2`.
//!
//! Linux has an interface of each kind that is only there to be asked for
//! others, such as `tunl0`. Here its name is as good as the interface.

use alloc::{sync::Arc, vec::Vec};
use core::net::IpAddr;

use abi::Errno;
use cred::Capability;
use net::{
    netlink::{attributes_of, ifla_gre as gre, ifla_iptun as ip, AttributeWriter, Attributes},
    tunnel::{GRE_KEY, GRE_REFUSED},
    wire::protocol,
};

use super::{
    config::Link,
    links::{self, Wanted},
    netlink,
    tunnel::{self, Flavor, Settings, Tunnel},
    Interface, Name, What, NAME_SIZE,
};
use crate::{namespace::Net, uaccess};

const SIOCGETTUNNEL: u32 = 0x89f0;
const SIOCADDTUNNEL: u32 = 0x89f1;
const SIOCDELTUNNEL: u32 = 0x89f2;
const SIOCCHGTUNNEL: u32 = 0x89f3;
const SIOCGET6RD: u32 = 0x89f8;

/// `sizeof(struct ip_tunnel_parm)`.
const PARM: usize = 52;
/// `sizeof(struct ip6_tnl_parm)`, and with what GRE has after that.
const PARM6: usize = 64;
const PARM6_GRE: usize = 76;

const DONT_FRAGMENT: u16 = 0x4000;

/// The kind of tunnels that the interface `name` of Linux is there for.
fn kind_of(name: &[u8]) -> Option<Flavor> {
    Some(match name {
        b"tunl0" => Flavor::Ipip,
        b"sit0" => Flavor::Sit,
        b"ip6tnl0" => Flavor::Ip6tnl,
        b"gre0" => Flavor::Gre,
        b"ip6gre0" => Flavor::Ip6gre,
        _ => return None,
    })
}

/// Call `cmd` for the interface `name` of `net`, with the parameters at `at`.
/// `link` is the interface, if there is one.
pub fn ioctl(net: &Net, cmd: u32, name: &[u8], link: Option<&Link>, at: u64) -> Result<u64, Errno> {
    let interface = link.map(|link| &link.interface);
    let own = match interface.map(|interface| interface.what()) {
        Some(What::Tunnel(tunnel)) => Some(tunnel),
        Some(_) => return Err(Errno::EOPNOTSUPP),
        None => None,
    };
    let flavor = match own {
        Some(tunnel) => tunnel.flavor,
        None => kind_of(name).ok_or(Errno::ENODEV)?,
    };
    // Linux knows no such calls for these.
    if flavor.carries_frames() {
        return Err(Errno::EOPNOTSUPP);
    }
    let below = own.map_or(net, |tunnel| &tunnel.net);
    let len = match flavor {
        Flavor::Ip6tnl => PARM6,
        Flavor::Ip6gre => PARM6_GRE,
        _ => PARM,
    };
    let mut parm = [0; PARM6_GRE];
    let parm = &mut parm[..len];
    match cmd {
        SIOCGETTUNNEL | SIOCADDTUNNEL | SIOCDELTUNNEL | SIOCCHGTUNNEL => {
            uaccess::copy_from_user(at, parm)?;
        }
        SIOCGET6RD if flavor == Flavor::Sit => {
            let tunnel = own.ok_or(Errno::EINVAL)?;
            uaccess::copy_to_user(at, &six_rd(&tunnel.settings()))?;
            return Ok(0);
        }
        _ => return Err(Errno::EOPNOTSUPP),
    }
    if cmd != SIOCGETTUNNEL {
        below.require(Capability::NetAdmin)?;
    }
    if matches!(cmd, SIOCADDTUNNEL | SIOCCHGTUNNEL) {
        check(flavor, parm)?;
    }
    // The one that is asked for, if the name stands for all of a kind.
    let find = || {
        let settings = settings(flavor, parm, None)?;
        let port = below.inet.tunnels.get(&settings.ends);
        let found = port.and_then(|port| port.interface());
        found.ok_or(Errno::ENOENT)
    };
    let shown: Arc<Interface> = match (cmd, interface) {
        (SIOCADDTUNNEL, _) => add(below, flavor, parm)?,
        (_, None) => match (find(), cmd) {
            (Err(_), SIOCGETTUNNEL) => {
                // Nothing is known of the interface that is not there.
                parm[..NAME_SIZE].fill(0);
                parm[..name.len()].copy_from_slice(name);
                uaccess::copy_to_user(at, parm)?;
                return Ok(0);
            }
            (found, _) => found?,
        },
        (_, Some(interface)) => interface.clone(),
    };
    let What::Tunnel(tunnel) = shown.what() else {
        return Err(Errno::ENOENT);
    };
    match cmd {
        SIOCDELTUNNEL => {
            links::delete(&shown, None)?;
            return Ok(0);
        }
        SIOCCHGTUNNEL => {
            let held = tunnel.settings();
            let next = settings(flavor, parm, Some(&held))?;
            netlink::change_tunnel(&shown, tunnel, next)?;
        }
        _ => {}
    }
    describe(parm, &shown.name, tunnel);
    uaccess::copy_to_user(at, parm)?;
    Ok(0)
}

/// Makes the tunnel that `parm` asks for in `net`, with its outer packets
/// there too. The interface that was asked may be in another namespace, over
/// which the caller has no rights.
fn add(net: &Net, flavor: Flavor, parm: &[u8]) -> Result<Arc<Interface>, Errno> {
    let port = tunnel::port(net, flavor, settings(flavor, parm, None)?);
    let What::Tunnel(tunnel) = port.what() else {
        return Err(Errno::EINVAL);
    };
    let name = Name::from_c(&parm[..NAME_SIZE]);
    let wanted = Wanted {
        name: name.as_ref().map_or(flavor.pattern(), Name::as_bytes),
        mtu: tunnel.usual_mtu(),
        ..Wanted::default()
    };
    links::add(net, &port, &wanted, None)
}

/// `EINVAL` unless `parm` is what a tunnel of `flavor` can be.
fn check(flavor: Flavor, parm: &[u8]) -> Result<(), Errno> {
    let gre_flags = |at| be16(parm, at) | be16(parm, at + 2);
    let right = match flavor {
        Flavor::Ip6tnl => true,
        Flavor::Ip6gre => gre_flags(64) & GRE_REFUSED == 0,
        _ => {
            let is_plain = parm[32] == 0x45 && be16(parm, 38) & !DONT_FRAGMENT == 0;
            let is_gre = parm[41] == protocol::GRE && gre_flags(20) & GRE_REFUSED == 0;
            is_plain && (flavor != Flavor::Gre || is_gre)
        }
    };
    match right {
        true => Ok(()),
        false => Err(Errno::EINVAL),
    }
}

/// The settings that `parm` stands for, by way of the attributes that say the
/// same.
fn settings(flavor: Flavor, parm: &[u8], held: Option<&Settings>) -> Result<Settings, Errno> {
    let bytes = attributes_of(|out| match flavor.is_over_v6() {
        true => attributes_v6(out, flavor, parm),
        false => attributes_v4(out, flavor, parm),
    });
    netlink::tunnel_settings(flavor, &Attributes::new(&bytes), held)
}

fn attributes_v4(out: &mut AttributeWriter, flavor: Flavor, parm: &[u8]) {
    let (ttl, protocol) = (parm[40], parm[41]);
    let discovers = ttl != 0 || be16(parm, 38) & DONT_FRAGMENT != 0;
    let discovers = [u8::from(discovers)];
    let (local, remote) = (&parm[44..48], &parm[48..52]);
    if flavor == Flavor::Gre {
        out.bytes(gre::LINK, &parm[16..20]);
        out.bytes(gre::LOCAL, local);
        out.bytes(gre::REMOTE, remote);
        out.u8(gre::TTL, ttl);
        out.u8(gre::TOS, parm[33]);
        out.bytes(gre::PMTUDISC, &discovers);
        out.u32(gre::FWMARK, 0);
        gre_attributes(out, &parm[20..32]);
        return;
    }
    out.bytes(ip::LINK, &parm[16..20]);
    out.bytes(ip::LOCAL, local);
    out.bytes(ip::REMOTE, remote);
    out.u8(ip::TTL, ttl);
    out.u8(ip::TOS, parm[33]);
    out.bytes(ip::PMTUDISC, &discovers);
    out.u8(ip::PROTO, protocol);
    out.u32(ip::FWMARK, 0);
    if flavor == Flavor::Sit {
        out.bytes(ip::FLAGS, &parm[20..22]);
    }
}

fn attributes_v6(out: &mut AttributeWriter, flavor: Flavor, parm: &[u8]) {
    let (limit, ttl) = (parm[21], parm[22]);
    let (local, remote) = (&parm[32..48], &parm[48..64]);
    if flavor == Flavor::Ip6gre {
        out.bytes(gre::LINK, &parm[16..20]);
        out.bytes(gre::LOCAL, local);
        out.bytes(gre::REMOTE, remote);
        out.u8(gre::TTL, ttl);
        out.u8(gre::ENCAP_LIMIT, limit);
        out.bytes(gre::FLOWINFO, &parm[24..28]);
        out.bytes(gre::FLAGS, &parm[28..32]);
        gre_attributes(out, &parm[64..76]);
        return;
    }
    out.bytes(ip::LINK, &parm[16..20]);
    out.bytes(ip::LOCAL, local);
    out.bytes(ip::REMOTE, remote);
    out.u8(ip::PROTO, parm[20]);
    out.u8(ip::TTL, ttl);
    out.u8(ip::ENCAP_LIMIT, limit);
    out.bytes(ip::FLOWINFO, &parm[24..28]);
    out.bytes(ip::FLAGS, &parm[28..32]);
}

/// The flags and the keys of `parm`, which are next to each other. A key that
/// the flags do not tell of is none.
fn gre_attributes(out: &mut AttributeWriter, parm: &[u8]) {
    let kinds = [(gre::IFLAGS, gre::IKEY), (gre::OFLAGS, gre::OKEY)];
    for (at, (flags, key)) in kinds.into_iter().enumerate() {
        let set = be16(parm, 2 * at);
        out.bytes(flags, &set.to_be_bytes());
        if set & GRE_KEY != 0 {
            out.bytes(key, &parm[4 + 4 * at..][..4]);
        }
    }
}

/// Writes what the interface `name` with `tunnel` is to `parm`.
fn describe(parm: &mut [u8], name: &Name, tunnel: &Tunnel) {
    let settings = tunnel.settings();
    let (ends, wrapping, gre) = (settings.ends, settings.wrapping, settings.gre);
    let mut put = |at: usize, bytes: &[u8]| parm[at..at + bytes.len()].copy_from_slice(bytes);
    put(0, &name.padded());
    put(16, &ends.link.to_ne_bytes());
    let headers: Vec<u8> = [
        &gre.flags_in.to_be_bytes()[..],
        &gre.flags_out.to_be_bytes(),
        &gre.key_in.to_be_bytes(),
        &gre.key_out.to_be_bytes(),
    ]
    .concat();
    match (ends.local, ends.remote) {
        (IpAddr::V4(local), IpAddr::V4(remote)) => {
            let fragment = if wrapping.dont_fragment {
                DONT_FRAGMENT
            } else {
                0
            };
            let protocol = match tunnel.flavor.is_gre() {
                true => protocol::GRE,
                false => settings.protocol,
            };
            put(20, &headers);
            put(32, &[0x45, settings.class_byte(), 0, 0, 0, 0]);
            put(38, &fragment.to_be_bytes());
            put(40, &[wrapping.ttl, protocol, 0, 0]);
            put(44, &local.octets());
            put(48, &remote.octets());
        }
        (IpAddr::V6(local), IpAddr::V6(remote)) => {
            let limit = wrapping.limit.unwrap_or(0);
            put(20, &[settings.protocol, limit, wrapping.ttl, 0]);
            put(24, &settings.flow_info().to_be_bytes());
            put(28, &settings.told_flags().to_ne_bytes());
            put(32, &local.octets());
            put(48, &remote.octets());
            if tunnel.flavor == Flavor::Ip6gre {
                put(64, &headers);
            }
        }
        _ => {}
    }
}

/// `struct ip_tunnel_6rd`: where addresses of IPv6 have those of other ends.
fn six_rd(settings: &Settings) -> [u8; 24] {
    let (prefix, prefix_len) = settings.embedding.prefix();
    let (relay, relay_len) = settings.embedding.relay();
    let mut out = [0; 24];
    out[..16].copy_from_slice(&prefix.octets());
    out[16..20].copy_from_slice(&relay.octets());
    out[20..22].copy_from_slice(&prefix_len.to_ne_bytes());
    out[22..].copy_from_slice(&relay_len.to_ne_bytes());
    out
}

fn be16(bytes: &[u8], at: usize) -> u16 {
    u16::from_be_bytes([bytes[at], bytes[at + 1]])
}
