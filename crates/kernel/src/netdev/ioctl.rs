//! The interface calls of `linux/sockios.h`, which busybox `ifconfig`,
//! `route`, `brctl` and `ip link` use, with `struct ifreq`, `struct ifconf` and
//! `struct rtentry` as 64-bit programs lay them out on both machines.
//!
//! Linux takes the calls about links on a socket of any family; those
//! about IPv4 addresses and routes go through an inet or a packet socket
//! only. Setting anything takes `CAP_NET_ADMIN`.

use alloc::vec::Vec;
use core::net::{IpAddr, Ipv4Addr};

use abi::{socket::AF_INET, Errno};
use cred::Capability;
use net::{
    route::{protocol, scope, table, Insert, Kind as RouteKind, Prefix, Route, Selector},
    wire::ethernet::Mac,
};

use super::{
    above::bridge_of,
    bridge,
    config::{self, Address, Config, Link},
    flags,
    links::{self, Wanted},
    veth, Kind, Name, NAME_SIZE,
};
use crate::{namespace::Net, uaccess};

const SIOCADDRT: u32 = 0x890b;
const SIOCDELRT: u32 = 0x890c;
const SIOCGIFNAME: u32 = 0x8910;
const SIOCGIFCONF: u32 = 0x8912;
const SIOCGIFFLAGS: u32 = 0x8913;
const SIOCSIFFLAGS: u32 = 0x8914;
const SIOCGIFADDR: u32 = 0x8915;
const SIOCSIFADDR: u32 = 0x8916;
const SIOCGIFDSTADDR: u32 = 0x8917;
const SIOCGIFBRDADDR: u32 = 0x8919;
const SIOCSIFBRDADDR: u32 = 0x891a;
const SIOCGIFNETMASK: u32 = 0x891b;
const SIOCSIFNETMASK: u32 = 0x891c;
const SIOCGIFMETRIC: u32 = 0x891d;
const SIOCGIFMTU: u32 = 0x8921;
const SIOCSIFMTU: u32 = 0x8922;
const SIOCSIFNAME: u32 = 0x8923;
const SIOCSIFHWADDR: u32 = 0x8924;
const SIOCGIFHWADDR: u32 = 0x8927;
const SIOCADDMULTI: u32 = 0x8931;
const SIOCDELMULTI: u32 = 0x8932;
const SIOCGSKNS: u32 = 0x894c;
const SIOCGIFINDEX: u32 = 0x8933;
const SIOCGIFBR: u32 = 0x8940;
const SIOCSIFBR: u32 = 0x8941;
const SIOCGIFTXQLEN: u32 = 0x8942;
const SIOCSIFTXQLEN: u32 = 0x8943;
const SIOCETHTOOL: u32 = 0x8946;
const SIOCGIFMAP: u32 = 0x8970;
const SIOCBRADDBR: u32 = 0x89a0;
const SIOCBRDELBR: u32 = 0x89a1;
const SIOCBRADDIF: u32 = 0x89a2;
const SIOCBRDELIF: u32 = 0x89a3;

/// What `SIOCGIFBR` and `SIOCSIFBR` do: tell their version, list the bridges,
/// make one and delete one.
const BRCTL_GET_VERSION: u64 = 0;
const BRCTL_GET_BRIDGES: u64 = 1;
const BRCTL_ADD_BRIDGE: u64 = 2;
const BRCTL_DEL_BRIDGE: u64 = 3;
const BRCTL_VERSION: u64 = 1;
/// The most indexes of bridges a call lists.
const MOST_BRIDGES: usize = 2048;

/// What `SIOCETHTOOL` tells: the driver, in a `struct ethtool_drvinfo`, and
/// whether there is a link.
const ETHTOOL_GDRVINFO: u32 = 0x3;
const ETHTOOL_GLINK: u32 = 0xa;
const DRVINFO: usize = 196;

/// `sizeof(struct ifreq)`: the name, then a union of 24 bytes.
const IFREQ: usize = 40;
/// `sizeof(struct rtentry)`.
const RTENTRY: usize = 120;

const RTF_GATEWAY: u16 = 0x2;
const RTF_HOST: u16 = 0x4;
const RTF_REJECT: u16 = 0x200;

/// The family of the socket a call came through.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scope {
    /// An inet or packet socket: every call.
    Inet,
    /// Any other: the calls about links only.
    Link,
}

/// Device operations dispatched to an optional driver after resolving
/// the interface in the socket's namespace.
fn driver_call(cmd: u32) -> bool {
    matches!(cmd,0x891e | 0x8929 | 0x8930 | 0x8937 | 0x8947..=0x894a | 0x8971 | 0x8990..=0x8995 | 0x89b0..=0x89b1 | 0x89f0..=0x89ff)
}

/// Whether `cmd` is one of these calls.
pub fn is_interface_call(cmd: u32) -> bool {
    driver_call(cmd)
        || matches!(
            cmd,
            SIOCGSKNS
                | SIOCADDMULTI
                | SIOCDELMULTI
                | SIOCADDRT
                | SIOCDELRT
                | SIOCGIFNAME
                | SIOCGIFCONF
                | SIOCGIFFLAGS
                | SIOCSIFFLAGS
                | SIOCGIFADDR
                | SIOCSIFADDR
                | SIOCGIFDSTADDR
                | SIOCGIFBRDADDR
                | SIOCSIFBRDADDR
                | SIOCGIFNETMASK
                | SIOCSIFNETMASK
                | SIOCGIFMETRIC
                | SIOCGIFMTU
                | SIOCSIFMTU
                | SIOCSIFNAME
                | SIOCSIFHWADDR
                | SIOCGIFHWADDR
                | SIOCGIFINDEX
                | SIOCGIFBR
                | SIOCSIFBR
                | SIOCGIFTXQLEN
                | SIOCSIFTXQLEN
                | SIOCETHTOOL
                | SIOCGIFMAP
                | SIOCBRADDBR
                | SIOCBRDELBR
                | SIOCBRADDIF
                | SIOCBRDELIF
        )
}

/// An interface call on a socket of `scope` in `net`; `ENOTTY` for any other
/// call.
pub fn ioctl(net: &Net, cmd: u32, arg: u64, scope: Scope) -> Result<u64, Errno> {
    let ipv4 = matches!(
        cmd,
        SIOCADDRT
            | SIOCDELRT
            | SIOCGIFADDR
            | SIOCSIFADDR
            | SIOCGIFDSTADDR
            | SIOCGIFBRDADDR
            | SIOCSIFBRDADDR
            | SIOCGIFNETMASK
            | SIOCSIFNETMASK
    );
    if !is_interface_call(cmd) || (ipv4 && scope != Scope::Inet) {
        return Err(Errno::ENOTTY);
    }
    match cmd {
        SIOCGSKNS => {
            net.require(Capability::NetAdmin)?;
            return crate::fs::nsfs::install(crate::namespace::Namespace::Net(net.hold()));
        }
        SIOCGIFCONF => return list(net, arg),
        SIOCADDRT | SIOCDELRT => return route(net, cmd, arg),
        SIOCGIFBR | SIOCSIFBR => return bridges(net, arg),
        SIOCBRADDBR | SIOCBRDELBR => return change_bridge(net, cmd == SIOCBRADDBR, arg),
        _ => {}
    }
    let mut request = [0u8; IFREQ];
    uaccess::copy_from_user(arg, &mut request)?;
    let config = net.config();
    if cmd == SIOCGIFNAME {
        let index = i32::from_ne_bytes(word(&request));
        let link = u32::try_from(index)
            .ok()
            .and_then(|index| config.link(index))
            .ok_or(Errno::ENODEV)?;
        request[..NAME_SIZE].copy_from_slice(&link.interface.name.padded());
        uaccess::copy_to_user(arg, &request)?;
        return Ok(0);
    }
    let label = Name::from_c(&request[..NAME_SIZE]).ok_or(Errno::ENODEV)?;
    let device = label
        .as_bytes()
        .split(|&byte| byte == b':')
        .next()
        .unwrap_or_default();
    let link = config.link_named(device).ok_or(Errno::ENODEV)?.clone();
    let index = link.index();
    let value = &mut request[NAME_SIZE..];
    match cmd {
        SIOCADDMULTI | SIOCDELMULTI => {
            net.require(Capability::NetAdmin)?;
            if value[..2] != [0, 0] {
                return Err(Errno::EINVAL);
            }
            if link.interface.kind != Kind::Ethernet {
                return Err(Errno::EINVAL);
            }
            let mac = Mac::from_slice(&value[2..8]);
            drop(config);
            net.change(|draft| draft.global_multicast(index, mac, cmd == SIOCADDMULTI))?;
            return Ok(0);
        }
        _ if driver_call(cmd) => return Err(Errno::EOPNOTSUPP),
        SIOCGIFFLAGS => {
            value[..2].copy_from_slice(&(link.all_flags() as u16).to_ne_bytes());
        }
        SIOCSIFFLAGS => {
            net.require(Capability::NetAdmin)?;
            let wanted = u32::from(u16::from_ne_bytes([value[0], value[1]]));
            let flags = (wanted & flags::SETTABLE) | (link.flags & !flags::SETTABLE);
            net.change(|draft| draft.set_flags(index, flags))?;
            return Ok(0);
        }
        SIOCGIFINDEX => value[..4].copy_from_slice(&(index as i32).to_ne_bytes()),
        SIOCGIFMTU => value[..4].copy_from_slice(&(link.mtu as i32).to_ne_bytes()),
        SIOCSIFMTU => {
            net.require(Capability::NetAdmin)?;
            let mtu = i32::from_ne_bytes(word(&request));
            let mtu = usize::try_from(mtu).map_err(|_| Errno::EINVAL)?;
            net.change(|draft| draft.set_mtu(index, mtu))?;
            return Ok(0);
        }
        SIOCSIFNAME => {
            net.require(Capability::NetAdmin)?;
            let name = Name::from_c(value).ok_or(Errno::EINVAL)?;
            net.change(|draft| draft.rename(index, name.as_bytes()))?;
            return Ok(0);
        }
        SIOCSIFHWADDR => {
            net.require(Capability::NetAdmin)?;
            let kind = u16::from_ne_bytes([value[0], value[1]]);
            if kind != link.interface.kind.hardware_type() {
                return Err(Errno::EINVAL);
            }
            let mac = Mac::from_slice(&value[2..8]);
            net.change(|draft| draft.set_mac(index, mac))?;
            return Ok(0);
        }
        SIOCSIFTXQLEN => {
            net.require(Capability::NetAdmin)?;
            let len = i32::from_ne_bytes(word(&request));
            let len = u32::try_from(len).map_err(|_| Errno::EINVAL)?;
            net.change(|draft| draft.set_queue_len(index, len))?;
            return Ok(0);
        }
        SIOCETHTOOL => {
            let at = u64::from_ne_bytes(value[..8].try_into().expect("8 bytes"));
            return ethtool(&link, at);
        }
        SIOCBRADDIF | SIOCBRDELIF => {
            net.require(Capability::NetAdmin)?;
            let port = i32::from_ne_bytes(word(&request));
            let port = config.link(port as u32).ok_or(Errno::EINVAL)?;
            return change_port(&link, port, cmd == SIOCBRADDIF);
        }
        SIOCGIFMETRIC => value[..4].fill(0),
        SIOCGIFTXQLEN => value[..4].copy_from_slice(&link.queue_len.to_ne_bytes()),
        SIOCGIFMAP => value.fill(0),
        SIOCGIFHWADDR => {
            value.fill(0);
            let kind = link.interface.kind.hardware_type();
            value[..2].copy_from_slice(&kind.to_ne_bytes());
            if link.interface.kind == Kind::Ethernet {
                value[2..8].copy_from_slice(&link.interface.mac.0);
            }
        }
        SIOCGIFADDR | SIOCGIFDSTADDR | SIOCGIFBRDADDR | SIOCGIFNETMASK => {
            let wanted = sockaddr_in(value).ok().flatten();
            let address = labelled(&config, index, label, wanted).ok_or(Errno::EADDRNOTAVAIL)?;
            let IpAddr::V4(addr) = address.addr else {
                return Err(Errno::EADDRNOTAVAIL);
            };
            let shown = match cmd {
                SIOCGIFNETMASK => address.netmask(),
                SIOCGIFBRDADDR => address.broadcast.unwrap_or(Ipv4Addr::UNSPECIFIED),
                _ => addr,
            };
            write_sockaddr_in(value, shown);
        }
        _ => {
            net.require(Capability::NetAdmin)?;
            let addr = sockaddr_in(value)?.ok_or(Errno::EINVAL)?;
            set_address(net, cmd, &link, label, addr)?;
            return Ok(0);
        }
    }
    uaccess::copy_to_user(arg, &request)?;
    Ok(0)
}

/// A name a program passes on its own.
fn name_at(at: u64) -> Result<Name, Errno> {
    let mut name = [0; NAME_SIZE];
    uaccess::copy_from_user(at, &mut name)?;
    name[NAME_SIZE - 1] = 0;
    Name::from_c(&name).ok_or(Errno::EINVAL)
}

/// `SIOCGIFBR` and `SIOCSIFBR`, with three words: what to do, and of what.
fn bridges(net: &Net, arg: u64) -> Result<u64, Errno> {
    let [what, at, most]: [u64; 3] = uaccess::read(arg)?;
    match what {
        BRCTL_GET_VERSION => Ok(BRCTL_VERSION),
        BRCTL_GET_BRIDGES => {
            let most = usize::try_from(most).map_err(|_| Errno::EINVAL)?;
            if most >= MOST_BRIDGES {
                return Err(Errno::ENOMEM);
            }
            let config = net.config();
            let bridges = config.links.iter();
            let bridges = bridges.filter(|link| bridge_of(&link.interface).is_some());
            let mut count = 0;
            for link in bridges.take(most) {
                uaccess::write(at + count * 4, &(link.index() as i32))?;
                count += 1;
            }
            Ok(count)
        }
        BRCTL_ADD_BRIDGE | BRCTL_DEL_BRIDGE => change_bridge(net, what == BRCTL_ADD_BRIDGE, at),
        _ => Err(Errno::EOPNOTSUPP),
    }
}

/// Makes or deletes the bridge with the name at `at`. One that is up is not
/// deleted: `EBUSY`.
fn change_bridge(net: &Net, new: bool, at: u64) -> Result<u64, Errno> {
    net.require(Capability::NetAdmin)?;
    let name = name_at(at)?;
    if new {
        let wanted = Wanted {
            name: name.as_bytes(),
            mac: veth::random_mac(),
            ..Wanted::default()
        };
        links::add(net, &bridge::port(false), &wanted, None)?;
        return Ok(0);
    }
    let config = net.config();
    let link = config.link_named(name.as_bytes()).ok_or(Errno::ENXIO)?;
    if bridge_of(&link.interface).is_none() {
        return Err(Errno::EPERM);
    }
    if link.is_up() {
        return Err(Errno::EBUSY);
    }
    links::delete(&link.interface, None)?;
    Ok(0)
}

/// Makes `port` one of `bridge`, or takes it from there.
fn change_port(bridge: &Link, port: &Link, new: bool) -> Result<u64, Errno> {
    if bridge_of(&bridge.interface).is_none() {
        return Err(Errno::EOPNOTSUPP);
    }
    match (new, port.master) {
        (true, 0) => links::enslave(&port.interface, &bridge.interface)?,
        (true, _) => return Err(Errno::EBUSY),
        (false, master) if master == bridge.index() => {
            links::release(&port.interface);
        }
        (false, _) => return Err(Errno::EINVAL),
    }
    Ok(0)
}

/// `SIOCETHTOOL`: what can be asked of every interface. The rest is of
/// cards, and `EOPNOTSUPP`.
fn ethtool(link: &Link, at: u64) -> Result<u64, Errno> {
    match uaccess::read::<u32>(at)? {
        ETHTOOL_GDRVINFO => {
            let driver = match (link.interface.what().name(), link.interface.kind) {
                (Some(name), _) => name,
                (None, Kind::Ethernet) => "virtio_net",
                (None, _) => return Err(Errno::EOPNOTSUPP),
            };
            let mut info = [0u8; DRVINFO];
            info[..4].copy_from_slice(&ETHTOOL_GDRVINFO.to_ne_bytes());
            info[4..4 + driver.len()].copy_from_slice(driver.as_bytes());
            info[36..39].copy_from_slice(b"1.0");
            uaccess::copy_to_user(at, &info)?;
        }
        ETHTOOL_GLINK => {
            let works = link.is_up() && link.interface.carrier();
            uaccess::write(at + 4, &u32::from(works))?;
        }
        _ => return Err(Errno::EOPNOTSUPP),
    }
    Ok(0)
}

/// The `int` at the front of the union.
fn word(request: &[u8; IFREQ]) -> [u8; 4] {
    request[NAME_SIZE..NAME_SIZE + 4]
        .try_into()
        .expect("4 bytes")
}

/// The `struct sockaddr_in` at the front of `value`: `EINVAL` for another
/// family, `None` for `AF_UNSPEC`.
fn sockaddr_in(value: &[u8]) -> Result<Option<Ipv4Addr>, Errno> {
    match u32::from(u16::from_ne_bytes([value[0], value[1]])) {
        AF_INET => Ok(Some(Ipv4Addr::new(value[4], value[5], value[6], value[7]))),
        0 => Ok(None),
        _ => Err(Errno::EINVAL),
    }
}

fn write_sockaddr_in(value: &mut [u8], addr: Ipv4Addr) {
    value[..16].fill(0);
    value[..2].copy_from_slice(&(AF_INET as u16).to_ne_bytes());
    value[4..8].copy_from_slice(&addr.octets());
}

/// The IPv4 address of interface `index` labelled `label`: the one that is
/// `wanted` if there is one, else the first, as Linux's `devinet_ioctl`
/// finds it.
fn labelled(config: &Config, index: u32, label: Name, wanted: Option<Ipv4Addr>) -> Option<Address> {
    let mut labelled = config
        .addresses_of(index)
        .filter(|a| a.addr.is_ipv4() && a.label == label);
    let first = labelled.next().copied();
    match wanted {
        Some(wanted) if first.is_some_and(|a| a.addr != IpAddr::V4(wanted)) => labelled
            .find(|a| a.addr == IpAddr::V4(wanted))
            .copied()
            .or(first),
        _ => first,
    }
}

/// The prefix length of an IPv4 address's class, Linux's `inet_abc_len`:
/// `None` for one no interface may have.
fn class_prefix(addr: Ipv4Addr) -> Option<u8> {
    let first = addr.octets()[0];
    if addr.is_unspecified() {
        return Some(0);
    }
    match first {
        0..=127 => Some(8),
        128..=191 => Some(16),
        192..=223 => Some(24),
        _ => None,
    }
}

/// The prefix length of a netmask: `None` for one that is not contiguous.
fn mask_len(mask: Ipv4Addr) -> Option<u8> {
    let bits = u32::from(mask);
    let len = bits.leading_ones();
    (bits.checked_shl(len).unwrap_or(0) == 0).then_some(len as u8)
}

/// `SIOCSIFADDR`, `SIOCSIFNETMASK` and `SIOCSIFBRDADDR`, with the side
/// effects of Linux's `devinet_ioctl`.
fn set_address(
    net: &Net,
    cmd: u32,
    link: &Link,
    label: Name,
    value: Ipv4Addr,
) -> Result<(), Errno> {
    let index = link.index();
    net.change(|draft| {
        let existing = labelled(draft.config(), index, label, None);
        let next = match (cmd, existing) {
            (SIOCSIFADDR, existing) => {
                let prefix_len = class_prefix(value).ok_or(Errno::EINVAL)?;
                if existing.is_some_and(|a| a.addr == IpAddr::V4(value)) {
                    return Ok(());
                }
                if let Some(existing) = existing {
                    draft.remove_address(&existing)?;
                }
                if value.is_unspecified() {
                    return Ok(());
                }
                let mut address = Address::permanent(index, label, IpAddr::V4(value), prefix_len);
                address.broadcast = config::broadcast_of(address.prefix());
                address
            }
            (_, None) => return Err(Errno::EADDRNOTAVAIL),
            (SIOCSIFNETMASK, Some(existing)) => {
                let prefix_len = mask_len(value).ok_or(Errno::EINVAL)?;
                if prefix_len == existing.prefix_len {
                    return Ok(());
                }
                let mut address = existing;
                address.prefix_len = prefix_len;
                if existing.broadcast == config::broadcast_of(existing.prefix()) {
                    address.broadcast = config::broadcast_of(address.prefix());
                }
                draft.remove_address(&existing)?;
                address
            }
            (_, Some(existing)) => {
                if existing.broadcast == Some(value) {
                    return Ok(());
                }
                draft.remove_address(&existing)?;
                let mut address = existing;
                address.broadcast = Some(value);
                address
            }
        };
        draft.add_address(next)
    })
}

/// `SIOCGIFCONF`: an entry for each IPv4 address, named by its label; with
/// no buffer, the length the list needs.
fn list(net: &Net, arg: u64) -> Result<u64, Errno> {
    let length: i32 = uaccess::read(arg)?;
    let buffer: u64 = uaccess::read(arg + 8)?;
    let config = net.config();
    let entries: Vec<[u8; IFREQ]> = config
        .addresses
        .iter()
        .filter_map(|address| {
            let IpAddr::V4(addr) = address.addr else {
                return None;
            };
            let mut entry = [0u8; IFREQ];
            entry[..NAME_SIZE].copy_from_slice(&address.label.padded());
            write_sockaddr_in(&mut entry[NAME_SIZE..], addr);
            Some(entry)
        })
        .collect();
    if buffer == 0 {
        uaccess::write(arg, &((entries.len() * IFREQ) as i32))?;
        return Ok(0);
    }
    let room = usize::try_from(length).unwrap_or(0) / IFREQ;
    let mut written = 0;
    for entry in entries.iter().take(room) {
        uaccess::copy_to_user(buffer + written as u64, entry)?;
        written += IFREQ;
    }
    uaccess::write(arg, &(written as i32))?;
    Ok(0)
}

/// The IPv4 address of a `struct sockaddr` in a `struct rtentry`, which
/// must be `AF_INET` or, all zero, `AF_UNSPEC`.
fn rt_address(bytes: &[u8]) -> Result<Ipv4Addr, Errno> {
    match sockaddr_in(bytes) {
        Ok(Some(addr)) => Ok(addr),
        Ok(None) if bytes[4..8] == [0; 4] => Ok(Ipv4Addr::UNSPECIFIED),
        _ => Err(Errno::EAFNOSUPPORT),
    }
}

/// `SIOCADDRT` and `SIOCDELRT` with a `struct rtentry`, as Linux's
/// `ip_rt_ioctl` takes them: a route of the main table, `proto boot`.
fn route(net: &Net, cmd: u32, arg: u64) -> Result<u64, Errno> {
    net.require(Capability::NetAdmin)?;
    let mut entry = [0u8; RTENTRY];
    uaccess::copy_from_user(arg, &mut entry)?;
    let flags = u16::from_ne_bytes([entry[56], entry[57]]);
    if u32::from(u16::from_ne_bytes([entry[8], entry[9]])) != AF_INET {
        return Err(Errno::EAFNOSUPPORT);
    }
    let dst = Ipv4Addr::new(entry[12], entry[13], entry[14], entry[15]);
    let prefix_len = if flags & RTF_HOST != 0 {
        32
    } else {
        mask_len(rt_address(&entry[40..56])?).ok_or(Errno::EINVAL)?
    };
    let prefix = Prefix::new(IpAddr::V4(dst), prefix_len).ok_or(Errno::EINVAL)?;
    let metric = u16::from_ne_bytes([entry[80], entry[81]]);
    let metric = u32::from(metric).saturating_sub(1);
    let device = u64::from_ne_bytes(entry[88..96].try_into().expect("8 bytes"));
    let config = net.config();
    let (oif, prefsrc) = if device != 0 {
        let mut name = [0u8; NAME_SIZE - 1];
        uaccess::copy_from_user(device, &mut name)?;
        let label = Name::from_c(&name).ok_or(Errno::ENODEV)?;
        let base = label
            .as_bytes()
            .split(|&byte| byte == b':')
            .next()
            .unwrap_or_default();
        let link = config.link_named(base).ok_or(Errno::ENODEV)?;
        let prefsrc = if base.len() < label.as_bytes().len() {
            Some(
                labelled(&config, link.index(), label, None)
                    .ok_or(Errno::ENODEV)?
                    .addr,
            )
        } else {
            None
        };
        (link.index(), prefsrc)
    } else {
        (0, None)
    };
    let gateway = match rt_address(&entry[24..40]) {
        Ok(gateway) if !gateway.is_unspecified() => Some(IpAddr::V4(gateway)),
        _ => None,
    };
    if cmd == SIOCDELRT {
        let mut selector = Selector::new(table::MAIN, prefix);
        selector.oif = (oif != 0).then_some(oif);
        selector.gateway = gateway;
        selector.metric = (metric != 0).then_some(metric);
        net.change(|draft| draft.delete_route(&selector))?;
        return Ok(0);
    }
    if flags & RTF_GATEWAY != 0 && gateway.is_none() {
        return Err(Errno::EINVAL);
    }
    let mut route = Route {
        gateway,
        oif,
        prefsrc,
        metric,
        protocol: protocol::BOOT,
        scope: if gateway.is_some() && flags & RTF_GATEWAY != 0 {
            scope::UNIVERSE
        } else {
            scope::LINK
        },
        ..Route::new(table::MAIN, prefix, RouteKind::Unicast)
    };
    if flags & RTF_REJECT != 0 {
        route.kind = RouteKind::Unreachable;
        route.scope = scope::HOST;
        route.gateway = None;
        route.oif = 0;
    } else {
        match gateway {
            Some(gateway) => {
                let via = config.routes.on_link(table::MAIN, gateway, oif);
                route.oif = via.ok_or(Errno::ENETUNREACH)?.hop.oif;
            }
            None if oif == 0 => return Err(Errno::ENODEV),
            None => {}
        }
    }
    let insert = Insert {
        create: true,
        exclusive: false,
        replace: false,
        append: false,
    };
    net.change(|draft| draft.add_route(route, insert))?;
    Ok(0)
}
