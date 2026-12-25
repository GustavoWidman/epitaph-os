//! Linux's IPv4 requests and the address-family independent RFC 3678 ABI.

use abi::{
    socket::{AF_INET, AF_INET6},
    Errno,
};
use alloc::vec;
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use super::{
    common, encode, read_int, set_common, Family, OptionRoom, Result, Socket, IPV6_JOIN_GROUP,
    IPV6_LEAVE_GROUP, IP_ADD_MEMBERSHIP, IP_DROP_MEMBERSHIP,
};
use crate::{
    inet::multicast::{interface, limit, Change, Filter},
    mm::asked,
    uaccess,
};

const IP_UNBLOCK_SOURCE: u32 = 37;
const IP_BLOCK_SOURCE: u32 = 38;
const IP_ADD_SOURCE_MEMBERSHIP: u32 = 39;
const IP_DROP_SOURCE_MEMBERSHIP: u32 = 40;
pub(super) const IP_MSFILTER: u32 = 41;
pub(super) const MCAST_JOIN_GROUP: u32 = 42;
const MCAST_BLOCK_SOURCE: u32 = 43;
const MCAST_UNBLOCK_SOURCE: u32 = 44;
const MCAST_LEAVE_GROUP: u32 = 45;
const MCAST_JOIN_SOURCE_GROUP: u32 = 46;
const MCAST_LEAVE_SOURCE_GROUP: u32 = 47;
pub(super) const MCAST_MSFILTER: u32 = 48;

fn word(data: &[u8], at: usize) -> u32 {
    u32::from_ne_bytes(data[at..at + 4].try_into().expect("request field"))
}

fn v4(data: &[u8], at: usize) -> Ipv4Addr {
    Ipv4Addr::from(word(data, at).to_ne_bytes())
}

fn v6(data: &[u8], at: usize) -> Ipv6Addr {
    Ipv6Addr::from(<[u8; 16]>::try_from(&data[at..at + 16]).expect("IPv6 address"))
}

fn storage(data: &[u8], six: bool) -> Result<IpAddr> {
    match (six, u32::from(u16::from_ne_bytes([data[0], data[1]]))) {
        (false, AF_INET) => Ok(v4(data, 4).into()),
        (true, AF_INET6) => Ok(v6(data, 8).into()),
        _ => Err(Errno::EADDRNOTAVAIL),
    }
}

pub(super) fn outgoing(socket: &Socket, six: bool, value: u64, len: u32) -> Result<()> {
    if matches!(socket, Socket::Tcp(_)) {
        return Err(if six {
            Errno::ENOPROTOOPT
        } else {
            Errno::EINVAL
        });
    }
    if len < 4 {
        return Err(Errno::EINVAL);
    }
    let (index, addr) = if six {
        (read_int(value, len)? as u32, Ipv4Addr::UNSPECIFIED)
    } else {
        let mut data = [0; 12];
        let take = (len as usize / 4).min(3) * 4;
        uaccess::copy_from_user(value, &mut data[..take])?;
        (word(&data, 8), v4(&data, if take == 4 { 0 } else { 4 }))
    };
    let index = if index == 0 && addr.is_unspecified() {
        0
    } else {
        interface(socket.net(), index, addr, addr.into()).ok_or(if six {
            Errno::ENODEV
        } else {
            Errno::EADDRNOTAVAIL
        })?
    };
    let bound = common(socket).device;
    if bound != 0 && index != 0 && index != bound {
        return Err(Errno::EINVAL);
    }
    set_common(socket, |options| {
        if six {
            options.multicast6.index = index;
        } else {
            options.multicast.index = index;
            options.multicast_address = addr;
        }
    });
    Ok(())
}

fn id(socket: &Socket) -> Result<u64> {
    socket.owned().map(|inode| inode.ino).ok_or(Errno::EPROTO)
}

pub(super) fn membership(
    socket: &Socket,
    six: bool,
    name: u32,
    value: u64,
    len: u32,
) -> Result<()> {
    if matches!(socket, Socket::Tcp(_))
        && !six
        && matches!(name, IP_ADD_MEMBERSHIP | IP_DROP_MEMBERSHIP)
    {
        return Err(Errno::EPROTO);
    }
    let len = len as usize;
    let size = match name {
        IP_ADD_MEMBERSHIP | IP_DROP_MEMBERSHIP => {
            if len >= 12 {
                12
            } else {
                8
            }
        }
        IPV6_JOIN_GROUP | IPV6_LEAVE_GROUP => 20,
        IP_UNBLOCK_SOURCE..=IP_DROP_SOURCE_MEMBERSHIP if len == 12 => 12,
        MCAST_JOIN_GROUP | MCAST_LEAVE_GROUP => 136,
        MCAST_JOIN_SOURCE_GROUP
        | MCAST_LEAVE_SOURCE_GROUP
        | MCAST_BLOCK_SOURCE
        | MCAST_UNBLOCK_SOURCE
            if len == 264 =>
        {
            264
        }
        IP_MSFILTER => 16,
        MCAST_MSFILTER => 144,
        _ => return Err(Errno::EINVAL),
    };
    if len < size {
        return Err(Errno::EINVAL);
    }
    let mut data = [0; 264];
    uaccess::copy_from_user(value, &mut data[..size])?;
    let mut address = Ipv4Addr::UNSPECIFIED;
    let (group, requested) = match name {
        IPV6_JOIN_GROUP | IPV6_LEAVE_GROUP => (IpAddr::V6(v6(&data, 0)), word(&data, 16)),
        MCAST_JOIN_GROUP..=MCAST_MSFILTER => {
            let group = storage(&data[8..], six).map_err(|error| {
                if !six && size == 136 {
                    Errno::EINVAL
                } else {
                    error
                }
            })?;
            (group, word(&data, 0))
        }
        _ => {
            address = v4(&data, 4);
            let index = if matches!(name, IP_ADD_MEMBERSHIP | IP_DROP_MEMBERSHIP) {
                word(&data, 8)
            } else {
                0
            };
            (IpAddr::V4(v4(&data, 0)), index)
        }
    };
    if name == IP_MSFILTER && !group.is_multicast() {
        return Err(Errno::EINVAL);
    }
    if matches!(socket, Socket::Tcp(_)) {
        return Err(Errno::EPROTO);
    }
    let net = socket.net();
    let socket = id(socket)?;
    let groups = &net.inet.groups;
    let change = match name {
        IP_ADD_MEMBERSHIP | IPV6_JOIN_GROUP | MCAST_JOIN_GROUP => Change::Join(Filter::default()),
        IP_DROP_MEMBERSHIP | IPV6_LEAVE_GROUP | MCAST_LEAVE_GROUP => Change::Leave,
        IP_MSFILTER | MCAST_MSFILTER => {
            let mode = word(&data, size - 8);
            let count = word(&data, size - 4) as usize;
            let width = if name == IP_MSFILTER { 4 } else { 128 };
            if count > limit(&net.inet.settings, six) || len > 128 * 1024 {
                return Err(Errno::ENOBUFS);
            }
            if mode > 1 || count > (len - size) / width {
                return Err(Errno::EINVAL);
            }
            let mut bytes = asked::filled(0, count * width)?;
            uaccess::copy_from_user(
                value.checked_add(size as u64).ok_or(Errno::EFAULT)?,
                &mut bytes,
            )?;
            let mut sources = asked::room(count)?;
            for source in bytes.chunks_exact(width) {
                sources.push(match width {
                    4 => IpAddr::V4(v4(source, 0)),
                    _ => storage(source, six)?,
                });
            }
            Change::Replace(Filter {
                include: mode == 1,
                sources,
            })
        }
        _ => Change::Source {
            include: matches!(
                name,
                IP_ADD_SOURCE_MEMBERSHIP
                    | IP_DROP_SOURCE_MEMBERSHIP
                    | MCAST_JOIN_SOURCE_GROUP
                    | MCAST_LEAVE_SOURCE_GROUP
            ),
            add: matches!(
                name,
                IP_ADD_SOURCE_MEMBERSHIP
                    | IP_BLOCK_SOURCE
                    | MCAST_BLOCK_SOURCE
                    | MCAST_JOIN_SOURCE_GROUP
            ),
            source: if size == 12 {
                v4(&data, 8).into()
            } else {
                storage(&data[136..], six)?
            },
        },
    };
    let leave = matches!(change, Change::Leave);
    if !group.is_multicast() && (!leave || six) {
        return Err(Errno::EINVAL);
    }
    let index = if six && requested == 0 && leave {
        groups
            .filter(socket, 0, group)
            .ok_or(Errno::EADDRNOTAVAIL)?
            .0
    } else if leave && requested != 0 {
        requested
    } else {
        interface(net, requested, address, group).ok_or(if leave && !address.is_unspecified() {
            Errno::EADDRNOTAVAIL
        } else {
            Errno::ENODEV
        })?
    };
    groups.change(net, socket, index, group, change)
}

/// The input count bounds the number of addresses copied. The output
/// count describes the whole list even if the caller asked only its size.
pub(super) fn get(socket: &Socket, six: bool, name: u32, room: OptionRoom) -> Result {
    let (size, width) = if name == IP_MSFILTER {
        (16, 4)
    } else {
        (144, 128)
    };
    let len = room.bytes()?;
    if len < size {
        return Err(Errno::EINVAL);
    }
    let mut data = vec![0; size];
    uaccess::copy_from_user(room.address, &mut data)?;
    let (group, index) = if name == IP_MSFILTER {
        let group = IpAddr::V4(v4(&data, 0));
        if !group.is_multicast() {
            return Err(Errno::EINVAL);
        }
        (
            group,
            interface(socket.net(), 0, v4(&data, 4), group).ok_or(Errno::ENODEV)?,
        )
    } else {
        let group =
            storage(&data[8..], six).map_err(|error| if six { error } else { Errno::EINVAL })?;
        (group, word(&data, 0))
    };
    if !group.is_multicast() {
        return Err(Errno::EINVAL);
    }
    let (_, filter) = socket
        .net()
        .inet
        .groups
        .filter(id(socket)?, index, group)
        .ok_or(Errno::EADDRNOTAVAIL)?;
    let max = (word(&data, size - 4) as usize).min((len - size) / width);
    let count = filter.sources.len().min(max);
    let mut data = asked::list(size + count * width, data)?;
    data[size - 8..size - 4].copy_from_slice(&u32::from(filter.include).to_ne_bytes());
    data[size - 4..].copy_from_slice(&(filter.sources.len() as u32).to_ne_bytes());
    for &source in filter.sources.iter().take(count) {
        if width == 4 {
            if let IpAddr::V4(addr) = source {
                data.extend(addr.octets());
            }
        } else {
            let (addr, _) = encode(
                if six { Family::V6 } else { Family::V4 },
                SocketAddr::new(source, 0),
            );
            data.extend(addr);
            data.resize(data.len() + 128 - addr.len(), 0);
        }
    }
    room.fill(&data)
}
