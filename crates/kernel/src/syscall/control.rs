//! The control messages of IP sockets: what a send asks of its datagram in
//! place of what the socket has, and what a receive tells of the one it got.

use alloc::{vec, vec::Vec};
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use abi::{socket::*, Cmsghdr, Errno, Msghdr, Pod, SocketOption};

use super::{
    inet::{
        IPPROTO_IP, IPPROTO_IPV6, IPPROTO_UDP, IPV6_2292HOPLIMIT, IPV6_2292PKTINFO, IPV6_DONTFRAG,
        IPV6_HOPLIMIT, IPV6_PKTINFO, IPV6_RECVFRAGSIZE, IPV6_TCLASS, IP_PKTINFO, IP_RECVFRAGSIZE,
        IP_TOS, IP_TTL, UDP_GRO, UDP_SEGMENT,
    },
    Result,
};
use crate::{
    inet::{self, Arrival, Asked, Common, Family, Tells},
    namespace::Net,
    netdev::socket::{self, Control, Wishes},
    uaccess,
};

const HEADER: usize = size_of::<Cmsghdr>();
/// The most control data a send takes, more than all it can ask.
const MAX: usize = 4096;

/// Calls `each` with the level, the kind and the data of every control
/// message that `given` has.
fn read(
    given: super::net::Control,
    mut each: impl FnMut(u32, u32, &[u8]) -> Result<()>,
) -> Result<()> {
    if given.address == 0 || given.length == 0 {
        return Ok(());
    }
    if given.length > MAX as u64 {
        return Err(Errno::ENOBUFS);
    }
    let mut bytes = vec![0u8; given.length as usize];
    uaccess::copy_from_user(given.address, &mut bytes)?;
    let mut rest = &bytes[..];
    while let Some(head) = Cmsghdr::read_from(rest) {
        let length = usize::try_from(head.cmsg_len).map_err(|_| Errno::EINVAL)?;
        if length < HEADER || length > rest.len() {
            return Err(Errno::EINVAL);
        }
        let (level, kind) = (head.cmsg_level as u32, head.cmsg_type as u32);
        each(level, kind, &rest[HEADER..length])?;
        rest = &rest[length.next_multiple_of(8).min(rest.len())..];
    }
    Ok(())
}

/// The number that is the whole of `data`.
fn number(data: &[u8]) -> Result<i32> {
    let bytes = data.try_into().map_err(|_| Errno::EINVAL)?;
    Ok(i32::from_ne_bytes(bytes))
}

/// Adds to `wishes` what a control message of `SOL_SOCKET` asks of a packet
/// that is sent in `net`.
fn wish(net: &Net, kind: u32, data: &[u8], wishes: &mut Wishes) -> Result<()> {
    match SocketOption(kind) {
        SocketOption::SO_TXTIME => {
            let bytes = data.try_into().map_err(|_| Errno::EINVAL)?;
            wishes.departure = Some(u64::from_ne_bytes(bytes));
        }
        SocketOption::SO_MARK => {
            super::inet::may_mark(net)?;
            wishes.mark = Some(number(data)? as u32);
        }
        SocketOption::SO_PRIORITY => {
            wishes.priority = Some(super::inet::may_prioritize(net, number(data)?)?);
        }
        // Those of Unix sockets mean nothing to the others.
        _ if [SCM_RIGHTS, SCM_CREDENTIALS].contains(&(kind as i32)) => {}
        _ => return Err(Errno::EINVAL),
    }
    Ok(())
}

/// What the control messages that `given` has ask of a frame that a packet
/// socket sends in `net`.
pub(super) fn wishes(net: &Net, given: super::net::Control) -> Result<Wishes> {
    let mut wishes = Wishes::default();
    read(given, |level, kind, data| match level {
        _ if level == SocketOption::SOL_SOCKET.0 => wish(net, kind, data, &mut wishes),
        _ => Ok(()),
    })?;
    Ok(wishes)
}

/// What the control messages that `given` has ask of a datagram that a socket
/// of `family` sends in `net`.
pub(super) fn asked(net: &Net, family: Family, given: super::net::Control) -> Result<Asked> {
    let mut asked = Asked::default();
    read(given, |level, kind, data| {
        let byte = |low: i32| match number(data)? {
            number if number == -1 && low == -1 => Ok(None),
            number => u8::try_from(number).map(Some).map_err(|_| Errno::EINVAL),
        };
        match (level, kind) {
            (level, kind) if level == SocketOption::SOL_SOCKET.0 => {
                return wish(net, kind, data, &mut asked.wishes);
            }
            (IPPROTO_IP, IP_PKTINFO) if data.len() == 12 => {
                let source = Ipv4Addr::from(<[u8; 4]>::try_from(&data[4..8]).expect("4 bytes"));
                asked.source = Some(source.into());
                asked.device = index(&data[..4]).or(asked.device);
            }
            (IPPROTO_IP, IP_TTL) => match byte(1)? {
                Some(0) => return Err(Errno::EINVAL),
                ttl => asked.ttl = ttl,
            },
            (IPPROTO_IP, IP_TOS) if data.len() == 1 => asked.tos = Some(data[0]),
            (IPPROTO_IP, IP_TOS) => asked.tos = byte(0)?,
            (IPPROTO_IPV6, IPV6_PKTINFO | IPV6_2292PKTINFO)
                if family == Family::V6 && data.len() >= 20 =>
            {
                let source = Ipv6Addr::from(<[u8; 16]>::try_from(&data[..16]).expect("16 bytes"));
                asked.source = Some(net::ip::unmap(source.into()));
                asked.device = index(&data[16..20]).or(asked.device);
            }
            (IPPROTO_IPV6, IPV6_HOPLIMIT | IPV6_2292HOPLIMIT) if family == Family::V6 => {
                asked.ttl = byte(-1)?
            }
            (IPPROTO_IPV6, IPV6_TCLASS) if family == Family::V6 => asked.tos = byte(-1)?,
            (IPPROTO_IPV6, IPV6_DONTFRAG) if family == Family::V6 => {
                asked.whole6 = Some(match number(data)? {
                    0 => false,
                    1 => true,
                    _ => return Err(Errno::EINVAL),
                });
            }
            (IPPROTO_UDP, UDP_SEGMENT) => {
                let bytes = data.try_into().map_err(|_| Errno::EINVAL)?;
                asked.segment = Some(u16::from_ne_bytes(bytes));
            }
            (IPPROTO_IP | IPPROTO_IPV6 | IPPROTO_UDP, _) => return Err(Errno::EINVAL),
            // Other levels are for other kinds of sockets.
            _ => {}
        }
        Ok(())
    })?;
    if let Some(device) = asked.device {
        net.config().link(device).ok_or(Errno::ENODEV)?;
    }
    Ok(asked)
}

/// The interface that the four bytes at the start of `data` name, if any.
fn index(data: &[u8]) -> Option<u32> {
    let index = u32::from_ne_bytes(data.try_into().expect("4 bytes"));
    (index != 0).then_some(index)
}

/// What a socket with `options` tells of a datagram.
pub(super) fn told(net: &Net, options: &Common, arrival: &Arrival) -> Vec<Control> {
    let tells = options.tells;
    let mut told = Vec::from_iter(options.stamps.told(arrival.at));
    told.extend(options.stamps.software(arrival.at));
    if tells == Tells::default() && arrival.segment.is_none() {
        return told;
    }
    told.extend(socket::told(
        tells.has(Tells::DROPS).then_some(arrival.drops),
        tells.has(Tells::MARK).then_some(arrival.mark),
        tells.has(Tells::PRIORITY).then_some(arrival.priority),
    ));
    let mut tell = |level, kind, data| told.push(Control { level, kind, data });
    if let Some(segment) = arrival.segment {
        let segment = i32::from(segment).to_ne_bytes();
        tell(IPPROTO_UDP, UDP_GRO, segment.to_vec());
    }
    let number = |value: u8| i32::from(value).to_ne_bytes().to_vec();
    if let IpAddr::V4(to) = arrival.to {
        if tells.has(Tells::INFO) {
            let mut info = arrival.index.to_ne_bytes().to_vec();
            info.extend(reply_source(net, arrival, to).octets());
            info.extend(to.octets());
            tell(IPPROTO_IP, IP_PKTINFO, info);
        }
        if tells.has(Tells::TTL) {
            tell(IPPROTO_IP, IP_TTL, number(arrival.ttl));
        }
        if tells.has(Tells::TOS) {
            tell(IPPROTO_IP, IP_TOS, vec![arrival.tos]);
        }
    }
    let info = || {
        let mut info = net::ip::map(arrival.to).octets().to_vec();
        info.extend(arrival.index.to_ne_bytes());
        info
    };
    if tells.has(Tells::INFO6) {
        tell(IPPROTO_IPV6, IPV6_PKTINFO, info());
    }
    if arrival.to.is_ipv6() {
        if tells.has(Tells::HOP_LIMIT) {
            tell(IPPROTO_IPV6, IPV6_HOPLIMIT, number(arrival.ttl));
        }
        if tells.has(Tells::CLASS) {
            tell(IPPROTO_IPV6, IPV6_TCLASS, number(arrival.tos));
        }
        if tells.has(Tells::OLD_INFO6) {
            tell(IPPROTO_IPV6, IPV6_2292PKTINFO, info());
        }
        if tells.has(Tells::OLD_HOP_LIMIT) {
            tell(IPPROTO_IPV6, IPV6_2292HOPLIMIT, number(arrival.ttl));
        }
    }
    let (want, level, kind, family) = if arrival.to.is_ipv4() {
        (
            Tells::DESTINATION,
            IPPROTO_IP,
            super::inet::IP_ORIGDSTADDR,
            Family::V4,
        )
    } else {
        (
            Tells::DESTINATION6,
            IPPROTO_IPV6,
            super::inet::IPV6_ORIGDSTADDR,
            Family::V6,
        )
    };
    if tells.has(want) {
        let to = core::net::SocketAddr::new(arrival.to, arrival.port);
        let (address, len) = super::inet::encode(family, inet::scoped(to, arrival.index));
        tell(level, kind, address[..len].to_vec());
    }
    let (want, kind) = match family {
        Family::V4 => (Tells::FRAGMENT, IP_RECVFRAGSIZE),
        Family::V6 => (Tells::FRAGMENT6, IPV6_RECVFRAGSIZE),
    };
    if tells.has(want) && arrival.fragment != 0 {
        tell(level, kind, arrival.fragment.to_ne_bytes().to_vec());
    }
    told
}

/// The address to answer a datagram from: the one it was sent to, or of one
/// sent to many machines, an address of the interface it came by.
fn reply_source(net: &Net, arrival: &Arrival, to: Ipv4Addr) -> Ipv4Addr {
    let config = net.config();
    if config.is_local(arrival.to) {
        return to;
    }
    match config.select_source(arrival.index, arrival.to) {
        Some(IpAddr::V4(source)) => source,
        _ => Ipv4Addr::UNSPECIFIED,
    }
}

/// Writes `told` as the control messages of `header`, each cut to the room
/// left as Linux's `put_cmsg` does.
pub(super) fn write(header: &mut Msghdr, told: &[Control]) -> Result<()> {
    let room = match header.msg_control {
        0 => 0,
        _ => header.msg_controllen as usize,
    };
    let mut at = 0;
    for control in told {
        let left = room - at;
        let mut length = HEADER + control.data.len();
        if left < length {
            header.msg_flags |= MSG_CTRUNC;
            if left < HEADER {
                break;
            }
            length = left;
        }
        let head = Cmsghdr {
            cmsg_len: length as u64,
            cmsg_level: control.level as i32,
            cmsg_type: control.kind as i32,
        };
        let to = header.msg_control + at as u64;
        uaccess::copy_to_user(to, head.as_bytes())?;
        uaccess::copy_to_user(to + HEADER as u64, &control.data[..length - HEADER])?;
        at = (at + length.next_multiple_of(8)).min(room);
    }
    header.msg_controllen = at as u64;
    Ok(())
}
