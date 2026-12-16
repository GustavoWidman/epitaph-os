//! Membership queries and listener reports (RFC 1112, 2236, 3376,
//! 2710 and 3810). The two address families share the record layout.

use super::{be16, Malformed, Result};
use crate::{
    checksum::{self, Sum},
    ip::Datagram,
    Bytes, Packet,
};
use alloc::{vec, vec::Vec};
use core::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    time::Duration,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Version {
    Igmp1,
    /// IGMPv2 or MLDv1.
    Legacy,
    /// IGMPv3 or MLDv2.
    Sources,
}

#[derive(Debug)]
pub struct Query {
    pub version: Version,
    pub group: IpAddr,
    pub sources: Vec<IpAddr>,
    pub delay: Duration,
    pub interval: Duration,
    pub robustness: u8,
}

#[derive(Debug)]
pub enum Message {
    Query(Query),
    /// Older hosts suppress a pending reply on hearing another host's.
    Report(IpAddr),
}

fn address(bytes: &[u8]) -> Result<IpAddr> {
    match bytes.len() {
        4 => Ok(
            Ipv4Addr::from(<[u8; 4]>::try_from(bytes).map_err(|_| Malformed::Truncated)?).into(),
        ),
        16 => Ok(
            Ipv6Addr::from(<[u8; 16]>::try_from(bytes).map_err(|_| Malformed::Truncated)?).into(),
        ),
        _ => Err(Malformed::Truncated),
    }
}

fn checksum(src: IpAddr, dst: IpAddr, data: &[u8]) -> u16 {
    let mut sum = Sum::new();
    if src.is_ipv6() {
        sum.add_pseudo(src, dst, 58, data.len());
    }
    sum.add(data);
    sum.finish()
}

/// The high bit selects a three-bit exponent and an implicit leading one.
fn decode(code: u16, bits: u32) -> u64 {
    let code = u64::from(code);
    let leading = 1 << (bits - 4);
    if code < leading * 8 {
        code
    } else {
        ((code & (leading - 1)) | leading) << (((code >> (bits - 4)) & 7) + 3)
    }
}

fn parse(data: &[u8], six: bool) -> Result<Message> {
    let (start, width) = if six { (8, 16) } else { (4, 4) };
    let base = start + width;
    let group = address(data.get(start..base).ok_or(Malformed::Truncated)?)?;
    if !group.is_multicast() && !group.is_unspecified() {
        return Err(Malformed::BadField);
    }
    match (six, data[0]) {
        (true, 131) | (false, 0x12 | 0x16) if data.len() == base && group.is_multicast() => {
            return Ok(Message::Report(group))
        }
        (true, 130) if data[1] == 0 => {}
        (false, 0x11) => {}
        _ => return Err(Malformed::BadField),
    }
    let value = if six {
        be16(data, 4)
    } else {
        u16::from(data[1])
    };
    let mut query = Query {
        version: Version::Legacy,
        group,
        sources: Vec::new(),
        delay: Duration::from_millis(u64::from(value) * if six { 1 } else { 100 }),
        interval: Duration::from_secs(125),
        robustness: 2,
    };
    if data.len() == base {
        if !six && value == 0 {
            query.version = Version::Igmp1;
            query.delay = Duration::from_secs(10);
            query.group = Ipv4Addr::UNSPECIFIED.into();
        }
    } else {
        let sources = data.get(base + 4..).ok_or(Malformed::Truncated)?;
        let count = usize::from(be16(data, base + 2));
        if sources.len() != count * width || (count != 0 && group.is_unspecified()) {
            return Err(Malformed::BadField);
        }
        query.sources = sources
            .chunks_exact(width)
            .map(address)
            .collect::<Result<_>>()?;
        query.version = Version::Sources;
        query.delay = Duration::from_millis(if six {
            decode(value, 16)
        } else {
            decode(value, 8) * 100
        });
        let robustness = data[base] & 7;
        if robustness != 0 {
            query.robustness = robustness;
        }
        let interval = decode(u16::from(data[base + 1]), 8);
        if interval != 0 {
            query.interval = Duration::from_secs(interval);
        }
    }
    Ok(Message::Query(query))
}

fn router_alert(header: &[u8]) -> bool {
    if header.get(6) != Some(&0) || header.len() < 48 {
        return false;
    }
    let end = 40 + (usize::from(header[41]) + 1) * 8;
    let Some(mut options) = header.get(42..end) else {
        return false;
    };
    while let Some((&kind, tail)) = options.split_first() {
        if kind == 0 {
            options = tail;
            continue;
        }
        let Some((&length, tail)) = tail.split_first() else {
            return false;
        };
        let Some((value, rest)) = tail.split_at_checked(usize::from(length)) else {
            return false;
        };
        if kind == 5 {
            return value == [0, 0];
        }
        options = rest;
    }
    false
}

pub fn input(datagram: &Datagram) -> Result<Message> {
    let six = datagram.src.is_ipv6();
    if datagram.ttl != 1
        || !datagram.dst.is_multicast()
        || datagram.fragment
        || datagram.protocol != if six { 58 } else { 2 }
    {
        return Err(Malformed::BadField);
    }
    if let IpAddr::V6(src) = datagram.src {
        if !src.is_unicast_link_local() || !router_alert(datagram.packet.front()) {
            return Err(Malformed::BadField);
        }
    }
    let data = datagram.view(datagram.upper..datagram.end).copy(65535);
    if checksum(datagram.src, datagram.dst, &data) != 0 {
        return Err(Malformed::Checksum);
    }
    parse(&data, six)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Record {
    Include = 1,
    Exclude = 2,
    ToInclude = 3,
    ToExclude = 4,
    Allow = 5,
    Block = 6,
}

fn append(data: &mut Vec<u8>, addr: IpAddr) {
    match addr {
        IpAddr::V4(addr) => data.extend(addr.octets()),
        IpAddr::V6(addr) => data.extend(addr.octets()),
    }
}

/// An IP packet including the Router Alert option. The caller divides
/// long source lists into records that fit each interface's MTU.
pub fn report(
    src: IpAddr,
    group: IpAddr,
    version: Version,
    record: Record,
    sources: &[IpAddr],
) -> Result<(IpAddr, Packet)> {
    let six = src.is_ipv6();
    if six != group.is_ipv6()
        || !group.is_multicast()
        || sources.iter().any(|addr| addr.is_ipv6() != six)
        || sources.len() > 16380
    {
        return Err(Malformed::BadField);
    }
    let head = if six { 48 } else { 24 };
    let mut data = vec![0; head];
    let dst = if version == Version::Sources {
        data.extend([
            if six { 143 } else { 0x22 },
            0,
            0,
            0,
            0,
            0,
            0,
            1,
            record as u8,
            0,
        ]);
        data.extend((sources.len() as u16).to_be_bytes());
        append(&mut data, group);
        for &addr in sources {
            append(&mut data, addr);
        }
        if six {
            IpAddr::V6(Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 0x16))
        } else {
            IpAddr::V4(Ipv4Addr::new(224, 0, 0, 22))
        }
    } else {
        let leave = record == Record::ToInclude && sources.is_empty();
        let kind = match (six, leave, version) {
            (true, true, _) => 132,
            (true, false, _) => 131,
            (false, true, _) => 0x17,
            (false, false, Version::Igmp1) => 0x12,
            _ => 0x16,
        };
        data.extend([kind, 0, 0, 0]);
        if six {
            data.extend([0; 4]);
        }
        append(&mut data, group);
        if !leave {
            group
        } else if six {
            super::ndp::ALL_ROUTERS.into()
        } else {
            Ipv4Addr::new(224, 0, 0, 2).into()
        }
    };
    let len = u16::try_from(data.len()).map_err(|_| Malformed::BadField)?;
    let sum = checksum(src, dst, &data[head..]);
    data[head + 2..head + 4].copy_from_slice(&sum.to_be_bytes());
    match (src, dst) {
        (IpAddr::V4(src), IpAddr::V4(dst)) => {
            data[..2].copy_from_slice(&[0x46, 0xc0]);
            data[2..4].copy_from_slice(&len.to_be_bytes());
            data[8..10].copy_from_slice(&[1, 2]);
            data[12..16].copy_from_slice(&src.octets());
            data[16..20].copy_from_slice(&dst.octets());
            data[20..24].copy_from_slice(&[148, 4, 0, 0]);
            let sum = checksum::of(&data[..24]);
            data[10..12].copy_from_slice(&sum.to_be_bytes());
        }
        (IpAddr::V6(src), IpAddr::V6(dst)) => {
            data[0] = 0x60;
            data[4..6].copy_from_slice(&(len - 40).to_be_bytes());
            data[7] = 1;
            data[8..24].copy_from_slice(&src.octets());
            data[24..40].copy_from_slice(&dst.octets());
            data[40..48].copy_from_slice(&[58, 0, 5, 2, 0, 0, 1, 0]);
        }
        _ => return Err(Malformed::BadField),
    }
    Ok((dst, Packet::from_wire(Bytes::copy_from(&data))))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn queries() {
        for six in [false, true] {
            let base = if six { 24 } else { 8 };
            let width = if six { 16 } else { 4 };
            let mut bytes = vec![0; base + 4 + width];
            bytes[0] = if six { 130 } else { 17 };
            bytes[base - width] = if six { 255 } else { 239 };
            bytes[base + 3] = 1;
            for end in 0..bytes.len() {
                assert_eq!(parse(&bytes[..end], six).is_ok(), end == base);
            }
            let Ok(Message::Query(query)) = parse(&bytes, six) else {
                panic!()
            };
            assert_eq!(query.sources.len(), 1);
            bytes[base + 2..base + 4].fill(255);
            assert!(parse(&bytes, six).is_err());
            for len in 0..300 {
                let mut junk = vec![255; len];
                if len > 0 {
                    junk[0] = bytes[0];
                }
                let _ = parse(&junk, six);
                let _ = router_alert(&junk);
            }
        }
        assert_eq!(decode(128, 8), 128);
        assert_eq!(decode(255, 8), 31744);
        assert_eq!(decode(65535, 16), 8387584);
    }
    #[test]
    fn reports() {
        for (src, group) in [("10.0.0.1", "239.1.2.3"), ("fe80::1", "ff02::123")] {
            let src = src.parse().unwrap();
            let group = group.parse().unwrap();
            for version in [Version::Legacy, Version::Sources] {
                let (dst, packet) = report(src, group, version, Record::ToExclude, &[src]).unwrap();
                let datagram = crate::ip::parse(packet).unwrap();
                assert_eq!(datagram.dst, dst);
                assert_eq!(checksum(src, dst, &datagram.upper_payload().to_vec()), 0);
                if version == Version::Legacy {
                    assert!(matches!(input(&datagram),Ok(Message::Report(g)) if g==group));
                }
            }
        }
    }
}
