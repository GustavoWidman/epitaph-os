//! What is known of a packet besides its bytes.

use abi::Errno;
use net::{netlink::AttributeWriter, wire::ethernet::Mac};

use super::{Build, Expression, Keeps, Op};
use crate::{
    context::{Context, Hook, Id, Origin},
    data::{Reg, Registers, Verdict},
    ruleset::Table,
    wire::{blame, Attrs, Put, Result},
};

/// `NFT_META_*`
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Key {
    Length = 0,
    Protocol = 1,
    Priority = 2,
    Mark = 3,
    Iif = 4,
    Oif = 5,
    IifName = 6,
    OifName = 7,
    IifType = 8,
    OifType = 9,
    User = 10,
    Group = 11,
    Trace = 12,
    RouteClass = 13,
    Family = 15,
    UpperProtocol = 16,
    InputBridge = 17,
    OutputBridge = 18,
    PacketType = 19,
    Cpu = 20,
    IifGroup = 21,
    OifGroup = 22,
    Cgroup = 23,
    Random = 24,
    IifKind = 26,
    OifKind = 27,
    Pvid = 28,
    VlanProtocol = 29,
    Time = 30,
    Day = 31,
    Hour = 32,
    BridgeAddress = 37,
}

const KEYS: [(Key, usize); 32] = [
    (Key::Length, 4),
    (Key::Protocol, 2),
    (Key::Priority, 4),
    (Key::Mark, 4),
    (Key::Iif, 4),
    (Key::Oif, 4),
    (Key::IifName, 16),
    (Key::OifName, 16),
    (Key::IifType, 2),
    (Key::OifType, 2),
    (Key::User, 4),
    (Key::Group, 4),
    (Key::Trace, 1),
    (Key::RouteClass, 4),
    (Key::Family, 1),
    (Key::UpperProtocol, 1),
    (Key::InputBridge, 16),
    (Key::OutputBridge, 16),
    (Key::Pvid, 2),
    (Key::VlanProtocol, 2),
    (Key::BridgeAddress, 6),
    (Key::PacketType, 1),
    (Key::Cpu, 4),
    (Key::IifGroup, 4),
    (Key::OifGroup, 4),
    (Key::Cgroup, 4),
    (Key::Random, 4),
    (Key::IifKind, 16),
    (Key::OifKind, 16),
    (Key::Time, 8),
    (Key::Day, 1),
    (Key::Hour, 4),
];

/// Whom a frame is for, `PACKET_*`.
pub fn packet_type(context: &Context) -> u8 {
    if let Some(kind) = context.packet_type {
        return kind;
    }
    use crate::context::packet_type::{BROADCAST, HOST, MULTICAST};
    if matches!(context.hook, Hook::Output) || context.iif.is_none() {
        return HOST;
    }
    if let Some(mac) = context
        .ethernet
        .as_deref()
        .and_then(|header| header.first_chunk())
    {
        return match Mac(*mac) {
            mac if mac.is_broadcast() => BROADCAST,
            mac if mac.is_multicast() => MULTICAST,
            _ => HOST,
        };
    }
    match context.datagram.dst {
        dst if dst.is_multicast() => MULTICAST,
        core::net::IpAddr::V4(dst) if dst.is_broadcast() => BROADCAST,
        _ => HOST,
    }
}

const DAY: u64 = 86_400;

/// The day of the week, from Sunday on, of a time in seconds since 1970.
pub fn weekday(seconds: u64) -> u8 {
    /// 1970 began on a Thursday.
    const FIRST: u64 = 4;
    ((seconds / DAY + FIRST) % 7) as u8
}

fn kind_name(name: &str) -> [u8; 16] {
    let mut out = [0; 16];
    let length = name.len().min(15);
    out[..length].copy_from_slice(&name.as_bytes()[..length]);
    out
}

impl Key {
    /// Stores it; false when the packet has none.
    #[inline]
    pub fn load(self, registers: &mut Registers, reg: Reg, context: &Context) -> bool {
        let seconds = || context.host.clock() / 1_000_000_000;
        match self {
            Key::Length => registers.set(reg, context.datagram.packet.len() as u32),
            Key::Protocol => registers.set16(reg, context.ethertype.to_be()),
            Key::Priority => registers.set(reg, context.meta.priority),
            Key::Mark => registers.set(reg, context.meta.mark),
            Key::Iif => registers.set(reg, context.iif.map_or(0, |device| device.index())),
            Key::Oif => registers.set(reg, context.oif.map_or(0, |device| device.index())),
            Key::IifName => {
                let name = context.iif.map_or([0; 16], |device| device.name());
                registers.put(reg, &name);
            }
            Key::OifName => {
                let name = context.oif.map_or([0; 16], |device| device.name());
                registers.put(reg, &name);
            }
            Key::IifType | Key::OifType => {
                let device = if self == Key::IifType {
                    context.iif
                } else {
                    context.oif
                };
                let Some(device) = device else {
                    return false;
                };
                registers.set16(reg, device.kind());
            }
            Key::User | Key::Group => {
                let Origin::Program { user, group } = context.origin else {
                    return false;
                };
                let id = match self {
                    Key::User => Id::User(user),
                    _ => Id::Group(group),
                };
                registers.set(reg, context.host.shown(id));
            }
            Key::Trace => registers.set8(reg, context.meta.trace.into()),
            Key::RouteClass | Key::Cgroup => registers.set(reg, 0),
            Key::Family => registers.set8(
                reg,
                match context.nfproto {
                    0 | crate::context::family::INET => context.family(),
                    other => other,
                },
            ),
            Key::UpperProtocol => {
                if !context.is_ip() {
                    return false;
                }
                registers.set8(reg, context.datagram.protocol);
            }
            Key::InputBridge | Key::OutputBridge => {
                let present = if self == Key::InputBridge {
                    context.iif.is_some()
                } else {
                    context.oif.is_some()
                        && (context.nfproto == crate::context::family::BRIDGE
                            || context.meta.physical_out != 0)
                };
                let name = context
                    .bridge
                    .filter(|_| present)
                    .map_or([0; 16], |bridge| bridge.name);
                registers.put(reg, &name);
            }
            Key::BridgeAddress => {
                let Some(bridge) = context.bridge.filter(|_| context.iif.is_some()) else {
                    return false;
                };
                registers.put(reg, &bridge.mac);
            }
            Key::Pvid | Key::VlanProtocol => {
                let Some((pvid, proto)) = context.bridge.and_then(|bridge| bridge.vlan) else {
                    return false;
                };
                registers.set16(
                    reg,
                    if self == Key::Pvid {
                        pvid
                    } else {
                        proto.to_be()
                    },
                );
            }
            Key::PacketType => registers.set8(reg, packet_type(context)),
            Key::Cpu => registers.set(reg, context.host.cpu()),
            Key::IifGroup | Key::OifGroup => {
                let device = if self == Key::IifGroup {
                    context.iif
                } else {
                    context.oif
                };
                let Some(device) = device else {
                    return false;
                };
                registers.set(reg, device.group());
            }
            Key::Random => registers.set(reg, context.host.random()),
            Key::IifKind | Key::OifKind => {
                let device = if self == Key::IifKind {
                    context.iif
                } else {
                    context.oif
                };
                let Some(device) = device.filter(|device| !device.driver().is_empty()) else {
                    return false;
                };
                registers.put(reg, &kind_name(device.driver()));
            }
            Key::Time => registers.put64(reg, context.host.clock()),
            Key::Day => registers.set8(reg, weekday(seconds())),
            Key::Hour => registers.set(reg, (seconds() % DAY) as u32),
        }
        true
    }
}

/// Reads one of them to a register, or sets one from it.
pub struct Meta {
    key: Key,
    reg: Reg,
    sets: bool,
}

impl Meta {
    const DESTINATION: u16 = 1;
    const KEY: u16 = 2;
    const SOURCE: u16 = 3;

    pub fn parse(attrs: &Attrs, build: &mut Build) -> Result<Meta> {
        let raw = attrs.need32(Self::KEY)?;
        let known = KEYS.into_iter().find(|&(key, _)| key as u32 == raw);
        let Some((key, length)) = known else {
            return blame(Errno::EOPNOTSUPP, attrs.get(Self::KEY));
        };
        if matches!(key, Key::Pvid | Key::VlanProtocol | Key::BridgeAddress)
            && build.family != crate::context::family::BRIDGE
        {
            return Err(Errno::EOPNOTSUPP.into());
        }
        let sets = attrs.has(Self::SOURCE);
        if sets && attrs.has(Self::DESTINATION) {
            return Err(Errno::EINVAL.into());
        }
        let reg = if sets {
            if !matches!(key, Key::Mark | Key::Priority | Key::Trace) {
                return blame(Errno::EOPNOTSUPP, attrs.get(Self::KEY));
            }
            build.stored.load(attrs, Self::SOURCE, length)?
        } else {
            build.stored.store(attrs, Self::DESTINATION, length)?
        };
        Ok(Meta { key, reg, sets })
    }
}

impl Expression for Meta {
    fn name(&self) -> &'static str {
        "meta"
    }

    fn keeps(&self) -> Keeps {
        Keeps::Nothing
    }

    fn write(&self, out: &mut AttributeWriter, _: &Table, _: bool) {
        if self.sets {
            out.be32(Self::KEY, self.key as u32);
            out.be32(Self::SOURCE, self.reg.raw());
        } else {
            out.be32(Self::KEY, self.key as u32);
            out.be32(Self::DESTINATION, self.reg.raw());
        }
    }

    fn run(&self, registers: &mut Registers, context: &mut Context, _: &Table) -> Verdict {
        if self.sets {
            match self.key {
                Key::Mark => context.meta.mark = registers.word(self.reg),
                Key::Priority => context.meta.priority = registers.word(self.reg),
                Key::Trace => context.meta.trace = registers.word8(self.reg) != 0,
                _ => {}
            }
            return Verdict::Continue;
        }
        match self.key.load(registers, self.reg, context) {
            true => Verdict::Continue,
            false => Verdict::Break,
        }
    }

    fn op(&self) -> Option<Op> {
        (!self.sets).then_some(Op::Meta(self.key, self.reg))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn weeks_begin_on_sunday() {
        assert_eq!(weekday(0), 4);
        // Sunday, 4 January 1970.
        assert_eq!(weekday(3 * DAY), 0);
        assert_eq!(weekday(3 * DAY - 1), 6);
    }
}
