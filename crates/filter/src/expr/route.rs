//! What the routes and the sockets of the machine say of a packet.

use core::net::IpAddr;

use abi::Errno;
use net::{netlink::AttributeWriter, wire::protocol};

use super::{Build, Expression, Keeps, Place};
use crate::{
    context::{Context, Hook, Query},
    data::{Reg, Registers, Verdict},
    ruleset::Table,
    wire::{blame, Attrs, Put, Result},
};

/// Hooks of packets that came by an interface, and of those that leave by
/// one.
const COMES: u32 = Hook::Prerouting.bit() | Hook::Input.bit() | Hook::Forward.bit();
const LEAVES: u32 = Hook::Forward.bit() | Hook::Output.bit() | Hook::Postrouting.bit();

/// The route of the packet: only the largest segment it lets through.
pub struct Rt {
    key: u32,
    reg: Reg,
}

impl Rt {
    const DESTINATION: u16 = 1;
    const KEY: u16 = 2;
    const CLASS: u32 = 0;
    const SEGMENT_SIZE: u32 = 3;

    pub fn parse(attrs: &Attrs, build: &mut Build) -> Result<Rt> {
        let key = attrs.need32(Self::KEY)?;
        let length = match key {
            Self::CLASS => 4,
            Self::SEGMENT_SIZE => 2,
            _ => return blame(Errno::EOPNOTSUPP, attrs.get(Self::KEY)),
        };
        Ok(Rt {
            key,
            reg: build.stored.store(attrs, Self::DESTINATION, length)?,
        })
    }
}

/// The largest segment of TCP that fits the routes both ways.
pub fn segment_size(context: &Context) -> u16 {
    const V4: u32 = 40;
    const V6: u32 = 60;
    let query = |dst, src, oif| Query {
        src: Some(src),
        dst,
        mark: context.meta.mark,
        tos: context.datagram.tos,
        oif,
        iif: 0,
    };
    let oif = context.oif.map_or(0, |device| device.index());
    let (src, dst) = (context.datagram.src, context.datagram.dst);
    let there = context.host.route(&query(dst, src, oif));
    let back = context.host.route(&query(src, dst, 0));
    let mtu = [there, back]
        .into_iter()
        .flatten()
        .map(|route| route.mtu)
        .min()
        .unwrap_or(u32::from(u16::MAX));
    let headers = if dst.is_ipv6() { V6 } else { V4 };
    u16::try_from(mtu.saturating_sub(headers)).unwrap_or(u16::MAX)
}

impl Expression for Rt {
    fn name(&self) -> &'static str {
        "rt"
    }

    fn keeps(&self) -> Keeps {
        Keeps::Nothing
    }

    fn write(&self, out: &mut AttributeWriter, _: &Table, _: bool) {
        out.be32(Self::KEY, self.key);
        out.be32(Self::DESTINATION, self.reg.raw());
    }

    fn run(&self, registers: &mut Registers, context: &mut Context, _: &Table) -> Verdict {
        match self.key {
            Self::SEGMENT_SIZE => registers.set16(self.reg, segment_size(context)),
            _ => registers.set(self.reg, 0),
        }
        Verdict::Continue
    }

    fn check(&self, place: &Place) -> Result<()> {
        match self.key {
            Self::SEGMENT_SIZE => place.only(LEAVES),
            _ => Ok(()),
        }
    }
}

/// Where a route for an address of the packet leads, or what kind of
/// address it is.
pub struct Fib {
    reg: Reg,
    result: u32,
    flags: u32,
}

impl Fib {
    const DESTINATION: u16 = 1;
    const RESULT: u16 = 2;
    const FLAGS: u16 = 3;

    const OIF: u32 = 1;
    const OIF_NAME: u32 = 2;
    const KIND: u32 = 3;

    const OF_SRC: u32 = 1;
    const OF_DST: u32 = 2;
    const WITH_MARK: u32 = 4;
    const BY_IIF: u32 = 8;
    const BY_OIF: u32 = 16;
    const PRESENT: u32 = 32;

    pub fn parse(attrs: &Attrs, build: &mut Build) -> Result<Fib> {
        let flags = attrs.need32(Self::FLAGS)?;
        let one_of = |a: u32, b: u32| flags & (a | b) == a || flags & (a | b) == b;
        if flags == 0 || flags & !0x3f != 0 || !one_of(Self::OF_SRC, Self::OF_DST) {
            return Err(Errno::EINVAL.into());
        }
        let both = Self::BY_IIF | Self::BY_OIF;
        if flags & both == both {
            return Err(Errno::EINVAL.into());
        }
        let result = attrs.need32(Self::RESULT)?;
        let length = match result {
            Self::OIF | Self::OIF_NAME if flags & Self::BY_OIF != 0 => {
                return Err(Errno::EINVAL.into());
            }
            Self::OIF => 4,
            Self::OIF_NAME => 16,
            Self::KIND => 4,
            _ => return Err(Errno::EINVAL.into()),
        };
        Ok(Fib {
            reg: build.stored.store(attrs, Self::DESTINATION, length)?,
            result,
            flags,
        })
    }

    fn has(&self, flags: u32) -> bool {
        self.flags & flags != 0
    }

    /// The interface that the route back to the packet's source, or on to
    /// its destination, leads out of; zero for none.
    fn device(&self, context: &Context) -> u32 {
        let Some(iif) = context.iif else {
            return 0;
        };
        let asks = asks_everybody(context)
            && (context.is_v4() || context.datagram.protocol == protocol::ICMPV6);
        if iif.kind() == LOOPBACK || asks {
            return iif.index();
        }
        let of_dst = self.has(Self::OF_DST);
        let mut query = Query {
            mark: match self.has(Self::WITH_MARK) {
                true => context.meta.mark,
                false => 0,
            },
            ..between(context, of_dst)
        };
        // The way back of a packet that is forwarded begins where it leaves.
        if context.hook == Hook::Forward && !of_dst && self.has(Self::BY_IIF) {
            query.iif = context.oif.map_or(0, |device| device.index());
        }
        let found = context.host.lookup(&query, iif.index());
        let found = found.filter(|found| match found.kind {
            LOCAL => false,
            ANYCAST => context.is_v4(),
            _ => true,
        });
        match found {
            Some(found) if self.has(Self::BY_IIF) && !found.passes => 0,
            Some(_) if self.has(Self::BY_IIF) => iif.index(),
            Some(found) => found.oif,
            None => 0,
        }
    }
}

/// `ARPHRD_LOOPBACK`
const LOOPBACK: u16 = 772;
/// `RTN_*`
const UNICAST: u8 = 1;
const LOCAL: u8 = 2;
const ANYCAST: u8 = 4;

/// Whether somebody without an address yet asks everybody on its link.
fn asks_everybody(context: &Context) -> bool {
    match (context.datagram.src, context.datagram.dst) {
        (IpAddr::V4(src), IpAddr::V4(dst)) => {
            src.octets()[0] == 0 && (dst.is_broadcast() || dst.octets()[..3] == [224, 0, 0])
        }
        (IpAddr::V6(src), IpAddr::V6(dst)) => {
            const OF_LINK: u16 = 2;
            let segments = dst.segments();
            let is_group = dst.is_multicast() && segments[0] & 0xf == OF_LINK;
            src.is_unspecified() && (dst.is_unicast_link_local() || is_group)
        }
        _ => false,
    }
}

/// The question for the route from one end of the packet to the other. It
/// names no interface, as any route out of that would then do in place of the
/// one packets take. Only addresses of one link are nothing without it.
fn between(context: &Context, to_dst: bool) -> Query {
    let (src, dst) = (context.datagram.src, context.datagram.dst);
    let (from, to) = match to_dst {
        true => (src, dst),
        false => (dst, src),
    };
    let is_host = match from {
        IpAddr::V4(from) => !from.is_multicast() && !from.is_broadcast() && from.octets()[0] != 0,
        IpAddr::V6(from) => !from.is_multicast() && !from.is_unspecified(),
    };
    let of_link = match to {
        IpAddr::V4(_) => false,
        IpAddr::V6(to) => to.is_unicast_link_local(),
    };
    Query {
        src: is_host.then_some(from),
        dst: to,
        mark: 0,
        tos: context.datagram.tos,
        oif: match context.iif {
            Some(iif) if of_link => iif.index(),
            _ => 0,
        },
        iif: 0,
    }
}

/// What `rpfilter` asks besides whether the route back to the source leads
/// out of the interface that the packet came by.
pub struct Back {
    /// Any interface will do.
    pub loose: bool,
    pub with_mark: bool,
    /// The source may be this machine.
    pub accept_local: bool,
}

impl Back {
    pub fn holds(&self, context: &Context) -> bool {
        let Some(iif) = context.iif else {
            return false;
        };
        let v6 = context.is_v6();
        let nobody = match v6 {
            true => context.datagram.src.is_unspecified(),
            false => asks_everybody(context),
        };
        if iif.kind() == LOOPBACK || nobody {
            return true;
        }
        let query = Query {
            mark: if self.with_mark { context.meta.mark } else { 0 },
            ..between(context, false)
        };
        let Some(found) = context.host.lookup(&query, iif.index()) else {
            return false;
        };
        match found.kind {
            UNICAST => {}
            LOCAL if v6 => return self.accept_local,
            LOCAL if self.accept_local => {}
            _ => return false,
        }
        // Of the routes to one prefix of IPv6, a worse one will do as well.
        let is_beside = || {
            let through = Query {
                oif: iif.index(),
                ..query
            };
            let other = context.host.lookup(&through, iif.index());
            other.is_some_and(|other| other.passes && other.length == found.length)
        };
        self.loose || found.passes || v6 && is_beside()
    }
}

impl Expression for Fib {
    fn name(&self) -> &'static str {
        "fib"
    }

    fn keeps(&self) -> Keeps {
        Keeps::Nothing
    }

    fn write(&self, out: &mut AttributeWriter, _: &Table, _: bool) {
        out.be32(Self::DESTINATION, self.reg.raw());
        out.be32(Self::RESULT, self.result);
        out.be32(Self::FLAGS, self.flags);
    }

    fn run(&self, registers: &mut Registers, context: &mut Context, _: &Table) -> Verdict {
        if !context.is_ip() {
            return Verdict::Break;
        }
        if self.result == Self::KIND {
            let address = match self.has(Self::OF_DST) {
                true => context.datagram.dst,
                false => context.datagram.src,
            };
            let device = match () {
                () if self.has(Self::BY_IIF) => context.iif,
                () if self.has(Self::BY_OIF) => context.oif,
                () => None,
            };
            let device = device.map(|device| device.index());
            let kind = context.host.address_kind(address, device);
            registers.set(self.reg, kind.into());
            return Verdict::Continue;
        }
        let index = self.device(context);
        if self.has(Self::PRESENT) {
            registers.set(self.reg, (index != 0).into());
        } else if self.result == Self::OIF {
            registers.set(self.reg, index);
        } else {
            let device = context.iif.filter(|device| device.index() == index);
            let name = match device {
                Some(device) => device.name(),
                None => context.host.device_name(index),
            };
            registers.put(self.reg, &name);
        }
        Verdict::Continue
    }

    fn check(&self, place: &Place) -> Result<()> {
        match self.result {
            Self::KIND if self.has(Self::BY_OIF) => place.only(LEAVES),
            Self::KIND if !self.has(Self::BY_IIF) => Ok(()),
            _ => place.only(COMES),
        }
    }
}

/// The socket the packet is for, or comes from.
pub struct Socket {
    key: u32,
    reg: Reg,
}

impl Socket {
    const KEY: u16 = 1;
    const DESTINATION: u16 = 2;
    const TRANSPARENT: u32 = 0;
    const MARK: u32 = 1;
    const WILDCARD: u32 = 2;

    pub fn parse(attrs: &Attrs, build: &mut Build) -> Result<Socket> {
        let key = attrs.need32(Self::KEY)?;
        let length = match key {
            Self::TRANSPARENT | Self::WILDCARD => 1,
            Self::MARK => 4,
            _ => return blame(Errno::EOPNOTSUPP, attrs.get(Self::KEY)),
        };
        Ok(Socket {
            key,
            reg: build.stored.store(attrs, Self::DESTINATION, length)?,
        })
    }
}

impl Expression for Socket {
    fn name(&self) -> &'static str {
        "socket"
    }

    fn keeps(&self) -> Keeps {
        Keeps::Nothing
    }

    fn write(&self, out: &mut AttributeWriter, _: &Table, _: bool) {
        out.be32(Self::KEY, self.key);
        out.be32(Self::DESTINATION, self.reg.raw());
    }

    fn run(&self, registers: &mut Registers, context: &mut Context, _: &Table) -> Verdict {
        // What is at the destination of a packet that leaves is not its sender.
        let receiver = || {
            let device = context.iif?.index();
            context.host.socket(context.datagram, device)
        };
        let Some(socket) = context.host.sender().or_else(receiver) else {
            return Verdict::Break;
        };
        match (self.key, socket.whole) {
            (Self::TRANSPARENT, _) => registers.set8(self.reg, socket.transparent.into()),
            (_, None) => return Verdict::Break,
            (Self::MARK, Some(whole)) => registers.set(self.reg, whole.mark),
            (_, Some(whole)) => registers.set8(self.reg, whole.wildcard.into()),
        }
        Verdict::Continue
    }

    fn check(&self, place: &Place) -> Result<()> {
        place.only(Hook::Prerouting.bit() | Hook::Input.bit() | Hook::Output.bit())
    }
}
