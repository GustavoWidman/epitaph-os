//! What the routes and the sockets of the machine say of a packet.

use abi::Errno;
use net::netlink::AttributeWriter;

use super::{Build, Expression, Place};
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
        const LOOPBACK: u16 = 772;
        if iif.kind() == LOOPBACK {
            return iif.index();
        }
        let (src, dst) = (context.datagram.src, context.datagram.dst);
        // Somebody without an address yet asks everybody.
        let everybody = match dst {
            core::net::IpAddr::V4(v4) => v4.is_broadcast(),
            core::net::IpAddr::V6(_) => false,
        };
        if src.is_unspecified() && (everybody || dst.is_multicast()) {
            return iif.index();
        }
        if let core::net::IpAddr::V6(v6) = src {
            if dst.is_multicast() && v6.is_unicast_link_local() {
                return iif.index();
            }
        }
        let (to, from) = match self.has(Self::OF_DST) {
            true => (dst, src),
            false => (src, dst),
        };
        let from = (!from.is_multicast() && !everybody).then_some(from);
        let query = Query {
            src: from,
            dst: to,
            mark: match self.has(Self::WITH_MARK) {
                true => context.meta.mark,
                false => 0,
            },
            tos: context.datagram.tos,
            oif: match self.has(Self::BY_IIF) {
                true => iif.index(),
                false => 0,
            },
            iif: 0,
        };
        match context.host.route(&query) {
            Some(route) if route.kind == 1 => route.oif,
            _ => 0,
        }
    }
}

/// Whether the packet came by the interface that the route back to its
/// source leads out of, or by any at all when `loose`.
pub fn comes_back(context: &Context, with_mark: bool, loose: bool) -> bool {
    let fib = Fib {
        reg: Reg::parse(1).ok().flatten().expect("a register"),
        result: Fib::OIF,
        flags: Fib::OF_SRC
            | if with_mark { Fib::WITH_MARK } else { 0 }
            | if loose { 0 } else { Fib::BY_IIF },
    };
    fib.device(context) != 0
}

impl Expression for Fib {
    fn name(&self) -> &'static str {
        "fib"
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
