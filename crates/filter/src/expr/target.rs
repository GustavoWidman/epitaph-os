//! Address translation and rejection: the expressions that end a rule.

use core::{net::IpAddr, sync::atomic::Ordering::Relaxed};

use abi::Errno;
use net::{
    netlink::AttributeWriter,
    wire::{icmp, protocol},
};

use super::{need, Build, Expression, Keeps, Kind, Place};
use crate::{
    conntrack::{
        nat::{flag, End, Range},
        tuple,
    },
    context::{self, family, Context, Hook},
    data::{Reg, Registers, Verdict},
    ruleset::Table,
    wire::{Attrs, Put, Result},
};

/// The registers of the first and last port, if a rule gives them.
#[derive(Clone, Copy)]
struct Ports(Option<(Reg, Reg)>);

impl Ports {
    fn parse(attrs: &Attrs, build: &mut Build, least: u16, most: u16) -> Result<Ports> {
        if !attrs.has(least) {
            return Ok(Ports(None));
        }
        let first = build.stored.load(attrs, least, 2)?;
        let last = match attrs.has(most) {
            true => build.stored.load(attrs, most, 2)?,
            false => first,
        };
        Ok(Ports(Some((first, last))))
    }

    fn write(&self, out: &mut AttributeWriter, least: u16, most: u16) {
        if let Some((first, last)) = self.0 {
            out.be32(least, first.raw());
            out.be32(most, last.raw());
        }
    }

    fn put(&self, registers: &Registers, range: &mut Range) {
        if let Some((first, last)) = self.0 {
            let port = |reg| u16::from_be(registers.word16(reg));
            range.flags |= flag::PORTS;
            range.ports = (port(first), port(last));
            range.base = range.ports.0;
        }
    }
}

fn parse_flags(attrs: &Attrs, kind: u16) -> Result<u32> {
    let flags = attrs.be32(kind)?.unwrap_or(0);
    match flags & !flag::ALL {
        0 => Ok(flags),
        _ => Err(Errno::EOPNOTSUPP.into()),
    }
}

fn ended(passes: bool) -> Verdict {
    match passes {
        true => Verdict::Accept,
        false => Verdict::Drop,
    }
}

/// Gives a connection the address of the interface it leaves by, until that
/// goes away.
pub fn masquerade(context: &mut Context, mut range: Range) -> Verdict {
    let Some(conn) = &context.meta.track.conn else {
        return Verdict::Accept;
    };
    if conn.original.src == 0 {
        return Verdict::Accept;
    }
    let Some(oif) = context.oif.map(|device| device.index()) else {
        return Verdict::Drop;
    };
    let Some(address) = context.host.source(oif, context.datagram.dst) else {
        return Verdict::Drop;
    };
    range.flags |= flag::ADDRESSES;
    range.least = tuple::address(address);
    range.most = range.least;
    let passes = context.space.translate(context, &range, End::Source);
    if let Some(conn) = &context.meta.track.conn {
        conn.masquerade.store(oif, Relaxed);
    }
    ended(passes)
}

/// Sends a connection to this machine itself.
pub fn redirect(context: &mut Context, mut range: Range) -> Verdict {
    let address = match (context.hook, context.datagram.dst) {
        (Hook::Output, IpAddr::V4(_)) => Some(IpAddr::from([127, 0, 0, 1])),
        (Hook::Output, IpAddr::V6(_)) => Some(core::net::Ipv6Addr::LOCALHOST.into()),
        _ => context
            .iif
            .and_then(|device| context.host.source(device.index(), context.datagram.src)),
    };
    let Some(address) = address else {
        return Verdict::Drop;
    };
    range.flags |= flag::ADDRESSES;
    range.least = tuple::address(address);
    range.most = range.least;
    ended(context.space.translate(context, &range, End::Destination))
}

pub struct Masquerade {
    flags: u32,
    ports: Ports,
}

impl Masquerade {
    const FLAGS: u16 = 1;
    const LEAST: u16 = 2;
    const MOST: u16 = 3;

    pub fn parse(attrs: &Attrs, build: &mut Build) -> Result<Masquerade> {
        Ok(Masquerade {
            flags: parse_flags(attrs, Self::FLAGS)?,
            ports: Ports::parse(attrs, build, Self::LEAST, Self::MOST)?,
        })
    }
}

impl Expression for Masquerade {
    fn name(&self) -> &'static str {
        "masq"
    }

    fn keeps(&self) -> Keeps {
        Keeps::Nothing
    }

    fn write(&self, out: &mut AttributeWriter, _: &Table, _: bool) {
        if self.flags != 0 {
            out.be32(Self::FLAGS, self.flags);
        }
        self.ports.write(out, Self::LEAST, Self::MOST);
    }

    fn run(&self, registers: &mut Registers, context: &mut Context, _: &Table) -> Verdict {
        let mut range = Range {
            flags: self.flags,
            ..Range::default()
        };
        self.ports.put(registers, &mut range);
        masquerade(context, range)
    }

    fn check(&self, place: &Place) -> Result<()> {
        place.only_kind(Kind::Nat)?;
        place.only(Hook::Postrouting.bit())
    }

    fn needs(&self) -> u32 {
        need::TRACK | need::NAT
    }
}

pub struct Redirect {
    flags: u32,
    ports: Ports,
}

impl Redirect {
    const LEAST: u16 = 1;
    const MOST: u16 = 2;
    const FLAGS: u16 = 3;

    pub fn parse(attrs: &Attrs, build: &mut Build) -> Result<Redirect> {
        Ok(Redirect {
            flags: parse_flags(attrs, Self::FLAGS)?,
            ports: Ports::parse(attrs, build, Self::LEAST, Self::MOST)?,
        })
    }
}

impl Expression for Redirect {
    fn name(&self) -> &'static str {
        "redir"
    }

    fn keeps(&self) -> Keeps {
        Keeps::Nothing
    }

    fn write(&self, out: &mut AttributeWriter, _: &Table, _: bool) {
        self.ports.write(out, Self::LEAST, Self::MOST);
        let flags = match self.ports.0 {
            Some(_) => self.flags | flag::PORTS,
            None => self.flags,
        };
        if flags != 0 {
            out.be32(Self::FLAGS, flags);
        }
    }

    fn run(&self, registers: &mut Registers, context: &mut Context, _: &Table) -> Verdict {
        let mut range = Range {
            flags: self.flags,
            ..Range::default()
        };
        self.ports.put(registers, &mut range);
        redirect(context, range)
    }

    fn check(&self, place: &Place) -> Result<()> {
        place.only_kind(Kind::Nat)?;
        place.only(Hook::Prerouting.bit() | Hook::Output.bit())
    }

    fn needs(&self) -> u32 {
        need::TRACK | need::NAT
    }
}

/// Another source or destination from the registers.
pub struct Nat {
    end: End,
    family: u8,
    addresses: Option<(Reg, Reg)>,
    ports: Ports,
    flags: u32,
}

impl Nat {
    const KIND: u16 = 1;
    const FAMILY: u16 = 2;
    const LEAST_ADDRESS: u16 = 3;
    const MOST_ADDRESS: u16 = 4;
    const LEAST_PORT: u16 = 5;
    const MOST_PORT: u16 = 6;
    const FLAGS: u16 = 7;

    pub fn parse(attrs: &Attrs, build: &mut Build) -> Result<Nat> {
        if !attrs.has(Self::LEAST_ADDRESS) && !attrs.has(Self::LEAST_PORT) {
            return Err(Errno::EINVAL.into());
        }
        let end = match attrs.need32(Self::KIND)? {
            0 => End::Source,
            1 => End::Destination,
            _ => return Err(Errno::EINVAL.into()),
        };
        let of = attrs.need32(Self::FAMILY)?;
        if build.family != family::INET && of != build.family.into() {
            return Err(Errno::EOPNOTSUPP.into());
        }
        let length = match u8::try_from(of) {
            Ok(family::IPV4) => 4,
            Ok(family::IPV6) => 16,
            _ if !attrs.has(Self::LEAST_ADDRESS) => 4,
            _ => return Err(Errno::EAFNOSUPPORT.into()),
        };
        let addresses = if attrs.has(Self::LEAST_ADDRESS) {
            let first = build.stored.load(attrs, Self::LEAST_ADDRESS, length)?;
            let last = match attrs.has(Self::MOST_ADDRESS) {
                true => build.stored.load(attrs, Self::MOST_ADDRESS, length)?,
                false => first,
            };
            Some((first, last))
        } else {
            None
        };
        let ports = Ports::parse(attrs, build, Self::LEAST_PORT, Self::MOST_PORT)?;
        let mut flags = parse_flags(attrs, Self::FLAGS)?;
        if addresses.is_some() {
            flags |= flag::ADDRESSES;
        }
        if ports.0.is_some() {
            flags |= flag::PORTS;
        }
        Ok(Nat {
            end,
            family: of as u8,
            addresses,
            ports,
            flags,
        })
    }
}

impl Expression for Nat {
    fn name(&self) -> &'static str {
        "nat"
    }

    fn keeps(&self) -> Keeps {
        Keeps::Nothing
    }

    fn write(&self, out: &mut AttributeWriter, _: &Table, _: bool) {
        out.be32(Self::KIND, (self.end == End::Destination).into());
        out.be32(Self::FAMILY, self.family.into());
        if let Some((first, last)) = self.addresses {
            out.be32(Self::LEAST_ADDRESS, first.raw());
            out.be32(Self::MOST_ADDRESS, last.raw());
        }
        self.ports.write(out, Self::LEAST_PORT, Self::MOST_PORT);
        if self.flags != 0 {
            out.be32(Self::FLAGS, self.flags);
        }
    }

    fn run(&self, registers: &mut Registers, context: &mut Context, _: &Table) -> Verdict {
        let family = context.family();
        if self.addresses.is_some() && self.family != family {
            return Verdict::Continue;
        }
        let mut range = Range {
            flags: self.flags,
            ..Range::default()
        };
        if let Some((first, last)) = self.addresses {
            let width = if context.is_v6() { 16 } else { 4 };
            let address = |reg| {
                let mut bytes = [0; 16];
                bytes[16 - width..].copy_from_slice(registers.value(reg, width).as_slice());
                u128::from_be_bytes(bytes)
            };
            range.least = address(first);
            range.most = address(last);
        }
        self.ports.put(registers, &mut range);
        ended(context.space.translate(context, &range, self.end))
    }

    fn check(&self, place: &Place) -> Result<()> {
        place.only_kind(Kind::Nat)?;
        place.only(match self.end {
            End::Source => Hook::Postrouting.bit() | Hook::Input.bit(),
            End::Destination => Hook::Prerouting.bit() | Hook::Output.bit(),
        })
    }

    fn needs(&self) -> u32 {
        need::TRACK | need::NAT
    }
}

/// Drops a packet and tells its sender.
pub struct Reject {
    kind: u32,
    code: u8,
}

/// Puts an answer with the packet, which the hook drops.
pub fn reject(context: &mut Context, reject: context::Reject) -> Verdict {
    if reject != context::Reject::Reset || context.datagram.protocol == protocol::TCP {
        context.reject = Some(reject);
    }
    Verdict::Drop
}

impl Reject {
    const KIND: u16 = 1;
    const CODE: u16 = 2;
    const UNREACHABLE: u32 = 0;
    const RESET: u32 = 1;
    /// With a code that stands for one of either family.
    const EITHER: u32 = 2;

    pub fn parse(attrs: &Attrs, build: &mut Build) -> Result<Reject> {
        let kind = attrs.need32(Self::KIND)?;
        let code = match kind {
            Self::UNREACHABLE | Self::EITHER => attrs.u8(Self::CODE)?.ok_or(Errno::EINVAL)?,
            Self::RESET => 0,
            _ => return Err(Errno::EINVAL.into()),
        };
        let mixed = matches!(build.family, family::INET | family::BRIDGE | family::NETDEV);
        if kind == Self::EITHER && (!mixed || code > 3) {
            return Err(Errno::EINVAL.into());
        }
        Ok(Reject { kind, code })
    }
}

impl Expression for Reject {
    fn name(&self) -> &'static str {
        "reject"
    }

    fn keeps(&self) -> Keeps {
        Keeps::Nothing
    }

    fn write(&self, out: &mut AttributeWriter, _: &Table, _: bool) {
        out.be32(Self::KIND, self.kind);
        if self.kind != Self::RESET {
            out.u8(Self::CODE, self.code);
        }
    }

    fn run(&self, _: &mut Registers, context: &mut Context, _: &Table) -> Verdict {
        use icmp::{v4, v6};
        if !context.is_ip() {
            return Verdict::Drop;
        }
        let is_v6 = context.is_v6();
        let code = match (self.kind, is_v6) {
            (Self::RESET, _) => return reject(context, context::Reject::Reset),
            (Self::UNREACHABLE, _) => self.code,
            (_, false) => [
                v4::NET_UNREACHABLE,
                v4::PORT_UNREACHABLE,
                v4::HOST_UNREACHABLE,
                v4::PROHIBITED,
            ][usize::from(self.code % 4)],
            (_, true) => [
                v6::NO_ROUTE,
                v6::PORT_UNREACHABLE,
                v6::ADDRESS_UNREACHABLE,
                v6::PROHIBITED,
            ][usize::from(self.code % 4)],
        };
        let kind = match is_v6 {
            true => v6::DEST_UNREACHABLE,
            false => v4::DEST_UNREACHABLE,
        };
        reject(context, context::Reject::Icmp { kind, code })
    }

    fn check(&self, place: &Place) -> Result<()> {
        if place.family == family::BRIDGE {
            return place.only(Hook::Prerouting.bit() | Hook::Input.bit());
        }
        if place.family == family::ARP {
            return Err(Errno::EOPNOTSUPP.into());
        }
        let hooks = [Hook::Prerouting, Hook::Input, Hook::Forward, Hook::Output];
        place.only(hooks.iter().fold(0, |mask, hook| mask | hook.bit()))
    }
}
