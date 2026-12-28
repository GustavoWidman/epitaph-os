//! Handing packets to programs.

use abi::Errno;
use net::netlink::AttributeWriter;

use super::{Build, Expression, Keeps, Place};
use crate::{
    context::{family, Context, Hook},
    data::{Reg, Registers, Verdict},
    queue::Balance,
    ruleset::Table,
    wire::{Attrs, Put, Result},
};

/// Which queue packets go to.
enum To {
    One(Balance),
    /// That with the number in a register.
    Named(Reg),
}

/// Leaves a packet to the program that listens at a [queue](crate::queue).
pub struct Queue {
    to: To,
    flags: u16,
}

impl Queue {
    const NUMBER: u16 = 1;
    const TOTAL: u16 = 2;
    const FLAGS: u16 = 3;
    const REGISTER: u16 = 4;

    /// Packets go on when nobody listens.
    const BYPASS: u16 = 1;
    /// The CPU chooses the queue.
    const FANOUT: u16 = 2;

    pub fn parse(attrs: &Attrs, build: &mut Build) -> Result<Queue> {
        let flags = attrs.be16(Self::FLAGS)?.unwrap_or(0);
        let number = attrs.be16(Self::NUMBER)?;
        let to = match (number, attrs.has(Self::REGISTER)) {
            (Some(first), false) => {
                let count = attrs.be16(Self::TOTAL)?.unwrap_or(1);
                To::One(Balance::new(first, count, build)?)
            }
            (None, true) => To::Named(build.stored.load(attrs, Self::REGISTER, 4)?),
            _ => return Err(Errno::EINVAL.into()),
        };
        if flags & !(Self::BYPASS | Self::FANOUT) != 0 {
            return Err(Errno::EINVAL.into());
        }
        if matches!(to, To::Named(_)) && flags & Self::FANOUT != 0 {
            return Err(Errno::EOPNOTSUPP.into());
        }
        Ok(Queue { to, flags })
    }
}

impl Expression for Queue {
    fn name(&self) -> &'static str {
        "queue"
    }

    fn keeps(&self) -> Keeps {
        Keeps::Nothing
    }

    fn write(&self, out: &mut AttributeWriter, _: &Table, _: bool) {
        match &self.to {
            To::One(Balance { first, count }) => {
                out.be16(Self::NUMBER, *first);
                out.be16(Self::TOTAL, *count);
            }
            To::Named(reg) => out.be32(Self::REGISTER, reg.raw()),
        }
        out.be16(Self::FLAGS, self.flags);
    }

    fn run(&self, registers: &mut Registers, context: &mut Context, _: &Table) -> Verdict {
        Verdict::Queue {
            number: match &self.to {
                To::One(balance) => balance.choose(context, self.flags & Self::FANOUT != 0),
                To::Named(reg) => registers.word(*reg) as u16,
            },
            bypass: self.flags & Self::BYPASS != 0,
        }
    }

    fn check(&self, place: &Place) -> Result<()> {
        const HOOKS: u32 = Hook::Prerouting.bit()
            | Hook::Input.bit()
            | Hook::Forward.bit()
            | Hook::Output.bit()
            | Hook::Postrouting.bit();
        match place.family {
            family::IPV4 | family::IPV6 | family::INET | family::BRIDGE => place.only(HOOKS),
            _ => Err(Errno::EOPNOTSUPP.into()),
        }
    }
}
