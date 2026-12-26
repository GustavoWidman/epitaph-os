//! Sending a frame to another device from a netdev chain.

use abi::Errno;
use core::net::IpAddr;
use net::netlink::AttributeWriter;

use super::{Build, Expression, Keeps};
use crate::{
    context::{family, Context},
    data::{Reg, Registers, Verdict},
    ruleset::Table,
    wire::{Attrs, Put, Result},
};

const NFTA_DUP_SREG_DEV: u16 = 2;
const NFTA_FWD_SREG_DEV: u16 = 1;
const NFTA_FWD_SREG_ADDR: u16 = 2;
const NFTA_FWD_NFPROTO: u16 = 3;

/// A netdev forward or duplicate, optionally through an IP neighbour.
pub struct Send {
    duplicate: bool,
    device: Reg,
    neighbour: Option<(u8, Reg)>,
}

impl Send {
    /// Reads the interface register and any next-hop address register.
    pub fn parse(attrs: &Attrs, build: &mut Build, duplicate: bool) -> Result<Self> {
        if build.family != family::NETDEV {
            return Err(Errno::EOPNOTSUPP.into());
        }
        let device = build.stored.load(
            attrs,
            if duplicate {
                NFTA_DUP_SREG_DEV
            } else {
                NFTA_FWD_SREG_DEV
            },
            4,
        )?;
        let neighbour = if !duplicate && attrs.has(NFTA_FWD_SREG_ADDR) {
            let (family, length) = match attrs.need32(NFTA_FWD_NFPROTO)? {
                value if value == u32::from(family::IPV4) => (family::IPV4, 4),
                value if value == u32::from(family::IPV6) => (family::IPV6, 16),
                _ => return Err(Errno::EAFNOSUPPORT.into()),
            };
            Some((
                family,
                build.stored.load(attrs, NFTA_FWD_SREG_ADDR, length)?,
            ))
        } else {
            None
        };
        Ok(Self {
            duplicate,
            device,
            neighbour,
        })
    }
}

impl Expression for Send {
    fn name(&self) -> &'static str {
        if self.duplicate {
            "dup"
        } else {
            "fwd"
        }
    }

    fn keeps(&self) -> Keeps {
        Keeps::Nothing
    }

    fn write(&self, out: &mut AttributeWriter, _: &Table, _: bool) {
        out.be32(
            if self.duplicate {
                NFTA_DUP_SREG_DEV
            } else {
                NFTA_FWD_SREG_DEV
            },
            self.device.raw(),
        );
        if let Some((family, reg)) = self.neighbour {
            out.be32(NFTA_FWD_SREG_ADDR, reg.raw());
            out.be32(NFTA_FWD_NFPROTO, family.into());
        }
    }

    fn run(&self, registers: &mut Registers, context: &mut Context, _: &Table) -> Verdict {
        let next = if let Some((family, reg)) = self.neighbour {
            if !context.is_ip() || context.family() != family {
                return Verdict::Break;
            }
            if context.datagram.ttl <= 1 {
                return Verdict::Drop;
            }
            net::ip::decrement_ttl(context.datagram);

            Some(if family == family::IPV4 {
                IpAddr::from(registers.word(reg).to_ne_bytes())
            } else {
                let mut addr = [0; 16];
                let bytes = registers.value(reg, 16);
                addr.copy_from_slice(bytes.as_slice());
                IpAddr::from(addr)
            })
        } else {
            None
        };
        context
            .host
            .transmit(registers.word(self.device), context, next);
        if self.duplicate {
            Verdict::Continue
        } else {
            Verdict::Drop
        }
    }
}
