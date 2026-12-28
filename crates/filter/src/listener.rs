//! What the two ways of packets to netlink sockets share, that of
//! [`crate::nflog`] and that of [`crate::queue`]: how a socket gets a number,
//! how much of each packet it wants, and the attributes that say where a
//! packet is and what is in it.

use abi::Errno;
use net::netlink::AttributeWriter;

use crate::{
    context::{family, Context},
    wire::{Put, Result},
};

/// The most bytes of a packet: an attribute has a length of 16 bits with the
/// four bytes of its header.
pub const MAX_COPY: usize = u16::MAX as usize - 4;

/// What a request does to the binding of a number.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    /// It is about a family, for which nobody has to ask any more.
    Nothing,
    Bind,
    Unbind,
    /// Only what the socket gets changes, if anything.
    Change,
}

impl Step {
    /// What `command` does, `NFULNL_CFG_CMD_*` or `NFQNL_CFG_CMD_*`, to a
    /// number which the socket that asks has, or another one, or nobody.
    pub fn of(command: Option<u8>, is_own: Option<bool>) -> Result<Step> {
        const BIND: u8 = 1;
        const UNBIND: u8 = 2;
        const PF_BIND: u8 = 3;
        const PF_UNBIND: u8 = 4;
        match (command, is_own) {
            (Some(PF_BIND | PF_UNBIND), _) => Ok(Step::Nothing),
            (_, Some(false)) => Err(Errno::EPERM.into()),
            (Some(BIND), Some(true)) => Err(Errno::EBUSY.into()),
            (Some(BIND), None) => Ok(Step::Bind),
            (Some(UNBIND), Some(true)) => Ok(Step::Unbind),
            (None, Some(true)) => Ok(Step::Change),
            (Some(UNBIND) | None, None) => Err(Errno::ENODEV.into()),
            _ => Err(Errno::EOPNOTSUPP.into()),
        }
    }
}

/// How much a socket gets of each packet, `NFULNL_COPY_*` or `NFQNL_COPY_*`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Copies {
    Nothing,
    /// All that is known of it.
    Meta,
    /// That and as many of its bytes.
    Packet(usize),
}

impl Copies {
    /// Reads `struct nfulnl_msg_config_mode` or `struct
    /// nfqnl_msg_config_params`; none if there is no such mode.
    pub fn parse(bytes: &[u8]) -> Result<Option<Copies>> {
        let (Some(range), Some(mode)) = (bytes.first_chunk(), bytes.get(4)) else {
            return Err(Errno::ERANGE.into());
        };
        Ok(match mode {
            0 => Some(Copies::Nothing),
            1 => Some(Copies::Meta),
            2 => Some(Copies::Packet(match u32::from_be_bytes(*range) {
                0 => MAX_COPY,
                range => (range as usize).min(MAX_COPY),
            })),
            _ => None,
        })
    }

    pub fn mode(self) -> u8 {
        match self {
            Copies::Nothing => 0,
            Copies::Meta => 1,
            Copies::Packet(_) => 2,
        }
    }

    /// How many bytes of a packet at most.
    pub fn range(self) -> usize {
        match self {
            Copies::Packet(range) => range,
            _ => 0,
        }
    }
}

/// The family that a packet is in a hook of.
pub fn family_of(context: &Context) -> u8 {
    match context.nfproto {
        0 | family::INET => context.family(),
        family => family,
    }
}

/// How long the packet is: one of IP ends before what a link put behind it.
pub fn length(context: &Context) -> usize {
    let whole = context.datagram.packet.len();
    match family_of(context) {
        family::IPV4 | family::IPV6 => context.datagram.end.min(whole),
        _ => whole,
    }
}

/// The attributes of an interface: that of the logical one, and that of the
/// port of a bridge which it stands for.
pub type Ends = (u16, u16);

/// Writes the interfaces that a packet came by and leaves by.
pub fn write_devices(out: &mut AttributeWriter, context: &Context, input: Ends, output: Ends) {
    let meta = &context.meta;
    for ((logical, physical), device, port) in [
        (input, context.iif, meta.physical_in),
        (output, context.oif, meta.physical_out),
    ] {
        let Some(device) = device else { continue };
        if family_of(context) == family::BRIDGE {
            out.be32(physical, device.index());
            if let Some(bridge) = context.bridge {
                out.be32(logical, bridge.index);
            }
        } else {
            out.be32(logical, device.index());
            if port != 0 {
                out.be32(physical, port);
            }
        }
    }
}

/// Writes the first `length` bytes of a packet, which has as many, unless
/// that is none.
pub fn write_packet(out: &mut AttributeWriter, context: &Context, kind: u16, length: usize) {
    if length > 0 {
        let view = context.datagram.view(0..length);
        out.pieces(kind, length, view.pieces());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_number_belongs_to_the_socket_that_bound_it() {
        let errno = |command, is_own| Step::of(command, is_own).map_err(|refused| refused.errno);
        for is_own in [None, Some(false), Some(true)] {
            assert_eq!(errno(Some(3), is_own), Ok(Step::Nothing));
            assert_eq!(errno(Some(4), is_own), Ok(Step::Nothing));
        }
        assert_eq!(errno(Some(1), None), Ok(Step::Bind));
        assert_eq!(errno(Some(1), Some(true)), Err(Errno::EBUSY));
        assert_eq!(errno(Some(2), Some(true)), Ok(Step::Unbind));
        assert_eq!(errno(Some(2), None), Err(Errno::ENODEV));
        assert_eq!(errno(None, Some(true)), Ok(Step::Change));
        assert_eq!(errno(None, None), Err(Errno::ENODEV));
        assert_eq!(errno(Some(0), Some(true)), Err(Errno::EOPNOTSUPP));
        for command in [None, Some(0), Some(1), Some(2)] {
            assert_eq!(errno(command, Some(false)), Err(Errno::EPERM));
        }
    }

    #[test]
    fn a_range_ends_at_the_longest_attribute() {
        let copies = |range: u32, mode| {
            let [a, b, c, d] = range.to_be_bytes();
            Copies::parse(&[a, b, c, d, mode]).unwrap()
        };
        assert_eq!(copies(100, 0), Some(Copies::Nothing));
        assert_eq!(copies(100, 1), Some(Copies::Meta));
        assert_eq!(copies(100, 2), Some(Copies::Packet(100)));
        assert_eq!(copies(0, 2), Some(Copies::Packet(65531)));
        assert_eq!(copies(65531, 2), Some(Copies::Packet(65531)));
        assert_eq!(copies(65532, 2), Some(Copies::Packet(65531)));
        assert_eq!(copies(100, 3), None);
        assert!(Copies::parse(&[0, 0, 0, 1]).is_err());
    }
}
