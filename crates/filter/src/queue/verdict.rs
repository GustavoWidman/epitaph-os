//! What a program says of a packet that waits.

use abi::Errno;
use net::{
    bytes::{Bytes, Checksum, Packet},
    ip::{self, Datagram},
    wire::{
        ethernet::{Header, Mac, Tag, HEADER},
        protocol,
    },
    Instant,
};

use super::{
    message::{attribute, VLAN_PROTOCOL, VLAN_TAG},
    Waiting,
};
use crate::{
    conntrack::{self, tuple},
    context::family,
    wire::{Attrs, Refused, Result},
};

/// What becomes of a packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    Drop,
    /// It goes on behind the chain that it waited in.
    Accept,
    /// It is through with the hook.
    Stop,
    /// It goes through that chain once more.
    Again,
    /// It waits in another queue, and goes on as with [`Decision::Accept`] if
    /// nobody listens there and `bypass`.
    Queue {
        number: u16,
        bypass: bool,
    },
}

impl Decision {
    /// Reads one of `NF_*`, which may have more than itself in its number; none
    /// if there is no such one.
    fn parse(raw: u32) -> Option<Decision> {
        const DROP: u32 = 0;
        const ACCEPT: u32 = 1;
        const QUEUE: u32 = 3;
        const REPEAT: u32 = 4;
        const STOP: u32 = 5;
        const BYPASS: u32 = 0x8000;
        Some(match (raw & 0xff, raw >> 8) {
            (ACCEPT, 0) => Decision::Accept,
            (REPEAT, 0) => Decision::Again,
            (ACCEPT | STOP, _) => Decision::Stop,
            (DROP | REPEAT, _) => Decision::Drop,
            (QUEUE, _) => Decision::Queue {
                number: (raw >> 16) as u16,
                bypass: raw & BYPASS != 0,
            },
            _ => return None,
        })
    }
}

/// The decision of `struct nfqnl_msg_verdict_hdr` and the packet that it is
/// about.
pub(super) fn parse(attrs: &Attrs) -> Result<(Decision, u32)> {
    let raw = attrs.get(attribute::VERDICT).ok_or(Errno::EINVAL)?;
    let (Some(verdict), Some(id)) = (raw.first_chunk(), raw.get(4..8)) else {
        return Err(Errno::ERANGE.into());
    };
    let decision = Decision::parse(u32::from_be_bytes(*verdict)).ok_or(Errno::EINVAL)?;
    Ok((
        decision,
        id.iter().fold(0, |id, &byte| id << 8 | u32::from(byte)),
    ))
}

/// What a program changes of a packet.
pub(super) struct Changes<'a> {
    mark: Option<u32>,
    priority: Option<u32>,
    payload: Option<&'a [u8]>,
    connection: Option<Attrs<'a>>,
    /// What a bridge has the frame go on with.
    tag: Option<Tag>,
    header: Option<&'a [u8]>,
}

impl<'a> Changes<'a> {
    pub fn parse(attrs: &Attrs<'a>) -> Result<Changes<'a>> {
        Ok(Changes {
            payload: attrs.get(attribute::PAYLOAD),
            connection: attrs.nested(attribute::CONNTRACK),
            tag: attrs
                .nested(attribute::VLAN)
                .map(|tag| parse_tag(&tag))
                .transpose()?,
            header: attrs.get(attribute::LINK_HEADER),
            ..Changes::parse_batch(attrs)?
        })
    }

    /// Those that it can make of many at once.
    pub fn parse_batch(attrs: &Attrs<'a>) -> Result<Changes<'a>> {
        Ok(Changes {
            mark: attrs.be32(attribute::MARK)?,
            priority: attrs.be32(attribute::PRIORITY)?,
            payload: None,
            connection: None,
            tag: None,
            header: None,
        })
    }

    /// Makes them, and says whether the packet can go on with them. Other bytes
    /// it only gets if `may_write`.
    pub fn apply<N>(
        &self,
        waiting: &mut Waiting<N>,
        now: Instant,
        may_write: bool,
    ) -> Result<bool> {
        if waiting.spot.family == family::BRIDGE {
            self.apply_link(waiting)?;
        }
        let conn = waiting.meta.track.conn.as_ref();
        if let (Some(attrs), Some(conn)) = (&self.connection, conn) {
            // The packet goes on whether or not all of that could be done.
            let _ = conntrack::netlink::revise(conn, attrs, now);
        }
        let fits = match self.payload {
            Some(payload) => may_write && replace(waiting, payload).is_some(),
            None => true,
        };
        self.apply_batch(waiting);
        Ok(fits)
    }

    fn apply_link<N>(&self, waiting: &mut Waiting<N>) -> Result<()> {
        let Some(old) = &mut waiting.ethernet else {
            return Ok(());
        };
        old.tag = self.tag.or(old.tag);
        let Some(bytes) = self.header else {
            return Ok(());
        };
        // It has no tag: a program gets that beside it, and says it so as well.
        let bytes: &[u8; HEADER] = bytes.try_into().map_err(|_| Errno::EINVAL)?;
        *old = Header {
            dst: Mac::from_slice(&bytes[..6]),
            src: Mac::from_slice(&bytes[6..12]),
            tag: old.tag,
            ethertype: u16::from_be_bytes([bytes[12], bytes[13]]),
        };
        Ok(())
    }

    pub fn apply_batch<N>(&self, waiting: &mut Waiting<N>) {
        let meta = &mut waiting.meta;
        meta.mark = self.mark.unwrap_or(meta.mark);
        meta.priority = self.priority.unwrap_or(meta.priority);
    }
}

/// Reads `NFQA_VLAN_*`.
fn parse_tag(attrs: &Attrs) -> Result<Tag> {
    let number = |kind| Ok::<_, Refused>(attrs.be16(kind)?.ok_or(Errno::EINVAL)?);
    Ok(Tag {
        protocol: number(VLAN_PROTOCOL)?,
        control: number(VLAN_TAG)?,
    })
}

/// Puts other bytes in the place of those of a packet, if there is memory for
/// them. What a bridge takes on stays as it is.
fn replace<N>(waiting: &mut Waiting<N>, payload: &[u8]) -> Option<()> {
    if waiting.spot.family == family::BRIDGE {
        return None;
    }
    let mut bytes = asked::room(payload.len()).ok()?;
    bytes.extend_from_slice(payload);
    let mut new = ip::parse_unsummed(Packet::from_wire(Bytes::from_vec(bytes))).ok()?;
    let conn = waiting.meta.track.conn.as_ref();
    let protocol = conn.map(|conn| conn.original.protocol);
    let old = &mut waiting.datagram;
    if !is_like(old, &new, protocol) {
        return None;
    }
    let (from, to) = (&mut old.packet, &mut new.packet);
    if from.gso.is_some() {
        // Whoever cuts it computes the checksums as well.
        (to.gso, to.checksum) = (from.gso, Checksum::Missing);
    }
    to.same_id = from.same_id;
    to.tx_queue = from.tx_queue;
    to.nested = from.nested;
    to.transmit = from.transmit;
    to.charge = from.charge.take();
    new.longest = old.longest;
    *old = new;
    Some(())
}

/// Whether what is behind the hook can take `new` for `old`, whose headers it
/// goes by, with a connection of the protocol `tracked` if it has one: the
/// packet is as long as it says, the same part of a datagram, with the same
/// options or extension headers, and has all of the header behind them.
fn is_like(old: &Datagram, new: &Datagram, tracked: Option<u8>) -> bool {
    const DONT_FRAGMENT: u8 = 0x40;
    let (before, after) = (headers(old), headers(new));
    let is_same = match (old.src.is_ipv4(), new.src.is_ipv4()) {
        (true, true) => {
            let part = |headers: &[u8]| {
                let field = headers.get(6..8)?;
                Some((field[0] & !DONT_FRAGMENT, field[1]))
            };
            part(before) == part(after) && before.get(20..) == after.get(20..)
        }
        (false, false) => before.get(6) == after.get(6) && before.get(40..) == after.get(40..),
        _ => false,
    };
    is_same
        && new.end == new.packet.len()
        && tracked.is_none_or(|protocol| protocol == new.protocol && !new.fragment)
        && (new.fragment || has_header(new.protocol, new.upper_front()))
}

/// All before the header of the upper layer.
fn headers(datagram: &Datagram) -> &[u8] {
    let front = datagram.packet.front();
    front.get(..datagram.upper).unwrap_or_default()
}

/// Whether `bytes` begin with a whole header of `protocol`.
fn has_header(protocol: u8, bytes: &[u8]) -> bool {
    const ESP: u8 = 50;
    let least = match protocol {
        protocol::TCP => {
            let length = bytes.get(12).map_or(0, |&byte| usize::from(byte >> 4) * 4);
            return length >= 20 && bytes.len() >= length;
        }
        protocol::UDP | protocol::ICMP | protocol::ICMPV6 | ESP => 8,
        protocol::AUTH | tuple::SCTP => 12,
        protocol::GRE => 4,
        _ => 0,
    };
    bytes.len() >= least
}

#[cfg(test)]
mod tests {
    use std::vec::Vec;

    use super::*;

    /// A packet of `protocol` with `more` in its header, `upper` behind it and
    /// `part` as its field for fragments.
    fn v4(protocol: u8, part: u16, more: &[u8], upper: &[u8]) -> Vec<u8> {
        let length = (20 + more.len() + upper.len()) as u16;
        let mut bytes = [0; 20];
        bytes[0] = 0x45 + more.len() as u8 / 4;
        bytes[2..4].copy_from_slice(&length.to_be_bytes());
        bytes[6..8].copy_from_slice(&part.to_be_bytes());
        (bytes[8], bytes[9]) = (64, protocol);
        [&bytes[..], more, upper].concat()
    }

    fn v6(next: u8, more: &[u8], upper: &[u8]) -> Vec<u8> {
        let length = (more.len() + upper.len()) as u16;
        let mut bytes = [0; 40];
        bytes[0] = 0x60;
        bytes[4..6].copy_from_slice(&length.to_be_bytes());
        (bytes[6], bytes[7]) = (next, 64);
        [&bytes[..], more, upper].concat()
    }

    fn parsed(bytes: &[u8]) -> Datagram {
        let packet = Packet::from_wire(Bytes::from_vec(bytes.to_vec()));
        ip::parse_unsummed(packet).expect("a packet")
    }

    #[test]
    fn other_bytes_have_the_headers_of_the_first() {
        const TCP: u8 = 6;
        const UDP: u8 = 17;
        const GRE: u8 = 47;
        const OPTIONS: u8 = 60;
        const DONT: u16 = 0x4000;
        const MORE: u16 = 0x2000;
        let may = |old: &[u8], new: &[u8], tracked| is_like(&parsed(old), &parsed(new), tracked);
        let old = v4(UDP, 0, &[], &[1; 9]);
        for (new, is_fine) in [
            (v4(UDP, 0, &[], &[2; 8]), true),
            (v4(UDP, DONT, &[], &[2; 1400]), true),
            (v4(TCP, 0, &[], &[0x50; 20]), true),
            (v4(TCP, 0, &[], &[0x60; 24]), true),
            // Less of the next header than there has to be.
            (v4(UDP, 0, &[], &[2; 7]), false),
            (v4(TCP, 0, &[], &[0x50; 19]), false),
            (v4(TCP, 0, &[], &[0x60; 23]), false),
            (v4(TCP, 0, &[], &[0x40; 30]), false),
            (v4(GRE, 0, &[], &[0; 3]), false),
            // More than it says, a fragment, and options.
            ([&v4(UDP, 0, &[], &[2; 8])[..], &[0]].concat(), false),
            (v4(UDP, MORE, &[], &[2; 16]), false),
            (v4(UDP, 1, &[], &[2; 16]), false),
            (v4(UDP, 0, &[1; 4], &[2; 8]), false),
            (v6(UDP, &[], &[2; 8]), false),
        ] {
            assert_eq!(may(&old, &new, None), is_fine, "{new:?}");
        }
        assert!(may(&old, &v4(UDP, 0, &[], &[2; 8]), Some(UDP)));
        assert!(!may(&old, &v4(TCP, 0, &[], &[0x50; 20]), Some(UDP)));

        let with_options = v4(UDP, 0, &[1; 4], &[2; 8]);
        assert!(may(&with_options, &v4(UDP, 0, &[1; 4], &[3; 9]), None));
        assert!(!may(
            &with_options,
            &v4(UDP, 0, &[1, 1, 1, 0], &[3; 9]),
            None
        ));
        let part = v4(UDP, MORE | 2, &[], &[2; 8]);
        assert!(may(&part, &v4(UDP, MORE | 2, &[], &[3; 1]), None));
        assert!(!may(&part, &v4(UDP, MORE | 2, &[], &[3; 8]), Some(UDP)));

        let more = |next, last| [next, 0, 1, 4, 0, 0, 0, last];
        let old = v6(OPTIONS, &more(UDP, 0), &[2; 8]);
        assert!(may(&old, &v6(OPTIONS, &more(UDP, 0), &[3; 80]), Some(UDP)));
        for new in [
            v6(OPTIONS, &more(UDP, 1), &[2; 8]),
            v6(OPTIONS, &more(TCP, 0), &[0x50; 20]),
            v6(OPTIONS, &more(UDP, 0), &[2; 7]),
            v6(UDP, &[], &[2; 8]),
        ] {
            assert!(!may(&old, &new, None), "{new:?}");
        }
    }

    #[test]
    fn a_verdict_may_have_more_in_its_number() {
        let queue = |number, bypass| Decision::Queue { number, bypass };
        for (raw, decision) in [
            (0, Some(Decision::Drop)),
            // `NF_DROP_ERR(EPERM)`
            (0xffff_0000, Some(Decision::Drop)),
            (1, Some(Decision::Accept)),
            (0x0001_0001, Some(Decision::Stop)),
            // `NF_STOLEN`
            (2, None),
            (3, Some(queue(0, false))),
            (0x0007_0003, Some(queue(7, false))),
            (0xffff_8003, Some(queue(65535, true))),
            (4, Some(Decision::Again)),
            (0x0001_0004, Some(Decision::Drop)),
            (5, Some(Decision::Stop)),
            (6, None),
            (0xff, None),
        ] {
            assert_eq!(Decision::parse(raw), decision, "{raw:#x}");
        }
    }
}
