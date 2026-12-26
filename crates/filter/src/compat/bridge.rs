//! The extensions carried as xtables structs by ebtables-nft and
//! arptables-nft. Numeric fields in the rule are in host order unless
//! they are a protocol or address copied directly from the wire.

use abi::Errno;
use alloc::sync::Arc;
use net::{
    netlink::AttributeWriter,
    wire::{
        arp,
        ethernet::{ethertype, Mac},
    },
};

use super::{families, known, Fields, Info, Known, OUTPUT, POSTROUTING, PREROUTING};
use crate::{
    context::{packet_type as kind, Context, Hook},
    data::{Registers, Verdict},
    expr::{packet_type, state::Bucket, Build, Expression, Keeps, Place},
    ruleset::Table,
    wire::{Attrs, Result},
};

const EBT_802_3_SAP: u8 = 1 << 0;
const EBT_802_3_TYPE: u8 = 1 << 1;

const EBT_AMONG_DST_NEG: u32 = 1 << 0;
const EBT_AMONG_SRC_NEG: u32 = 1 << 1;

const EBT_ARP_OPCODE: u8 = 1 << 0;
const EBT_ARP_HTYPE: u8 = 1 << 1;
const EBT_ARP_PTYPE: u8 = 1 << 2;
const EBT_ARP_SRC_IP: u8 = 1 << 3;
const EBT_ARP_DST_IP: u8 = 1 << 4;
const EBT_ARP_SRC_MAC: u8 = 1 << 5;
const EBT_ARP_DST_MAC: u8 = 1 << 6;
const EBT_ARP_GRAT: u8 = 1 << 7;

const EBT_IP_SOURCE: u8 = 1 << 0;
const EBT_IP_DEST: u8 = 1 << 1;
const EBT_IP_TOS: u8 = 1 << 2;
const EBT_IP_PROTO: u8 = 1 << 3;
const EBT_IP_SPORT: u8 = 1 << 4;
const EBT_IP_DPORT: u8 = 1 << 5;
const EBT_IP_ICMP: u8 = 1 << 6;
const EBT_IP_IGMP: u8 = 1 << 7;

const EBT_MARK_AND: u8 = 1 << 0;
const EBT_MARK_OR: u8 = 1 << 1;

const EBT_STP_TYPE: u16 = 1 << 0;
const EBT_STP_FLAGS: u16 = 1 << 1;
const EBT_STP_ROOTPRIO: u16 = 1 << 2;
const EBT_STP_ROOTADDR: u16 = 1 << 3;
const EBT_STP_ROOTCOST: u16 = 1 << 4;
const EBT_STP_SENDERPRIO: u16 = 1 << 5;
const EBT_STP_SENDERADDR: u16 = 1 << 6;
const EBT_STP_PORT: u16 = 1 << 7;
const EBT_STP_MSGAGE: u16 = 1 << 8;
const EBT_STP_MAXAGE: u16 = 1 << 9;
const EBT_STP_HELLOTIME: u16 = 1 << 10;
const EBT_STP_FWDD: u16 = 1 << 11;

const EBT_VLAN_ID: u8 = 1 << 0;
const EBT_VLAN_PRIO: u8 = 1 << 1;
const EBT_VLAN_ENCAP: u8 = 1 << 2;

const ARPT_MANGLE_SDEV: u8 = 1 << 0;
const ARPT_MANGLE_TDEV: u8 = 1 << 1;
const ARPT_MANGLE_SIP: u8 = 1 << 2;
const ARPT_MANGLE_TIP: u8 = 1 << 3;

const EBT_IP_PORTS: u8 = EBT_IP_SPORT | EBT_IP_DPORT;
/// `ETH_P_RARP`
const RARP: u16 = 0x8035;
const EBT_IP_UPPER: u8 = EBT_IP_PORTS | EBT_IP_ICMP | EBT_IP_IGMP;
const EBT_ARP_ADDRESSES: u8 =
    EBT_ARP_SRC_IP | EBT_ARP_DST_IP | EBT_ARP_SRC_MAC | EBT_ARP_DST_MAC | EBT_ARP_GRAT;
const EBT_STP_MASK: u16 = (EBT_STP_FWDD << 1) - 1;
const NAT_ARP_BIT: u32 = 0x10;
const EBT_VERDICT_BITS: u32 = 0x0f;
const MARK_OR_VALUE: u32 = 0xffffffe0;
const MARK_AND_VALUE: u32 = 0xffffffd0;
const MARK_XOR_VALUE: u32 = 0xffffffc0;
const ARPT_MANGLE_MASK: u8 =
    ARPT_MANGLE_SDEV | ARPT_MANGLE_TDEV | ARPT_MANGLE_SIP | ARPT_MANGLE_TIP;

/// Match revisions and structure lengths in bytes.
pub(super) static MATCHES: &[Known] = &[
    known("802_3", &[(0, 6)]),
    known("among", &[(0, 12)]),
    known("arp", &[(0, 52)]),
    known("ip", &[(0, 28)]),
    known("ip6", &[(0, 76)]),
    known("limit", &[(0, 32)]).shown(8),
    known("mark_m", &[(0, 24)]),
    known("pkttype", &[(0, 2)]),
    known("stp", &[(0, 72)]),
    known("vlan", &[(0, 8)]),
];
/// Bridge target revisions and structure lengths in bytes.
pub(super) static TARGETS: &[Known] = &[
    known("arpreply", &[(0, 12)]).table("nat").hooks(PREROUTING),
    known("dnat", &[(0, 12)]).hooks(PREROUTING | OUTPUT),
    known("mark", &[(0, 16)]),
    known("nflog", &[(0, 76)]),
    known("redirect", &[(0, 4)]).hooks(PREROUTING),
    known("snat", &[(0, 12)]).table("nat").hooks(POSTROUTING),
];
/// ARP target revisions and structure lengths in bytes.
pub(super) static ARP: &[Known] = &[known("mangle", &[(0, 48)]).of(families::ARP)];

pub(super) struct Rule {
    pub(super) info: Info,
    pub(super) target: bool,
    pub(super) bucket: Bucket,
}

/// Decodes the xtables extension and checks its masks and verdict.
pub(super) fn parse(
    attrs: &Attrs,
    build: &Build,
    known: &'static [Known],
    target: bool,
) -> Result<Arc<dyn Expression>> {
    let mut info = Info::parse(known, attrs, build)?;
    let fields = info.fields();
    // The EtherType that its rule asks for.
    let of = |ethertype: u16| build.compat == Some((ethertype.to_be(), false));
    // `ebtables` has `redirect` and `dnat` in its tables `nat` and `broute`.
    // There is no hook of the latter, so no base chain may come to them.
    let table = build.table().name.as_ref();
    let translates = table == b"nat" || table == b"broute" && build.hooks == 0;
    let valid = match (target, info.known.name) {
        (true, "mangle") => {
            fields.u8(40) & !ARPT_MANGLE_MASK == 0
                && fields.u8(40) != 0
                && matches!(fields.u32(44), 0 | 1 | u32::MAX)
        }
        (true, "nflog") => fields.u16(8) == 0,
        (true, "redirect") => translates && fields.u32(0) >= u32::MAX - 3,
        (true, "dnat") => translates && fields.u32(8) >= u32::MAX - 3,
        (true, "mark") => fields.u32(8) & EBT_VERDICT_BITS >= 12 && fields.u32(8) >= 0xffffffcc,
        (true, "snat") => fields.u32(8) | NAT_ARP_BIT >= u32::MAX - 3,
        (true, "arpreply") => of(ethertype::ARP) && fields.u32(8) >= u32::MAX - 3,
        (false, "802_3") => (fields.u8(4) | fields.u8(5)) & !(EBT_802_3_SAP | EBT_802_3_TYPE) == 0,
        (false, "arp") => of(ethertype::ARP) || of(RARP),
        (false, "limit") => {
            fields.u32(4) != 0 && fields.u32(0).checked_mul(fields.u32(4)).is_some()
        }
        (false, "mark_m") => matches!(fields.u8(17), EBT_MARK_AND | EBT_MARK_OR),
        (false, "pkttype") => fields.u8(1) <= 1,
        (false, "stp") => {
            fields.u16(68) != 0 && (fields.u16(68) | fields.u16(70)) & !EBT_STP_MASK == 0
        }
        (false, "vlan") => of(ethertype::VLAN) && valid_vlan(fields),
        (false, "ip") => of(ethertype::IPV4) && valid_ip(fields, false),
        (false, "ip6") => of(ethertype::IPV6) && valid_ip(fields, true),
        _ => true,
    };
    if !valid {
        return Err(Errno::EINVAL.into());
    }
    // What Linux changes in the struct, which programs see.
    match info.known.name {
        // A priority means nothing beside an identifier.
        "vlan" if fields.u8(6) & EBT_VLAN_ID != 0 && fields.u16(0) != 0 => {
            info.bytes[6] &= !EBT_VLAN_PRIO;
        }
        // The prefix ends.
        "nflog" if target => info.bytes[75] = 0,
        _ => {}
    }
    Ok(Arc::new(Rule {
        info,
        target,
        bucket: Bucket::default(),
    }))
}

impl Expression for Rule {
    fn name(&self) -> &'static str {
        if self.target {
            "target"
        } else {
            "match"
        }
    }

    fn title(&self) -> &'static str {
        self.info.known.name
    }

    fn keeps(&self) -> Keeps {
        match self.info.known.name {
            "limit" => self.bucket.keeps(),
            "802_3" | "among" | "arp" | "arpreply" | "dnat" | "ip" | "ip6" | "mangle" | "mark"
            | "mark_m" | "nflog" | "pkttype" | "redirect" | "snat" | "stp" | "vlan" => {
                Keeps::Nothing
            }
            _ => Keeps::Unknown,
        }
    }

    fn resume(&mut self, number: u64) {
        self.bucket.resume(number);
    }

    fn write(&self, out: &mut AttributeWriter, _: &Table, _: bool) {
        self.info.write(out);
    }

    fn check(&self, place: &Place) -> Result<()> {
        self.info.validate(place)
    }

    fn run(&self, _: &mut Registers, context: &mut Context, _: &Table) -> Verdict {
        if self.target {
            return target(self.info.known.name, self.info.fields(), context);
        }
        if self.holds(context) {
            Verdict::Continue
        } else {
            Verdict::Break
        }
    }
}

impl Rule {
    fn holds(&self, context: &Context) -> bool {
        let fields = self.info.fields();
        let packet = Fields(context.datagram.packet.front());
        match self.info.known.name {
            "802_3" => llc(fields, packet),
            "among" => among(fields, context),
            "arp" => arp_fields(fields, packet),
            "ip" | "ip6" => ip(fields, context, self.info.known.name == "ip6"),
            "limit" => {
                let cost = u64::from(fields.u32(0)) * 100_000;
                self.bucket.take(
                    context.host.now().nanos(),
                    cost,
                    cost * u64::from(fields.u32(4)),
                )
            }
            "mark_m" => {
                let masked = context.meta.mark & fields.u32(8);
                let matched = if fields.u8(17) == EBT_MARK_OR {
                    masked != 0
                } else {
                    masked == fields.u32(0)
                };
                matched != (fields.u8(16) != 0)
            }
            "pkttype" => (packet_type(context) == fields.u8(0)) != (fields.u8(1) != 0),
            "stp" => stp(fields, packet),
            "vlan" => {
                let Some(header) = context
                    .ethernet
                    .as_deref()
                    .filter(|header| header.len() == 18)
                else {
                    return false;
                };
                let bits = Fields(header).be16(14);
                let test = tests(fields, 6);
                test(EBT_VLAN_ID, bits & 4095 == fields.u16(0))
                    && test(EBT_VLAN_PRIO, bits >> 13 == u16::from(fields.u8(2)))
                    && test(EBT_VLAN_ENCAP, context.ethertype == fields.be16(4))
            }
            _ => false,
        }
    }
}

/// A bit in the first mask selects a test, one in the next inverts it.
fn tests(fields: Fields, at: usize) -> impl Fn(u8, bool) -> bool {
    let (mask, invert) = (fields.u8(at), fields.u8(at + 1));
    move |bit, yes| mask & bit == 0 || yes != (invert & bit != 0)
}

fn masked(
    fields: Fields,
    at: usize,
    mask: usize,
    packet: Fields,
    start: usize,
    length: usize,
) -> bool {
    (0..length).all(|index| {
        (packet.u8(start + index) ^ fields.u8(at + index)) & fields.u8(mask + index) == 0
    })
}

fn llc(fields: Fields, packet: Fields) -> bool {
    let test = tests(fields, 4);
    let at = if packet.u8(2) & 3 != 0 { 6 } else { 7 };
    packet.0.len() >= 3
        && test(EBT_802_3_SAP, packet.u8(0) == fields.u8(0))
        && test(EBT_802_3_SAP, packet.u8(1) == fields.u8(0))
        && (fields.u8(4) & EBT_802_3_TYPE == 0
            || (packet.be16(0) == 0xaaaa
                && packet.0.len() >= at + 2
                && test(EBT_802_3_TYPE, packet.be16(at) == fields.be16(2))))
}

fn arp_fields(fields: Fields, packet: Fields) -> bool {
    let test = tests(fields, 48);
    if packet.0.len() < 8
        || !test(EBT_ARP_OPCODE, packet.be16(6) == fields.be16(4))
        || !test(EBT_ARP_HTYPE, packet.be16(0) == fields.be16(0))
        || !test(EBT_ARP_PTYPE, packet.be16(2) == fields.be16(2))
    {
        return false;
    }
    if fields.u8(48) & EBT_ARP_ADDRESSES == 0 {
        return true;
    }
    packet.0.len() >= 28
        && packet.be16(4) == 0x604
        && test(EBT_ARP_SRC_IP, masked(fields, 8, 12, packet, 14, 4))
        && test(EBT_ARP_DST_IP, masked(fields, 16, 20, packet, 24, 4))
        && test(EBT_ARP_SRC_MAC, masked(fields, 24, 30, packet, 8, 6))
        && test(EBT_ARP_DST_MAC, masked(fields, 36, 42, packet, 18, 6))
        && test(EBT_ARP_GRAT, packet.u32(14) == packet.u32(24))
}

fn valid_ip(fields: Fields, v6: bool) -> bool {
    let at = if v6 { 64 } else { 16 };
    let (mask, invert) = (fields.u8(at + 2), fields.u8(at + 3));
    let protocol = fields.u8(at + 1);
    // IPv6 has no test of IGMP.
    let known = if v6 { !EBT_IP_IGMP } else { u8::MAX };
    if (mask | invert) & !known != 0 {
        return false;
    }
    // A test of the upper header takes its protocol, not inverted.
    let of = |wanted: bool| invert & EBT_IP_PROTO == 0 && wanted;
    let ordered = |low: usize| fields.u8(at + low) <= fields.u8(at + low + 1);
    let ports = matches!(protocol, 6 | 17 | 33 | 132 | 136);
    (mask & EBT_IP_PORTS == 0 || of(ports))
        && (mask & EBT_IP_SPORT == 0 || fields.u16(at + 4) <= fields.u16(at + 6))
        && (mask & EBT_IP_DPORT == 0 || fields.u16(at + 8) <= fields.u16(at + 10))
        && (mask & EBT_IP_ICMP == 0
            || of(protocol == if v6 { 58 } else { 1 }) && ordered(4) && ordered(8))
        && (mask & EBT_IP_IGMP == 0 || of(protocol == 2) && ordered(4))
}

/// The checks of `ebt_vlan_mt_check`.
fn valid_vlan(fields: Fields) -> bool {
    const KNOWN: u8 = EBT_VLAN_ID | EBT_VLAN_PRIO | EBT_VLAN_ENCAP;
    /// The smallest Ethernet frame, `ETH_ZLEN`.
    const SHORTEST: u16 = 60;
    let mask = fields.u8(6);
    let id = fields.u16(0);
    let by_id = mask & EBT_VLAN_ID != 0 && id != 0;
    (mask | fields.u8(7)) & !KNOWN == 0
        && (!by_id || id <= 4096)
        && (by_id || mask & EBT_VLAN_PRIO == 0 || fields.u8(2) <= 7)
        && (mask & EBT_VLAN_ENCAP == 0 || fields.be16(4) >= SHORTEST)
}

fn ip(fields: Fields, context: &Context, v6: bool) -> bool {
    if !context.is_ip() || context.is_v6() != v6 {
        return false;
    }
    let (length, src) = if v6 { (16, 8) } else { (4, 12) };
    let at = 4 * length;
    let packet = Fields(context.datagram.packet.front());
    let test = tests(fields, at + 2);
    if !test(
        EBT_IP_SOURCE,
        masked(fields, 0, length * 2, packet, src, length),
    ) || !test(
        EBT_IP_DEST,
        masked(fields, length, length * 3, packet, src + length, length),
    ) || !test(EBT_IP_TOS, fields.u8(at) == context.datagram.tos)
        || !test(EBT_IP_PROTO, fields.u8(at + 1) == context.datagram.protocol)
    {
        return false;
    }
    if fields.u8(at + 2) & EBT_IP_UPPER == 0 {
        return true;
    }
    let Some((_, bytes)) = context.upper().filter(|(_, bytes)| bytes.len() >= 4) else {
        return false;
    };
    let upper = Fields(bytes);
    let port = |offset| fields.u16(at + offset)..=fields.u16(at + offset + 2);
    let kind = (fields.u8(at + 4)..=fields.u8(at + 5)).contains(&upper.u8(0));
    let code = (fields.u8(at + 8)..=fields.u8(at + 9)).contains(&upper.u8(1));
    test(EBT_IP_SPORT, port(4).contains(&upper.be16(0)))
        && test(EBT_IP_DPORT, port(8).contains(&upper.be16(2)))
        && test(EBT_IP_ICMP, kind && code)
        && test(EBT_IP_IGMP, kind)
}

/// The two optional tables in an among rule contain 257 indexes, the
/// number of entries, then 12 bytes per address pair.
pub(super) fn validate_among(bytes: &[u8]) -> Result<()> {
    let fields = Fields(bytes);
    if bytes.len() < 12 || fields.u32(8) & !(EBT_AMONG_DST_NEG | EBT_AMONG_SRC_NEG) != 0 {
        return Err(Errno::EINVAL.into());
    }
    let mut offsets = [fields.u32(0) as usize, fields.u32(4) as usize];
    offsets.sort_unstable();
    let mut end = 12;
    for at in offsets.into_iter().filter(|&at| at != 0) {
        if at != end || at + 1032 > bytes.len() {
            return Err(Errno::EINVAL.into());
        }
        let count = fields.u32(at + 1028) as usize;
        end = at + 1032 + count * 12;
        if end > bytes.len() {
            return Err(Errno::EINVAL.into());
        }
        let mut prev = 0;
        for bucket in 0..=256 {
            let index = fields.u32(at + 4 * bucket) as usize;
            if index < prev || index > count {
                return Err(Errno::EINVAL.into());
            }
            prev = index;
        }
    }
    if bytes.len() > end.next_multiple_of(8) {
        return Err(Errno::EINVAL.into());
    }
    Ok(())
}

fn among(fields: Fields, context: &Context) -> bool {
    let Some(header) = context
        .ethernet
        .as_deref()
        .filter(|header| header.len() >= 14)
    else {
        return false;
    };
    let packet = Fields(context.datagram.packet.front());
    for (offset, start, bit) in [(0, 0, EBT_AMONG_DST_NEG), (4, 6, EBT_AMONG_SRC_NEG)] {
        let table = fields.u32(offset) as usize;
        if table == 0 {
            continue;
        }
        let address = match context.ethertype {
            ethertype::IPV4 => packet.u32(if start == 0 { 16 } else { 12 }),
            ethertype::ARP => packet.u32(if start == 0 { 24 } else { 14 }),
            _ => 0,
        };
        let bucket = table + 4 * usize::from(header[start + 5]);
        let found = (fields.u32(bucket)..fields.u32(bucket + 4)).any(|index| {
            let at = table + 1032 + index as usize * 12;
            fields.array::<6>(at + 2) == header[start..start + 6]
                && (fields.u32(at + 8) == 0 || fields.u32(at + 8) == address)
        });
        if found == (fields.u32(8) & bit != 0) {
            return false;
        }
    }
    true
}

fn stp(fields: Fields, packet: Fields) -> bool {
    let mask = fields.u16(68);
    let test = |bit, yes: bool| mask & bit == 0 || yes != (fields.u16(70) & bit != 0);
    if !packet.0.starts_with(&[0x42, 0x42, 3, 0, 0, 0])
        || !test(EBT_STP_TYPE, packet.u8(5) == fields.u8(0))
    {
        return false;
    }
    if mask & !EBT_STP_TYPE == 0 {
        return true;
    }
    let cost = u32::from_be_bytes(packet.array(15));
    if packet.0.len() < 37
        || !test(EBT_STP_FLAGS, packet.u8(6) == fields.u8(4))
        || !test(EBT_STP_ROOTADDR, masked(fields, 10, 16, packet, 9, 6))
        || !test(
            EBT_STP_ROOTCOST,
            (fields.u32(24)..=fields.u32(28)).contains(&cost),
        )
        || !test(EBT_STP_SENDERADDR, masked(fields, 36, 42, packet, 21, 6))
    {
        return false;
    }
    [
        (EBT_STP_ROOTPRIO, 6, 7),
        (EBT_STP_SENDERPRIO, 32, 19),
        (EBT_STP_PORT, 48, 27),
        (EBT_STP_MSGAGE, 52, 29),
        (EBT_STP_MAXAGE, 56, 31),
        (EBT_STP_HELLOTIME, 60, 33),
        (EBT_STP_FWDD, 64, 35),
    ]
    .into_iter()
    .all(|(bit, at, field)| {
        test(
            bit,
            (fields.u16(at)..=fields.u16(at + 2)).contains(&packet.be16(field)),
        )
    })
}

fn target(name: &str, fields: Fields, context: &mut Context) -> Verdict {
    let mut action = fields.u32(8);
    match name {
        "mangle" => return mangle(fields, context),
        "nflog" => {
            let prefix = fields.0[12..76]
                .split(|&byte| byte == 0)
                .next()
                .unwrap_or_default();
            // ebt_nflog sets no copy-length flag. Only the listener limits the copy.
            context.host.nflog(context, fields.u16(4), prefix, None);
            return Verdict::Continue;
        }
        "mark" => {
            let mark = &mut context.meta.mark;
            let value = fields.u32(0);
            *mark = match action & !EBT_VERDICT_BITS {
                MARK_OR_VALUE => *mark | value,
                MARK_AND_VALUE => *mark & value,
                MARK_XOR_VALUE => *mark ^ value,
                _ => value,
            };
        }
        "arpreply" => {
            let Ok(request) = arp::Message::parse(context.datagram.packet.front()) else {
                return Verdict::Continue;
            };
            if request.operation != arp::Operation::Request {
                return Verdict::Continue;
            }
            let reply = arp::Message::reply_to(&request, Mac(fields.array(0)));
            if let Some(input) = context.iif {
                context.host.arp_reply(input.index(), &reply);
            }
        }
        "redirect" | "dnat" | "snat" => {
            let Some(header) = context
                .ethernet
                .as_deref_mut()
                .filter(|header| header.len() >= 14)
            else {
                return Verdict::Drop;
            };
            match name {
                "redirect" => {
                    let Some(bridge) = context.bridge else {
                        return Verdict::Drop;
                    };
                    header[..6].copy_from_slice(&bridge.mac);
                    context.packet_type = Some(kind::HOST);
                    action = fields.u32(0);
                }
                "dnat" => {
                    let destination = Mac(fields.array(0));
                    header[..6].copy_from_slice(&destination.0);
                    context.packet_type = match destination {
                        mac if mac.is_broadcast() => Some(kind::BROADCAST),
                        mac if mac.is_multicast() => Some(kind::MULTICAST),
                        _ if context.hook == Hook::Output => context.packet_type,
                        _ => match context.bridge {
                            Some(bridge) if bridge.mac == destination.0 => Some(kind::HOST),
                            Some(_) => Some(kind::OTHERHOST),
                            None => return Verdict::Drop,
                        },
                    };
                }
                _ => {
                    header[6..12].copy_from_slice(&fields.0[..6]);
                    if action & NAT_ARP_BIT == 0 && context.ethertype == ethertype::ARP {
                        if context.datagram.packet.len() < 14 {
                            return Verdict::Drop;
                        }
                        let bytes = context.front_mut(14);
                        if bytes[4] == 6 {
                            bytes[8..14].copy_from_slice(&fields.0[..6]);
                        }
                    }
                }
            }
        }
        _ => return Verdict::Drop,
    }
    match action & EBT_VERDICT_BITS {
        15 => Verdict::Accept,
        14 => Verdict::Drop,
        13 => Verdict::Continue,
        _ => Verdict::Return,
    }
}

/// arptables passes its mangle target in the ARP family and uses the IP
/// verdict numbers.
fn mangle(fields: Fields, context: &mut Context) -> Verdict {
    if context.datagram.packet.len() < 28 {
        return Verdict::Drop;
    }
    let bytes = context.front_mut(28);
    if bytes[4..6] != [6, 4] {
        return Verdict::Drop;
    }
    for (bit, at, to, length) in [
        (ARPT_MANGLE_SDEV, 0, 8, 6),
        (ARPT_MANGLE_TDEV, 16, 18, 6),
        (ARPT_MANGLE_SIP, 32, 14, 4),
        (ARPT_MANGLE_TIP, 36, 24, 4),
    ] {
        if fields.u8(40) & bit != 0 {
            bytes[to..to + length].copy_from_slice(&fields.0[at..at + length]);
        }
    }
    match fields.u32(44) {
        1 => Verdict::Accept,
        0 => Verdict::Drop,
        _ => Verdict::Continue,
    }
}
