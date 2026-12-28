//! The targets of iptables.

use core::sync::atomic::Ordering::Relaxed;

use abi::Errno;
use net::{
    netlink::AttributeWriter,
    wire::{
        icmp::{v4, v6},
        protocol,
    },
};

use super::{
    families, known, mss, Fields, Info, Known, FORWARD, INPUT, MOST_DSCP, OUTPUT, POSTROUTING,
    PREROUTING,
};
use crate::{
    conntrack::{
        nat::{flag, End, Range},
        zone::{Template, Zone},
    },
    context::{family, Context, Reject},
    data::{Registers, Verdict},
    expr::{need, target, Build, Expression, Keeps, Notrack, Place},
    log,
    queue::Balance,
    ruleset::Table,
    wire::{Attrs, Result},
};

/// `struct nf_nat_ipv4_multi_range_compat` and, as long as that or longer,
/// `struct nf_nat_range`.
const V4_RANGE: usize = 20;
const RANGE: usize = 40;

const DESTINATION_HOOKS: u32 = PREROUTING | OUTPUT;
const SOURCE_HOOKS: u32 = POSTROUTING | INPUT;
const NETMAP_HOOKS: u32 = DESTINATION_HOOKS | SOURCE_HOOKS;
const REJECT_HOOKS: u32 = INPUT | FORWARD | OUTPUT;

pub static KNOWN: &[Known] = &[
    known("CHECKSUM", &[(0, 1)])
        .of(families::IP)
        .table("mangle"),
    known("CONNMARK", &[(1, 16), (2, 16)]).of(families::IP),
    known("CT", &[(0, 40), (1, 72), (2, 72)])
        .of(families::IP)
        .table("raw")
        .shown(28),
    known("DNAT", &[(0, V4_RANGE)])
        .of(families::IPV4)
        .table("nat")
        .hooks(DESTINATION_HOOKS),
    known("DNAT", &[(1, RANGE), (2, 44)])
        .table("nat")
        .hooks(DESTINATION_HOOKS),
    known("DSCP", &[(0, 1)]).of(families::IP).table("mangle"),
    known("LOG", &[(0, 32)]).of(families::IP),
    known("NFLOG", &[(0, 76)]).of(families::IP),
    known("MARK", &[(2, 8)]).of(families::IP | families::ARP),
    // Those of IPv6 have the longer struct under the same revision.
    known("MASQUERADE", &[(0, V4_RANGE)])
        .of(families::IPV4)
        .table("nat")
        .hooks(POSTROUTING),
    known("MASQUERADE", &[(0, RANGE)])
        .of(families::IPV6)
        .table("nat")
        .hooks(POSTROUTING),
    known("NETMAP", &[(0, V4_RANGE)])
        .of(families::IPV4)
        .table("nat")
        .hooks(NETMAP_HOOKS),
    known("NETMAP", &[(0, RANGE)])
        .of(families::IPV6)
        .table("nat")
        .hooks(NETMAP_HOOKS),
    known("NFQUEUE", &[(0, 2), (1, 4), (2, 6), (3, 6)]),
    known("NOTRACK", &[(0, 0)]).of(families::IP).table("raw"),
    known("REDIRECT", &[(0, V4_RANGE)])
        .of(families::IPV4)
        .table("nat")
        .hooks(DESTINATION_HOOKS),
    known("REDIRECT", &[(0, RANGE)])
        .of(families::IPV6)
        .table("nat")
        .hooks(DESTINATION_HOOKS),
    known("REJECT", &[(0, 4)])
        .of(families::IP)
        .table("filter")
        .hooks(REJECT_HOOKS),
    known("SET", &[(0, 64)]).of(families::IPV4),
    known("SET", &[(1, 8), (2, 16), (3, 20)]).of(families::IP),
    known("SNAT", &[(0, V4_RANGE)])
        .of(families::IPV4)
        .table("nat")
        .hooks(SOURCE_HOOKS),
    known("SNAT", &[(1, RANGE), (2, 44)])
        .table("nat")
        .hooks(SOURCE_HOOKS),
    known("TCPMSS", &[(0, 2)])
        .of(families::IP)
        .protocol(protocol::TCP),
    known("TOS", &[(1, 2)]).of(families::IP).table("mangle"),
];

pub struct Target {
    pub(super) info: Info,
    pub(super) v6: bool,
}

impl Target {
    pub fn parse(attrs: &Attrs, build: &mut Build) -> Result<Target> {
        let info = Info::parse(KNOWN, attrs, build)?;
        let v6 = build.family == family::IPV6;
        let fields = info.fields();
        // The flags of a range of addresses, which `struct
        // nf_nat_ipv4_multi_range_compat` has after their number.
        let flags = fields.u32(if v6 { 0 } else { 4 });
        let ranges = v6 || fields.u32(0) == 1;
        let fits = match info.known.name {
            "CHECKSUM" => fields.u8(0) == 1,
            "DNAT" | "SNAT" => info.revision != 0 || fields.u32(0) == 1,
            "MASQUERADE" | "REDIRECT" => ranges && flags & flag::ADDRESSES == 0,
            "NETMAP" => ranges && flags & flag::ADDRESSES != 0,
            "DSCP" if fields.u8(0) > MOST_DSCP => return Err(Errno::EDOM.into()),
            "NFQUEUE" => {
                queues(&info, build)?;
                let known_flags = match info.revision {
                    0 | 1 => u16::MAX,
                    2 => QUEUE_BYPASS,
                    _ => QUEUE_BYPASS | QUEUE_FANOUT,
                };
                fields.u16(4) & !known_flags == 0
            }
            "NFLOG" => fields.u16(8) & !1 == 0 && info.bytes[75] == 0,
            "LOG" => fields.u8(0) < 8 && info.bytes[31] == 0,
            "CT" => {
                let known_flags = match info.revision {
                    2 => 0x1f,
                    _ => NOTRACK,
                };
                if fields.u16(0) & !known_flags != 0 {
                    return Err(Errno::EINVAL.into());
                }
                if fields.u16(0) & NOTRACK == 0 {
                    refuse_names(&info, build)?;
                }
                true
            }
            // The direction of the shift and its width.
            "CONNMARK" if info.revision == 2 => fields.u8(12) <= 1 && fields.u8(13) < 32,
            "REJECT" => {
                // `IPT_ICMP_ECHOREPLY` and `IPT_TCP_RESET`, or those of IPv6.
                let (echo_reply, reset) = if v6 { (5, 6) } else { (4, 7) };
                let tcp = build.compat == Some((protocol::TCP.into(), false));
                let with = fields.u32(0);
                with != echo_reply && (with != reset || tcp)
            }
            _ => true,
        };
        match fits {
            true => Ok(Target { info, v6 }),
            false => Err(Errno::EINVAL.into()),
        }
    }

    /// The range of addresses and ports in the struct.
    fn range(&self, v6: bool) -> Range {
        let fields = self.info.fields();
        let short = self.info.bytes.len() < RANGE;
        let range = match short {
            true => Range {
                flags: fields.u32(4),
                least: fields.address(8, false),
                most: fields.address(12, false),
                ports: (fields.be16(16), fields.be16(18)),
                base: 0,
            },
            false => Range {
                flags: fields.u32(0),
                least: fields.address(4, v6),
                most: fields.address(20, v6),
                ports: (fields.be16(36), fields.be16(38)),
                base: fields.be16(40),
            },
        };
        Range {
            flags: range.flags & flag::ALL,
            ..range
        }
    }

    fn connection_mark(&self, fields: &Fields, context: &mut Context) {
        const SET: u8 = 0;
        const SAVE: u8 = 1;
        const RESTORE: u8 = 2;
        let Some(conn) = context.meta.track.conn.clone() else {
            return;
        };
        let (value, of_conn, of_packet) = (fields.u32(0), fields.u32(4), fields.u32(8));
        // `struct xt_connmark_tginfo2` has the shift before the mode.
        let (left, bits, mode) = match self.info.revision {
            2 => (fields.u8(12) == 0, u32::from(fields.u8(13)), fields.u8(14)),
            _ => (true, 0, fields.u8(12)),
        };
        let shift = |mark: u32| match left {
            true => mark.checked_shl(bits).unwrap_or(0),
            false => mark.checked_shr(bits).unwrap_or(0),
        };
        let old = conn.mark.load(Relaxed);
        let new = match mode {
            SET => shift(old & !of_conn ^ value),
            SAVE => old & !of_conn ^ shift(context.meta.mark & of_packet),
            RESTORE => {
                let restored = shift(old & of_conn);
                context.meta.mark = context.meta.mark & !of_packet ^ restored;
                return;
            }
            _ => return,
        };
        if new != old {
            conn.mark.store(new, Relaxed);
            context.space.changed(&conn, context.host.now());
        }
    }

    fn reject(&self, with: u32, context: &mut Context) -> Verdict {
        let icmp = |kind: u8, code: u8| Reject::Icmp { kind, code };
        let answer = if self.v6 {
            match with {
                0 => icmp(v6::DEST_UNREACHABLE, v6::NO_ROUTE),
                1 => icmp(v6::DEST_UNREACHABLE, v6::PROHIBITED),
                2 => icmp(v6::DEST_UNREACHABLE, v6::BEYOND_SCOPE),
                3 => icmp(v6::DEST_UNREACHABLE, v6::ADDRESS_UNREACHABLE),
                4 => icmp(v6::DEST_UNREACHABLE, v6::PORT_UNREACHABLE),
                6 => Reject::Reset,
                7 => icmp(v6::DEST_UNREACHABLE, 5),
                8 => icmp(v6::DEST_UNREACHABLE, 6),
                _ => return Verdict::Drop,
            }
        } else {
            match with {
                0 => icmp(v4::DEST_UNREACHABLE, v4::NET_UNREACHABLE),
                1 => icmp(v4::DEST_UNREACHABLE, v4::HOST_UNREACHABLE),
                2 => icmp(v4::DEST_UNREACHABLE, v4::PROTOCOL_UNREACHABLE),
                3 => icmp(v4::DEST_UNREACHABLE, v4::PORT_UNREACHABLE),
                5 => icmp(v4::DEST_UNREACHABLE, 9),
                6 => icmp(v4::DEST_UNREACHABLE, 10),
                7 => Reject::Reset,
                8 => icmp(v4::DEST_UNREACHABLE, v4::PROHIBITED),
                _ => return Verdict::Drop,
            }
        };
        target::reject(context, answer)
    }
}

/// `NFQ_FLAG_*`
const QUEUE_BYPASS: u16 = 1;
const QUEUE_FANOUT: u16 = 2;

/// The queues that `NFQUEUE` names: the first struct of it has only one.
fn queues(info: &Info, build: &Build) -> Result<Balance> {
    let fields = info.fields();
    let count = match info.revision {
        0 => 1,
        _ => fields.u16(2),
    };
    Balance::new(fields.u16(0), count, build)
}

/// `XT_CT_NOTRACK`
const NOTRACK: u16 = 1;

/// Refuses the helper and the timeout policy that `CT` names, as there are
/// none.
fn refuse_names(info: &Info, build: &Build) -> Result<()> {
    let policy = if info.revision == 0 { 28..28 } else { 28..60 };
    let protocol = build
        .compat
        .is_some_and(|(protocol, inverted)| protocol != 0 && !inverted);
    let unknown = if protocol {
        Errno::ENOENT
    } else {
        Errno::EINVAL
    };
    for (name, unknown) in [(12..28, Errno::ENOENT), (policy, unknown)] {
        let name = &info.bytes[name];
        if name.first().is_some_and(|&byte| byte != 0) {
            return Err(match name.contains(&0) {
                true => unknown,
                false => Errno::ENAMETOOLONG,
            }
            .into());
        }
    }
    Ok(())
}

/// What `CT` says of the connection of a packet: `struct xt_ct_target_info`
/// begins with the flags, the zone, and the events of the connection and of
/// those it expects.
fn template(fields: &Fields) -> Template {
    const ORIGINAL: u16 = 1 << 2;
    const REPLY: u16 = 1 << 3;
    const BY_MARK: u16 = 1 << 4;
    let flags = fields.u16(0);
    let (own, expected) = (fields.u32(4), fields.u32(8));
    Template {
        zone: Zone {
            id: fields.u16(2),
            only: match flags & (ORIGINAL | REPLY) {
                ORIGINAL => Some(false),
                REPLY => Some(true),
                _ => None,
            },
        },
        by_mark: flags & BY_MARK != 0,
        events: (own | expected != 0).then_some(own as u16),
    }
}

fn ended(passes: bool) -> Verdict {
    match passes {
        true => Verdict::Accept,
        false => Verdict::Drop,
    }
}

impl Expression for Target {
    fn name(&self) -> &'static str {
        "target"
    }

    fn title(&self) -> &'static str {
        self.info.known.name
    }

    fn keeps(&self) -> Keeps {
        match self.info.known.name {
            "CHECKSUM" | "CONNMARK" | "CT" | "DNAT" | "DSCP" | "LOG" | "MARK" | "MASQUERADE"
            | "NETMAP" | "NFLOG" | "NFQUEUE" | "NOTRACK" | "REDIRECT" | "REJECT" | "SNAT"
            | "TCPMSS" | "TOS" => Keeps::Nothing,
            _ => Keeps::Unknown,
        }
    }

    fn write(&self, out: &mut AttributeWriter, _: &Table, _: bool) {
        self.info.write(out);
    }

    fn run(&self, _: &mut Registers, context: &mut Context, _: &Table) -> Verdict {
        let fields = &self.info.fields();
        match self.info.known.name {
            "CONNMARK" => self.connection_mark(fields, context),
            "CT" if fields.u16(0) & NOTRACK == 0 => {
                let track = &mut context.meta.track;
                if track.is_open() {
                    track.template = Some(template(fields));
                }
            }
            "CT" | "NOTRACK" => Notrack::apply(context),
            "DNAT" | "SNAT" => {
                let end = match self.info.known.name {
                    "DNAT" => End::Destination,
                    _ => End::Source,
                };
                let range = self.range(context.is_v6());
                return ended(context.space.translate(context, &range, end));
            }
            "DSCP" => {
                const CONGESTION: u8 = 3;
                let kept = context.datagram.tos & CONGESTION;
                context.set_tos(kept | fields.u8(0) << 2);
            }
            "TOS" => {
                let (value, mask) = (fields.u8(0), fields.u8(1));
                context.set_tos(context.datagram.tos & !mask ^ value);
            }
            "NETMAP" => {
                let end = End::of(context.hook);
                let mut range = self.range(context.is_v6());
                range.flags |= flag::ADDRESSES | flag::NETMAP;
                return ended(context.space.translate(context, &range, end));
            }
            "NFLOG" => {
                let prefix = self.info.bytes[12..76]
                    .split(|&byte| byte == 0)
                    .next()
                    .unwrap_or_default();
                let length = (fields.u16(8) & 1 != 0).then(|| fields.u32(0));
                context.host.nflog(context, fields.u16(4), prefix, length);
            }
            "NFQUEUE" => {
                let (count, flags) = match self.info.revision {
                    0 => (1, 0),
                    1 => (fields.u16(2), 0),
                    _ => (fields.u16(2), fields.u16(4)),
                };
                let first = fields.u16(0);
                let queues = Balance { first, count };
                return Verdict::Queue {
                    number: queues.choose(context, flags & QUEUE_FANOUT != 0),
                    bypass: flags & QUEUE_BYPASS != 0,
                };
            }
            "LOG" => {
                let prefix = &self.info.bytes[2..32];
                let prefix = prefix.split(|&byte| byte == 0).next().unwrap_or_default();
                let line = log::line(context, prefix, fields.u8(1).into());
                context.host.log(fields.u8(0), line.as_bytes());
            }
            "MARK" => {
                let (mark, mask) = (fields.u32(0), fields.u32(4));
                context.meta.mark = context.meta.mark & !mask ^ mark;
            }
            "MASQUERADE" => return target::masquerade(context, self.range(context.is_v6())),
            "REDIRECT" => return target::redirect(context, self.range(context.is_v6())),
            "REJECT" => return self.reject(fields.u32(0), context),
            "TCPMSS" => return mss::limit(context, fields.u16(0)),
            _ => {}
        }
        Verdict::Continue
    }

    fn check(&self, place: &Place) -> Result<()> {
        self.info.validate(place)
    }

    fn needs(&self) -> u32 {
        match self.info.known.name {
            "CONNMARK" => need::TRACK,
            "CT" if self.info.fields().u16(0) & NOTRACK == 0 => need::TRACK,
            "DNAT" | "SNAT" | "NETMAP" | "MASQUERADE" | "REDIRECT" => need::TRACK | need::NAT,
            _ => 0,
        }
    }
}
