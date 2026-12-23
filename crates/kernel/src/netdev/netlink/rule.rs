//! The requests about routing rules, `ip rule`.

use abi::{
    socket::{AF_INET, AF_INET6},
    Errno,
};
use net::{
    netlink::{flags as nlm, fra, kind, Attributes, Header, Message, RuleBody, Writer},
    route::{Action, Interface, Prefix, Rule},
};

use super::request::{
    check_filter, is_v6, parse, parse_filter, refuse, unsupported, width, with, Dump, Result,
};
use crate::{
    namespace::Net,
    netdev::{
        config::{Config, Origin},
        NAME_SIZE,
    },
    walk::Walk,
};

/// Of `fib_rule_hdr.flags`: the rule takes what it does not match, it goes
/// on with a rule there is none of, and it names an interface there is none
/// of.
const INVERT: u32 = 0x2;
const UNRESOLVED: u32 = 0x4;
const IIF_DETACHED: u32 = 0x8;
const OIF_DETACHED: u32 = 0x10;
/// `RT_TABLE_COMPAT`, which stands for a table past 255.
const TABLE_COMPAT: u8 = 252;
/// The `FR_ACT_*` with an operand.
const LOOKUP: u8 = 1;
const GOTO: u8 = 2;

/// What a rule may select by that these do not.
const UNSUPPORTED: [u16; 8] = [
    fra::L3MDEV,
    fra::TUN_ID,
    fra::DSCP,
    fra::FLOWLABEL,
    fra::FLOWLABEL_MASK,
    fra::SPORT_MASK,
    fra::DPORT_MASK,
    fra::DSCP_MASK,
];

pub(super) fn message(
    writer: &mut Writer,
    header: Header,
    config: &Config,
    v6: bool,
    rule: &Rule,
) -> bool {
    let table = match rule.action {
        Action::Lookup(table) => table,
        _ => 0,
    };
    let detached = |interface: Option<Interface>, flag| match interface {
        Some(Interface { index: 0, .. }) => flag,
        _ => 0,
    };
    let mut flags = detached(rule.iif, IIF_DETACHED) | detached(rule.oif, OIF_DETACHED);
    if rule.invert {
        flags |= INVERT;
    }
    if let Action::Goto(target) = rule.action {
        if !config.routes.rules(v6).iter().any(|r| r.priority == target) {
            flags |= UNRESOLVED;
        }
    }
    let length = |prefix: Option<Prefix>| prefix.map_or(0, Prefix::len);
    let body = RuleBody {
        family: if v6 { AF_INET6 } else { AF_INET } as u8,
        dst_len: length(rule.dst),
        src_len: length(rule.src),
        tos: rule.tos,
        table: u8::try_from(table).unwrap_or(TABLE_COMPAT),
        action: rule.action.raw(),
        flags,
    };
    writer.message(header, &body, |out| {
        out.u32(fra::TABLE, table);
        out.u32(
            fra::SUPPRESS_PREFIXLEN,
            rule.suppress_prefix.unwrap_or(u32::MAX),
        );
        out.u8(fra::PROTOCOL, rule.protocol);
        for (kind, interface) in [(fra::IIFNAME, rule.iif), (fra::OIFNAME, rule.oif)] {
            if let Some(interface) = interface {
                let name = interface.name.split(|&byte| byte == 0).next();
                out.string(kind, name.unwrap_or_default());
            }
        }
        if rule.priority != 0 {
            out.u32(fra::PRIORITY, rule.priority);
        }
        if rule.mark != 0 {
            out.u32(fra::FWMARK, rule.mark);
        }
        if rule.mark != 0 || rule.mask != 0 {
            out.u32(fra::FWMASK, rule.mask);
        }
        if let Action::Goto(target) = rule.action {
            out.u32(fra::GOTO, target);
        }
        if let Some((first, last)) = rule.uids {
            out.words(fra::UID_RANGE, &[first, last]);
        }
        if rule.ip_protocol != 0 {
            out.u8(fra::IP_PROTO, rule.ip_protocol);
        }
        for (kind, ports) in [
            (fra::SPORT_RANGE, rule.sports),
            (fra::DPORT_RANGE, rule.dports),
        ] {
            if let Some((first, last)) = ports {
                out.bytes(kind, &[first.to_ne_bytes(), last.to_ne_bytes()].concat());
            }
        }
        for (kind, prefix) in [(fra::SRC, rule.src), (fra::DST, rule.dst)] {
            if let Some(prefix) = prefix {
                out.ip(kind, prefix.addr());
            }
        }
    })
}

pub(super) fn dump(strict: bool, family: u8, request: &Message, header: Header) -> Result<Dump> {
    let (body, attributes) = parse_filter::<RuleBody>(request, strict)?;
    check_filter(&attributes, &[], strict)?;
    let blank = RuleBody {
        family: body.family,
        ..RuleBody::default()
    };
    if strict && body != blank {
        let why = "Invalid values in header for fib rule dump request";
        return refuse(Errno::EINVAL, why);
    }
    let wanted = move |v6: &bool| {
        let other = if *v6 { AF_INET } else { AF_INET6 };
        u32::from(family) != other
    };
    let mut walk = Walk::default();
    let fill = move |net: &Net, writer: &mut Writer, header: Header| {
        let config = net.config();
        let header = with(header, kind::NEW_RULE);
        let families = [false, true].into_iter().filter(wanted);
        let of = |v6| config.routes.rules(v6).iter().map(move |rule| (v6, rule));
        walk.over(families.map(|v6| (v6.into(), v6)), of, |(v6, rule)| {
            message(writer, header, &config, v6, rule)
        })
    };
    Ok(Dump::streaming(header, fill))
}

/// A rule as a request gives it, and what it says nothing of.
struct Request {
    v6: bool,
    rule: Rule,
    /// Zero when it names none.
    action: u8,
    table: u32,
    priority: Option<u32>,
    mask: Option<u32>,
}

fn prefix(attributes: &Attributes, kind: u16, length: u8, v6: bool) -> Result<Option<Prefix>> {
    if length == 0 {
        return Ok(None);
    }
    let why = if kind == fra::SRC {
        "Invalid source address"
    } else {
        "Invalid dst address"
    };
    match attributes.ip(kind, v6) {
        Ok(Some(addr)) if length <= width(v6) => Ok(Prefix::masked(addr, length)),
        _ => refuse(Errno::EINVAL, why),
    }
}

fn interface(config: &Config, attributes: &Attributes, kind: u16) -> Result<Option<Interface>> {
    let Some(given) = attributes.string(kind).filter(|name| !name.is_empty()) else {
        return Ok(None);
    };
    let mut name = [0; NAME_SIZE];
    if given.len() >= name.len() {
        return Err(Errno::ERANGE.into());
    }
    name[..given.len()].copy_from_slice(given);
    let index = config.link_named(given).map_or(0, |link| link.index());
    Ok(Some(Interface { name, index }))
}

fn ports(attributes: &Attributes, kind: u16, why: &'static str) -> Result<Option<(u16, u16)>> {
    let Some([a, b, c, d]) = attributes.array(kind)? else {
        return Ok(None);
    };
    let (first, last) = (u16::from_ne_bytes([a, b]), u16::from_ne_bytes([c, d]));
    if first == 0 || first > last || last == u16::MAX {
        return refuse(Errno::EINVAL, why);
    }
    Ok(Some((first, last)))
}

impl Request {
    fn parse(net: &Net, message: &Message) -> Result<Request> {
        let (body, attributes) = parse::<RuleBody>(message)?;
        let v6 = is_v6(body.family)?;
        unsupported(&attributes, &UNSUPPORTED)?;
        let config = net.config();
        let word = |kind| attributes.u32(kind);
        // No realm and no group, which a program may say too. IPv6 has no
        // realms.
        let realms = word(fra::FLOW)?.filter(|&realms| realms != 0 && !v6);
        let group = word(fra::SUPPRESS_IFGROUP)?.filter(|&group| group != u32::MAX);
        if realms.is_some() || group.is_some() {
            return Err(Errno::EOPNOTSUPP.into());
        }
        // The rest of the byte is for congestion marks.
        if body.tos & 0x3 != 0 {
            let why = "Invalid dsfield (tos): ECN bits must be 0";
            return refuse(Errno::EINVAL, why);
        }
        let priority = word(fra::PRIORITY)?;
        let table = word(fra::TABLE)?.unwrap_or(body.table.into());
        let target = word(fra::GOTO)?;
        let action = match (body.action, target) {
            (GOTO, Some(target)) => Action::Goto(target),
            (GOTO, None) => {
                return refuse(Errno::EINVAL, "Missing goto target for action goto");
            }
            (_, Some(_)) => {
                return refuse(Errno::EINVAL, "Unexpected goto target without goto action")
            }
            (3, _) => Action::Nop,
            (6, _) => Action::Blackhole,
            (7, _) => Action::Unreachable,
            (8, _) => Action::Prohibit,
            _ => Action::Lookup(table),
        };
        let mut rule = Rule::new(priority.unwrap_or(0), action);
        rule.src = prefix(&attributes, fra::SRC, body.src_len, v6)?;
        rule.dst = prefix(&attributes, fra::DST, body.dst_len, v6)?;
        rule.iif = interface(&config, &attributes, fra::IIFNAME)?;
        rule.oif = interface(&config, &attributes, fra::OIFNAME)?;
        rule.tos = body.tos;
        rule.mark = word(fra::FWMARK)?.unwrap_or(0);
        let mask = word(fra::FWMASK)?;
        // A mark alone is compared whole.
        let whole = if rule.mark != 0 { u32::MAX } else { 0 };
        rule.mask = mask.unwrap_or(whole);
        rule.uids = match attributes.array::<8>(fra::UID_RANGE)? {
            Some([a, b, c, d, e, f, g, h]) => {
                let range = (
                    u32::from_ne_bytes([a, b, c, d]),
                    u32::from_ne_bytes([e, f, g, h]),
                );
                if range.0 > range.1 || range.0 == u32::MAX {
                    return refuse(Errno::EINVAL, "Invalid uid range");
                }
                Some(range)
            }
            None => None,
        };
        rule.ip_protocol = attributes.u8(fra::IP_PROTO)?.unwrap_or(0);
        rule.sports = ports(&attributes, fra::SPORT_RANGE, "Invalid sport range")?;
        rule.dports = ports(&attributes, fra::DPORT_RANGE, "Invalid dport range")?;
        rule.invert = body.flags & INVERT != 0;
        rule.suppress_prefix = word(fra::SUPPRESS_PREFIXLEN)?.filter(|&most| most != u32::MAX);
        rule.protocol = attributes.u8(fra::PROTOCOL)?.unwrap_or(0);
        Ok(Request {
            v6,
            rule,
            action: body.action,
            table,
            priority,
            mask,
        })
    }

    /// Whether `rule` has all that the request names.
    fn names(&self, rule: &Rule) -> bool {
        fn agrees<T: PartialEq>(wanted: &Option<T>, value: &Option<T>) -> bool {
            wanted.is_none() || wanted == value
        }
        let wanted = &self.rule;
        let zero_or = |wanted: u32, value: u32| wanted == 0 || wanted == value;
        let table = match rule.action {
            Action::Lookup(table) => table,
            _ => 0,
        };
        zero_or(self.action.into(), rule.action.raw().into())
            && zero_or(self.table, table)
            && zero_or(self.priority.unwrap_or(0), rule.priority)
            && agrees(&wanted.iif, &rule.iif)
            && agrees(&wanted.oif, &rule.oif)
            && zero_or(wanted.mark, rule.mark)
            && self.mask.is_none_or(|mask| zero_or(mask, rule.mask))
            && agrees(&wanted.suppress_prefix, &rule.suppress_prefix)
            && agrees(&wanted.uids, &rule.uids)
            && zero_or(wanted.ip_protocol.into(), rule.ip_protocol.into())
            && zero_or(wanted.protocol.into(), rule.protocol.into())
            && agrees(&wanted.sports, &rule.sports)
            && agrees(&wanted.dports, &rule.dports)
            && agrees(&wanted.src, &rule.src)
            && agrees(&wanted.dst, &rule.dst)
            && zero_or(wanted.tos.into(), rule.tos.into())
    }
}

pub(super) fn add(net: &Net, message: &Message, origin: Origin) -> Result<()> {
    let request = Request::parse(net, message)?;
    let (v6, mut rule) = (request.v6, request.rule);
    if let Action::Lookup(_) = rule.action {
        if request.action != LOOKUP {
            return refuse(Errno::EINVAL, "Invalid action");
        }
    }
    if let Action::Goto(target) = rule.action {
        // Backward jumps would let a packet go round for ever.
        if target <= rule.priority {
            return refuse(Errno::EINVAL, "Backward goto not supported");
        }
    }
    net.change_from(Some(origin), |draft| {
        let routes = &draft.config().routes;
        if let Action::Lookup(0) = rule.action {
            if v6 {
                return refuse(Errno::EINVAL, "Invalid table");
            }
            // A table nobody uses.
            let free = (1..=0x7fff_ffff).find(|&table| !routes.has_table(table));
            rule.action = Action::Lookup(free.ok_or(Errno::ENOBUFS)?);
        }
        let rules = routes.rules(v6);
        if request.priority.is_none() {
            rule.priority = rules.free_priority();
        }
        if message.header.flags & nlm::EXCL != 0 && rules.contains(&rule) {
            return Err(Errno::EEXIST.into());
        }
        draft.add_rule(v6, rule);
        Ok(())
    })
}

/// `RTM_DELRULE`: the first rule with all that the request names.
pub(super) fn delete(net: &Net, message: &Message, origin: Origin) -> Result<()> {
    let request = Request::parse(net, message)?;
    net.change_from(Some(origin), |draft| {
        Ok(draft.delete_rule(request.v6, |rule| request.names(rule))?)
    })
}
