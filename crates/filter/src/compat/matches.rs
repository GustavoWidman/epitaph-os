//! The matches of iptables.

use core::{
    net::IpAddr,
    sync::atomic::{AtomicU32, Ordering::Relaxed},
};

use abi::Errno;
use net::{
    netlink::AttributeWriter,
    wire::{protocol, tcp, udp},
};

use super::{
    families, known, Fields, Info, Known, FORWARD, INPUT, MOST_DSCP, OUTPUT, POSTROUTING,
    PREROUTING,
};
use crate::{
    conntrack::{status, tuple},
    context::{family, Context, Id, Origin, Query, State},
    data::{Registers, Verdict},
    expr::{need, packet_type, route, state::Bucket, Build, Expression, Keeps, Place},
    ruleset::Table,
    wire::Result,
};

pub static KNOWN: &[Known] = &[
    known("addrtype", &[(0, 12)]).of(families::IPV4),
    known("addrtype", &[(1, 8)]).of(families::IP),
    known("comment", &[(0, 256)]),
    known("connlimit", &[(1, 32)]).of(families::IP).shown(24),
    known("connmark", &[(1, 12)]),
    known("conntrack", &[(1, 152), (2, 156), (3, 164)]),
    known("dscp", &[(0, 2)]).of(families::IP),
    known("icmp", &[(0, 4)])
        .of(families::IPV4)
        .protocol(protocol::ICMP),
    known("icmp6", &[(0, 4)])
        .of(families::IPV6)
        .protocol(protocol::ICMPV6),
    known("iprange", &[(1, 68)]).of(families::IP),
    known("length", &[(0, 6)]).of(families::IP),
    known("limit", &[(0, 40)]).shown(8),
    known("mac", &[(0, 12)])
        .of(families::IP)
        .hooks(PREROUTING | INPUT | FORWARD),
    known("mark", &[(1, 12)]),
    known("multiport", &[(1, 48)]).of(families::IP),
    known("owner", &[(1, 20)])
        .of(families::IP)
        .hooks(OUTPUT | POSTROUTING),
    known("physdev", &[(0, 66)]).of(families::IP),
    known("pkttype", &[(0, 8)]),
    known("recent", &[(0, 212), (1, 228)]).of(families::IP),
    known("rpfilter", &[(0, 1)])
        .of(families::IP)
        .hooks(PREROUTING),
    known("set", &[(0, 32)]).of(families::IPV4),
    known("set", &[(1, 4), (2, 4), (3, 48), (4, 48)]).of(families::IP),
    known("state", &[(0, 4)]),
    known("statistic", &[(0, 24)]).shown(16),
    known("tcp", &[(0, 12)])
        .of(families::IP)
        .protocol(protocol::TCP),
    known("tos", &[(1, 3)]).of(families::IP),
    known("udp", &[(0, 10)])
        .of(families::IP)
        .protocol(protocol::UDP),
];

/// `XT_CONNTRACK_*`
mod conntrack {
    pub const STATE: u16 = 1;
    pub const PROTOCOL: u16 = 2;
    pub const ORIGINAL_SRC: u16 = 4;
    pub const ORIGINAL_DST: u16 = 8;
    pub const REPLY_SRC: u16 = 0x10;
    pub const REPLY_DST: u16 = 0x20;
    pub const STATUS: u16 = 0x40;
    pub const EXPIRES: u16 = 0x80;
    pub const ORIGINAL_SPORT: u16 = 0x100;
    pub const ORIGINAL_DPORT: u16 = 0x200;
    pub const REPLY_SPORT: u16 = 0x400;
    pub const REPLY_DPORT: u16 = 0x800;
    pub const DIRECTION: u16 = 0x1000;
}

pub struct Match {
    info: Info,
    /// Of `limit`, and what it counts with for `statistic`.
    bucket: Bucket,
    count: AtomicU32,
}

impl Match {
    pub fn parse(info: Info, build: &Build) -> Result<Match> {
        let fields = info.fields();
        let fits = match info.known.name {
            "tcp" => fields.u8(11) & !0x0f == 0,
            "udp" => fields.u8(8) & !3 == 0,
            "icmp" | "icmp6" => fields.u8(3) & !1 == 0,
            "addrtype" => info.revision == 0 || address_types_fit(&fields, build.family),
            "limit" => {
                // Neither may be so large that its product is none.
                let (average, burst) = (fields.u32(0), fields.u32(4));
                if burst == 0 || average.checked_mul(burst).is_none() {
                    return Err(Errno::ERANGE.into());
                }
                true
            }
            "multiport" => {
                let has_ports = matches!(build.compat, Some((6 | 17 | 33 | 132 | 136, false)));
                has_ports && fields.u8(1) <= 15 && fields.u8(0) <= 2 && ranges_fit(&fields)
            }
            "owner" => {
                const KNOWN_FLAGS: u8 = 0xf;
                let host = build.batch.host();
                let ids = |flag: u8, at: usize, id: fn(u32) -> Id| {
                    let (least, most) = (fields.u32(at), fields.u32(at + 4));
                    let named = || host.named(id(least)).zip(host.named(id(most)));
                    fields.u8(16) & flag == 0
                        || host.is_home()
                            && least <= most
                            && named().is_some_and(|(least, most)| least <= most)
                };
                fields.u8(16) & !KNOWN_FLAGS == 0 && ids(1, 0, Id::User) && ids(2, 8, Id::Group)
            }
            "physdev" => {
                let flags = fields.u8(65);
                for (bit, at) in [(1, 0), (2, 32)] {
                    if flags & bit == 0 {
                        continue;
                    }
                    let name = fields.array::<16>(at);
                    if name[0] == 0 {
                        return Err(Errno::EINVAL.into());
                    }
                    if !name.contains(&0) {
                        return Err(Errno::ENAMETOOLONG.into());
                    }
                }
                (1..=31).contains(&flags)
            }
            "dscp" if fields.u8(0) > MOST_DSCP => return Err(Errno::EDOM.into()),
            "tos" => fields.u8(2) <= 1,
            "statistic" => fields.u16(0) <= 1 && fields.u16(2) & !1 == 0,
            "rpfilter" => {
                let table = build.table().name.as_ref();
                fields.u8(0) & !0xf == 0 && matches!(table, b"mangle" | b"raw")
            }
            _ => true,
        };
        if !fits {
            return Err(Errno::EINVAL.into());
        }
        Ok(Match::of(info))
    }

    pub(super) fn of(info: Info) -> Match {
        Match {
            bucket: Bucket::default(),
            count: AtomicU32::new(info.fields().u32(12)),
            info,
        }
    }

    /// Whether the packet is one of those it is for, or nothing when that
    /// cannot be told, as the packet ends inside of its header.
    fn holds(&self, context: &Context) -> Option<bool> {
        let fields = &self.info.fields();
        Some(match self.info.known.name {
            "addrtype" => self.address_type(fields, context),
            "comment" => true,
            "conntrack" => self.connection(fields, context),
            "connmark" => {
                let conn = context.meta.track.conn.as_ref();
                conn.is_some_and(|conn| masked(fields, conn.mark.load(Relaxed)))
            }
            "dscp" => (context.datagram.tos >> 2 == fields.u8(0)) != (fields.u8(1) != 0),
            "mark" => masked(fields, context.meta.mark),
            "icmp" | "icmp6" => return icmp(fields, context),
            "iprange" => range(fields, context),
            "length" => {
                let length = context.datagram.packet.len();
                let within = (fields.u16(0).into()..=fields.u16(2).into()).contains(&length);
                within != (fields.u8(4) != 0)
            }
            "limit" => {
                const SCALE: u64 = 10_000;
                let cost = u64::from(fields.u32(0)) * (1_000_000_000 / SCALE);
                let size = cost * u64::from(fields.u32(4));
                self.bucket.take(context.host.now().nanos(), cost, size)
            }
            "mac" => {
                let src = context
                    .ethernet
                    .as_deref()
                    .and_then(|header| header.get(6..12));
                src.is_some_and(|src| (*src == fields.array::<6>(0)) != (fields.u32(8) != 0))
            }
            "multiport" => return multiport(fields, context),
            "owner" => owner(fields, context),
            "physdev" => physical(fields, context),
            "pkttype" => {
                let same = u32::from(packet_type(context)) == fields.u32(0);
                same != (fields.u32(4) != 0)
            }
            "rpfilter" => reverse_path(fields.u8(0), context),
            "state" => {
                let bit = match context.meta.track.state {
                    State::Untracked => 1 << 6,
                    State::Invalid | State::Unknown => 1,
                    state => state_bit(state),
                };
                fields.u32(0) & bit != 0
            }
            "statistic" => self.statistic(fields, context),
            "tcp" => return tcp(fields, context),
            "tos" => {
                let same = context.datagram.tos & fields.u8(0) == fields.u8(1);
                same != (fields.u8(2) != 0)
            }
            "udp" => return udp(fields, context),
            _ => false,
        })
    }

    fn statistic(&self, fields: &Fields, context: &Context) -> bool {
        const RANDOM: u16 = 0;
        let inverted = fields.u16(2) & 1 != 0;
        let hit = if fields.u16(0) == RANDOM {
            context.host.random() & 0x7fff_ffff < fields.u32(4)
        } else {
            let every = fields.u32(4);
            let next = |count: u32| {
                if count == every {
                    0
                } else {
                    count.wrapping_add(1)
                }
            };
            let old = self
                .count
                .try_update(Relaxed, Relaxed, |count| Some(next(count)));
            next(old.unwrap_or(0)) == 0
        };
        hit != inverted
    }

    fn address_type(&self, fields: &Fields, context: &Context) -> bool {
        let (source, destination) = (fields.u16(0), fields.u16(2));
        let (not_source, not_destination, by_iif, by_oif) = match self.info.revision {
            0 => (fields.u32(4) != 0, fields.u32(8) != 0, false, false),
            _ => {
                let flags = fields.u32(4);
                (
                    flags & 1 != 0,
                    flags & 2 != 0,
                    flags & 4 != 0,
                    flags & 8 != 0,
                )
            }
        };
        let device = match () {
            () if by_iif => context.iif,
            () if by_oif => context.oif,
            () => None,
        };
        let device = device.map(|device| device.index());
        let is = |address, wanted: u16, inverted: bool| {
            if wanted == 0 {
                return true;
            }
            let fits = match context.is_v6() {
                true => is_of_types(address, wanted, device, context),
                false => {
                    let kind = context.host.address_kind(address, device);
                    u32::from(wanted) & 1 << (kind & 0xf) != 0
                }
            };
            fits != inverted
        };
        is(context.datagram.src, source, not_source)
            && is(context.datagram.dst, destination, not_destination)
    }

    fn connection(&self, fields: &Fields, context: &Context) -> bool {
        use conntrack::*;
        let (wanted, inverted) = (fields.u16(146), fields.u16(148));
        let has = |flag: u16| wanted & flag != 0;
        let not = |flag: u16| inverted & flag != 0;
        let (states, bits) = match self.info.revision {
            1 => (fields.u8(150).into(), fields.u8(151).into()),
            _ => (fields.u16(150), fields.u16(152)),
        };
        let track = &context.meta.track;
        let conn = track.conn.as_ref();
        if has(STATE) {
            /// `XT_CONNTRACK_STATE_*`
            const SOURCE_NAT: u32 = 1 << 6;
            const DESTINATION_NAT: u32 = 1 << 7;
            const UNTRACKED: u32 = 1 << 8;
            let mut bit = match track.state {
                State::Untracked => UNTRACKED,
                State::Invalid | State::Unknown => 1,
                state => state_bit(state),
            };
            if conn.is_some_and(|conn| conn.has(status::SOURCE_NAT)) {
                bit |= SOURCE_NAT;
            }
            if conn.is_some_and(|conn| conn.has(status::DESTINATION_NAT)) {
                bit |= DESTINATION_NAT;
            }
            if (u32::from(states) & bit != 0) == not(STATE) {
                return false;
            }
        }
        let Some(conn) = conn else {
            return has(STATE);
        };
        if has(DIRECTION) && track.reply != not(DIRECTION) {
            return false;
        }
        let v6 = conn.original.v6;
        let addresses = [
            (ORIGINAL_SRC, 0, conn.original.src),
            (ORIGINAL_DST, 32, conn.original.dst),
            (REPLY_SRC, 64, conn.reply.src),
            (REPLY_DST, 96, conn.reply.dst),
        ];
        for (flag, at, address) in addresses {
            let (wanted, mask) = (fields.address(at, v6), fields.address(at + 16, v6));
            if has(flag) && (address & mask == wanted & mask) == not(flag) {
                return false;
            }
        }
        if has(PROTOCOL) && (fields.u16(136) == conn.original.protocol.into()) == not(PROTOCOL) {
            return false;
        }
        let ports = [
            (ORIGINAL_SPORT, 138, 154, conn.original.sport),
            (ORIGINAL_DPORT, 140, 156, conn.original.dport),
            (REPLY_SPORT, 142, 158, conn.reply.sport),
            (REPLY_DPORT, 144, 160, conn.reply.dport),
        ];
        for (flag, least, most, port) in ports {
            // Ranges came with the last revision, in the machine's order.
            let within = match self.info.revision {
                3 => (fields.u16(least)..=fields.u16(most)).contains(&port),
                _ => fields.be16(least) == port,
            };
            if has(flag) && within == not(flag) {
                return false;
            }
        }
        if has(STATUS) {
            let is = conn.status() & u32::from(bits) != 0;
            if is == not(STATUS) {
                return false;
            }
        }
        if has(EXPIRES) {
            let left = conn.left(context.host.now()).as_secs();
            let within = (fields.u32(128).into()..=fields.u32(132).into()).contains(&left);
            if within == not(EXPIRES) {
                return false;
            }
        }
        true
    }
}

/// Whether an address of IPv6 is of the types that `addrtype` wants. Those that
/// the address alone tells have to hold together, and with one of those that
/// take a route.
fn is_of_types(address: IpAddr, wanted: u16, device: Option<u32>, context: &Context) -> bool {
    /// `XT_ADDRTYPE_*`
    const UNSPECIFIED: u16 = 1;
    const UNICAST: u16 = 1 << 1;
    const LOCAL: u16 = 1 << 2;
    const ANYCAST: u16 = 1 << 4;
    const MULTICAST: u16 = 1 << 5;
    const UNREACHABLE: u16 = 1 << 7;
    let itself = match address {
        _ if address.is_multicast() => MULTICAST,
        _ if address.is_unspecified() => UNSPECIFIED,
        _ => UNICAST,
    };
    if wanted & (UNSPECIFIED | UNICAST | MULTICAST) & !itself != 0 {
        return false;
    }
    let by_route = wanted & (LOCAL | ANYCAST | UNREACHABLE);
    if by_route == 0 {
        return true;
    }
    let query = Query {
        src: None,
        dst: address,
        mark: 0,
        tos: 0,
        oif: device.unwrap_or(0),
        iif: 0,
    };
    let kind = match context.host.lookup(&query, query.oif) {
        Some(_) => 1 << (context.host.address_kind(address, device) & 0xf),
        None => UNREACHABLE,
    };
    by_route & kind != 0
}

/// The checks of `addrtype_mt_checkentry_v1`.
fn address_types_fit(fields: &Fields, family: u8) -> bool {
    let flags = fields.u32(4);
    // Only one interface can limit it.
    if flags & 4 != 0 && flags & 8 != 0 {
        return false;
    }
    // IPv6 has no broadcast and blackhole addresses, nor those from
    // `XT_ADDRTYPE_PROHIBIT` on.
    const BROADCAST: u16 = 1 << 3;
    const BLACKHOLE: u16 = 1 << 6;
    const PROHIBIT: u16 = 1 << 8;
    let types = fields.u16(0) | fields.u16(2);
    family != family::IPV6 || types & (BROADCAST | BLACKHOLE) == 0 && types < PROHIBIT
}

/// Whether every range of ports of `multiport` has an end, not before its
/// start.
fn ranges_fit(fields: &Fields) -> bool {
    let count = usize::from(fields.u8(1)).min(15);
    let port = |index: usize| fields.u16(2 + index * 2);
    let ends = |index: usize| fields.u8(32 + index) != 0;
    let mut index = 0;
    while index < count {
        if ends(index) {
            index += 1;
            if index >= count || ends(index) || port(index - 1) > port(index) {
                return false;
            }
        }
        index += 1;
    }
    true
}

/// `XT_STATE_BIT`
fn state_bit(state: State) -> u32 {
    match state {
        State::Established => 2,
        State::Related => 4,
        State::New => 8,
        _ => 1,
    }
}

fn be16(bytes: &[u8], at: usize) -> u16 {
    bytes
        .get(at..at + 2)
        .map_or(0, |bytes| u16::from_be_bytes([bytes[0], bytes[1]]))
}

/// xt_physdev_info carries one mask per name, so a trailing '+' is
/// already represented by zero bytes in the mask.
fn physical(fields: &Fields, context: &Context) -> bool {
    let invert = fields.u8(64);
    let flags = fields.u8(65);
    let test = |bit, value: bool| flags & bit == 0 || value != (invert & bit != 0);
    let input = context.physical(true);
    let output = context.physical(false);
    if input.is_none() && output.is_none() {
        return flags & !invert == 0;
    }
    let matches = |at, name: [u8; 16]| {
        name.into_iter()
            .enumerate()
            .all(|(index, byte)| (byte ^ fields.u8(at + index)) & fields.u8(at + 16 + index) == 0)
    };
    test(4, output.is_some())
        && test(8, input.is_some())
        && test(16, output.is_some())
        && input.is_none_or(|name| test(1, matches(0, name)))
        && (flags & 2 == 0 || output.is_some_and(|name| test(2, matches(32, name))))
}

/// A mark, a mask and whether neither must fit.
fn masked(fields: &Fields, mark: u32) -> bool {
    (mark & fields.u32(4) == fields.u32(0)) != (fields.u8(8) != 0)
}

/// The first bytes of what the packet carries. A later fragment has no header
/// and is of no rule that asks for one; of a packet that ends inside of its
/// header nothing can be told.
fn header<const N: usize>(context: &Context) -> Option<Option<[u8; N]>> {
    if !context.has_upper() {
        return Some(None);
    }
    let mut header = [0; N];
    context.load_upper(0, &mut header).then_some(Some(header))
}

fn icmp(fields: &Fields, context: &Context) -> Option<bool> {
    const ANY: u8 = 0xff;
    let Some([kind, code, ..]) = header::<8>(context)? else {
        return Some(false);
    };
    let wanted = fields.u8(0);
    let codes = fields.u8(1)..=fields.u8(2);
    let any = wanted == ANY && context.is_v4();
    let same = any || wanted == kind && codes.contains(&code);
    Some(same != (fields.u8(3) & 1 != 0))
}

fn range(fields: &Fields, context: &Context) -> bool {
    let flags = fields.u8(64);
    let v6 = context.is_v6();
    let is = |flag: u8, inverted: u8, at: usize, address| {
        let range = fields.address(at, v6)..=fields.address(at + 16, v6);
        let within = range.contains(&tuple::address(address));
        flags & flag == 0 || within != (flags & inverted != 0)
    };
    is(1, 0x10, 0, context.datagram.src) && is(2, 0x20, 32, context.datagram.dst)
}

fn multiport(fields: &Fields, context: &Context) -> Option<bool> {
    const SOURCE: u8 = 0;
    const DESTINATION: u8 = 1;
    let Some(ports) = header::<4>(context)? else {
        return Some(false);
    };
    let (source, destination) = (be16(&ports, 0), be16(&ports, 2));
    let count = usize::from(fields.u8(1)).min(15);
    let mut index = 0;
    let mut found = false;
    while index < count {
        let first = fields.u16(2 + index * 2);
        let mut last = first;
        // The first of a range says that the next one is its end.
        if fields.u8(32 + index) != 0 {
            index += 1;
            last = fields.u16(2 + index * 2);
        }
        index += 1;
        let range = first..=last;
        found |= match fields.u8(0) {
            SOURCE => range.contains(&source),
            DESTINATION => range.contains(&destination),
            _ => range.contains(&source) || range.contains(&destination),
        };
    }
    Some(found != (fields.u8(47) != 0))
}

/// `XT_OWNER_SUPPL_GROUPS`
const SUPPLEMENTARY_GROUPS: u8 = 8;

fn owner(fields: &Fields, context: &Context) -> bool {
    const USER: u8 = 1;
    const GROUP: u8 = 2;
    const SOCKET: u8 = 4;
    let (wanted, inverted) = (fields.u8(16), fields.u8(17));
    if context.origin == Origin::Nobody {
        return (wanted ^ inverted) & wanted == 0;
    }
    if wanted & SOCKET != 0 && inverted & SOCKET != 0 {
        return false;
    }
    let Origin::Program { user, group } = context.origin else {
        return (wanted ^ inverted) & wanted & (USER | GROUP) == 0;
    };
    // Without a name there is nobody whom the number may be.
    let ids = |at: usize, id: fn(u32) -> Id| {
        let end = |at: usize| context.host.named(id(fields.u32(at)));
        end(at).unwrap_or(u32::MAX)..=end(at + 4).unwrap_or(0)
    };
    let is = |flag: u8, within: bool| wanted & flag == 0 || within != (inverted & flag != 0);
    let groups = ids(8, Id::Group);
    // The first supplementary group that is not below the range.
    let supplementary = || {
        let first = context
            .groups
            .partition_point(|group| group < groups.start());
        context
            .groups
            .get(first)
            .is_some_and(|group| groups.contains(group))
    };
    let in_groups =
        || groups.contains(&group) || wanted & SUPPLEMENTARY_GROUPS != 0 && supplementary();
    is(USER, ids(0, Id::User).contains(&user)) && (wanted & GROUP == 0 || is(GROUP, in_groups()))
}

fn reverse_path(flags: u8, context: &Context) -> bool {
    const LOOSE: u8 = 1;
    const WITH_MARK: u8 = 2;
    const ACCEPT_LOCAL: u8 = 4;
    const INVERTED: u8 = 8;
    let back = route::Back {
        loose: flags & LOOSE != 0,
        with_mark: flags & WITH_MARK != 0,
        accept_local: flags & ACCEPT_LOCAL != 0,
    };
    back.holds(context) != (flags & INVERTED != 0)
}

fn tcp(fields: &Fields, context: &Context) -> Option<bool> {
    const SOURCE: u8 = 1;
    const DESTINATION: u8 = 2;
    const FLAGS: u8 = 4;
    const OPTION: u8 = 8;
    if context.datagram.protocol != protocol::TCP {
        return Some(false);
    }
    // A fragment that begins inside of the header would write over it.
    if context.is_v4() && context.fragment_offset() == 8 {
        return None;
    }
    let Some(header) = header::<{ tcp::HEADER }>(context)? else {
        return Some(false);
    };
    let inverted = fields.u8(11);
    let is = |holds: bool, bit: u8| holds != (inverted & bit != 0);
    let within = |at: usize, port: u16| (fields.u16(at)..=fields.u16(at + 2)).contains(&port);
    let flags = header[13] & fields.u8(9) == fields.u8(10);
    let holds = is(within(0, be16(&header, 0)), SOURCE)
        && is(within(4, be16(&header, 2)), DESTINATION)
        && is(flags, FLAGS);
    match fields.u8(8) {
        option if holds && option != 0 => Some(is(has_option(context, &header, option)?, OPTION)),
        _ => Some(holds),
    }
}

/// Whether a segment has an option, or nothing when it ends before its
/// options do.
fn has_option(context: &Context, header: &[u8; tcp::HEADER], wanted: u8) -> Option<bool> {
    const MOST: usize = 60 - tcp::HEADER;
    /// `TCPOPT_NOP`
    const PADDING: u8 = 1;
    let length = usize::from(header[12] >> 4) * 4;
    let mut options = [0; MOST];
    let options = &mut options[..length.checked_sub(tcp::HEADER)?];
    if !context.load_upper(tcp::HEADER, options) {
        return None;
    }
    // One that ends the list or is no longer than nothing does not end the
    // search, as in Linux.
    let mut at = 0;
    while let Some(&kind) = options.get(at) {
        if kind == wanted {
            return Some(true);
        }
        at += match options.get(at + 1) {
            Some(&length) if kind > PADDING => usize::from(length).max(1),
            _ => 1,
        };
    }
    Some(false)
}

fn udp(fields: &Fields, context: &Context) -> Option<bool> {
    if context.datagram.protocol != protocol::UDP {
        return Some(false);
    }
    let Some(header) = header::<{ udp::HEADER }>(context)? else {
        return Some(false);
    };
    let inverted = fields.u8(8);
    let port = |at: usize, port: u16, bit: u8| {
        let within = (fields.u16(at)..=fields.u16(at + 2)).contains(&port);
        within != (inverted & bit != 0)
    };
    Some(port(0, be16(&header, 0), 1) && port(4, be16(&header, 2), 2))
}

impl Expression for Match {
    fn name(&self) -> &'static str {
        "match"
    }

    fn title(&self) -> &'static str {
        self.info.known.name
    }

    fn keeps(&self) -> Keeps {
        match self.info.known.name {
            "limit" => self.bucket.keeps(),
            "statistic" => Keeps::Number(self.count.load(Relaxed).into()),
            "addrtype" | "comment" | "connmark" | "conntrack" | "dscp" | "icmp" | "icmp6"
            | "iprange" | "length" | "mac" | "mark" | "multiport" | "owner" | "physdev"
            | "pkttype" | "rpfilter" | "state" | "tcp" | "tos" | "udp" => Keeps::Nothing,
            _ => Keeps::Unknown,
        }
    }

    fn resume(&mut self, number: u64) {
        match self.info.known.name {
            "limit" => self.bucket.resume(number),
            _ => self.count = AtomicU32::new(number as u32),
        }
    }

    fn write(&self, out: &mut AttributeWriter, _: &Table, _: bool) {
        self.info.write(out);
    }

    fn run(&self, _: &mut Registers, context: &mut Context, _: &Table) -> Verdict {
        match self.holds(context) {
            Some(true) => Verdict::Continue,
            Some(false) => Verdict::Break,
            None => Verdict::Drop,
        }
    }

    fn check(&self, place: &Place) -> Result<()> {
        self.info.validate(place)
    }

    fn needs(&self) -> u32 {
        match self.info.known.name {
            "conntrack" | "connmark" | "state" => need::TRACK,
            "owner" if self.info.fields().u8(16) & SUPPLEMENTARY_GROUPS != 0 => need::GROUPS,
            _ => 0,
        }
    }
}
