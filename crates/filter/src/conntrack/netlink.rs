//! The messages of `ctnetlink`, through which `conntrack` lists, changes and
//! removes connections and hears of them.

use alloc::{boxed::Box, sync::Arc, vec::Vec};
use core::{net::IpAddr, ops::Bound, sync::atomic::Ordering::Relaxed, time::Duration};

use abi::Errno;
use net::{
    netlink::{flags, AttributeWriter, Header, Message, Writer},
    wire::protocol,
    Instant,
};

use super::{
    conn::Counter,
    nat::{self, End, Range},
    settings::Setting,
    status, tcp,
    tuple::{self, Tuple},
    zone::{change, Zone},
    Conn, Event, Space, PARTS,
};
use crate::{
    context::{family, Host},
    lock,
    wire::{message_type, Answer, Asker, Attrs, Fill, Generic, Put, Result, NESTED},
};

/// `NFNL_SUBSYS_CTNETLINK`
pub const SUBSYSTEM: u8 = 1;
/// `NFNL_SUBSYS_CTNETLINK_EXP`, of the connections that others announce,
/// which no protocol here does.
pub const EXPECTATIONS: u8 = 2;

/// `IPCTNL_MSG_CT_*`
mod kind {
    pub const NEW: u8 = 0;
    pub const GET: u8 = 1;
    pub const DELETE: u8 = 2;
    /// A get that makes the counters zero.
    pub const GET_ZERO: u8 = 3;
    pub const GET_CPU_STATISTICS: u8 = 4;
    pub const GET_STATISTICS: u8 = 5;
    pub const GET_DYING: u8 = 6;
    pub const GET_UNCONFIRMED: u8 = 7;
}

/// `CTA_*`
mod attribute {
    pub const ORIGINAL: u16 = 1;
    pub const REPLY: u16 = 2;
    pub const STATUS: u16 = 3;
    pub const PROTOCOL: u16 = 4;
    pub const NAT_SOURCE: u16 = 6;
    pub const TIMEOUT: u16 = 7;
    pub const MARK: u16 = 8;
    pub const COUNTERS: u16 = 9;
    pub const COUNTERS_REPLY: u16 = 10;
    pub const USE: u16 = 11;
    pub const ID: u16 = 12;
    pub const NAT_DESTINATION: u16 = 13;
    pub const ZONE: u16 = 18;
    pub const TIMESTAMP: u16 = 20;
    pub const MARK_MASK: u16 = 21;
    pub const STATUS_MASK: u16 = 26;
}

const TUPLE_IP: u16 = 1;
const TUPLE_PROTOCOL: u16 = 2;
const TUPLE_ZONE: u16 = 3;
const V4_SRC: u16 = 1;
const V4_DST: u16 = 2;
const V6_SRC: u16 = 3;
const V6_DST: u16 = 4;
const NUMBER: u16 = 1;
const SRC_PORT: u16 = 2;
const DST_PORT: u16 = 3;
/// The identifier, type and code of ICMP, and of ICMPv6 three more.
const ICMP_ID: u16 = 4;
const ICMPV6_ID: u16 = 7;
const TCP: u16 = 1;
const TCP_STATE: u16 = 1;
const TCP_SCALE: u16 = 2;
const TCP_SCALE_REPLY: u16 = 3;
const TCP_FLAGS: u16 = 4;
const TCP_FLAGS_REPLY: u16 = 5;

/// Writes the tuples of both directions and the zone they are in.
fn write_tuples(out: &mut AttributeWriter, conn: &Conn) {
    let Zone { id, only } = conn.zone;
    for (reply, kind) in [(false, attribute::ORIGINAL), (true, attribute::REPLY)] {
        let zone = (id != 0 && only == Some(reply)).then_some(id);
        write_tuple(out, kind, conn.tuple(reply), zone);
    }
    if id != 0 && only.is_none() {
        out.be16(attribute::ZONE, id);
    }
}

fn write_tuple(out: &mut AttributeWriter, kind: u16, tuple: &Tuple, zone: Option<u16>) {
    out.nested(kind | NESTED, |out| {
        out.nested(TUPLE_IP | NESTED, |out| {
            let ends = [tuple.src, tuple.dst];
            let kinds = if tuple.v6 {
                [V6_SRC, V6_DST]
            } else {
                [V4_SRC, V4_DST]
            };
            for (kind, end) in kinds.into_iter().zip(ends) {
                match tuple::ip(end, tuple.v6) {
                    IpAddr::V4(v4) => out.bytes(kind, &v4.octets()),
                    IpAddr::V6(v6) => out.bytes(kind, &v6.octets()),
                }
            }
        });
        out.nested(TUPLE_PROTOCOL | NESTED, |out| {
            out.u8(NUMBER, tuple.protocol);
            if tuple.is_icmp() {
                let first = if tuple.protocol == protocol::ICMP {
                    ICMP_ID
                } else {
                    ICMPV6_ID
                };
                let [kind, code] = tuple.dport.to_be_bytes();
                out.be16(first, tuple.sport);
                out.u8(first + 1, kind);
                out.u8(first + 2, code);
            } else if tuple.has_ports() {
                out.be16(SRC_PORT, tuple.sport);
                out.be16(DST_PORT, tuple.dport);
            }
        });
        if let Some(zone) = zone {
            out.be16(TUPLE_ZONE, zone);
        }
    });
}

/// The zone that a request names for both directions.
fn read_zone(attrs: &Attrs) -> Result<Zone> {
    Ok(Zone {
        id: attrs.be16(attribute::ZONE)?.unwrap_or(0),
        only: None,
    })
}

/// Reads the tuple of one direction, and `zone` if it is for that alone.
fn read_tuple(attrs: &Attrs, kind: u16, v6: bool, zone: &mut Zone) -> Result<Option<Tuple>> {
    let Some(tuple) = attrs.nested(kind) else {
        return Ok(None);
    };
    let invalid = Errno::EINVAL;
    if let Some(id) = tuple.be16(TUPLE_ZONE)? {
        if zone.id != 0 {
            return Err(invalid.into());
        }
        let only = Some(kind == attribute::REPLY);
        *zone = Zone { id, only };
    }
    let ip = tuple.nested(TUPLE_IP).ok_or(invalid)?;
    let proto = tuple.nested(TUPLE_PROTOCOL).ok_or(invalid)?;
    let address = |v4: u16, v6_kind: u16| -> Result<u128> {
        let found = if v6 {
            let bytes = ip.get(v6_kind).and_then(|value| value.first_chunk::<16>());
            bytes.map(|bytes| u128::from_be_bytes(*bytes))
        } else {
            ip.be32(v4)?.map(u128::from)
        };
        Ok(found.ok_or(invalid)?)
    };
    let mut read = Tuple {
        src: address(V4_SRC, V6_SRC)?,
        dst: address(V4_DST, V6_DST)?,
        sport: 0,
        dport: 0,
        protocol: proto.u8(NUMBER)?.ok_or(invalid)?,
        v6,
    };
    if read.is_icmp() {
        let first = if read.protocol == protocol::ICMP {
            ICMP_ID
        } else {
            ICMPV6_ID
        };
        read.sport = proto.be16(first)?.ok_or(invalid)?;
        let kind = proto.u8(first + 1)?.ok_or(invalid)?;
        let code = proto.u8(first + 2)?.ok_or(invalid)?;
        read.dport = u16::from_be_bytes([kind, code]);
        read.invert().ok_or(invalid)?;
    } else if read.has_ports() {
        read.sport = proto.be16(SRC_PORT)?.ok_or(invalid)?;
        read.dport = proto.be16(DST_PORT)?.ok_or(invalid)?;
    }
    Ok(Some(read))
}

fn write_counters(out: &mut AttributeWriter, conn: &Conn, reset: bool) {
    let kinds = [attribute::COUNTERS, attribute::COUNTERS_REPLY];
    for (kind, counter) in kinds.into_iter().zip(&conn.counters) {
        let Counter { packets, bytes } = counter;
        let [packets, bytes] = [packets, bytes].map(|value| match reset {
            true => value.swap(0, Relaxed),
            false => value.load(Relaxed),
        });
        out.nested(kind | NESTED, |out| {
            out.be64(1, packets);
            out.be64(2, bytes);
        });
    }
}

fn write_timestamp(out: &mut AttributeWriter, conn: &Conn) {
    out.nested(attribute::TIMESTAMP | NESTED, |out| {
        out.be64(1, conn.born);
        let died = conn.died.load(Relaxed);
        if died != 0 {
            out.be64(2, died);
        }
    });
}

fn write_state(out: &mut AttributeWriter, conn: &Conn, ended: bool) {
    if conn.original.protocol != protocol::TCP {
        return;
    }
    let tcp = *conn.tcp.lock();
    out.nested(attribute::PROTOCOL | NESTED, |out| {
        out.nested(TCP | NESTED, |out| {
            out.u8(TCP_STATE, tcp.state as u8);
            if ended {
                return;
            }
            out.u8(TCP_SCALE, tcp.ends[0].scale);
            out.u8(TCP_SCALE_REPLY, tcp.ends[1].scale);
            out.bytes(TCP_FLAGS, &[tcp.ends[0].flags, 0]);
            out.bytes(TCP_FLAGS_REPLY, &[tcp.ends[1].flags, 0]);
        });
    });
}

fn body_of(conn: &Conn) -> Generic {
    Generic {
        family: match conn.original.v6 {
            true => family::IPV6,
            false => family::IPV4,
        },
        ..Generic::default()
    }
}

/// What a request for connections wants to know of them.
#[derive(Clone, Copy)]
struct Shown {
    now: Instant,
    counters: bool,
    timestamp: bool,
    reset: bool,
}

impl Shown {
    fn of(space: &Space, now: Instant, reset: bool) -> Shown {
        Shown {
            now,
            counters: space.settings.is_on(Setting::Accounting),
            timestamp: space.settings.is_on(Setting::Timestamp),
            reset,
        }
    }
}

/// Writes all there is to know of a connection.
fn write(writer: &mut Writer, header: Header, conn: &Conn, shown: Shown) -> bool {
    writer.message(header, &body_of(conn), |out| {
        write_tuples(out, conn);
        out.be32(attribute::STATUS, conn.status());
        out.be32(attribute::MARK, conn.mark.load(Relaxed));
        out.be32(attribute::ID, conn.id);
        out.be32(attribute::USE, 1);
        let left = seconds(conn.left(shown.now));
        out.be32(attribute::TIMEOUT, left);
        write_state(out, conn, false);
        if shown.counters {
            write_counters(out, conn, shown.reset);
        }
        if shown.timestamp {
            write_timestamp(out, conn);
        }
    })
}

/// The message that tells of an event.
pub(super) fn event(space: &Space, conn: &Conn, event: Event, now: Instant) -> Vec<u8> {
    let shown = Shown::of(space, now, false);
    let (kind, flags) = match event {
        Event::New => (kind::NEW, flags::CREATE | flags::EXCL),
        Event::Update => (kind::NEW, 0),
        Event::Destroy => (kind::DELETE, 0),
    };
    let header = Header {
        kind: message_type(SUBSYSTEM, kind),
        flags,
        seq: 0,
        port: 0,
    };
    let mut writer = Writer::new(usize::MAX);
    writer.message(header, &body_of(conn), |out| {
        write_tuples(out, conn);
        out.be32(attribute::ID, conn.id);
        out.be32(attribute::STATUS, conn.status());
        let ended = event == Event::Destroy;
        let left = seconds(conn.left(now));
        if !ended || left != 0 {
            out.be32(attribute::TIMEOUT, left);
        }
        if ended && shown.counters {
            write_counters(out, conn, false);
        }
        if ended && shown.timestamp {
            write_timestamp(out, conn);
        }
        write_state(out, conn, ended);
        let mark = conn.mark.load(Relaxed);
        if mark != 0 {
            out.be32(attribute::MARK, mark);
        }
    });
    writer.into_bytes()
}

/// Writes what a program gets to know of the connection of a packet that it
/// decides about.
pub(crate) fn describe(out: &mut AttributeWriter, space: &Space, conn: &Conn, now: Instant) {
    let shown = Shown::of(space, now, false);
    write_tuples(out, conn);
    out.be32(attribute::ID, conn.id);
    out.be32(attribute::STATUS, conn.status());
    out.be32(attribute::TIMEOUT, seconds(conn.left(now)));
    write_state(out, conn, false);
    if shown.counters {
        write_counters(out, conn, false);
    }
    if shown.timestamp {
        write_timestamp(out, conn);
    }
    let mark = conn.mark.load(Relaxed);
    if mark != 0 {
        out.be32(attribute::MARK, mark);
    }
}

/// Gives the connection of such a packet what the program says of it.
pub(crate) fn revise(conn: &Conn, attrs: &Attrs, now: Instant) -> Result<()> {
    change_timeout(conn, attrs, now)?;
    if let Some(wanted) = attrs.be32(attribute::STATUS)? {
        if conn.status() & !wanted & (status::SEEN_REPLY | status::ASSURED) != 0 {
            return Err(Errno::EBUSY.into());
        }
        conn.mark_status(wanted & !status::KEPT);
    }
    change_mark(conn, attrs)
}

/// Which connections a request is about.
#[derive(Clone, Copy)]
struct Filter {
    family: u8,
    mark: Option<(u32, u32)>,
    status: Option<(u32, u32)>,
    zone: Option<u16>,
}

impl Filter {
    fn read(family: u8, attrs: &Attrs) -> Result<Filter> {
        let masked = |kind: u16, mask: u16| -> Result<Option<(u32, u32)>> {
            let Some(value) = attrs.be32(kind)? else {
                return Ok(None);
            };
            Ok(Some((value, attrs.be32(mask)?.unwrap_or(u32::MAX))))
        };
        Ok(Filter {
            family,
            mark: masked(attribute::MARK, attribute::MARK_MASK)?,
            status: masked(attribute::STATUS, attribute::STATUS_MASK)?
                // Without a mask the bits named have to be set.
                .map(|(value, mask)| match attrs.has(attribute::STATUS_MASK) {
                    true => (value, mask),
                    false => (value, value),
                }),
            zone: attrs.be16(attribute::ZONE)?,
        })
    }

    fn lists(&self, conn: &Conn) -> bool {
        let family = match self.family {
            family::IPV4 => !conn.original.v6,
            family::IPV6 => conn.original.v6,
            _ => true,
        };
        let is = |value: u32, want: Option<(u32, u32)>| {
            want.is_none_or(|(want, mask)| value & mask == want & mask)
        };
        family
            && is(conn.mark.load(Relaxed), self.mark)
            && is(conn.status(), self.status)
            && self.zone.is_none_or(|zone| zone == conn.zone.id)
    }
}

/// Runs a request for the connections of `space`.
pub fn request(
    space: &Space,
    asker: &Asker,
    message: &Message,
    host: &dyn Host,
) -> Result<Answer<Space>> {
    let (body, rest) = message.parse::<Generic>().map_err(|_| Errno::EINVAL)?;
    let attrs = Attrs::new(rest);
    let now = host.now();
    let kind = message.header.kind as u8;
    let dump = message.header.flags & flags::DUMP == flags::DUMP;
    let reply = |kind: u8| Header {
        kind: message_type(SUBSYSTEM, kind),
        flags: if dump { flags::MULTI } else { 0 },
        seq: message.header.seq,
        port: asker.port,
    };
    match kind {
        kind::GET | kind::GET_ZERO if dump => {
            let filter = Filter::read(body.family, &attrs)?;
            let reset = kind == kind::GET_ZERO;
            Ok(Answer::Dump(reply(kind::NEW), list(filter, reset)))
        }
        kind::GET | kind::GET_ZERO => {
            let (conn, _) = find(space, body.family, &attrs, now)?;
            let shown = Shown::of(space, now, kind == kind::GET_ZERO);
            let mut writer = Writer::new(usize::MAX);
            write(&mut writer, reply(kind::NEW), &conn, shown);
            Ok(Answer::Reply(writer.into_bytes()))
        }
        kind::DELETE => {
            delete(space, body.family, &attrs, now)?;
            Ok(Answer::Done)
        }
        kind::NEW => {
            space.open(host);
            change(space, body.family, &attrs, message.header.flags, host)?;
            Ok(Answer::Done)
        }
        kind::GET_DYING | kind::GET_UNCONFIRMED if dump => {
            Ok(Answer::Dump(reply(kind::NEW), Box::new(|_, _, _| Ok(true))))
        }
        kind::GET_CPU_STATISTICS if dump => {
            let mut next = 0;
            let fill = move |space: &Space, writer: &mut Writer, header: Header| {
                for (cpu, statistics) in space.statistics.iter().enumerate().skip(next) {
                    if !cpu_statistics(writer, header, cpu, statistics) {
                        return Ok(false);
                    }
                    next += 1;
                }
                Ok(true)
            };
            Ok(Answer::Dump(
                reply(kind::GET_CPU_STATISTICS),
                Box::new(fill),
            ))
        }
        kind::GET_STATISTICS => {
            let mut writer = Writer::new(usize::MAX);
            writer.message(reply(kind::GET_STATISTICS), &Generic::default(), |out| {
                out.be32(1, space.count() as u32);
                out.be32(2, space.settings.get(Setting::Max));
            });
            Ok(Answer::Reply(writer.into_bytes()))
        }
        _ => Err(Errno::EINVAL.into()),
    }
}

/// Lists the connections that `filter` does, a few at a time from one part of
/// the table after the other. Those that come or go meanwhile hide no other.
fn list(filter: Filter, reset: bool) -> Fill<Space> {
    const MOST: usize = 32;
    let (mut part, mut from) = (0, Bound::Unbounded);
    Box::new(move |space, writer, header| {
        let now = lock::now();
        let shown = Shown::of(space, now, reset);
        while part < PARTS {
            let some = space.some(part, from, MOST);
            let is_last = some.len() < MOST;
            for (place, conn) in some {
                let is_listed = !conn.is_expired(now) && filter.lists(&conn);
                if is_listed && !write(writer, header, &conn, shown) {
                    from = Bound::Included(place);
                    return Ok(false);
                }
                from = Bound::Excluded(place);
            }
            if is_last {
                part += 1;
                from = Bound::Unbounded;
            }
        }
        Ok(true)
    })
}

/// Whole seconds of a time that is left. Linux counts it in ticks, so that a
/// time set a moment ago still shows whole.
pub(super) fn seconds(left: Duration) -> u32 {
    const TICK: Duration = Duration::from_millis(4);
    (left + TICK).as_secs() as u32
}

/// One CPU's line of `conntrack -S`.
fn cpu_statistics(
    writer: &mut Writer,
    header: Header,
    cpu: usize,
    all: &super::Statistics,
) -> bool {
    // `CTA_STATS_*`
    const RESTARTS: u16 = 13;
    const TOO_LONG: u16 = 15;
    let values = [
        (2, &all.found),
        (4, &all.invalid),
        (8, &all.insert),
        (9, &all.insert_failed),
        (10, &all.dropped),
        (11, &all.early_drop),
        (12, &all.errors),
        (14, &all.clash),
    ];
    let body = Generic {
        resource: cpu as u16,
        ..Generic::default()
    };
    writer.message(header, &body, |out| {
        for (kind, value) in values {
            out.be32(kind, value.load(Relaxed));
        }
        // Readers of the table hold its locks, so none starts over, and no
        // chain of it has a longest length.
        out.be32(RESTARTS, 0);
        out.be32(TOO_LONG, 0);
    })
}

/// The connection with one of the tuples a request names.
fn find(space: &Space, family: u8, attrs: &Attrs, now: Instant) -> Result<(Arc<Conn>, bool)> {
    let v6 = is_v6(family)?;
    let mut zone = read_zone(attrs)?;
    let tuple = match read_tuple(attrs, attribute::ORIGINAL, v6, &mut zone)? {
        Some(tuple) => tuple,
        None => read_tuple(attrs, attribute::REPLY, v6, &mut zone)?.ok_or(Errno::EINVAL)?,
    };
    Ok(space.find(&tuple, zone, now).ok_or(Errno::ENOENT)?)
}

fn is_v6(family: u8) -> Result<bool> {
    match family {
        family::IPV4 => Ok(false),
        family::IPV6 => Ok(true),
        _ => Err(Errno::EOPNOTSUPP.into()),
    }
}

fn delete(space: &Space, family: u8, attrs: &Attrs, now: Instant) -> Result<()> {
    if !attrs.has(attribute::ORIGINAL) && !attrs.has(attribute::REPLY) {
        let filter = Filter::read(family, attrs)?;
        space.forget(now, |conn| filter.lists(conn));
        return Ok(());
    }
    let (conn, _) = find(space, family, attrs, now)?;
    if attrs.be32(attribute::ID)?.is_some_and(|id| id != conn.id) {
        return Err(Errno::ENOENT.into());
    }
    space.kill(&conn, now);
    Ok(())
}

/// Makes a connection or changes one.
fn change(space: &Space, family: u8, attrs: &Attrs, flags: u16, host: &dyn Host) -> Result<()> {
    let now = host.now();
    let v6 = is_v6(family)?;
    let mut zone = read_zone(attrs)?;
    let original = read_tuple(attrs, attribute::ORIGINAL, v6, &mut zone)?;
    let reply = read_tuple(attrs, attribute::REPLY, v6, &mut zone)?;
    let found = original
        .or(reply)
        .and_then(|tuple| space.find(&tuple, zone, now));
    if let Some((conn, _)) = found {
        if flags & flags::EXCL != 0 {
            return Err(Errno::EEXIST.into());
        }
        if attrs.has(attribute::NAT_SOURCE) || attrs.has(attribute::NAT_DESTINATION) {
            return Err(Errno::EOPNOTSUPP.into());
        }
        update(&conn, attrs, now)?;
        space.tell(Event::Update, change::ALL, &conn, now);
        return Ok(());
    }
    if flags & flags::CREATE == 0 {
        return Err(Errno::ENOENT.into());
    }
    let (Some(original), Some(reply)) = (original, reply) else {
        return Err(Errno::EINVAL.into());
    };
    if !attrs.has(attribute::TIMEOUT) {
        return Err(Errno::EINVAL.into());
    }
    if space.count() >= space.settings.get(Setting::Max) as usize {
        return Err(Errno::ENOMEM.into());
    }
    let id = space.next.fetch_add(1, Relaxed);
    let mut conn = Conn::new(original, reply, id, now, host.clock());
    conn.zone = zone;
    let mut bits = status::NAT_DONE;
    for (kind, end) in [
        (attribute::NAT_DESTINATION, End::Destination),
        (attribute::NAT_SOURCE, End::Source),
    ] {
        let Some(nat) = attrs.nested(kind) else {
            continue;
        };
        let range = read_range(&nat, v6)?;
        let before = conn.reply.invert().ok_or(Errno::EINVAL)?;
        let after = space
            .choose(before, &range, end, &conn, host)
            .ok_or(Errno::EINVAL)?;
        if after != before {
            conn.reply = after.invert().ok_or(Errno::EINVAL)?;
            bits |= match end {
                End::Source => status::SOURCE_NAT,
                End::Destination => status::DESTINATION_NAT,
            };
        }
    }
    conn.mark_status(bits);
    update(&conn, attrs, now)?;
    match space.add(Arc::new(conn), now) {
        true => Ok(()),
        false => Err(Errno::EEXIST.into()),
    }
}

/// `CTA_NAT_*`: an address or a range of them, with ports.
fn read_range(attrs: &Attrs, v6: bool) -> Result<Range> {
    let address = |v4: u16, v6_kind: u16| -> Result<Option<u128>> {
        if v6 {
            let bytes = attrs.get(v6_kind).and_then(|value| value.first_chunk());
            return Ok(bytes.map(|bytes| u128::from_be_bytes(*bytes)));
        }
        Ok(attrs.be32(v4)?.map(u128::from))
    };
    let mut range = Range::default();
    if let Some(least) = address(1, 4)? {
        range.flags |= nat::flag::ADDRESSES;
        range.least = least;
        range.most = address(2, 5)?.unwrap_or(least).max(least);
    }
    if let Some(ports) = attrs.nested(3) {
        if let Some(least) = ports.be16(1)? {
            range.flags |= nat::flag::PORTS;
            range.ports = (least, ports.be16(2)?.unwrap_or(least).max(least));
        }
    }
    Ok(range)
}

fn change_timeout(conn: &Conn, attrs: &Attrs, now: Instant) -> Result<()> {
    if let Some(seconds) = attrs.be32(attribute::TIMEOUT)? {
        let seconds = seconds.min(i32::MAX as u32);
        conn.set_expires(now + Duration::from_secs(seconds.into()));
    }
    Ok(())
}

fn change_mark(conn: &Conn, attrs: &Attrs) -> Result<()> {
    if let Some(mark) = attrs.be32(attribute::MARK)? {
        let mask = attrs.be32(attribute::MARK_MASK)?.unwrap_or(u32::MAX);
        let old = conn.mark.load(Relaxed);
        conn.mark.store(old & !mask ^ mark, Relaxed);
    }
    Ok(())
}

/// Gives a connection what a request says of it.
fn update(conn: &Conn, attrs: &Attrs, now: Instant) -> Result<()> {
    if let Some(wanted) = attrs.be32(attribute::STATUS)? {
        let old = conn.status();
        let fixed = status::EXPECTED | status::CONFIRMED | status::DYING;
        let lost = old & !wanted & (status::SEEN_REPLY | status::ASSURED);
        let is_new = old & status::CONFIRMED == 0;
        if !is_new && ((old ^ wanted) & fixed != 0 || lost != 0) {
            return Err(Errno::EBUSY.into());
        }
        conn.mark_status(wanted & !status::KEPT);
    }
    change_timeout(conn, attrs, now)?;
    change_mark(conn, attrs)?;
    let tcp = attrs
        .nested(attribute::PROTOCOL)
        .and_then(|protocol| protocol.nested(TCP));
    if let Some(attrs) = tcp.filter(|_| conn.original.protocol == protocol::TCP) {
        let end = |flags: u16, scale: u16| -> Result<(u8, u8, u8)> {
            let given = attrs.get(flags).and_then(|value| value.first_chunk::<2>());
            let [flags, mask] = given.copied().unwrap_or_default();
            Ok((attrs.u8(scale)?.unwrap_or(0), flags, mask))
        };
        let ends = [
            end(TCP_FLAGS, TCP_SCALE)?,
            end(TCP_FLAGS_REPLY, TCP_SCALE_REPLY)?,
        ];
        let mut tcp = conn.tcp.lock();
        let state = match attrs.u8(TCP_STATE)? {
            Some(state) => tcp::State::from_number(state).ok_or(Errno::EINVAL)?,
            None => tcp.state,
        };
        tcp.set(state, ends);
    }
    Ok(())
}
