//! Traffic control over NETLINK_ROUTE. The device lock protects each
//! discipline, including snapshots of its classes and counters.
mod options;
use super::{
    link::numbered,
    request::{parse, with, Answer, Dump, Result},
};
use crate::{
    namespace::Net,
    netdev::{
        qdisc::{self, Pending},
        Link,
    },
    time,
    walk::Walk,
};
use abi::Errno;
use alloc::{vec, vec::Vec};
use core::sync::atomic::{AtomicU32, Ordering};
use net::netlink::{flags, kind, Attributes, Header, Message, TrafficBody, Writer};
use queue::{Control, Kind, Queue, Stats};

mod handle {
    pub const ROOT: u32 = u32::MAX;
    pub const INGRESS: u32 = 0xffff_fff1;
    pub const MAJOR: u32 = 0xffff_0000;
    pub const FIRST_AUTO: u32 = 0x8000;
    pub const AUTO_COUNT: u32 = 0xffff - FIRST_AUTO;
}

mod attribute {
    pub const KIND: u16 = 1;
    pub const OPTIONS: u16 = 2;
    pub const XSTATS: u16 = 4;
    pub const STATS2: u16 = 7;
}

mod stats {
    pub const BASIC: u16 = 1;
    pub const QUEUE: u16 = 3;
    pub const APP: u16 = 4;
    pub const PKT64: u16 = 8;
}

mod fq_codel {
    pub const QDISC_STATS: u32 = 0;
    pub const CLASS_STATS: u32 = 1;
}

use attribute::{KIND, OPTIONS, STATS2, XSTATS};
use handle::{MAJOR, ROOT};

/// How many handles were given, and one.
static NEXT: AtomicU32 = AtomicU32::new(1);

fn new_handle() -> u32 {
    (handle::FIRST_AUTO + NEXT.fetch_add(1, Ordering::Relaxed) % handle::AUTO_COUNT) << 16
}

/// Has no other discipline get `handle` soon, which the last kernel gave to one
/// or somebody chose.
pub fn keep_handle(handle: u32) {
    if let Some(given) = (handle >> 16).checked_sub(handle::FIRST_AUTO) {
        NEXT.fetch_max(given + 1, Ordering::Relaxed);
    }
}

/// These disciplines create their classes with the queue. As on Linux
/// none implements the class change operation.
pub(super) fn request(net: &Net, request: &Message, reply: Header) -> Result<Answer> {
    let (body, a) = parse::<TrafficBody>(request)?;
    let config = net.config();
    let link = config.link(body.index as u32).ok_or(Errno::ENODEV)?;
    let interface = &link.interface;
    let op = request.header.kind;
    if matches!(op, kind::GET_CLASS | kind::GET_QDISC) {
        if interface.awaits_queues(link.is_up()) {
            return match (op, body.parent) {
                // Linux has nothing to show either, and no error for it.
                (kind::GET_QDISC, ROOT) => Ok(Answer::Done),
                _ => Err(Errno::ENOENT.into()),
            };
        }
        let classes = op == kind::GET_CLASS;
        let mut records = Vec::new();
        snapshot(link, classes, &mut records);
        let item = records
            .iter()
            .find(|item| {
                (body.handle == 0 || item.body.handle == body.handle)
                    && (body.parent == 0 || item.body.parent == body.parent)
            })
            .ok_or(Errno::ENOENT)?;
        let mut writer = Writer::new(usize::MAX);
        item.write(&mut writer, reply);
        return Ok(Answer::Reply(writer.into_bytes()));
    }
    if op == kind::NEW_CLASS || op == kind::DEL_CLASS {
        return Err(Errno::EOPNOTSUPP.into());
    }
    if body.parent == handle::INGRESS || matches!(a.string(KIND), Some(b"clsact" | b"ingress")) {
        return Err(Errno::ENOENT.into());
    }
    let mut index = 0;
    let mut body = body;
    // Before the lock, as this takes memory, and gone after it.
    let mut queues = match interface.multiqueue() && body.parent == ROOT {
        true => interface.make_queues(link.queue_len)?,
        false => Vec::new(),
    };
    let mut attached = interface.traffic.attached.lock();
    let awaits = !*attached && interface.is_card() && !link.is_up();
    if awaits && (op == kind::DEL_QDISC || body.parent != ROOT) {
        return Err(Errno::ENOENT.into());
    }
    if interface.multiqueue() {
        let handle = interface.traffic.mq.load(Ordering::Relaxed);
        if body.parent == ROOT {
            if op != kind::DEL_QDISC && a.string(KIND) != Some(b"mq") {
                return Err(Errno::EOPNOTSUPP.into());
            }
            if op != kind::DEL_QDISC && handle != 0 && (body.handle == 0 || body.handle == handle) {
                if request.header.flags & flags::EXCL != 0 {
                    return Err(Errno::EEXIST.into());
                }
                return Ok(Answer::Done);
            }
            let handle = if op == kind::DEL_QDISC {
                0
            } else {
                body.handle
            };
            interface.traffic.mq.store(handle, Ordering::Relaxed);
            interface.put_queues(&mut queues);
            *attached = op != kind::DEL_QDISC || link.is_up();
            return Ok(Answer::Done);
        }
        if body.parent & MAJOR != handle {
            return Err(Errno::ENOENT.into());
        }
        index = (body.parent as u16 as usize).wrapping_sub(1);
        if index >= interface.tx_queues() {
            return Err(Errno::ENOENT.into());
        }
        body.parent = ROOT;
    }
    let mut result = Err(Errno::ENODEV.into());
    interface.discipline(index, |d| {
        let before = d.queue.stats.drops;
        result = change(&mut d.queue, link, request.header, body, &a);
        if result.is_ok() {
            for _ in before..d.queue.stats.drops {
                interface.count(crate::netdev::Count::SendDropped);
            }
            d.restart(&interface.port, index);
        }
    });
    result?;
    // One that is down gets the next when it comes up.
    let is_gone = op == kind::DEL_QDISC && !interface.multiqueue() && body.parent == ROOT;
    *attached = !is_gone || link.is_up();
    Ok(Answer::Done)
}

/// Has `net` give interface `index` a queue of `kind`, or take it away for
/// `None`, as `tc` asks for it. Whether it does.
#[cfg(feature = "ktest")]
pub fn set_root(net: &Net, index: u32, kind: Option<&str>) -> bool {
    let header = Header {
        kind: kind.map_or(kind::DEL_QDISC, |_| kind::NEW_QDISC),
        flags: flags::CREATE,
        ..Header::default()
    };
    let body = TrafficBody {
        index: index as i32,
        parent: ROOT,
        ..TrafficBody::default()
    };
    let mut writer = Writer::new(usize::MAX);
    writer.message(header, &body, |out| {
        if let Some(kind) = kind {
            out.string(KIND, kind.as_bytes());
        }
    });
    let bytes = writer.into_bytes();
    let mut asked = net::netlink::messages(&bytes);
    asked.all(|message| request(net, &message, header).is_ok())
}

fn child_index(root: &Queue<Pending>, body: TrafficBody) -> Result<Option<usize>> {
    if body.parent == ROOT || body.parent == 0 && body.handle == root.handle {
        return Ok(None);
    }
    if body.parent & MAJOR != root.handle
        || !matches!(root.kind, Kind::Prio { .. } | Kind::Tbf { .. })
    {
        return Err(Errno::ENOENT.into());
    }
    let index = (body.parent as u16 as usize).wrapping_sub(1);
    if index >= root.children().len() {
        return Err(Errno::ENOENT.into());
    }
    Ok(Some(index))
}

fn implicit(root: &Queue<Pending>, child: Option<usize>, link: &Link) -> Queue<Pending> {
    let len = link.queue_len.max(1);
    match child {
        Some(_) if matches!(root.kind, Kind::Tbf { .. }) => Queue::new(Kind::Bfifo, root.limit),
        Some(_) => Queue::new(Kind::Pfifo, len),
        None if link
            .interface
            .device()
            .is_some_and(|dev| dev.hardware().is_some()) =>
        {
            qdisc::default_queue(len)
        }
        None => Queue::new(Kind::Noqueue, 0),
    }
}

fn change(
    root: &mut Queue<Pending>,
    link: &Link,
    header: Header,
    body: TrafficBody,
    a: &Attributes,
) -> Result<()> {
    let child = child_index(root, body)?;
    let old = child.map_or(&*root, |i| &root.children()[i]);
    let name = a.string(KIND).unwrap_or(old.kind.name().as_bytes());
    let same = old.handle != 0
        && (body.handle == 0 || body.handle == old.handle)
        && name == old.kind.name().as_bytes();
    let replacement = if header.kind == kind::DEL_QDISC {
        if !same {
            return Err(Errno::ENOENT.into());
        }
        implicit(root, child, link)
    } else {
        if old.handle != 0 && header.flags & flags::EXCL != 0 {
            return Err(Errno::EEXIST.into());
        }
        if body.handle & !MAJOR != 0
            || body.handle != 0
                && (body.handle == old.handle && !same
                    || child.is_some() && body.handle == root.handle)
        {
            return Err(Errno::EINVAL.into());
        }
        if !same && header.flags & flags::CREATE == 0 {
            return Err(Errno::ENOENT.into());
        }
        if name == b"mq" {
            return Err(Errno::EOPNOTSUPP.into());
        }
        let (kind, limit) = options::parse(
            name,
            a.get(OPTIONS).unwrap_or_default(),
            link.queue_len.max(1),
            (link.mtu + link.interface.kind.header_len()) as u32,
            same.then_some((old.kind, old.limit)),
        )?;
        if same {
            let now = time::now().as_nanos();
            match child {
                Some(i) => root.change_child(i, kind, limit, now),
                None => root.change(kind, limit, now),
            }
            return Ok(());
        }
        let mut queue = Queue::new(kind, limit);
        queue.handle = if body.handle == 0 {
            new_handle()
        } else {
            body.handle
        };
        queue
    };
    if let Some(i) = child {
        root.replace(i, replacement);
    } else {
        *root = replacement;
    }
    Ok(())
}

pub(super) fn dump(request: &Message, header: Header) -> Result<Dump> {
    let (body, _) = parse::<TrafficBody>(request)?;
    let classes = request.header.kind == kind::GET_CLASS;
    let mut walk = Walk::default();
    let fill = move |net: &Net, writer: &mut Writer, header: Header| {
        let config = net.config();
        let links = numbered(&config);
        let links = links.filter(|(index, _)| body.index == 0 || *index == body.index as usize);
        let of = |link: &Link| {
            let mut items = Vec::new();
            snapshot(link, classes, &mut items);
            items
        };
        walk.over(links, of, |item| {
            body.parent != 0 && item.body.parent != body.parent || item.write(writer, header)
        })
    };
    Ok(Dump::streaming(header, fill))
}

struct Record {
    body: TrafficBody,
    class: bool,
    kind: Kind,
    limit: u32,
    stats: Stats,
    extra: Vec<u32>,
}

impl Record {
    fn write(&self, out: &mut Writer, header: Header) -> bool {
        let op = if self.class {
            kind::NEW_CLASS
        } else {
            kind::NEW_QDISC
        };
        out.message(with(header, op), &self.body, |out| {
            out.string(KIND, self.kind.name().as_bytes());
            if !self.class {
                options::write(out, self.kind, self.limit);
            }
            let s = self.stats;
            out.nested(STATS2, |a| {
                a.words(
                    stats::BASIC,
                    &[
                        s.bytes as u32,
                        (s.bytes >> 32) as u32,
                        s.packets as u32,
                        0, /* padding */
                    ],
                );
                if s.packets > u64::from(u32::MAX) {
                    a.bytes(stats::PKT64, &s.packets.to_ne_bytes());
                }
                a.words(
                    stats::QUEUE,
                    &[
                        s.queued,
                        s.backlog as u32,
                        s.drops,
                        0, /* requeues */
                        s.overlimits,
                    ],
                );
                if !self.extra.is_empty() {
                    a.words(stats::APP, &self.extra);
                }
            });
            if !self.extra.is_empty() {
                out.words(XSTATS, &self.extra);
            }
        })
    }
}

fn snapshot(link: &Link, classes: bool, items: &mut Vec<Record>) {
    let interface = &link.interface;
    if interface.awaits_queues(link.is_up()) {
        return;
    }
    let mut body = TrafficBody {
        index: link.index() as i32,
        parent: ROOT,
        info: 2,
        ..Default::default()
    };
    if interface.multiqueue() {
        let n = interface.tx_queues();
        let kind = Kind::Mq(n as u16);
        body.handle = interface.traffic.mq.load(Ordering::Relaxed);
        let mut total = Stats::default();
        let start = items.len();
        for i in 0..n {
            interface.discipline(i, |d| {
                let q = &d.queue;
                let stats = q.stats;
                total.bytes += stats.bytes;
                total.packets += stats.packets;
                total.queued += stats.queued;
                total.backlog += stats.backlog;
                total.drops += stats.drops;
                let id = body.handle | (i as u32 + 1);
                if classes {
                    items.push(Record {
                        body: TrafficBody {
                            handle: id,
                            info: q.handle,
                            ..body
                        },
                        class: true,
                        kind,
                        limit: 0,
                        stats,
                        extra: Vec::new(),
                    });
                }
                describe(q, TrafficBody { parent: id, ..body }, classes, items);
            });
        }
        if !classes {
            items.insert(
                start,
                Record {
                    body,
                    class: false,
                    kind,
                    limit: 0,
                    stats: total,
                    extra: Vec::new(),
                },
            );
        }
    } else {
        interface.discipline(0, |d| describe(&d.queue, body, classes, items));
    }
}

fn until(control: Control) -> u32 {
    if control.dropping {
        ((control.next as i128 - time::now().as_nanos() as i128) / 1000) as u32
    } else {
        0
    }
}

// tc_fq_qd_stats begins with eight 64-bit counters, then mixes widths.
fn fq_stats(q: &Queue<Pending>) -> Vec<u32> {
    let s = q.stats;
    let (new, old) = q.active();
    let delayed = q.delayed();
    let mut fields = Vec::new();
    let words = |value: u64| [value as u32, (value >> 32) as u32];
    fields.extend(words(0)); // gc_flows
    fields.extend(words(0)); // highprio_packets
    fields.extend(words(0)); // tcp_retrans
    fields.extend(words(s.throttled)); // throttled
    fields.extend(words(s.flow_drops.into())); // flows_plimit
    fields.extend(words(0)); // pkts_too_long
    fields.extend(words(0)); // allocation_errors
    fields.extend(words(
        q.deadline()
            .map_or(0, |at| at.saturating_sub(time::now().as_nanos())),
    )); // time_next_delayed_flow
    fields.push(new + old + delayed + q.inactive()); // flows
    fields.push(q.inactive()); // inactive_flows
    fields.push(delayed); // throttled_flows
    fields.push(0); // unthrottle_latency_ns
    fields.extend(words(s.ce_marks.into())); // ce_mark
    fields.extend(words(s.horizon_drops.into())); // horizon_drops
    fields.extend(words(s.horizon_caps.into())); // horizon_caps
    fields.extend(words(0)); // fastpath_packets
    fields.extend(s.band_drops.into_iter().flat_map(words)); // band_drops
    fields.extend(s.band_packets); // band_pkt_count
    fields.push(0); // pad
    fields
}

fn extra_stats(q: &Queue<Pending>) -> Vec<u32> {
    let s = q.stats;
    match q.kind {
        Kind::Codel(_) => {
            let c = q.control();
            vec![
                s.max_packet, // maxpacket
                c.count,
                c.last_count,            // lastcount
                (c.delay / 1000) as u32, // ldelay
                until(c),                // drop_next
                s.overlimit_drops,       // drop_overlimit
                s.marks,                 // ecn_mark
                c.dropping.into(),
                s.ce_marks, // ce_mark
            ]
        }
        Kind::FqCodel(_) => {
            let (new, old) = q.active();
            vec![
                fq_codel::QDISC_STATS,
                s.max_packet,      // maxpacket
                s.overlimit_drops, // drop_overlimit
                s.marks,           // ecn_mark
                s.new_flows,       // new_flow_count
                new,               // new_flows_len
                old,               // old_flows_len
                s.ce_marks,        // ce_mark
                s.memory as u32,   // memory_usage
                s.overmemory,      // drop_overmemory
            ]
        }
        Kind::Fq(_) => fq_stats(q),
        _ => Vec::new(),
    }
}

fn flow_classes(q: &Queue<Pending>, body: TrafficBody, items: &mut Vec<Record>) {
    for (id, stats, c, credit) in q.classes() {
        let extra = vec![
            fq_codel::CLASS_STATS,
            credit as u32,           // deficit
            (c.delay / 1000) as u32, // ldelay
            c.count,
            c.last_count, // lastcount
            c.dropping.into(),
            until(c), // drop_next
            0,
            0,
            0, // rest of the tc_fq_codel_xstats union
        ];
        items.push(Record {
            body: TrafficBody {
                parent: ROOT,
                handle: q.handle | id,
                info: 0,
                ..body
            },
            class: true,
            kind: q.kind,
            limit: 0,
            stats,
            extra,
        });
    }
}

fn describe(q: &Queue<Pending>, mut body: TrafficBody, classes: bool, items: &mut Vec<Record>) {
    body.handle = q.handle;
    let kind = q.kind;
    if !classes {
        items.push(Record {
            body,
            class: false,
            kind,
            limit: q.limit,
            stats: q.stats,
            extra: extra_stats(q),
        });
    } else if let Kind::FqCodel(_) = kind {
        flow_classes(q, body, items);
    }
    if matches!(kind, Kind::Tbf { .. } | Kind::Prio { .. }) {
        for (i, child) in q.children().iter().enumerate() {
            let id = q.handle | (i as u32 + 1);
            if classes {
                items.push(Record {
                    body: TrafficBody {
                        parent: ROOT,
                        handle: id,
                        info: child.handle,
                        ..body
                    },
                    class: true,
                    kind,
                    limit: 0,
                    stats: child.stats,
                    extra: Vec::new(),
                });
            }
            if child.handle == 0 {
                continue;
            }
            describe(
                child,
                TrafficBody {
                    parent: id,
                    info: 1,
                    ..body
                },
                classes,
                items,
            );
        }
    }
}
