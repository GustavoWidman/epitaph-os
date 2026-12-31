//! The packet filter in the record of the programs that the next kernel goes on
//! with: its rules, its sets, the lists of `recent` and the connections.
//!
//! What it says is the `filter` crate's, which [describes](::filter::record) it.
//! A kernel that cannot make the rules anew must not go on, as a machine
//! without its filter takes what it was told to refuse. So this one reads its
//! own record first and compares the filter that comes of it, which takes as
//! much time and memory as the rules did when they came: programs run
//! meanwhile. At rest it only looks again if somebody has changed anything.
//!
//! [Connections](::filter::conntrack::record) come and go with every packet, so
//! they are written down at rest only. All of them can be, and what may be
//! missing is memory: then the start fails and this kernel goes on.
//!
//! The next kernel makes the filter before it looks for the first card.

use alloc::{format, string::String, vec::Vec};
use core::sync::atomic::Ordering;

use abi::Errno;
use filter::{
    conntrack::record as tracked,
    record::{self, Unfit},
    ruleset::Ruleset,
};
use handover::{
    parts::{of_net, LegacyTables, PacketFilter, TrackedConnections},
    sort_by_key, Bytes, Record,
};

use super::{limits, Machine, Netfilter};
use crate::{
    kexec::{
        memory::{list_of, push},
        programs::refused,
    },
    log,
    mm::asked,
    namespace::Net,
    netdev::netlink,
    time::{self, Instant},
};

/// How often to write it down while packets take away what is half written.
const TRIES: usize = 10;

impl Netfilter {
    /// Whether nobody has ever used it.
    fn is_new(&self) -> bool {
        self.published.get().is_none() && self.ipsets.is_empty()
    }

    /// The messages that say what it is, and about how much memory it takes to
    /// make it of them. The last ones say what tables of `iptables-legacy` there
    /// are. Whoever calls this keeps others from changing the rules.
    fn written(&self, net: &Net) -> Result<Written, Unfit> {
        let ruleset = (*self.ruleset()).clone();
        let config = net.config();
        let machine = Machine::of(net, &config);
        let mut tries = 0;
        loop {
            let mut pieces = Vec::new();
            let mut take = |piece| Ok(push(&mut pieces, piece)?);
            let need = record::write(&ruleset, &self.ipsets, &self.recent, &machine, &mut take);
            tries += 1;
            match need {
                Ok(need) => {
                    let mut legacy = Vec::new();
                    let mut take = |piece| Ok(push(&mut legacy, piece)?);
                    record::write_legacy(&ruleset, &machine, &mut take)?;
                    return Ok(Written {
                        pieces,
                        legacy,
                        need,
                    });
                }
                Err(Unfit::Errno(Errno::EAGAIN)) if tries < TRIES => {}
                Err(why) => return Err(why),
            }
        }
    }

    /// Fails unless a kernel can make the same filter of what this one writes.
    fn check(&self, net: &Net) -> Result<(), Unfit> {
        let (pieces, changes) = {
            let _writer = self.writer();
            let changes = self.changes.load(Ordering::Relaxed);
            if self.checked.load(Ordering::Relaxed) == changes {
                return Ok(());
            }
            let mut written = self.written(net)?;
            asked::grow(&mut written.pieces, written.legacy.len())?;
            written.pieces.append(&mut written.legacy);
            (written.pieces, changes)
        };
        let config = net.config();
        record::check(&pieces, &Machine::of(net, &config), limits(net))?;
        self.checked.store(changes, Ordering::Relaxed);
        Ok(())
    }
}

/// The messages of a filter.
struct Written {
    pieces: Vec<Vec<u8>>,
    /// Those about its tables of `iptables-legacy`, which come last.
    legacy: Vec<Vec<u8>>,
    /// About how much memory it takes to make it of all of them.
    need: usize,
}

/// Why the filter of `net` cannot go on, if so.
pub fn in_the_way(net: &Net) -> Option<String> {
    let filter = &net.netfilter;
    if filter.is_new() {
        return None;
    }
    match filter.check(net) {
        Ok(()) => None,
        Err(Unfit::Because(why)) => Some(format!("in the packet filter, {why}")),
        Err(Unfit::Errno(errno)) => {
            Some(format!("nobody can look at the packet filter: {errno:?}"))
        }
    }
}

/// What a kernel leaves of the filter of a namespace.
#[derive(PartialEq)]
pub struct Left {
    pub filter: Vec<PacketFilter>,
    pub legacy: Vec<LegacyTables>,
    pub connections: Vec<TrackedConnections>,
}

/// The filter of `net`, which has this `number`, once no program runs and no
/// packet comes.
pub fn recorded(net: &Net, number: u32) -> Result<Left, Errno> {
    let filter = &net.netfilter;
    // Who rests in the middle of a change does not end it.
    let Some(_writer) = filter.writer.try_lock() else {
        return Err(refused(&"somebody is changing the packet filter"));
    };
    let (rules, legacy) = recorded_rules(net, number)?;
    Ok(Left {
        filter: rules,
        legacy,
        connections: recorded_connections(net, number)?,
    })
}

type Rules = (Vec<PacketFilter>, Vec<LegacyTables>);

fn recorded_rules(net: &Net, number: u32) -> Result<Rules, Errno> {
    let filter = &net.netfilter;
    if filter.is_new() {
        return Ok(Rules::default());
    }
    let from = time::now();
    if filter.checked.load(Ordering::Relaxed) != filter.changes.load(Ordering::Relaxed) {
        return Err(refused(&"the packet filter changed"));
    }
    let Written {
        pieces,
        legacy,
        need,
    } = filter.written(net).map_err(errno_of)?;
    let ruleset = filter.ruleset();
    let mut owners = list_of(ruleset.owners().count())?;
    owners.extend(ruleset.owners());
    sort_by_key(&mut owners, |port| *port);
    owners.dedup();
    let mut parts = list_of(pieces.len())?;
    let bytes: usize = pieces.iter().chain(&legacy).map(Vec::len).sum();
    for (at, messages) in pieces.into_iter().enumerate() {
        let is_first = at == 0;
        parts.push(PacketFilter {
            net: number,
            owners: core::mem::take(&mut owners),
            memory: if is_first { need as u64 } else { 0 },
            messages: Bytes(messages),
        });
    }
    log!(
        Info,
        "Epitaph leaves a packet filter of {bytes} bytes, which took {} us and takes {need} bytes",
        since(from)
    );
    let mut tables = list_of(legacy.len())?;
    tables.extend(legacy.into_iter().map(|messages| LegacyTables {
        net: number,
        messages: Bytes(messages),
    }));
    Ok((parts, tables))
}

/// The connections. How many there are changes until the last packet, so only
/// here it shows whether there is memory for them.
fn recorded_connections(net: &Net, number: u32) -> Result<Vec<TrackedConnections>, Errno> {
    let filter = &net.netfilter;
    let from = time::now();
    let mut parts = Vec::new();
    let mut bytes = 0;
    let mut take = |piece: Vec<u8>| {
        bytes += piece.len();
        let part = TrackedConnections {
            net: number,
            memory: 0,
            connections: Bytes(piece),
        };
        Ok(push(&mut parts, part)?)
    };
    let mut room = |bytes| Ok(list_of(bytes)?);
    let ruleset = filter.ruleset();
    let need = tracked::write(&filter.space, &ruleset, &mut room, &mut take);
    let need = need.map_err(errno_of)?;
    check(&parts, &ruleset)?;
    let Some(first) = parts.first_mut() else {
        return Ok(parts);
    };
    first.memory = need as u64;
    log!(
        Info,
        "Epitaph leaves {} connections of its packet filter in {bytes} bytes, \
         which took {} us and take {need} bytes",
        filter.space.count(),
        since(from)
    );
    Ok(parts)
}

/// Fails unless a kernel with this `ruleset` can read `connections` again.
pub fn check(connections: &[TrackedConnections], ruleset: &Ruleset) -> Result<(), Errno> {
    tracked::check(pieces_of(connections), ruleset).map_err(|why| match why {
        Errno::ENOMEM => why,
        _ => refused(&"nobody can make a connection of the packet filter again"),
    })
}

fn pieces_of(connections: &[TrackedConnections]) -> impl Iterator<Item = &[u8]> {
    connections.iter().map(|part| &part.connections.0[..])
}

fn errno_of(why: Unfit) -> Errno {
    match why {
        Unfit::Errno(errno) => errno,
        Unfit::Because(why) => refused(&why),
    }
}

fn reason_of(why: Unfit) -> String {
    match why {
        Unfit::Because(why) => why,
        Unfit::Errno(errno) => format!("{errno:?}"),
    }
}

/// In microseconds.
fn since(from: Instant) -> u128 {
    time::now().saturating_duration_since(from).as_micros()
}

/// Has `net` go on with the filter and the connections that the one with this
/// `number` had under the last kernel, before any packet comes. Without them
/// this kernel must not go on. They [rest](super::rest) until the network goes
/// on.
pub fn go_on(record: &Record, net: &Net, number: u32) -> Result<(), String> {
    let filter = &net.netfilter;
    super::rest(net);
    let _writer = filter.writer();
    let from = time::now();
    let legacy = of_net(&record.legacy_tables, number);
    let rules = made_of(of_net(&record.packet_filter, number), legacy, net)?;
    if rules.is_some() {
        log!(
            Info,
            "Epitaph has its packet filter again after {} us",
            since(from)
        );
    }
    let from = time::now();
    let connections = of_net(&record.tracked_connections, number);
    if !connections.is_empty() {
        let old = filter.ruleset();
        let ruleset = rules.as_ref().unwrap_or(&old);
        tracked::read(pieces_of(connections), &filter.space, ruleset).map_err(reason_of)?;
        log!(
            Info,
            "Epitaph has {} connections of its packet filter again after {} us",
            filter.space.count(),
            since(from)
        );
    }
    // What happens until the sockets are there is told to them later.
    let sockets = record.netlink_sockets.iter();
    let sockets = sockets.filter(|left| left.net == number);
    filter.space.listen(netlink::listening(sockets));
    if let Some(ruleset) = rules {
        filter.publish(net, filter.ruleset(), ruleset);
    }
    if filter.ipsets.timed() != 0 || filter.space.count() != 0 {
        filter.sweep(net);
    }
    Ok(())
}

/// The rules in a record, if it has any, and the sets that they ask, which are
/// the machine's by then.
fn made_of(
    left: &[PacketFilter],
    legacy: &[LegacyTables],
    net: &Net,
) -> Result<Option<Ruleset>, String> {
    let Some(first) = left.first() else {
        return Ok(None);
    };
    let filter = &net.netfilter;
    let config = net.config();
    let machine = Machine::of(net, &config);
    let rules = left.iter().map(|part| &part.messages.0[..]);
    let legacy = legacy.iter().map(|part| &part.messages.0[..]);
    let ruleset = record::read(
        rules.chain(legacy),
        &filter.ipsets,
        &filter.recent,
        &machine,
        limits(net),
    );
    let ruleset = ruleset.map_err(reason_of)?;
    let is_unnamed = ruleset.owners().any(|port| !first.owners.contains(&port));
    if is_unnamed {
        return Err("a table belongs to a socket that nobody named".into());
    }
    Ok(Some(ruleset))
}
