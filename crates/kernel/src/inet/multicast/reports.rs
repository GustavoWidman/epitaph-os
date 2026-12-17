//! Interface reports. Changes and answers have independent deadlines.
//! One kernel timer covers all outstanding records in the namespace.

use alloc::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
    vec::Vec,
};
use core::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    time::Duration,
};
use net::{
    ip::Datagram,
    wire::{
        ethernet::Mac,
        multicast::{self, Message, Record, Version},
    },
    Instant,
};

use super::{Filter, Members};
use crate::{
    inet::{kernel_instant, now},
    namespace::Net,
    netdev::{ethernet, Kind, LOOPBACK},
    sched::timer::{self, Expiry, TimerKey},
};

type Key = (u32, IpAddr);

/// How many sources an answer to queries about some of them may name. Past
/// that it tells of the whole group, so that a host that sends many queries
/// cannot make it grow.
const MAX_PARTIAL: usize = 256;

/// An EXCLUDE listener accepts everything except the intersection of
/// all exclusions, less any source that an INCLUDE listener requested.
pub(super) fn aggregate(members: Option<&Members>) -> Filter {
    let mut included = BTreeSet::new();
    let mut excluded: Option<BTreeSet<IpAddr>> = None;
    for member in members.into_iter().flat_map(|members| members.values()) {
        if member.include {
            included.extend(member.sources.iter().copied());
        } else if let Some(set) = &mut excluded {
            set.retain(|source| member.sources.contains(source));
        } else {
            excluded = Some(member.sources.iter().copied().collect());
        }
    }
    match excluded {
        Some(set) => Filter {
            include: false,
            sources: set.difference(&included).copied().collect(),
        },
        None => Filter {
            include: true,
            sources: included.into_iter().collect(),
        },
    }
}

#[derive(Default)]
struct Router {
    v1: Instant,
    legacy: Instant,
    robustness: u8,
    interval: Duration,
}

impl Router {
    fn version(&self, at: Instant) -> Version {
        if self.v1 > at {
            Version::Igmp1
        } else if self.legacy > at {
            Version::Legacy
        } else {
            Version::Sources
        }
    }

    fn repeats(&self) -> u8 {
        if self.robustness == 0 {
            2
        } else {
            self.robustness
        }
    }
}

struct Pending {
    key: Key,
    at: Instant,
    repeats: u8,
    record: Record,
    sources: Vec<IpAddr>,
    answer: bool,
    /// A source-specific answer can be merged with another such query.
    partial: bool,
}

#[derive(Default)]
pub(super) struct Reports {
    routers: BTreeMap<(u32, bool), Router>,
    last: BTreeSet<Key>,
    pending: Vec<Pending>,
    armed: Option<TimerKey>,
}

fn delay(max: Duration) -> Duration {
    let mut bytes = [0; 8];
    crate::random::fill(&mut bytes);
    Duration::from_nanos(u64::from_ne_bytes(bytes) % (max.as_nanos() as u64).max(1))
}

fn reportable((index, group): Key) -> bool {
    index != LOOPBACK
        && match group {
            IpAddr::V4(addr) => addr.octets()[..3] != [224, 0, 0],
            IpAddr::V6(addr) => addr != net::wire::ndp::ALL_NODES && addr.octets()[1] & 15 > 1,
        }
}

impl Reports {
    pub(super) fn forget(&mut self, index: u32) {
        self.pending.retain(|report| report.key.0 != index);
        self.routers.retain(|(i, _), _| *i != index);
        self.last.retain(|(i, _)| *i != index);
        self.disarm_if_idle();
    }

    /// Drops what is left to say in a namespace that ends. Its timer would
    /// hold it.
    pub(super) fn end(&mut self) {
        self.pending.clear();
        self.disarm_if_idle();
    }

    fn disarm_if_idle(&mut self) {
        if self.pending.is_empty() {
            if let Some(key) = self.armed.take() {
                timer::cancel(key);
            }
        }
    }

    fn arm(&mut self, net: &Net) {
        let Some(next) = self.pending.iter().map(|r| r.at).min() else {
            return;
        };
        let at = kernel_instant(next);
        if self.armed.is_some_and(|timer| timer.deadline() <= at) {
            return;
        }
        if let Some(key) = self.armed.take() {
            timer::cancel(key);
        }
        self.armed = Some(timer::arm(at, Arc::new(Wake(net.clone()))));
    }

    pub(super) fn change(&mut self, net: &Net, key: Key, old: Filter, new: Filter) {
        if !reportable(key) || old == new {
            return;
        }
        let at = now();
        let router = self.routers.entry((key.0, key.1.is_ipv6())).or_default();
        let version = router.version(at);
        let mut repeats = router.repeats();
        let leaving = new.include && new.sources.is_empty();
        // Retransmit a pending mode change with the latest source list.
        // Otherwise keep outstanding deltas whose sources still agree
        // with the new filter. A contrary change supersedes just that
        // source, not the other records in the retransmit window.
        let mut mode_change = old.include != new.include;
        self.pending.retain_mut(|r| {
            if r.key != key {
                return true;
            }
            if r.answer {
                if leaving {
                    return false;
                }
                if r.partial {
                    r.sources.retain(|s| new.accepts(*s));
                    return !r.sources.is_empty();
                }
                r.record = if new.include {
                    Record::Include
                } else {
                    Record::Exclude
                };
                r.sources.clone_from(&new.sources);
                return true;
            }
            if version != Version::Sources {
                return !leaving && (!old.include || !old.sources.is_empty());
            }
            if matches!(r.record, Record::ToInclude | Record::ToExclude) {
                mode_change = true;
                return false;
            }
            if mode_change {
                return false;
            }
            r.sources
                .retain(|s| new.accepts(*s) == (r.record == Record::Allow));
            !r.sources.is_empty()
        });
        if version != Version::Sources {
            if leaving {
                if !self.last.remove(&key) || version == Version::Igmp1 {
                    return;
                }
                repeats = 1;
            } else if !old.include || !old.sources.is_empty() {
                return;
            }
        }
        let mut queue = |record, sources| {
            self.pending.push(Pending {
                key,
                at: at + Duration::from_millis(1),
                repeats,
                record,
                sources,
                answer: false,
                partial: false,
            })
        };
        if version != Version::Sources || mode_change {
            queue(
                if new.include {
                    Record::ToInclude
                } else {
                    Record::ToExclude
                },
                new.sources,
            );
        } else {
            let added = |a: &Filter, b: &Filter| {
                a.sources
                    .iter()
                    .filter(|s| !b.sources.contains(s))
                    .copied()
                    .collect::<Vec<_>>()
            };
            let (allow, block) = if new.include {
                (&new, &old)
            } else {
                (&old, &new)
            };
            for (record, list) in [
                (Record::Allow, added(allow, block)),
                (Record::Block, added(block, allow)),
            ] {
                if !list.is_empty() {
                    queue(record, list);
                }
            }
        }
        self.arm(net);
    }

    pub(super) fn version(&self, index: u32, six: bool) -> Version {
        self.routers
            .get(&(index, six))
            .map_or(Version::Sources, |router| router.version(now()))
    }
}

pub(crate) fn input(net: &Net, index: u32, datagram: &Datagram) {
    if index == LOOPBACK {
        return;
    }
    let Ok(message) = multicast::input(datagram) else {
        return;
    };
    let memberships = &net.inet.groups;
    let groups = memberships.groups.lock();
    let mut reports = memberships.reports.lock();
    let six = datagram.src.is_ipv6();
    let query = match message {
        Message::Report(group) => {
            if reports.version(index, six) != Version::Sources {
                reports.last.remove(&(index, group));
                reports.pending.retain(|r| r.key != (index, group));
            }
            return;
        }
        Message::Query(query) => query,
    };
    let at = now();
    let router = reports.routers.entry((index, six)).or_default();
    let interval = if router.interval.is_zero() {
        Duration::from_secs(125)
    } else {
        router.interval
    };
    let until = at + interval * u32::from(router.repeats()) + query.delay;
    match query.version {
        Version::Igmp1 => router.v1 = until,
        Version::Legacy => router.legacy = until,
        Version::Sources => {
            router.robustness = query.robustness;
            router.interval = query.interval;
        }
    }
    for (&key, members) in groups.iter() {
        let (i, group) = key;
        if i != index
            || group.is_ipv6() != six
            || !reportable(key)
            || !query.group.is_unspecified() && group != query.group
        {
            continue;
        }
        let filter = aggregate(Some(members));
        let mut wanted = query.sources.clone();
        wanted.retain(|source| filter.accepts(*source));
        if wanted.is_empty() && !query.sources.is_empty() {
            continue;
        }
        let deadline = at + delay(query.delay);
        let waiting = |r: &Pending| r.key == key && r.answer;
        let old = reports.pending.iter().position(waiting);
        let mut answer = match old {
            Some(old) => reports.pending.swap_remove(old),
            None => Pending {
                key,
                at: deadline,
                repeats: 1,
                record: Record::Include,
                sources: Vec::new(),
                answer: true,
                partial: !query.sources.is_empty(),
            },
        };
        answer.at = answer.at.min(deadline);
        if answer.partial {
            answer.sources.extend(wanted);
            answer.sources.sort_unstable();
            answer.sources.dedup();
            answer.partial = !query.sources.is_empty() && answer.sources.len() <= MAX_PARTIAL;
        }
        if !answer.partial {
            answer.record = match filter.include {
                true => Record::Include,
                false => Record::Exclude,
            };
            answer.sources = filter.sources;
        }
        reports.pending.push(answer);
    }
    reports.arm(net);
}

/// The timer of a namespace's reports.
struct Wake(Net);

impl Expiry for Wake {
    fn expire(self: Arc<Self>, key: TimerKey) {
        let net = &self.0;
        let mut ready = Vec::new();
        {
            let mut reports = net.inet.groups.reports.lock();
            if reports.armed != Some(key) {
                return;
            }
            reports.armed = None;
            let at = now();
            for mut pending in core::mem::take(&mut reports.pending) {
                if pending.at > at {
                    reports.pending.push(pending);
                    continue;
                }
                let version = reports.version(pending.key.0, pending.key.1.is_ipv6());
                if version != Version::Sources && pending.record != Record::ToInclude {
                    reports.last.insert(pending.key);
                }
                ready.push((
                    pending.key,
                    version,
                    pending.record,
                    pending.sources.clone(),
                ));
                if pending.repeats > 1 {
                    pending.repeats -= 1;
                    pending.at = at
                        + delay(Duration::from_secs(if version == Version::Sources {
                            1
                        } else {
                            10
                        }));
                    reports.pending.push(pending);
                }
            }
            reports.arm(net);
        }
        for (key, version, record, sources) in ready {
            send(net, key, version, record, &sources);
        }
    }
}

fn send(net: &Net, (index, group): Key, version: Version, record: Record, sources: &[IpAddr]) {
    let config = net.config();
    let Some(link) = config.link(index).filter(|link| link.is_up()) else {
        return;
    };
    let src = match group {
        IpAddr::V4(_) => config
            .select_source(index, group)
            .unwrap_or(Ipv4Addr::UNSPECIFIED.into()),
        IpAddr::V6(_) => config
            .addresses_of(index)
            .map(|a| a.addr)
            .find(|a| matches!(a, IpAddr::V6(v6) if v6.is_unicast_link_local()))
            .unwrap_or(Ipv6Addr::UNSPECIFIED.into()),
    };
    let (base, width) = if group.is_ipv6() { (76, 16) } else { (40, 4) };
    let max = link.mtu.min(65535).saturating_sub(base) / width;
    if max == 0 {
        return;
    }
    let mut rest = sources;
    loop {
        let (list, tail) = rest.split_at(max.min(rest.len()));
        let Ok((dst, packet)) = multicast::report(src, group, version, record, list) else {
            return;
        };
        let mac = match dst {
            _ if link.interface.kind == Kind::Bare => Mac::ZERO,
            IpAddr::V4(v4) => Mac::ipv4_multicast(v4),
            IpAddr::V6(v6) => Mac::ipv6_multicast(v6),
        };
        ethernet::send(&link.interface, mac, packet);
        if tail.is_empty()
            || version != Version::Sources
            || matches!(record, Record::Exclude | Record::ToExclude)
        {
            break;
        }
        rest = tail;
    }
}
