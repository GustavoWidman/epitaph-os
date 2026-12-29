//! The multicast groups that sockets are in, and what a host tells routers of
//! them with IGMP (RFC 2236 and 3376) and MLD (RFC 2710 and 3810).
//!
//! A socket is in a group on an interface, with a filter of sources. The
//! interface wants what any of its sockets does. A change of that is told at
//! once and repeated, and queries are answered after a while of random length.
//! Both have a deadline by which the caller has to call
//! [`Memberships::expire`].
//!
//! Anyone may join groups, and any host on a link may ask for all of them.
//! Each call looks at a bounded number of groups and sources however many
//! there are: what is left of an answer has a deadline that is over.

use alloc::{
    collections::{BTreeMap, BTreeSet},
    vec::Vec,
};
use core::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    ops::Bound,
    time::Duration,
};

use crate::{
    wire::{
        multicast::{Message, Query, Record, Version},
        ndp,
    },
    Instant,
};

/// An interface and a group.
pub type Key = (u32, IpAddr);

/// A group and one of its sources, and how many sockets exclude and how many
/// include that.
pub type Named = ([IpAddr; 2], [usize; 2]);

/// The index of `lo`, where no router is.
const LOOPBACK: u32 = 1;
/// How many groups one call goes through.
const BATCH: usize = 64;
/// How many sources the records about one group name that tell of changes, or
/// answer queries about some of them. Past that they tell of the whole group.
const MAX_PARTIAL: usize = 256;
/// How many sources an interface asks for by name. Past that it takes all
/// that comes to the group, and the filters of the sockets sort it out.
const MAX_WANTED: usize = 1024;

/// Which sources a socket or an interface wants, or all others.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Filter {
    pub include: bool,
    pub sources: Vec<IpAddr>,
}

pub enum Change {
    /// It has to be new in the group.
    Join(Filter),
    Leave,
    Source {
        include: bool,
        add: bool,
        source: IpAddr,
    },
    Replace(Filter),
}

/// What a socket may have.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// How many IPv4 groups.
    pub groups: usize,
    /// How many sources in one group.
    pub sources: usize,
    /// How much memory for its groups, `optmem_max`.
    pub memory: usize,
}

/// Why a change cannot be.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    /// The socket is in the group.
    Joined,
    /// It is not in the group, or has no such source.
    Unknown,
    /// It has that source.
    Known,
    /// The filter is of the other kind, or there is none to change.
    Mode,
    /// There are too many groups or sources.
    Many,
    /// There is no memory left for a group.
    Memory,
}

/// A report to send.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Told {
    pub key: Key,
    pub version: Version,
    pub record: Record,
    pub sources: Vec<IpAddr>,
}

/// What a socket in `group` is charged for a filter of `sources`: the sizes
/// of Linux's `ip_mc_socklist` or `ipv6_mc_socklist` and of the list of
/// sources that goes with it, which has room for some more.
fn charge(group: IpAddr, sources: usize) -> usize {
    let (fixed, width) = if group.is_ipv6() { (56, 16) } else { (48, 4) };
    match sources {
        0 => fixed,
        _ => fixed + 24 + width * sources.next_multiple_of(10),
    }
}

/// The groups of a socket, by group and then by interface.
#[derive(Default)]
struct Socket {
    groups: BTreeSet<(IpAddr, u32)>,
    v4: usize,
    memory: usize,
}

/// The sockets that are in a group on an interface.
#[derive(Default)]
struct Group {
    members: BTreeMap<u64, Filter>,
    /// The members that want all but their sources.
    excluding: BTreeSet<u64>,
    /// How many members exclude and how many include each source.
    sources: BTreeMap<IpAddr, [usize; 2]>,
    /// How many sources somebody includes.
    wanted: usize,
}

impl Group {
    fn count(&mut self, filter: &Filter, more: bool) {
        for source in &filter.sources {
            let counts = self.sources.entry(*source).or_default();
            let count = &mut counts[usize::from(filter.include)];
            let before = *count;
            *count = if more { before + 1 } else { before - 1 };
            if filter.include && before.min(*count) == 0 {
                self.wanted = if more {
                    self.wanted + 1
                } else {
                    self.wanted - 1
                };
            }
            if *counts == [0; 2] {
                self.sources.remove(source);
            }
        }
    }

    /// Gives `socket` the filter `next`, or has it leave.
    fn set(&mut self, socket: u64, next: Option<Filter>) {
        if let Some(old) = self.members.remove(&socket) {
            self.count(&old, false);
            self.excluding.remove(&socket);
        }
        if let Some(next) = next {
            self.count(&next, true);
            if !next.include {
                self.excluding.insert(socket);
            }
            self.members.insert(socket, next);
        }
    }

    /// Whether any member wants what comes from `source`.
    fn accepts(&self, source: IpAddr) -> bool {
        let [excluded, included] = self.sources.get(&source).copied().unwrap_or_default();
        included > 0 || excluded < self.excluding.len()
    }

    /// What the interface wants, with its sources in order: everything but
    /// what all members that exclude do and none includes, or only what some
    /// member includes.
    fn whole(&self) -> Filter {
        let mut sources = Vec::new();
        let include = self.excluding.is_empty() && self.wanted <= MAX_WANTED;
        if include {
            let included = self.sources.iter().filter(|(_, counts)| counts[1] > 0);
            sources.extend(included.map(|(source, _)| *source));
        } else if let Some(socket) = self.excluding.first() {
            let refused = |source: &&IpAddr| !self.accepts(**source);
            sources.extend(self.members[socket].sources.iter().filter(refused));
            sources.sort_unstable();
            sources.dedup();
        }
        Filter { include, sources }
    }
}

/// Whether a filter with its sources in order takes `source`.
fn accepts(filter: &Filter, source: IpAddr) -> bool {
    filter.sources.binary_search(&source).is_ok() == filter.include
}

/// What is known of the routers on an interface, as their queries say it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Router {
    /// Until when there is one of IGMPv1.
    pub v1: Instant,
    /// Until when there is one of IGMPv2 or MLDv1.
    pub legacy: Instant,
    /// How often a change is told, or 0 if none has said.
    pub robustness: u8,
    /// How long it is from one query to the next, or zero if none has said.
    pub interval: Duration,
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

/// A report about a group that is still to be sent.
struct Pending {
    at: Instant,
    repeats: u8,
    record: Record,
    sources: Vec<IpAddr>,
    answer: bool,
    /// A source-specific answer can be merged with another such query.
    partial: bool,
}

/// A query about all groups that is being gone through.
struct Asked {
    delay: Duration,
    /// The last group that has its answer.
    after: Option<IpAddr>,
}

#[derive(Default)]
pub struct Memberships {
    groups: BTreeMap<Key, Group>,
    sockets: BTreeMap<u64, Socket>,
    routers: BTreeMap<(u32, bool), Router>,
    /// The groups whose last report to a router of an older version came
    /// from here.
    last: BTreeSet<Key>,
    /// Some for each key, and the first deadline among them in `due`.
    pending: BTreeMap<Key, Vec<Pending>>,
    due: BTreeSet<(Instant, Key)>,
    asked: BTreeMap<(u32, bool), Asked>,
}

fn delay(max: Duration, random: &mut dyn FnMut() -> u64) -> Duration {
    Duration::from_nanos(random() % (max.as_nanos() as u64).max(1))
}

fn reportable((index, group): Key) -> bool {
    index != LOOPBACK
        && match group {
            IpAddr::V4(addr) => addr.octets()[..3] != [224, 0, 0],
            IpAddr::V6(addr) => addr != ndp::ALL_NODES && addr.octets()[1] & 15 > 1,
        }
}

/// The record that says what `filter` is.
fn standing(filter: &Filter) -> Record {
    match filter.include {
        true => Record::Include,
        false => Record::Exclude,
    }
}

/// The groups of interface `index` in one family, from the one after `after`.
fn from(index: u32, six: bool, after: Option<IpAddr>) -> (Bound<Key>, Bound<Key>) {
    let (first, last) = match six {
        true => (
            Ipv6Addr::UNSPECIFIED.into(),
            IpAddr::V6(Ipv6Addr::from(u128::MAX)),
        ),
        false => (
            Ipv4Addr::UNSPECIFIED.into(),
            IpAddr::V4(Ipv4Addr::BROADCAST),
        ),
    };
    let start = after.map_or(Bound::Included((index, first)), |after| {
        Bound::Excluded((index, after))
    });
    (start, Bound::Included((index, last)))
}

impl Memberships {
    /// Changes the membership of `socket` in the group of `key`. Returns
    /// whether the interface is in the group, if that is new.
    pub fn change(
        &mut self,
        socket: u64,
        key: Key,
        change: Change,
        limits: &Limits,
        now: Instant,
    ) -> Result<Option<bool>, Refused> {
        let group = self.groups.get(&key);
        let old = group.and_then(|group| group.members.get(&socket));
        let next = match change {
            Change::Join(_) if old.is_some() => return Err(Refused::Joined),
            Change::Join(filter) => Some(filter),
            Change::Leave => None,
            Change::Replace(filter) if filter.include && filter.sources.is_empty() => None,
            Change::Replace(_) if old.is_none() => return Err(Refused::Mode),
            Change::Replace(filter) => Some(filter),
            Change::Source {
                include,
                add,
                source,
            } => {
                if old.is_none() && !(include && add) {
                    return Err(Refused::Mode);
                }
                let mut filter = old.cloned().unwrap_or_default();
                if filter.include != include && !filter.sources.is_empty() {
                    return Err(Refused::Mode);
                }
                filter.include = include;
                let held = filter.sources.iter().position(|held| *held == source);
                match held {
                    _ if add && filter.sources.len() >= limits.sources => {
                        return Err(Refused::Many)
                    }
                    Some(_) if add => return Err(Refused::Known),
                    None if !add => return Err(Refused::Unknown),
                    Some(at) => {
                        filter.sources.remove(at);
                    }
                    None => {
                        filter.sources.push(source);
                        if key.1.is_ipv4() {
                            filter.sources.sort_unstable();
                        }
                    }
                }
                (!include || !filter.sources.is_empty()).then_some(filter)
            }
        };
        let before = old.map(|filter| filter.sources.len());
        if next.is_none() && before.is_none() {
            return Err(Refused::Unknown);
        }
        let after = next.as_ref().map(|filter| filter.sources.len());
        self.charge(socket, key, before, after, limits)?;
        Ok(self.set(socket, key, next, now))
    }

    /// Counts what `socket` has in the group of `key`, which goes from a
    /// filter of `before` sources to one of `after`.
    fn charge(
        &mut self,
        socket: u64,
        key: Key,
        before: Option<usize>,
        after: Option<usize>,
        limits: &Limits,
    ) -> Result<(), Refused> {
        let four = key.1.is_ipv4();
        let holder = self.sockets.entry(socket).or_default();
        let [old, new] = [before, after].map(|sources| sources.map_or(0, |n| charge(key.1, n)));
        let memory = holder.memory - old + new;
        let refused = if before.is_none() && four && holder.v4 >= limits.groups {
            Some(Refused::Many)
        } else if new > old && memory >= limits.memory {
            Some(match before {
                None if !four => Refused::Memory,
                _ => Refused::Many,
            })
        } else {
            None
        };
        if refused.is_none() {
            holder.memory = memory;
            let place = (key.1, key.0);
            match after {
                Some(_) => {
                    if holder.groups.insert(place) {
                        holder.v4 += usize::from(four);
                    }
                }
                None => {
                    holder.groups.remove(&place);
                    holder.v4 -= usize::from(four);
                }
            }
        }
        if holder.groups.is_empty() {
            self.sockets.remove(&socket);
        }
        refused.map_or(Ok(()), Err)
    }

    fn set(&mut self, socket: u64, key: Key, next: Option<Filter>, now: Instant) -> Option<bool> {
        let group = self.groups.entry(key).or_default();
        let was_joined = !group.members.is_empty();
        let tells = reportable(key);
        let nothing = Filter {
            include: true,
            sources: Vec::new(),
        };
        let old = tells.then(|| group.whole());
        group.set(socket, next);
        let new = tells.then(|| group.whole());
        let is_joined = !group.members.is_empty();
        if !is_joined {
            self.groups.remove(&key);
        }
        if let (Some(old), Some(new)) = (old, new) {
            debug_assert!(is_joined || new == nothing);
            if old != new {
                self.tell(key, &old, new, now);
            }
        }
        (was_joined != is_joined).then_some(is_joined)
    }

    /// The group of `socket` that comes after `last`, by group and then by
    /// interface, or the first one, and what the socket wants of it.
    pub fn group_after(&self, socket: u64, last: Option<Key>) -> Option<(Key, &Filter)> {
        let after = match last {
            Some((index, group)) => Bound::Excluded((group, index)),
            None => Bound::Unbounded,
        };
        let groups = &self.sockets.get(&socket)?.groups;
        let &(group, index) = groups.range((after, Bound::Unbounded)).next()?;
        let key = (index, group);
        Some((key, self.groups.get(&key)?.members.get(&socket)?))
    }

    /// Has `socket`, which is closed, leave one of its groups. Returns that
    /// and whether the interface left it too.
    pub fn leave_any(&mut self, socket: u64, now: Instant) -> Option<(Key, bool)> {
        let holder = self.sockets.get_mut(&socket)?;
        let Some((group, index)) = holder.groups.pop_first() else {
            self.sockets.remove(&socket);
            return None;
        };
        let key = (index, group);
        let left = self.set(socket, key, None, now);
        Some((key, left == Some(false)))
    }

    /// Forgets interface `index`, which is gone.
    pub fn forget(&mut self, index: u32) {
        for six in [false, true] {
            let range = from(index, six, None);
            while let Some((&key, _)) = self.groups.range(range).next() {
                let group = self.groups.remove(&key).unwrap_or_default();
                for (socket, filter) in group.members {
                    let Some(holder) = self.sockets.get_mut(&socket) else {
                        continue;
                    };
                    holder.memory -= charge(key.1, filter.sources.len());
                    holder.v4 -= usize::from(!six);
                    holder.groups.remove(&(key.1, index));
                    if holder.groups.is_empty() {
                        self.sockets.remove(&socket);
                    }
                }
            }
            while let Some((&key, _)) = self.pending.range(range).next() {
                self.take(key);
            }
            while let Some(&key) = self.last.range(range).next() {
                self.last.remove(&key);
            }
            self.routers.remove(&(index, six));
            self.asked.remove(&(index, six));
        }
    }

    /// Drops what is left to tell.
    pub fn end(&mut self) {
        self.pending.clear();
        self.due.clear();
        self.asked.clear();
    }

    /// When [`Memberships::expire`] has something to do.
    pub fn next(&self) -> Option<Instant> {
        if !self.asked.is_empty() {
            return Some(Instant::default());
        }
        self.due.first().map(|(at, _)| *at)
    }

    /// The version of the routers on interface `index`.
    pub fn version(&self, index: u32, six: bool, now: Instant) -> Version {
        self.routers
            .get(&(index, six))
            .map_or(Version::Sources, |router| router.version(now))
    }

    /// The filter of `socket` in `group` on interface `index`, or on the
    /// first where it is a member for zero.
    pub fn filter(&self, socket: u64, index: u32, group: IpAddr) -> Option<(u32, &Filter)> {
        let held = &self.sockets.get(&socket)?.groups;
        let index = match index {
            0 => {
                let (_, index) = held.range((group, 0)..=(group, u32::MAX)).next()?;
                *index
            }
            index => index,
        };
        let members = &self.groups.get(&(index, group))?.members;
        Some((index, members.get(&socket)?))
    }

    /// What is known of the routers of an interface in one family, for the one
    /// after `last` or the first one.
    pub fn router_after(&self, last: Option<(u32, bool)>) -> Option<((u32, bool), Router)> {
        let after = last.map_or(Bound::Unbounded, Bound::Excluded);
        let (place, router) = self.routers.range((after, Bound::Unbounded)).next()?;
        Some((*place, *router))
    }

    /// Has the reports to the routers of `place` be as `router` has it.
    pub fn hear_again(&mut self, place: (u32, bool), router: Router) {
        self.routers.insert(place, router);
    }

    /// The group after the one of `last`, or the first one, of which there is
    /// something in [`Memberships::less`] or [`Memberships::is_last`]. It may be
    /// one that has neither.
    pub fn told_after(&self, last: Option<Key>) -> Option<Key> {
        let after = (
            last.map_or(Bound::Unbounded, Bound::Excluded),
            Bound::Unbounded,
        );
        let pending = self.pending.range(after).next().map(|(key, _)| *key);
        let last = self.last.range(after).next().copied();
        match (pending, last) {
            (Some(one), Some(other)) => Some(one.min(other)),
            (one, other) => one.or(other),
        }
    }

    /// Whether the last report of the group of `key` to a router of an older
    /// version came from here.
    pub fn is_last(&self, key: Key) -> bool {
        self.last.contains(&key)
    }

    /// How often routers are still to be told that the interface wants less of
    /// the group of `key` than before, and the sources that it does not want any
    /// more, which may be there twice. Without any it tells all that it still
    /// wants, which is nothing if it left the group.
    pub fn less(&self, key: Key) -> Option<(u8, impl Iterator<Item = IpAddr> + '_)> {
        let changes = self.pending.get(&key)?.iter();
        let changes = changes
            .filter(|report| !report.answer)
            .filter(|report| matches!(report.record, Record::ToInclude | Record::Block));
        let repeats = changes.clone().map(|report| report.repeats).max()?;
        let blocked = changes.filter(|report| report.record == Record::Block);
        let sources = blocked.flat_map(|report| report.sources.iter().copied());
        Some((repeats, sources))
    }

    /// Goes on with what [`Memberships::is_last`] and [`Memberships::less`] said
    /// of the group of `key`. The sockets that are in it have joined it again by
    /// now, which routers are told of.
    pub fn tell_again(
        &mut self,
        key: Key,
        is_last: bool,
        less: Option<(u8, Vec<IpAddr>)>,
        now: Instant,
    ) {
        let group = self.groups.get(&key);
        if is_last && group.is_some() {
            self.last.insert(key);
        }
        let Some((repeats, mut sources)) = less.filter(|_| reportable(key)) else {
            return;
        };
        let filter = group.map_or_else(
            || Filter {
                include: true,
                sources: Vec::new(),
            },
            Group::whole,
        );
        let is_whole = sources.is_empty();
        let is_left = filter.include && filter.sources.is_empty();
        let is_old = self.version(key.0, key.1.is_ipv6(), now) != Version::Sources;
        // Those of an older version hear of whole groups alone, and whoever hears
        // that the interface wants all but some knows the rest by that.
        if !is_left && is_old || !filter.include {
            return;
        }
        let record = if is_whole {
            sources = filter.sources;
            Record::ToInclude
        } else {
            sources.retain(|source| !accepts(&filter, *source));
            sources.sort_unstable();
            sources.dedup();
            Record::Block
        };
        if record == Record::Block && sources.is_empty() {
            return;
        }
        let mut reports = self.take(key);
        reports.retain(|report| report.answer || !is_whole);
        reports.push(Pending {
            at: now + Duration::from_millis(1),
            repeats,
            record,
            sources,
            answer: false,
            partial: false,
        });
        self.put(key, reports);
    }

    /// Whether `socket` wants what `source` sends to the group of `key`;
    /// `None` if it is not a member.
    pub fn wants(&self, socket: u64, key: Key, source: IpAddr) -> Option<bool> {
        let filter = self.groups.get(&key)?.members.get(&socket)?;
        Some(filter.sources.contains(&source) == filter.include)
    }

    /// Whether any socket wants it.
    pub fn accepts(&self, key: Key, source: IpAddr) -> bool {
        self.groups
            .get(&key)
            .is_some_and(|group| group.accepts(source))
    }

    /// Some of the groups of interface `index` in one family and how many
    /// sockets are in each, from the one after `after`. There are no more if
    /// it returns none.
    pub fn list(&self, index: u32, six: bool, after: Option<IpAddr>) -> Vec<(IpAddr, usize)> {
        let groups = self.groups.range(from(index, six, after)).take(BATCH);
        groups
            .map(|((_, group), held)| (*group, held.members.len()))
            .collect()
    }

    /// Whether interface `index` is in more than `most` groups.
    pub fn exceeds(&self, index: u32, most: usize) -> bool {
        let count = |six| self.groups.range(from(index, six, None)).take(most + 1);
        count(false).chain(count(true)).nth(most).is_some()
    }

    /// Some sources of the groups of interface `index` in one family, from a
    /// group and a source on, `most` at most. With them comes where the next
    /// ones start, unless there are no more.
    pub fn sources(
        &self,
        index: u32,
        six: bool,
        first: Bound<[IpAddr; 2]>,
        most: usize,
    ) -> (Vec<Named>, Option<Bound<[IpAddr; 2]>>) {
        let mut all = Vec::new();
        let (start, end) = from(index, six, None);
        let start = match first {
            Bound::Unbounded => start,
            Bound::Included([group, _]) | Bound::Excluded([group, _]) => {
                Bound::Included((index, group))
            }
        };
        let zero = match six {
            true => Ipv6Addr::UNSPECIFIED.into(),
            false => Ipv4Addr::UNSPECIFIED.into(),
        };
        for (at, (&(_, group), held)) in self.groups.range((start, end)).enumerate() {
            if at == BATCH {
                return (all, Some(Bound::Included([group, zero])));
            }
            let start = match first {
                Bound::Included([first, source]) if first == group => Bound::Included(source),
                Bound::Excluded([first, source]) if first == group => Bound::Excluded(source),
                _ => Bound::Unbounded,
            };
            for (&source, &counts) in held.sources.range((start, Bound::Unbounded)) {
                if all.len() == most {
                    return (all, Some(Bound::Included([group, source])));
                }
                all.push(([group, source], counts));
            }
        }
        (all, None)
    }

    /// Takes out what is to be told of the group of `key`.
    fn take(&mut self, key: Key) -> Vec<Pending> {
        let reports = self.pending.remove(&key).unwrap_or_default();
        if let Some(at) = reports.iter().map(|report| report.at).min() {
            self.due.remove(&(at, key));
        }
        reports
    }

    fn put(&mut self, key: Key, reports: Vec<Pending>) {
        if let Some(at) = reports.iter().map(|report| report.at).min() {
            self.due.insert((at, key));
            self.pending.insert(key, reports);
        }
    }

    /// Has routers told that an interface wants `new` of a group and not
    /// `old` any more.
    fn tell(&mut self, key: Key, old: &Filter, new: Filter, at: Instant) {
        let router = self.routers.entry((key.0, key.1.is_ipv6())).or_default();
        let version = router.version(at);
        let mut repeats = router.repeats();
        let leaving = new.include && new.sources.is_empty();
        let was_last = leaving && self.last.remove(&key);
        // Retransmit a pending mode change with the latest source list.
        // Otherwise keep outstanding deltas whose sources still agree
        // with the new filter. A contrary change supersedes just that
        // source, not the other records in the retransmit window.
        let mut mode_change = old.include != new.include;
        let mut reports = self.take(key);
        reports.retain_mut(|r| {
            if r.answer {
                if leaving {
                    return false;
                }
                if r.partial {
                    r.sources.retain(|s| accepts(&new, *s));
                    return !r.sources.is_empty();
                }
                r.record = standing(&new);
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
                .retain(|s| accepts(&new, *s) == (r.record == Record::Allow));
            !r.sources.is_empty()
        });
        let silent = match version {
            Version::Sources => false,
            _ if leaving => {
                repeats = 1;
                !was_last || version == Version::Igmp1
            }
            _ => !old.include || !old.sources.is_empty(),
        };
        if silent {
            return self.put(key, reports);
        }
        let report = |record, sources| Pending {
            at: at + Duration::from_millis(1),
            repeats,
            record,
            sources,
            answer: false,
            partial: false,
        };
        let mut whole = version != Version::Sources || mode_change;
        if !whole {
            let added = |a: &Filter, b: &Filter| {
                let missing = |source: &&IpAddr| b.sources.binary_search(source).is_err();
                a.sources
                    .iter()
                    .filter(missing)
                    .copied()
                    .collect::<Vec<_>>()
            };
            let (allow, block) = if new.include {
                (&new, old)
            } else {
                (old, &new)
            };
            for (record, list) in [
                (Record::Allow, added(allow, block)),
                (Record::Block, added(block, allow)),
            ] {
                if !list.is_empty() {
                    reports.push(report(record, list));
                }
            }
            let changes = reports.iter().filter(|report| !report.answer);
            whole = changes.map(|report| report.sources.len()).sum::<usize>() > MAX_PARTIAL;
        }
        if whole {
            reports.retain(|report| report.answer || version != Version::Sources);
            let record = if new.include {
                Record::ToInclude
            } else {
                Record::ToExclude
            };
            reports.push(report(record, new.sources));
        }
        self.put(key, reports);
    }

    /// Takes a message that came to interface `index`.
    pub fn input(
        &mut self,
        index: u32,
        six: bool,
        message: Message,
        now: Instant,
        random: &mut dyn FnMut() -> u64,
    ) {
        let query = match message {
            Message::Report(group) => {
                if self.version(index, six, now) != Version::Sources {
                    self.last.remove(&(index, group));
                    self.take((index, group));
                }
                return;
            }
            Message::Query(query) => query,
        };
        self.hear(index, six, &query, now);
        if !query.group.is_unspecified() {
            return self.answer(
                (index, query.group),
                query.delay,
                &query.sources,
                now,
                random,
            );
        }
        // One that is being answered serves for this one too.
        if let alloc::collections::btree_map::Entry::Vacant(asked) = self.asked.entry((index, six))
        {
            asked.insert(Asked {
                delay: query.delay,
                after: None,
            });
            self.go_on((index, six), now, random);
        }
    }

    /// Learns of the routers from their query.
    fn hear(&mut self, index: u32, six: bool, query: &Query, now: Instant) {
        let router = self.routers.entry((index, six)).or_default();
        let interval = if router.interval.is_zero() {
            Duration::from_secs(125)
        } else {
            router.interval
        };
        let until = now + interval * u32::from(router.repeats()) + query.delay;
        match query.version {
            Version::Igmp1 => router.v1 = until,
            Version::Legacy => router.legacy = until,
            Version::Sources => {
                router.robustness = query.robustness;
                router.interval = query.interval;
            }
        }
    }

    /// Has the next groups answer a query about all of them.
    fn go_on(&mut self, place: (u32, bool), now: Instant, random: &mut dyn FnMut() -> u64) {
        let Some(asked) = self.asked.get_mut(&place) else {
            return;
        };
        let range = from(place.0, place.1, asked.after);
        let groups = self.groups.range(range).take(BATCH);
        let groups: Vec<Key> = groups.map(|(key, _)| *key).collect();
        let delay = asked.delay;
        match groups.last() {
            Some(last) if groups.len() == BATCH => asked.after = Some(last.1),
            _ => {
                self.asked.remove(&place);
            }
        }
        for key in groups {
            self.answer(key, delay, &[], now, random);
        }
    }

    /// Has the group of `key` answer a query about it, or about `sources` in
    /// it, within `most`.
    fn answer(
        &mut self,
        key: Key,
        most: Duration,
        sources: &[IpAddr],
        now: Instant,
        random: &mut dyn FnMut() -> u64,
    ) {
        let Some(group) = self.groups.get(&key).filter(|_| reportable(key)) else {
            return;
        };
        let filter = group.whole();
        let wanted = sources.iter().filter(|source| accepts(&filter, **source));
        let wanted: Vec<IpAddr> = wanted.copied().collect();
        if wanted.is_empty() && !sources.is_empty() {
            return;
        }
        let deadline = now + delay(most, random);
        let mut reports = self.take(key);
        let old = reports.iter().position(|report| report.answer);
        let mut answer = match old {
            Some(old) => reports.swap_remove(old),
            None => Pending {
                at: deadline,
                repeats: 1,
                record: Record::Include,
                sources: Vec::new(),
                answer: true,
                partial: !sources.is_empty(),
            },
        };
        answer.at = answer.at.min(deadline);
        if answer.partial {
            answer.sources.extend(wanted);
            answer.sources.sort_unstable();
            answer.sources.dedup();
            answer.partial = !sources.is_empty() && answer.sources.len() <= MAX_PARTIAL;
        }
        if !answer.partial {
            answer.record = standing(&filter);
            answer.sources = filter.sources;
        }
        reports.push(answer);
        self.put(key, reports);
    }

    /// Goes on with what is due, and returns the reports to send. More may be
    /// due after it, as [`Memberships::next`] says.
    pub fn expire(&mut self, now: Instant, random: &mut dyn FnMut() -> u64) -> Vec<Told> {
        let mut told = Vec::new();
        for _ in 0..BATCH {
            let Some(&(_, key)) = self.due.first().filter(|(at, _)| *at <= now) else {
                break;
            };
            let version = self.version(key.0, key.1.is_ipv6(), now);
            let mut later = Vec::new();
            for mut report in self.take(key) {
                if report.at > now {
                    later.push(report);
                    continue;
                }
                if version != Version::Sources && report.record != Record::ToInclude {
                    self.last.insert(key);
                }
                told.push(Told {
                    key,
                    version,
                    record: report.record,
                    sources: report.sources.clone(),
                });
                if report.repeats > 1 {
                    report.repeats -= 1;
                    let within = if version == Version::Sources { 1 } else { 10 };
                    report.at = now + delay(Duration::from_secs(within), random);
                    later.push(report);
                }
            }
            self.put(key, later);
        }
        if let Some((&place, _)) = self.asked.first_key_value() {
            self.go_on(place, now, random);
        }
        told
    }
}

#[cfg(test)]
mod tests;
