//! The sets of nfnetlink's ipset subsystem. A name and index keep their
//! place across a swap. Each CPU has the contents of that place, the answer
//! to its last lookup and the prefixes there are to try. A change makes all
//! of that stale with one store. Misses go to one part of a keyed hash
//! table.
//!
//! The namespace's ruleset writer serializes commands and the installation
//! of rules. Packets can change a set at any time.

use abi::Errno;
use alloc::{
    boxed::Box,
    collections::{BTreeMap, LinkedList},
    sync::Arc,
    vec::Vec,
};
use core::sync::atomic::{
    AtomicU64, AtomicUsize,
    Ordering::{Acquire, Relaxed, Release},
};
use net::{hash::Secret, map::Map, pieces::Pieces};

use crate::lock::{Lock, PerCpu};

mod netlink;
mod packet;
mod record;
pub use netlink::{Dump, Reply, SUBSYSTEM};
pub(crate) use packet::{flag, Options, Selector, INVERTED};
pub(crate) use record::{name, Reader as Recorded};

type Result<T> = core::result::Result<T, i32>;
const MEMORY: i32 = Errno::ENOMEM as i32;

/// ipset's own errors, above the system's. Those from 4352 on are numbered
/// by each type of set for itself.
mod error {
    pub const PROTOCOL: i32 = 4097;
    pub const FIND_TYPE: i32 = 4098;
    pub const MAX_SETS: i32 = 4099;
    pub const BUSY: i32 = 4100;
    pub const EXIST_SETNAME2: i32 = 4101;
    pub const TYPE_MISMATCH: i32 = 4102;
    pub const EXIST: i32 = 4103;
    pub const INVALID_CIDR: i32 = 4104;
    pub const INVALID_NETMASK: i32 = 4105;
    pub const INVALID_FAMILY: i32 = 4106;
    pub const TIMEOUT: i32 = 4107;
    pub const REFERENCED: i32 = 4108;
    pub const IPADDR_IPV4: i32 = 4109;
    pub const IPADDR_IPV6: i32 = 4110;
    pub const COUNTER: i32 = 4111;
    pub const COMMENT: i32 = 4112;
    pub const INVALID_MARKMASK: i32 = 4113;
    pub const SKBINFO: i32 = 4114;
    pub const BITMASK_NETMASK_EXCL: i32 = 4115;

    pub const HASH_FULL: i32 = 4352;
    pub const HASH_ELEM: i32 = 4353;
    pub const INVALID_PROTO: i32 = 4354;
    pub const MISSING_PROTO: i32 = 4355;
    pub const HASH_RANGE_UNSUPPORTED: i32 = 4356;
    pub const HASH_RANGE: i32 = 4357;

    pub const BITMAP_RANGE: i32 = 4352;
    pub const BITMAP_RANGE_SIZE: i32 = 4353;

    pub const LIST_NAME: i32 = 4352;
    pub const LIST_LOOP: i32 = 4353;
    pub const LIST_BEFORE: i32 = 4354;
    pub const LIST_NAMEREF: i32 = 4355;
    pub const LIST_FULL: i32 = 4356;
    pub const LIST_REF_EXIST: i32 = 4357;
}
use error::{EXIST, PROTOCOL};

/// The flags of sets and elements.
const BEFORE: u32 = 1;
const PHYSDEV: u32 = 2;
const NOMATCH: u32 = 4;
const COUNTERS: u32 = 8;
const COMMENT: u32 = 16;
const FORCE: u32 = 32;
const SKBINFO: u32 = 64;
const WILDCARD: u32 = 128;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Field {
    Ip,
    Net,
    Port,
    Mac,
    Mark,
    Iface,
    Name,
}
use Field::*;

struct Kind {
    name: &'static [u8],
    revision: u8,
    fields: &'static [Field],
}

const fn kind(name: &'static [u8], revision: u8, fields: &'static [Field]) -> Kind {
    Kind {
        name,
        revision,
        fields,
    }
}

static KINDS: &[Kind] = &[
    kind(b"hash:ip", 6, &[Ip]),
    kind(b"hash:net", 7, &[Net]),
    kind(b"hash:ip,port", 7, &[Ip, Port]),
    kind(b"hash:net,port", 8, &[Net, Port]),
    kind(b"hash:ip,port,ip", 6, &[Ip, Port, Ip]),
    kind(b"hash:ip,port,net", 8, &[Ip, Port, Net]),
    kind(b"hash:net,net", 4, &[Net, Net]),
    kind(b"hash:net,iface", 8, &[Net, Iface]),
    kind(b"hash:mac", 1, &[Mac]),
    kind(b"hash:ip,mark", 3, &[Ip, Mark]),
    kind(b"bitmap:ip", 3, &[Ip]),
    kind(b"bitmap:ip,mac", 3, &[Ip, Mac]),
    kind(b"bitmap:port", 3, &[Port]),
    kind(b"list:set", 3, &[Name]),
];

#[derive(Clone)]
struct Config {
    kind: &'static Kind,
    family: u8,
    revision: u8,
    flags: u32,
    timeout: Option<u32>,
    max: u32,
    hashsize: u32,
    bucketsize: u8,
    initval: u32,
    netmask: u8,
    mask: u128,
    markmask: u32,
    range: Option<(u32, u32)>,
}

impl Config {
    fn width(&self) -> u8 {
        if self.family == 10 {
            128
        } else {
            32
        }
    }
    fn fields(&self) -> &'static [Field] {
        self.kind.fields
    }
    fn list(&self) -> bool {
        self.fields() == [Name]
    }
    fn bitmap(&self) -> bool {
        self.range.is_some()
    }
    fn normalize(&self, key: &mut Key) -> Result<()> {
        if let Some((lo, hi)) = self.range {
            let index = if self.fields() == [Port] {
                key.port.into()
            } else {
                key.ip[0] as u32
            };
            if !(lo..=hi).contains(&index) {
                return Err(error::BITMAP_RANGE);
            }
        }
        if matches!(self.fields()[0], Ip | Net) {
            key.ip[0] &= self.mask;
        }
        key.mark &= self.markmask;
        if !self.bitmap()
            && key.ip[0] == 0
            && (self.fields() == [Ip]
                || self.fields() == [Mac]
                || (self.fields() == [Ip, Mark] && key.mark == 0))
        {
            return Err(error::HASH_ELEM);
        }
        Ok(())
    }
}

fn mask(bits: u8, width: u8) -> u128 {
    u128::MAX.checked_shl((width - bits) as u32).unwrap_or(0)
}

/// A zero length means a host field. Networks and interface wildcards
/// carry their lengths so a more specific entry can take precedence.
#[derive(Clone, Copy, Default, Eq, PartialEq, Ord, PartialOrd)]
struct Prefix([u8; 2], u8);

#[derive(Clone, Copy, Default, Eq, PartialEq)]
struct Key {
    ip: [u128; 2],
    mark: u32,
    port: u16,
    proto: u8,
    prefix: Prefix,
}

impl Key {
    fn masked(mut self, prefix: Prefix, width: u8) -> Key {
        self.prefix = prefix;
        for (ip, bits) in self.ip.iter_mut().zip(prefix.0) {
            if bits != 0 {
                *ip &= mask(bits - 1, width);
            }
        }
        if prefix.1 != 0 {
            self.ip[1] &= mask(prefix.1, 128);
        }
        self
    }

    fn hash(&self, secret: Secret) -> u64 {
        let [a, b] = self.ip;
        let Prefix([x, y], z) = self.prefix;
        secret.hash(&[
            a as u64,
            (a >> 64) as u64,
            b as u64,
            (b >> 64) as u64,
            u64::from(self.mark) << 32
                | u64::from(self.port) << 16
                | u64::from(self.proto) << 8
                | u64::from(x),
            u64::from(y) << 8 | u64::from(z),
        ])
    }
}

#[derive(Default, Clone, Copy)]
pub(crate) struct Skb {
    pub mark: u64,
    pub priority: u32,
    pub queue: u16,
}

#[derive(Default)]
struct Extension {
    packets: AtomicU64,
    bytes: AtomicU64,
    comment: Box<[u8]>,
    skb: Skb,
}

#[derive(Default)]
struct Element {
    key: Key,
    expires: u64,
    flags: u32,
    extra: Option<Box<Extension>>,
    // bitmap:ip,mac indexes only the IP, and can learn the MAC later.
    mac: AtomicU64,
}

impl Element {
    fn expired(&self, now: u64) -> bool {
        self.expires != 0 && self.expires <= now
    }
    fn cost(&self) -> usize {
        160 + self.extra.as_ref().map_or(0, |e| 96 + e.comment.len())
    }
}

fn expires(now: u64, seconds: u32) -> u64 {
    if seconds == 0 {
        0
    } else {
        now.saturating_add(u64::from(seconds) * 1_000_000_000)
    }
}

/// Rules, set headers and elements share the namespace's allowance.
#[derive(Default)]
struct Budget {
    used: AtomicUsize,
    /// How many elements time out.
    timed: AtomicUsize,
}

impl Budget {
    fn change(&self, old: usize, new: usize, limit: usize) -> Result<()> {
        if new <= old {
            self.used.fetch_sub(old - new, Relaxed);
            return Ok(());
        }
        self.used
            .try_update(Relaxed, Relaxed, |used| {
                used.checked_add(new - old).filter(|&n| n <= limit)
            })
            .map(|_| ())
            .map_err(|_| MEMORY)
    }
}

/// What else of the namespace is counted with its rules and sets.
#[derive(Clone)]
pub(crate) struct Allowance {
    budget: Arc<Budget>,
    limit: usize,
}

impl Allowance {
    /// Counts `bytes` for as long as what this returns is there, or fails
    /// when it is too much.
    pub fn charge(&self, bytes: usize) -> Option<Charge> {
        self.budget.change(0, bytes, self.limit).ok()?;
        Some(Charge {
            allowance: self.clone(),
            bytes,
        })
    }
}

impl Allowance {
    /// Counts `bytes` even if that is too much, for what the kernel before had.
    pub fn must_charge(&self, bytes: usize) -> Charge {
        self.budget.used.fetch_add(bytes, Relaxed);
        Charge {
            allowance: self.clone(),
            bytes,
        }
    }
}

pub(crate) struct Charge {
    allowance: Allowance,
    bytes: usize,
}

impl Charge {
    /// Counts `bytes` instead, or says that it is too much and changes
    /// nothing. Less is never too much.
    pub fn resize(&mut self, bytes: usize) -> bool {
        let Allowance { budget, limit } = &self.allowance;
        let fits = budget.change(self.bytes, bytes, *limit).is_ok();
        if fits {
            self.bytes = bytes;
        }
        fits
    }

    /// Counts `bytes` instead even if that is too much, for what the kernel
    /// before had.
    pub fn must_resize(&mut self, bytes: usize) {
        let used = &self.allowance.budget.used;
        used.fetch_add(bytes, Relaxed);
        used.fetch_sub(self.bytes, Relaxed);
        self.bytes = bytes;
    }
}

impl Drop for Charge {
    fn drop(&mut self) {
        self.allowance.budget.used.fetch_sub(self.bytes, Relaxed);
    }
}

#[derive(Default)]
struct State {
    count: u32,
    /// How many of them time out.
    timed: usize,
    cost: usize,
    prefixes: BTreeMap<Prefix, usize>,
    members: Pieces<Arc<(Named, Element)>>,
}

struct Set {
    config: Config,
    secret: Secret,
    limit: usize,
    budget: Arc<Budget>,
    state: Lock<State>,
    parts: Box<[Lock<Map<Element>>]>,
    generation: AtomicU64,
}

impl Drop for Set {
    fn drop(&mut self) {
        let state = self.state.get_mut();
        self.budget.used.fetch_sub(state.cost, Relaxed);
        self.budget.timed.fetch_sub(state.timed, Relaxed);
    }
}

impl Set {
    fn new(
        config: Config,
        secret: Secret,
        budget: Arc<Budget>,
        limit: usize,
        cpus: usize,
    ) -> Result<Arc<Self>> {
        let parts = if config.list() {
            0
        } else {
            // Use the requested hash geometry to size the directory.
            // Each part grows independently as its elements come in.
            (config.hashsize / u32::from(config.bucketsize.next_power_of_two())).clamp(16, 1024)
                as usize
        };
        let cost = 2048 + parts * 64 + cpus * 192;
        budget.change(0, cost, limit)?;
        Ok(Arc::new(Set {
            config,
            secret,
            budget,
            limit,
            state: Lock::new(State {
                cost,
                ..State::default()
            }),
            parts: (0..parts).map(|_| Lock::default()).collect(),
            generation: AtomicU64::new(1),
        }))
    }

    fn part(&self, hash: u64) -> &Lock<Map<Element>> {
        &self.parts[(hash >> 32) as usize & (self.parts.len() - 1)]
    }

    /// Adds an element that was in the set of the kernel before.
    fn put(&self, element: Element) -> Result<()> {
        let key = element.key;
        let hash = key.hash(self.secret);
        let mut state = self.state.lock();
        let mut map = self.part(hash).lock();
        if map.get(hash, |e| e.key == key).is_some() {
            return Err(EXIST);
        }
        self.hold(&mut state, &element);
        map.insert(hash, element);
        Ok(())
    }

    /// Counts an element that comes in, however much there is.
    fn hold(&self, state: &mut State, e: &Element) {
        if e.key.prefix != Prefix::default() {
            *state.prefixes.entry(e.key.prefix).or_default() += 1;
        }
        state.count += 1;
        state.cost += e.cost();
        self.budget.used.fetch_add(e.cost(), Relaxed);
        self.count_timed(state, None, Some(e));
    }

    /// Counts `new`, if it times out, in the place of `old`. Returns whether
    /// nothing else in the namespace's sets does.
    fn count_timed(&self, state: &mut State, old: Option<&Element>, new: Option<&Element>) -> bool {
        let is_timed = |e: Option<&Element>| e.is_some_and(|e| e.expires != 0);
        let timed = &self.budget.timed;
        match (is_timed(old), is_timed(new)) {
            (false, true) => {
                state.timed += 1;
                timed.fetch_add(1, Relaxed) == 0
            }
            (true, false) => {
                state.timed -= 1;
                timed.fetch_sub(1, Relaxed);
                false
            }
            _ => false,
        }
    }

    fn forget(&self, state: &mut State, e: &Element) {
        if let Some(n) = state.prefixes.get_mut(&e.key.prefix) {
            *n -= 1;
            if *n == 0 {
                state.prefixes.remove(&e.key.prefix);
            }
        }
        state.count -= 1;
        state.cost -= e.cost();
        self.budget.used.fetch_sub(e.cost(), Relaxed);
        self.count_timed(state, Some(e), None);
    }

    fn purge(&self, now: u64, flush: bool) {
        if self.config.list() {
            let mut state = self.state.lock();
            let mut members = core::mem::take(&mut state.members);
            members.retain(|member| {
                let (_, e) = &**member;
                if flush || e.expired(now) {
                    self.forget(&mut state, e);
                    false
                } else {
                    true
                }
            });
            state.members = members;
        }
        self.purge_parts(now, flush, 0, 1);
    }

    fn purge_parts(&self, now: u64, flush: bool, start: usize, step: usize) {
        for part in self.parts.iter().skip(start).step_by(step) {
            let mut state = self.state.lock();
            let mut map = part.lock();
            map.retain(|e| {
                if flush || e.expired(now) {
                    self.forget(&mut state, e);
                    false
                } else {
                    true
                }
            });
            map.compact();
            self.generation.fetch_add(1, Release);
        }
    }

    /// Adds an element or takes it out. Returns whether it is the only one in the
    /// namespace's sets that times out.
    fn change(&self, element: Element, add: bool, exist: bool, now: u64) -> Result<bool> {
        let key = element.key;
        let hash = key.hash(self.secret);
        let mut state = self.state.lock();
        let mut map = self.part(hash).lock();
        let same = |e: &Element| e.key == key;
        if let Some(old) = map.get(hash, same) {
            if !old.expired(now) && add && !exist {
                return Err(EXIST);
            }
            if !old.expired(now)
                && !add
                && element.mac.load(Relaxed) != 0
                && element.mac.load(Relaxed) != old.mac.load(Relaxed)
            {
                return if exist { Ok(false) } else { Err(EXIST) };
            }
            if add && !old.expired(now) {
                if let (Some(a), Some(b)) = (&element.extra, &old.extra) {
                    if a.packets.load(Relaxed) == u64::MAX {
                        a.packets.store(b.packets.load(Relaxed), Relaxed);
                    }
                    if a.bytes.load(Relaxed) == u64::MAX {
                        a.bytes.store(b.bytes.load(Relaxed), Relaxed);
                    }
                }
            }
        }
        let mut old = map.remove(hash, same);
        if !add {
            let found = old.as_ref().is_some_and(|e| !e.expired(now));
            if let Some(e) = old {
                self.forget(&mut state, &e);
                map.compact();
                self.generation.fetch_add(1, Release);
            }
            return if found || exist {
                Ok(false)
            } else {
                Err(EXIST)
            };
        }
        if old.is_none() && state.count >= self.config.max {
            if self.config.flags & FORCE == 0 {
                return Err(error::HASH_FULL);
            }
            drop(map);
            // Start in a part chosen by the incoming key's secret hash.
            let start = hash as usize & (self.parts.len() - 1);
            for part in self.parts[start..].iter().chain(&self.parts[..start]) {
                let mut part = part.lock();
                let victim = part.iter().next().map(|e| e.key);
                if let Some(k) = victim {
                    old = part.remove(k.hash(self.secret), |e| e.key == k);
                    part.compact();
                    break;
                }
            }
            map = self.part(hash).lock();
        }
        let cost = element.cost();
        let before = old.as_ref().map_or(0, Element::cost);
        if let Err(error) = self.budget.change(before, cost, self.limit) {
            drop(map);
            if let Some(e) = old {
                let h = e.key.hash(self.secret);
                self.part(h).lock().insert(h, e);
            }
            return Err(error);
        }
        let is_first = self.count_timed(&mut state, old.as_ref(), Some(&element));
        if let Some(e) = old {
            if let Some(n) = state.prefixes.get_mut(&e.key.prefix) {
                *n -= 1;
                if *n == 0 {
                    state.prefixes.remove(&e.key.prefix);
                }
            }
        } else {
            state.count += 1;
        }
        if key.prefix != Prefix::default() {
            *state.prefixes.entry(key.prefix).or_default() += 1;
        }
        state.cost = state.cost - before + cost;
        if let Some(e) = &element.extra {
            for count in [&e.packets, &e.bytes] {
                let _ = count.compare_exchange(u64::MAX, 0, Relaxed, Relaxed);
            }
        }
        map.insert(hash, element);
        self.generation.fetch_add(1, Release);
        Ok(is_first)
    }
}

#[derive(Default)]
struct Local {
    set: Option<Arc<Set>>,
    /// What the last lookup found, and the prefixes in the set from the
    /// most specific on, each with the generation it is of.
    last: Option<(u64, Key, bool)>,
    prefixes: Option<(u64, Vec<Prefix>)>,
}

/// A rule or a list holds a reference to a slot, even through a swap.
pub(crate) struct Slot {
    local: PerCpu<Lock<Local>>,
    dumps: AtomicUsize,
    index: u16,
}

impl Slot {
    fn publish(&self, set: &Arc<Set>) {
        for local in self.local.iter() {
            *local.lock() = Local {
                set: Some(set.clone()),
                ..Local::default()
            };
        }
    }
    fn get(&self) -> Arc<Set> {
        self.local
            .own()
            .lock()
            .set
            .as_ref()
            .expect("published set")
            .clone()
    }
}

#[derive(Clone)]
struct Named {
    name: Box<[u8]>,
    slot: Arc<Slot>,
}

#[derive(Default)]
pub struct Sets {
    slots: Lock<Pieces<Option<Named>>>,
    budget: Arc<Budget>,
}

impl Sets {
    pub fn is_empty(&self) -> bool {
        self.slots.lock().iter().all(Option::is_none)
    }

    pub(crate) fn available(&self, old: usize, limit: usize) -> usize {
        limit.saturating_sub(self.budget.used.load(Relaxed).saturating_sub(old))
    }

    /// The namespace's, where all of it together may take `limit`.
    pub(crate) fn allowance(&self, limit: usize) -> Allowance {
        Allowance {
            budget: self.budget.clone(),
            limit,
        }
    }

    /// What all sets and lists count for.
    pub(crate) fn used(&self) -> usize {
        self.budget.used.load(Relaxed)
    }

    pub(crate) fn rules(&self, old: usize, new: usize, limit: usize) -> bool {
        self.budget.change(old, new, limit).is_ok()
    }
    pub(crate) fn at(&self, index: u16) -> Option<Arc<Slot>> {
        Some(
            self.slots
                .lock()
                .get(index as usize)?
                .as_ref()?
                .slot
                .clone(),
        )
    }
    fn find(&self, name: &[u8]) -> Option<Arc<Slot>> {
        self.slots
            .lock()
            .iter()
            .flatten()
            .find(|entry| entry.name.as_ref() == name)
            .map(|entry| entry.slot.clone())
    }
    /// How many elements time out, which [`Sets::sweep`] then takes out.
    pub fn timed(&self) -> usize {
        self.budget.timed.load(Relaxed)
    }

    /// A sixteenth of each timed table per tick. Lookups always check the
    /// exact deadline, even before this returns the space.
    pub fn sweep(&self, now: net::Instant, turn: usize) {
        if self.timed() == 0 {
            return;
        }
        let count = self.slots.lock().len();
        for i in 0..count {
            let Some(set) = self
                .slots
                .lock()
                .get(i)
                .and_then(Option::as_ref)
                .map(|e| e.slot.get())
            else {
                continue;
            };
            if set.config.timeout.is_none() {
                continue;
            }
            if set.config.list() {
                set.purge(now.0, false)
            } else {
                set.purge_parts(now.0, false, turn % 16, 16)
            }
        }
    }

    pub fn clear(&self) {
        let slots = core::mem::take(&mut *self.slots.lock());
        drop(slots);
    }
}
