//! The lists of the iptables match `recent`: addresses that packets came
//! from or went to, each with the times of the last ones.
//!
//! A rule keeps its list. Rules that give the same name share one, which
//! goes with the last of them. A packet takes the lock of the list for one
//! lookup and one change. What a new address needs is allocated before that
//! and what an old one had is freed after it, as interrupts are masked in
//! between. The lock of the names is for who loads and drops rules and for
//! who reads the directory.

use alloc::{
    boxed::Box,
    string::String,
    sync::{Arc, Weak},
    vec::Vec,
};
use core::{
    fmt::Write,
    net::{IpAddr, Ipv6Addr},
    sync::atomic::{AtomicU64, Ordering::Relaxed},
};

use abi::Errno;
use net::{hash::Secret, Instant};

use crate::{
    conntrack::tuple,
    ipset::{Allowance, Charge},
    lock::Lock,
};

mod record;

pub(crate) use record::{name, Reader as Recorded, SUBSYSTEM};

/// The most addresses of a list, `ip_list_tot`. Neither this nor the next one
/// ever gets lower, for the sake of [records](crate::record).
pub const MOST: usize = 100;
/// The most packets of an address that a rule counts, with one that is not
/// one of them.
pub(crate) const MOST_TIMES: u32 = 65536;
/// The packets of an address that a list has room for unless a rule counts
/// further.
const PACKETS: u32 = 32;
/// No place in a list.
const NONE: u8 = u8::MAX;
const HEADS: usize = (MOST + 1).next_power_of_two();
/// The most times that are copied with the lock held once.
const PIECE: usize = 256;
/// The longest command that a write to a list has.
const COMMAND: usize = 48;

/// `XT_RECENT_*`
pub(crate) mod flag {
    pub const CHECK: u8 = 1;
    pub const SET: u8 = 2;
    pub const UPDATE: u8 = 4;
    pub const REMOVE: u8 = 8;
    pub const TTL: u8 = 16;
    pub const REAP: u8 = 32;
    pub const ALL: u8 = 63;
}

/// What a rule asks of its list.
#[derive(Clone, Copy, Default)]
pub(crate) struct Question {
    pub flags: u8,
    pub inverted: bool,
    /// How long ago a packet may have been to count, or zero.
    pub seconds: u32,
    /// How many must count, where zero is as good as one.
    pub hits: u32,
}

impl Question {
    fn has(&self, flag: u8) -> bool {
        self.flags & flag != 0
    }
}

/// The times of an address's packets in milliseconds, of which the oldest
/// gives way to a new one when there is no more room.
struct Times {
    list: Vec<u64>,
    /// Where the next one goes.
    next: u32,
    _charge: Charge,
}

impl Times {
    fn new(room: usize, allowance: &Allowance) -> Option<Times> {
        let charge = allowance.charge(room * size_of::<u64>())?;
        let mut list = Vec::new();
        list.try_reserve_exact(room).ok()?;
        Some(Times {
            list,
            next: 0,
            _charge: charge,
        })
    }

    fn add(&mut self, now: u64, room: u32) {
        let at = self.next as usize % room as usize;
        match self.list.get_mut(at) {
            Some(old) => *old = now,
            None => self.list.push(now),
        }
        self.next = at as u32 + 1;
    }

    fn last(&self) -> u64 {
        self.list[self.next as usize - 1]
    }
}

/// An address of a family, as [`tuple::Address`].
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Key {
    address: [u8; 16],
    v6: bool,
}

impl Key {
    pub fn new(address: IpAddr) -> Key {
        Key {
            address: tuple::address(address).to_ne_bytes(),
            v6: address.is_ipv6(),
        }
    }

    /// Its bytes in a record, and whether it is of IPv6.
    pub(crate) fn parts(self) -> ([u8; 16], bool) {
        (self.address, self.v6)
    }

    pub(crate) fn of_parts(address: [u8; 16], v6: bool) -> Key {
        Key { address, v6 }
    }

    pub fn masked(self, mask: [u8; 16]) -> Key {
        let mask = match self.v6 {
            true => u128::from_be_bytes(mask),
            false => u32::from_be_bytes([mask[0], mask[1], mask[2], mask[3]]).into(),
        };
        let address = u128::from_ne_bytes(self.address) & mask;
        Key {
            address: address.to_ne_bytes(),
            ..self
        }
    }
}

/// A place for an address, which has times while it is in use.
struct Slot {
    key: Key,
    times: Option<Times>,
    ttl: u8,
    /// The next one with the same hash, or the next that is not in use.
    next: u8,
    older: u8,
    newer: u8,
}

struct Entries {
    /// How many times an address has room for, a power of two.
    room: u32,
    count: usize,
    /// The first place of each hash.
    heads: [u8; HEADS],
    /// Has no room before the first address comes, then for all of them.
    slots: Vec<Slot>,
    charge: Option<Charge>,
    unused: u8,
    oldest: u8,
    newest: u8,
}

/// What a new address needs and there was none of under the lock.
#[derive(Default)]
struct Spare {
    slots: Option<(Vec<Slot>, Charge)>,
    times: Option<Times>,
}

impl Spare {
    /// Allocates for `room` times, and places for a list that `is_new`, or
    /// fails when there is no memory.
    fn fill(&mut self, (room, is_new): (u32, bool), allowance: &Allowance) -> Option<()> {
        if is_new && self.slots.is_none() {
            let charge = allowance.charge(MOST * size_of::<Slot>())?;
            let mut slots = Vec::new();
            slots.try_reserve_exact(MOST).ok()?;
            self.slots = Some((slots, charge));
        }
        self.times = Some(Times::new(room as usize, allowance)?);
        Some(())
    }
}

impl Entries {
    fn new(room: u32) -> Entries {
        Entries {
            room,
            count: 0,
            heads: [NONE; HEADS],
            slots: Vec::new(),
            charge: None,
            unused: NONE,
            oldest: NONE,
            newest: NONE,
        }
    }

    /// What a new address needs.
    fn wants(&self) -> (u32, bool) {
        (self.room, self.slots.capacity() == 0)
    }

    fn times(&mut self, at: u8) -> &mut Times {
        let times = &mut self.slots[usize::from(at)].times;
        times.as_mut().expect("a place in use")
    }

    /// The address with this hash, and with `ttl` unless either is zero.
    fn find(&self, head: usize, key: Key, ttl: u8) -> Option<u8> {
        let mut at = self.heads[head];
        while let Some(slot) = self.slots.get(usize::from(at)) {
            if slot.key == key && (ttl == 0 || slot.ttl == 0 || slot.ttl == ttl) {
                return Some(at);
            }
            at = slot.next;
        }
        None
    }

    /// Takes the place out of the order of use.
    fn unlink(&mut self, at: u8) {
        let Slot { older, newer, .. } = self.slots[usize::from(at)];
        match self.slots.get_mut(usize::from(older)) {
            Some(slot) => slot.newer = newer,
            None => self.oldest = newer,
        }
        match self.slots.get_mut(usize::from(newer)) {
            Some(slot) => slot.older = older,
            None => self.newest = older,
        }
    }

    /// Makes the place the last one used.
    fn link(&mut self, at: u8) {
        let older = core::mem::replace(&mut self.newest, at);
        match self.slots.get_mut(usize::from(older)) {
            Some(slot) => slot.newer = at,
            None => self.oldest = at,
        }
        let slot = &mut self.slots[usize::from(at)];
        (slot.older, slot.newer) = (older, NONE);
    }

    fn seen(&mut self, at: u8, now: u64) {
        let room = self.room;
        self.times(at).add(now, room);
        self.unlink(at);
        self.link(at);
    }

    /// Takes an address out, and returns its times to be freed.
    fn remove(&mut self, at: u8, secret: &Secret) -> Option<Times> {
        self.unlink(at);
        let after = self.slots[usize::from(at)].next;
        let head = head(secret, self.slots[usize::from(at)].key);
        if self.heads[head] == at {
            self.heads[head] = after;
        } else {
            let mut before = self.heads[head];
            while self.slots[usize::from(before)].next != at {
                before = self.slots[usize::from(before)].next;
            }
            self.slots[usize::from(before)].next = after;
        }
        self.count -= 1;
        let slot = &mut self.slots[usize::from(at)];
        slot.next = core::mem::replace(&mut self.unused, at);
        slot.times.take()
    }

    /// Adds an address, in place of the one that was not seen for longest
    /// when there are enough. False when that takes more than `spare` has.
    fn add(&mut self, key: Key, ttl: u8, now: u64, secret: &Secret, spare: &mut Spare) -> bool {
        let mut times = if self.count == MOST {
            self.remove(self.oldest, secret)
        } else {
            if self.slots.capacity() == 0 && spare.slots.is_none() {
                return false;
            }
            let fits = |times: &mut Times| times.list.capacity() >= self.room as usize;
            spare.times.take_if(fits)
        };
        let Some(mut times) = times.take() else {
            return false;
        };
        if self.slots.capacity() == 0 {
            if let Some((slots, charge)) = spare.slots.take() {
                (self.slots, self.charge) = (slots, Some(charge));
            }
        }
        times.list.clear();
        times.next = 0;
        times.add(now, self.room);
        let head = head(secret, key);
        let mut slot = Slot {
            key,
            times: Some(times),
            ttl,
            next: self.heads[head],
            older: NONE,
            newer: NONE,
        };
        let at = match self.slots.get_mut(usize::from(self.unused)) {
            Some(unused) => {
                core::mem::swap(unused, &mut slot);
                core::mem::replace(&mut self.unused, slot.next)
            }
            None => {
                self.slots.push(slot);
                self.slots.len() as u8 - 1
            }
        };
        self.heads[head] = at;
        self.link(at);
        self.count += 1;
        true
    }
}

fn head(secret: &Secret, key: Key) -> usize {
    let address = u128::from_ne_bytes(key.address);
    let words = [address as u64, (address >> 64) as u64, key.v6.into()];
    secret.hash(&words) as usize % HEADS
}

/// A list with a name.
pub struct List {
    entries: Lock<Entries>,
    secret: Secret,
    /// Of the addresses, as the first rule has it.
    mask: [u8; 16],
    allowance: Allowance,
    _charge: Charge,
    names: Arc<Names>,
    number: u64,
}

impl List {
    /// What a list counts for without an address.
    fn cost(name: &[u8]) -> usize {
        size_of::<List>() + size_of::<Named>() + name.len() + 64
    }

    /// Makes room for as many packets of an address as a rule counts, for
    /// which the list starts over.
    fn widen(&self, hits: u32) {
        let room = room(hits);
        let mut entries = self.entries.lock();
        let old =
            (room > entries.room).then(|| core::mem::replace(&mut *entries, Entries::new(room)));
        drop(entries);
        drop(old);
    }

    /// Whether a packet with `address` matches, and remembers it if the rule
    /// says so. Nothing when there is no memory for that.
    pub(crate) fn ask(
        &self,
        question: &Question,
        address: IpAddr,
        ttl: u8,
        now: Instant,
    ) -> Option<bool> {
        let key = Key::new(address).masked(self.mask);
        let head = head(&self.secret, key);
        let now = now.millis();
        let wanted_ttl = if question.has(flag::TTL) { ttl } else { 0 };
        let mut spare = Spare::default();
        loop {
            // Freed once the lock is.
            let mut gone = [None, None];
            let mut entries = self.entries.lock();
            let Some(at) = entries.find(head, key, wanted_ttl) else {
                if !question.has(flag::SET) {
                    return Some(question.inverted);
                }
                if entries.add(key, ttl, now, &self.secret, &mut spare) {
                    return Some(!question.inverted);
                }
                let wanted = entries.wants();
                drop(entries);
                spare.fill(wanted, &self.allowance)?;
                continue;
            };
            let mut holds = question.inverted;
            if question.has(flag::SET) {
                holds = !holds;
            } else if question.has(flag::REMOVE) {
                gone[0] = entries.remove(at, &self.secret);
                holds = !holds;
            } else {
                let age = u64::from(question.seconds) * 1000;
                let is_old = |time: u64| question.seconds != 0 && time + age < now;
                let times = entries.times(at);
                let recent = times.list.iter().filter(|&&time| !is_old(time));
                let wanted = question.hits.max(1) as usize;
                holds ^= recent.take(wanted).count() == wanted;
                let oldest = entries.oldest;
                let keeps = oldest == at && question.has(flag::UPDATE) && holds;
                if question.has(flag::REAP) && !keeps && is_old(entries.times(oldest).last()) {
                    gone[1] = entries.remove(oldest, &self.secret);
                }
            }
            if question.has(flag::SET) || question.has(flag::UPDATE) && holds {
                entries.seen(at, now);
                entries.slots[usize::from(at)].ttl = ttl;
            }
            return Some(holds);
        }
    }

    /// Takes a write to the file of the list: `+` or `-` with an address, or
    /// `/` for all of them. Returns how much of it was read.
    pub fn command(&self, text: &[u8], now: Instant) -> Result<usize, Errno> {
        let text = &text[..text.len().min(COMMAND)];
        let (&first, rest) = text.split_first().ok_or(Errno::EINVAL)?;
        let add = match first {
            b'/' => {
                let mut entries = self.entries.lock();
                let room = entries.room;
                let old = core::mem::replace(&mut *entries, Entries::new(room));
                drop(entries);
                drop(old);
                return Ok(text.len());
            }
            b'+' => true,
            b'-' => false,
            _ => return Err(Errno::EINVAL),
        };
        let line = rest.split(|&byte| byte == b'\n').next().unwrap_or_default();
        let address = str::from_utf8(line).ok().and_then(|line| line.parse().ok());
        let key = Key::new(address.ok_or(Errno::EINVAL)?);
        let head = head(&self.secret, key);
        let now = now.millis();
        let mut spare = Spare::default();
        loop {
            let mut entries = self.entries.lock();
            match entries.find(head, key, 0) {
                Some(at) if add => entries.seen(at, now),
                Some(at) => {
                    let gone = entries.remove(at, &self.secret);
                    drop(entries);
                    drop(gone);
                }
                None if add && !entries.add(key, 0, now, &self.secret, &mut spare) => {
                    let wanted = entries.wants();
                    drop(entries);
                    // What there is no memory for is forgotten.
                    if spare.fill(wanted, &self.allowance).is_some() {
                        continue;
                    }
                }
                None => {}
            }
            return Ok(text.len());
        }
    }
}

/// As many as a list keeps when a rule counts up to `hits`.
fn room(hits: u32) -> u32 {
    match hits {
        0 => PACKETS,
        hits => hits.next_power_of_two(),
    }
}

/// The last rule of the list went.
impl Drop for List {
    fn drop(&mut self) {
        let mut chains = self.names.0.lock();
        let mut link = &mut chains[self.number as usize % CHAINS];
        while !matches!(link, Some(named) if named.number == self.number) {
            match link {
                Some(named) => link = &mut named.next,
                None => return,
            }
        }
        let gone = link.take().map(|mut named| {
            *link = named.next.take();
            named
        });
        drop(chains);
        drop(gone);
    }
}

const CHAINS: usize = 64;

struct Named {
    name: Arc<[u8]>,
    /// The number of its chain and a multiple of [`CHAINS`].
    number: u64,
    list: Weak<List>,
    next: Link,
}

type Link = Option<Box<Named>>;

struct Names(Lock<[Link; CHAINS]>);

fn named(first: &Link) -> impl Iterator<Item = &Named> {
    core::iter::successors(first.as_deref(), |named| named.next.as_deref())
}

fn chain_of(name: &[u8]) -> usize {
    let hash = name.iter().fold(0xcbf2_9ce4_8422_2325, |hash: u64, &byte| {
        (hash ^ u64::from(byte)).wrapping_mul(0x100_0000_01b3)
    });
    (hash >> 32) as usize % CHAINS
}

/// The lists of a network namespace.
pub struct Lists {
    names: Arc<Names>,
    made: AtomicU64,
}

impl Default for Lists {
    fn default() -> Lists {
        Lists {
            names: Arc::new(Names(Lock::new([const { None }; CHAINS]))),
            made: AtomicU64::new(0),
        }
    }
}

impl Lists {
    /// The list called `name` for a rule that counts up to `hits` packets of
    /// an address. Only one at a time loads rules of a namespace.
    pub(crate) fn open(
        &self,
        name: &[u8],
        hits: u32,
        mask: [u8; 16],
        secret: Secret,
        allowance: Allowance,
    ) -> Result<Arc<List>, Errno> {
        let chain = chain_of(name);
        if let Some(list) = self.search(chain, |named| *named.name == *name) {
            list.widen(hits);
            return Ok(list);
        }
        let charge = allowance.charge(List::cost(name)).ok_or(Errno::ENOMEM)?;
        let number = self.made.fetch_add(1, Relaxed) * CHAINS as u64 + chain as u64;
        let list = List {
            entries: Lock::new(Entries::new(room(hits))),
            secret,
            mask,
            allowance,
            _charge: charge,
            names: self.names.clone(),
            number,
        };
        Ok(self.add(name, list))
    }

    fn add(&self, name: &[u8], list: List) -> Arc<List> {
        let number = list.number;
        let list = Arc::new(list);
        let mut named = Box::new(Named {
            name: name.into(),
            number,
            list: Arc::downgrade(&list),
            next: None,
        });
        let mut chains = self.names.0.lock();
        let chain = &mut chains[number as usize % CHAINS];
        named.next = chain.take();
        *chain = Some(named);
        drop(chains);
        list
    }

    /// A list whose last rule is going is there no longer.
    fn search(&self, chain: usize, is: impl Fn(&Named) -> bool) -> Option<Arc<List>> {
        let chains = self.names.0.lock();
        let mut chain = named(&chains[chain]);
        chain.find_map(|named| is(named).then(|| named.list.upgrade())?)
    }

    /// The number of the list called `name`.
    pub fn number(&self, name: &[u8]) -> Option<u64> {
        let list = self.search(chain_of(name), |named| *named.name == *name)?;
        Some(list.number)
    }

    pub fn numbered(&self, number: u64) -> Option<Arc<List>> {
        self.search(number as usize % CHAINS, |named| named.number == number)
    }

    /// The name and the number of each list.
    pub fn names(&self) -> Vec<(Arc<[u8]>, u64)> {
        let mut names = Vec::new();
        for chain in 0..CHAINS {
            loop {
                let chains = self.names.0.lock();
                let count = named(&chains[chain]).count();
                if names.capacity() - names.len() >= count {
                    names.extend(named(&chains[chain]).map(|it| (it.name.clone(), it.number)));
                    break;
                }
                drop(chains);
                names.reserve(count);
            }
        }
        names
    }
}

/// Who reads the file of a list, a piece at a time.
#[derive(Default)]
pub struct Reader {
    slot: usize,
    /// The address whose line has begun, and how many times are written.
    line: Option<(Key, usize)>,
    times: Vec<u64>,
}

impl Reader {
    /// Adds the next piece to `text`. False when there is none.
    pub fn read(&mut self, list: &List, text: &mut String) -> bool {
        self.times.clear();
        self.times.reserve(PIECE);
        let entries = list.entries.lock();
        let rest = entries.slots.iter().skip(self.slot);
        let mut used = rest.enumerate().filter(|(_, slot)| slot.times.is_some());
        let next = match self.line {
            // The rest of its line, unless the place is another's by then.
            Some((key, _)) => used.next().filter(|(on, slot)| *on == 0 && slot.key == key),
            None => used.next(),
        };
        let Some((on, slot)) = next else {
            let ended = self.line.take().is_some();
            drop(entries);
            if ended {
                text.push('\n');
            }
            return ended;
        };
        self.slot += on;
        let times = slot.times.as_ref().expect("a place in use");
        let start = self.line.map_or(0, |(_, written)| written);
        let piece = times.list.iter().skip(start).take(PIECE);
        self.times.extend(piece);
        let is_last = start + self.times.len() >= times.list.len();
        let (key, ttl, last, next) = (slot.key, slot.ttl, times.last(), times.next);
        drop(entries);
        if start == 0 {
            text.push_str("src=");
            let _ = match tuple::ip(u128::from_ne_bytes(key.address), key.v6) {
                IpAddr::V4(address) => write!(text, "{address}"),
                IpAddr::V6(address) => write_whole(text, address),
            };
            let _ = write!(text, " ttl: {ttl} last_seen: {last} oldest_pkt: {next}");
        }
        for (at, time) in self.times.iter().enumerate() {
            let comma = if start + at > 0 { "," } else { "" };
            let _ = write!(text, "{comma} {time}");
        }
        self.line = Some((key, start + self.times.len()));
        if is_last {
            text.push('\n');
            self.line = None;
            self.slot += 1;
        }
        true
    }
}

/// An address of IPv6 with every digit.
fn write_whole(text: &mut String, address: Ipv6Addr) -> core::fmt::Result {
    for (at, part) in address.segments().into_iter().enumerate() {
        let colon = if at > 0 { ":" } else { "" };
        write!(text, "{colon}{part:04x}")?;
    }
    Ok(())
}
