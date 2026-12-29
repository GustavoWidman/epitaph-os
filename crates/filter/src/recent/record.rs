//! The lists of `recent` in a [record](crate::record): each with its addresses
//! in the order that its file shows them in, and each of those with its times.

use alloc::{collections::BTreeMap, format, string::String, sync::Arc, vec::Vec};
use core::sync::atomic::Ordering::Relaxed;

use abi::Errno;
use net::{hash::Secret, netlink::Message};

use super::{
    chain_of, head, Entries, Key, List, Lists, Slot, Times, CHAINS, MOST, MOST_TIMES, NONE, PIECE,
};
use crate::{
    context::Host,
    ipset::Allowance,
    lock::Lock,
    meter::Meter,
    record::{text, Out},
    wire::{Attrs, Generic, Put},
};

/// Of the messages about lists, a number that no part of netfilter has.
pub(crate) const SUBSYSTEM: u8 = 0xff;

/// The messages.
const LIST: u8 = 1;
const ADDRESS: u8 = 2;
/// More times of the address before.
const TIMES: u8 = 3;

/// The attributes of a list.
const NAME: u16 = 1;
const NUMBER: u16 = 2;
const MASK: u16 = 3;
const ROOM: u16 = 4;
const SECRET: u16 = 5;
/// The attributes of an address.
const KEY: u16 = 1;
const IS_V6: u16 = 2;
const TTL: u16 = 3;
/// How many addresses were not seen for longer.
const RANK: u16 = 4;
const NEXT: u16 = 5;
/// Milliseconds since the machine started.
const SOME_TIMES: u16 = 6;

impl Entries {
    /// The addresses in the order of their places, each with its place and how
    /// many were not seen for longer, in the room that `ranks` has.
    fn ranks(&self, ranks: &mut Vec<(u8, Key, u8)>) {
        let mut at = self.oldest;
        for rank in 0..MOST as u8 {
            let Some(slot) = self.slots.get(usize::from(at)) else {
                break;
            };
            ranks.push((at, slot.key, rank));
            at = slot.newer;
        }
        ranks.sort_unstable_by_key(|&(at, ..)| at);
    }

    /// The times of the address at `at`, unless that is another one by now.
    fn times_of(&self, at: u8, key: Key) -> Option<(&Slot, &Times)> {
        let slot = self.slots.get(usize::from(at))?;
        (slot.key == key).then_some((slot, slot.times.as_ref()?))
    }
}

impl Lists {
    pub(crate) fn record(&self, out: &mut Out) -> crate::record::Result<()> {
        // A new list comes before those that are there.
        for (name, number) in self.names().iter().rev() {
            if let Some(list) = self.numbered(*number) {
                list.record(name, out)?;
            }
        }
        Ok(())
    }
}

impl List {
    fn record(&self, name: &[u8], out: &mut Out) -> crate::record::Result<()> {
        let mut ranks = Vec::new();
        let room = ranks.try_reserve_exact(MOST);
        room.map_err(|_| Errno::ENOMEM)?;
        let entries = self.entries.lock();
        let room = entries.room;
        entries.ranks(&mut ranks);
        drop(entries);
        out.message(SUBSYSTEM, LIST, 0, |out| {
            out.bytes(NAME, name);
            out.be64(NUMBER, self.number);
            out.bytes(MASK, &self.mask);
            out.be32(ROOM, room);
            out.words64(SECRET, &self.secret.0);
        })?;
        let mut some = Vec::new();
        some.try_reserve_exact(PIECE * size_of::<u64>())
            .map_err(|_| Errno::ENOMEM)?;
        for (at, key, rank) in ranks {
            let mut done = 0;
            loop {
                some.clear();
                let entries = self.entries.lock();
                let Some((slot, times)) = entries.times_of(at, key) else {
                    // It went meanwhile, which is fine before it is written.
                    match done {
                        0 => break,
                        _ => return Err(Errno::EAGAIN.into()),
                    }
                };
                let piece = times.list.iter().skip(done).take(PIECE);
                some.extend(piece.flat_map(|time| time.to_be_bytes()));
                let (ttl, next, count) = (slot.ttl, times.next, times.list.len());
                drop(entries);
                if done == 0 {
                    out.message(SUBSYSTEM, ADDRESS, 0, |out| {
                        out.bytes(KEY, &key.address);
                        out.u8(IS_V6, key.v6.into());
                        out.u8(TTL, ttl);
                        out.u8(RANK, rank);
                        out.be32(NEXT, next);
                        out.bytes(SOME_TIMES, &some);
                    })?;
                } else {
                    out.message(SUBSYSTEM, TIMES, 0, |out| out.bytes(SOME_TIMES, &some))?;
                }
                done += some.len() / size_of::<u64>();
                if done >= count {
                    break;
                }
            }
        }
        Ok(())
    }
}

/// What a message is about, for a person.
pub(crate) fn name(message: &Message) -> String {
    let rest = message.parse::<Generic>().map_or(&[][..], |(_, rest)| rest);
    match message.header.kind as u8 {
        LIST => {
            let name = Attrs::new(rest).get(NAME).unwrap_or_default();
            format!("the list {} of recent", text(name))
        }
        _ => "an address in a list of recent".into(),
    }
}

/// Makes lists of the messages of a record.
pub(crate) struct Reader<'a> {
    lists: &'a Lists,
    allowance: Allowance,
    meter: Meter<'a>,
    /// A list goes when nobody has it, and the rules that do come later.
    made: Vec<Arc<List>>,
    /// The addresses of the last one, and their places by their ranks.
    entries: Entries,
    ranks: BTreeMap<u8, u8>,
}

impl<'a> Reader<'a> {
    pub fn new(lists: &'a Lists, allowance: Allowance, host: &'a dyn Host) -> Reader<'a> {
        Reader {
            lists,
            allowance,
            meter: Meter::new(host),
            made: Vec::new(),
            entries: Entries::new(1),
            ranks: BTreeMap::new(),
        }
    }

    pub fn take(&mut self, message: &Message) -> Result<(), Errno> {
        let (_, rest) = message.parse::<Generic>().map_err(|_| Errno::EINVAL)?;
        let attrs = &Attrs::new(rest);
        let taken = match message.header.kind as u8 {
            LIST => self.list(attrs),
            ADDRESS => self.address(attrs),
            TIMES => self.times(attrs),
            _ => Err(Errno::EINVAL.into()),
        };
        taken.map_err(|refused| refused.errno)
    }

    /// Gives the last list its addresses.
    pub fn end(&mut self) -> Result<(), Errno> {
        let mut all = self.entries.slots.iter().filter_map(|it| it.times.as_ref());
        if all.any(|times| times.next as usize > times.list.len()) {
            return Err(Errno::EINVAL);
        }
        for (_, at) in core::mem::take(&mut self.ranks) {
            self.entries.link(at);
        }
        let entries = core::mem::replace(&mut self.entries, Entries::new(1));
        if let Some(list) = self.made.last() {
            *list.entries.lock() = entries;
        }
        Ok(())
    }

    fn list(&mut self, attrs: &Attrs) -> crate::wire::Result<()> {
        self.end()?;
        let name = attrs.get(NAME).ok_or(Errno::EINVAL)?;
        if self.lists.number(name).is_some() {
            return Err(Errno::EEXIST.into());
        }
        let number = attrs.be64(NUMBER)?.ok_or(Errno::EINVAL)? / CHAINS as u64;
        self.meter.take(List::cost(name))?;
        let mask = attrs.get(MASK).and_then(|mask| mask.try_into().ok());
        let room = attrs.need32(ROOM)?;
        if !room.is_power_of_two() || room > MOST_TIMES {
            return Err(Errno::EINVAL.into());
        }
        let list = List {
            entries: Lock::new(Entries::new(room)),
            secret: Secret(attrs.words64(SECRET)?.ok_or(Errno::EINVAL)?),
            mask: mask.ok_or(Errno::EINVAL)?,
            _charge: self.allowance.must_charge(List::cost(name)),
            allowance: self.allowance.clone(),
            names: self.lists.names.clone(),
            number: number * CHAINS as u64 + chain_of(name) as u64,
        };
        self.lists.made.fetch_max(number + 1, Relaxed);
        self.made.push(self.lists.add(name, list));
        self.entries = Entries::new(room);
        Ok(())
    }

    fn address(&mut self, attrs: &Attrs) -> crate::wire::Result<()> {
        let invalid = || Errno::EINVAL;
        let list = self.made.last().ok_or_else(invalid)?;
        let entries = &mut self.entries;
        let key = Key {
            address: (attrs.get(KEY))
                .and_then(|key| key.try_into().ok())
                .ok_or_else(invalid)?,
            v6: attrs.u8(IS_V6)?.ok_or_else(invalid)? != 0,
        };
        let head = head(&list.secret, key);
        if entries.count == MOST || entries.find(head, key, 0).is_some() {
            return Err(Errno::EINVAL.into());
        }
        if entries.charge.is_none() {
            entries.slots = asked::room(MOST)?;
            entries.charge = Some(self.allowance.must_charge(MOST * size_of::<Slot>()));
        }
        let room = entries.room as usize;
        self.meter.take(room * size_of::<u64>())?;
        let times = asked::room(room)?;
        let at = entries.slots.len() as u8;
        let next = attrs.need32(NEXT)?;
        let rank = attrs.u8(RANK)?.ok_or_else(invalid)?;
        if next == 0 || next > entries.room || self.ranks.insert(rank, at).is_some() {
            return Err(Errno::EINVAL.into());
        }
        entries.slots.push(Slot {
            key,
            times: Some(Times {
                list: times,
                next,
                _charge: self.allowance.must_charge(room * size_of::<u64>()),
            }),
            ttl: attrs.u8(TTL)?.ok_or_else(invalid)?,
            next: core::mem::replace(&mut entries.heads[head], at),
            older: NONE,
            newer: NONE,
        });
        entries.count += 1;
        self.times(attrs)
    }

    fn times(&mut self, attrs: &Attrs) -> crate::wire::Result<()> {
        let room = self.entries.room as usize;
        let at = self.entries.count.checked_sub(1).ok_or(Errno::EINVAL)?;
        let times = self.entries.times(at as u8);
        let (more, rest) = attrs.get(SOME_TIMES).unwrap_or_default().as_chunks();
        if more.is_empty() || !rest.is_empty() || times.list.len() + more.len() > room {
            return Err(Errno::EINVAL.into());
        }
        times
            .list
            .extend(more.iter().map(|&time| u64::from_be_bytes(time)));
        Ok(())
    }
}
