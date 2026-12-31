//! The `io` controller: what groups read from disks and wrote to them, and the
//! weights that programs give them.

use alloc::{format, string::String, vec::Vec};
use core::mem;

use abi::Errno;

use super::{cpu::leading, Id, Result};

/// The major and the minor number of a disk.
pub type Disk = (u32, u32);

/// What was sent to a disk: read, written and discarded.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counts {
    pub bytes: [u64; 3],
    pub requests: [u64; 3],
}

impl Counts {
    pub fn add(&mut self, other: Counts) {
        let Counts { bytes, requests } = other;
        for (own, more) in self.bytes.iter_mut().zip(bytes) {
            *own += more;
        }
        for (own, more) in self.requests.iter_mut().zip(requests) {
            *own += more;
        }
    }

    pub fn is_empty(&self) -> bool {
        *self == Counts::default()
    }

    /// The line of `disk` in `io.stat`.
    pub fn line(&self, (major, minor): Disk) -> String {
        let [read, written, discarded] = self.bytes;
        let [reads, writes, discards] = self.requests;
        format!(
            "{major}:{minor} rbytes={read} wbytes={written} rios={reads} wios={writes} \
             dbytes={discarded} dios={discards}\n"
        )
    }
}

/// What groups sent to one disk from one CPU. A group that sent nothing takes no
/// room, and to find one takes the same few steps however many there are.
///
/// It never asks for memory: who adds to it does, outside of the lock that it is
/// under.
#[derive(Default)]
pub struct Table {
    /// A power of two of them, or none. A group is in the first place from its
    /// own one on that was free when it came.
    places: Vec<Place>,
    used: usize,
}

/// One cache line, so that to count takes no other.
#[derive(Clone, Default)]
#[repr(align(64))]
pub struct Place {
    /// 0 if nobody has it.
    group: Id,
    counts: Counts,
}

/// The table has no room for another group. It asks for this many places.
#[derive(Debug, PartialEq, Eq)]
pub struct Full(pub usize);

/// Free places for [`Table::grow`].
pub struct Room(Vec<Place>);

impl Room {
    /// As many as `memory` has room for, but a power of two.
    pub fn of(mut memory: Vec<Place>) -> Room {
        let places = memory.capacity().checked_ilog2().map_or(0, |log| 1 << log);
        memory.resize(places, Place::default());
        Room(memory)
    }
}

impl Table {
    /// How many groups it has.
    pub fn len(&self) -> usize {
        self.used
    }

    pub fn is_empty(&self) -> bool {
        self.used == 0
    }

    /// Where the search for `group` begins.
    fn start(&self, group: Id) -> usize {
        // The upper bits of the product depend on all of the number.
        let mixed = group.wrapping_mul(0x9e37_79b9_7f4a_7c15) >> 32;
        mixed as usize & (self.places.len() - 1)
    }

    /// The place of `group`, or the free one where it would be. One is always
    /// free, but in a table without any.
    fn find(&self, group: Id) -> Option<usize> {
        if self.places.is_empty() {
            return None;
        }
        let mut at = self.start(group);
        while ![0, group].contains(&self.places[at].group) {
            at = (at + 1) & (self.places.len() - 1);
        }
        Some(at)
    }

    pub fn get(&self, group: Id) -> Counts {
        let place = self.find(group).map(|at| &self.places[at]);
        place.map_or(Counts::default(), |place| place.counts)
    }

    /// Adds `more` to what `group` sent.
    pub fn add(&mut self, group: Id, more: Counts) -> core::result::Result<(), Full> {
        const LEAST: usize = 4;
        let full = Full((self.places.len() * 2).max(LEAST));
        let Some(at) = self.find(group) else {
            return Err(full);
        };
        if self.places[at].group == 0 {
            if (self.used + 1) * 4 > self.places.len() * 3 {
                return Err(full);
            }
            self.places[at].group = group;
            self.used += 1;
        }
        self.places[at].counts.add(more);
        Ok(())
    }

    /// Takes `group` out.
    pub fn take(&mut self, group: Id) -> Option<Counts> {
        let mut free = self.find(group)?;
        let taken = mem::take(&mut self.places[free]);
        if taken.group == 0 {
            return None;
        }
        self.used -= 1;
        // Those behind it that were kept from the free place come closer.
        let last = self.places.len() - 1;
        let mut at = free;
        loop {
            at = (at + 1) & last;
            let group = self.places[at].group;
            if group == 0 {
                return Some(taken.counts);
            }
            let way = |to: usize| to.wrapping_sub(self.start(group)) & last;
            if way(free) < way(at) {
                self.places.swap(free, at);
                free = at;
            }
        }
    }

    /// Gives what `group` sent to `above`. This needs no more room.
    pub fn fold(&mut self, group: Id, above: Id) {
        if let Some(counts) = self.take(group) {
            let added = self.add(above, counts);
            debug_assert_eq!(added, Ok(()), "a place became free");
        }
    }

    /// What `groups`, which are in order, sent together. It takes as many steps
    /// as there are of them, or as the table has places if those are fewer.
    pub fn sum(&self, groups: &[Id]) -> Counts {
        let mut sum = Counts::default();
        if groups.len() <= self.used {
            groups.iter().for_each(|&group| sum.add(self.get(group)));
            return sum;
        }
        for place in self.places.iter().filter(|place| place.group != 0) {
            if groups.binary_search(&place.group).is_ok() {
                sum.add(place.counts);
            }
        }
        sum
    }

    /// Takes out all groups for which `is_gone`.
    pub fn forget(&mut self, is_gone: impl Fn(Id) -> bool) {
        let gone = |place: &Place| place.group != 0 && is_gone(place.group);
        while let Some(at) = self.places.iter().position(gone) {
            self.take(self.places[at].group);
        }
    }

    /// Moves into `room`, if that is more than there is. The caller gets what is
    /// left, to give it back outside of the lock.
    pub fn grow(&mut self, room: Room) -> Room {
        if room.0.len() <= self.places.len() {
            return room;
        }
        let before = mem::replace(&mut self.places, room.0);
        for place in before.iter().filter(|place| place.group != 0) {
            let at = self.find(place.group).expect("it has places");
            self.places[at] = place.clone();
        }
        Room(before)
    }
}

/// What `io.weight` says: a weight for all disks, and one for some of them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Weights {
    pub default: u32,
    /// In the order of the numbers.
    pub disks: Vec<(Disk, u32)>,
}

const LEAST: u64 = 1;
const MOST: u64 = 10_000;

/// A write to `io.weight`: the disk that it is about, if it is about one, and
/// the weight, which is `None` for that of all disks.
pub type Setting = (Option<Disk>, Option<u32>);

/// What a write to `io.weight` asks for. What follows a number does not matter.
pub fn setting(text: &str) -> Result<Setting> {
    let weight = |text: &str| match leading(text.trim_ascii_start())? {
        weight @ LEAST..=MOST => Ok(Some(weight as u32)),
        _ => Err(Errno::EINVAL),
    };
    let Some((major, rest)) = text.split_once(':') else {
        return Ok((None, weight(text.strip_prefix("default").unwrap_or(text))?));
    };
    let (minor, rest) = rest
        .split_once(|c: char| c.is_ascii_whitespace())
        .ok_or(Errno::EINVAL)?;
    let number = |text: &str| text.parse().map_err(|_| Errno::EINVAL);
    let disk = (number(major)?, number(minor)?);
    let rest = rest.trim_ascii_start();
    let weight = match rest.starts_with("default") {
        true => None,
        false => weight(rest)?,
    };
    Ok((Some(disk), weight))
}

impl Weights {
    pub const NEW: Weights = Weights {
        default: 100,
        disks: Vec::new(),
    };

    pub(crate) fn set(&mut self, (disk, weight): Setting) {
        let Some(disk) = disk else {
            self.default = weight.unwrap_or(self.default);
            return;
        };
        self.forget(disk);
        if let Some(weight) = weight {
            let at = self.disks.partition_point(|&(other, _)| other < disk);
            self.disks.insert(at, (disk, weight));
        }
    }

    /// Drops the weight for `disk`, which may be gone.
    pub(crate) fn forget(&mut self, disk: Disk) {
        self.disks.retain(|&(other, _)| other != disk);
    }

    pub(crate) fn text(&self) -> String {
        let mut text = format!("default {}\n", self.default);
        for ((major, minor), weight) in &self.disks {
            text += &format!("{major}:{minor} {weight}\n");
        }
        text
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;

    fn sent(bytes: u64) -> Counts {
        Counts {
            bytes: [bytes, 2 * bytes, 0],
            requests: [1, 2, 0],
        }
    }

    fn room(places: usize) -> Room {
        Room::of(Vec::with_capacity(places))
    }

    /// Adds as the kernel does, which asks for room when there is none.
    fn add(table: &mut Table, group: Id, more: Counts) {
        if let Err(Full(places)) = table.add(group, more) {
            table.grow(room(places));
            table.add(group, more).unwrap();
        }
    }

    #[test]
    fn a_table_is_a_map() {
        let mut seed = 0x9e37_79b9_7f4a_7c15u64;
        let mut random = move |below: u64| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed % below
        };
        // Few groups come and go in a small table, and many in a large one.
        for groups in [3, 12, 100, 3000] {
            let (mut table, mut map) = (Table::default(), BTreeMap::<Id, Counts>::new());
            for _ in 0..20_000 {
                let group = 2 + random(groups);
                match random(8) {
                    0 | 1 => assert_eq!(table.take(group), map.remove(&group)),
                    2 => {
                        let above = 2 + random(groups);
                        if above != group {
                            table.fold(group, above);
                            if let Some(counts) = map.remove(&group) {
                                map.entry(above).or_default().add(counts);
                            }
                        }
                    }
                    _ => {
                        let more = sent(random(1 << 20));
                        add(&mut table, group, more);
                        map.entry(group).or_default().add(more);
                    }
                }
                let one = 2 + random(groups);
                assert_eq!(table.get(one), map.get(&one).copied().unwrap_or_default());
                assert_eq!(table.len(), map.len());
            }
            for (&group, &counts) in &map {
                assert_eq!(table.get(group), counts);
            }
            // It grows with the groups that are there at once.
            assert!(table.places.len() <= (groups as usize * 4).max(4));
            let mut all = Counts::default();
            map.values().for_each(|&counts| all.add(counts));
            // More than are there, as many, and one alone.
            let most: Vec<Id> = (0..groups + 5).collect();
            let own: Vec<Id> = map.keys().copied().collect();
            assert_eq!([table.sum(&most), table.sum(&own)], [all; 2]);
            assert_eq!(table.sum(&own[..1]), map[&own[0]]);
            table.forget(|group| group % 2 == 0);
            map.retain(|group, _| group % 2 != 0);
            assert_eq!(table.len(), map.len());
            assert!(map
                .iter()
                .all(|(&group, &counts)| table.get(group) == counts));
        }
    }

    #[test]
    fn a_table_without_room_says_so() {
        let mut table = Table::default();
        assert_eq!(table.add(7, sent(1)), Err(Full(4)));
        assert!(table.get(7).is_empty() && table.take(7).is_none());
        table.grow(room(4));
        for group in 7..10 {
            assert_eq!(table.add(group, sent(1)), Ok(()));
        }
        assert_eq!(table.add(10, sent(1)), Err(Full(8)));
        assert_eq!(table.add(9, sent(1)), Ok(()));
        // Nothing is lost if somebody else made room meanwhile.
        assert_eq!(table.grow(room(4)).0.len(), 4);
        assert_eq!(table.get(9).bytes, [2, 4, 0]);
        // One that goes leaves its room to the one above it.
        table.fold(8, 10);
        assert_eq!((table.get(10), table.len()), (sent(1), 3));
        // Memory for a number that is no power of two is not used up.
        assert_eq!(Room::of(Vec::new()).0.len(), 0);
        assert_eq!(Room::of(Vec::with_capacity(100)).0.len(), 64);
    }

    #[test]
    fn a_line_has_what_linux_has() {
        let counts = Counts {
            bytes: [4096, 512, 1 << 30],
            requests: [1, 2, 3],
        };
        assert_eq!(
            counts.line((259, 3)),
            "259:3 rbytes=4096 wbytes=512 rios=1 wios=2 dbytes=1073741824 dios=3\n"
        );
    }

    #[test]
    fn weights_are_read_as_linux_reads_them() {
        for (text, setting_) in [
            ("default 200", (None, Some(200))),
            ("default  1", (None, Some(1))),
            ("10000", (None, Some(10_000))),
            ("77 and more", (None, Some(77))),
            ("8:16 50", (Some((8, 16)), Some(50))),
            ("259:0  default", (Some((259, 0)), None)),
        ] {
            assert_eq!(setting(text), Ok(setting_), "{text}");
        }
        for text in [
            "", "default", "0", "10001", "-1", "x", "8:16", "8:16 0", "8:16 x", "8: 5", ":0 5",
            "a:b 5",
        ] {
            assert_eq!(setting(text), Err(Errno::EINVAL), "{text}");
        }
        let mut weights = Weights::NEW;
        for text in ["8:16 50", "8:0 7", "250", "8:16 60"] {
            weights.set(setting(text).unwrap());
        }
        assert_eq!(weights.text(), "default 250\n8:0 7\n8:16 60\n");
        weights.set(setting("8:16 default").unwrap());
        weights.forget((8, 0));
        assert_eq!(weights.text(), "default 250\n");
    }
}
