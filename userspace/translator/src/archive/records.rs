//! The units of a snapshot, by the instruction that each begins with.
//!
//! A record is its length, its tag, a fingerprint of the instructions it was
//! made from, the unit and its code. None of them vouches for the unit:
//! whoever takes one compares those instructions with the program's memory.
extern crate alloc;
use super::format::{self, Observations};
use alloc::{vec, vec::Vec};
use translate::Unit;

/// The least number of buckets, a power of two. They double as units come.
const BUCKETS: usize = 64;
const LENGTH: usize = 0;
const TAG: usize = 4;
const PRINT: usize = 8;
const BODY: usize = 16;

/// What narrows the search for a unit. The page offset preserves the
/// semantics of ADRP.
#[derive(Clone, Copy, PartialEq)]
pub struct Tag(u32);

impl Tag {
    pub fn new(pc: u64, first: u8, private: bool, hot: bool) -> Self {
        Self(
            (pc as u32 & 4095)
                | (u32::from(first) << 12)
                | (u32::from(private) << 20)
                | (u32::from(hot) << 21),
        )
    }

    fn hot(self) -> bool {
        self.0 >> 21 & 1 != 0
    }

    fn bucket(self, buckets: usize) -> usize {
        (self.0.wrapping_mul(0x9e3779b9) >> (32 - buckets.ilog2())) as usize
    }
}

fn word(bytes: &[u8], offset: usize) -> Option<u32> {
    let end = offset.checked_add(4)?;
    Some(u32::from_le_bytes(bytes.get(offset..end)?.try_into().ok()?))
}

/// Tells units with the same tag apart by the instructions they were made
/// from, wherever those were loaded.
fn fingerprint(sources: &[(u64, Vec<u8>)]) -> u64 {
    let mut bytes = Vec::new();
    for (pc, source) in sources {
        bytes.extend_from_slice(&pc.wrapping_sub(sources[0].0).to_le_bytes());
        bytes.extend_from_slice(&(source.len() as u32).to_le_bytes());
        bytes.extend_from_slice(source);
    }
    format::checksum(&bytes)
}

/// Appends a unit whose code is in `code` and nowhere else. `clear` takes
/// what belongs to this process out of the copy of the code.
pub fn write(
    out: &mut Vec<u8>,
    tag: Tag,
    observed: &Observations,
    unit: &Unit,
    code: &[u8],
    clear: impl FnOnce(&mut [u8]) -> Option<()>,
) -> Option<()> {
    let at = out.len();
    out.extend_from_slice(&[0; 4]);
    out.extend_from_slice(&tag.0.to_le_bytes());
    out.extend_from_slice(&fingerprint(&unit.sources).to_le_bytes());
    if tag.hot() {
        format::encode_observations(observed, out);
    }
    unit.encode(out);
    let body = out.len();
    out.extend_from_slice(code);
    if clear(&mut out[body..]).is_none() {
        out.truncate(at);
        return None;
    }
    let len = (out.len() - at) as u32;
    out[at..at + 4].copy_from_slice(&len.to_le_bytes());
    Some(())
}

/// The records one after the other, up to the first that is damaged.
fn walk(bytes: &[u8], start: usize) -> impl Iterator<Item = (usize, &[u8])> {
    let mut at = start;
    core::iter::from_fn(move || {
        let len = word(bytes, at)? as usize;
        let record = bytes.get(at..at.checked_add(len)?)?;
        if len <= BODY {
            return None;
        }
        let found = (at, record);
        at += len;
        Some(found)
    })
}

struct Entry {
    at: u32,
    next: u32,
    tag: Tag,
    /// Whether this process has run it or made it.
    used: bool,
    /// Whether it is missing from the file.
    new: bool,
}

/// The header of a snapshot and the records after it.
pub struct Records {
    bytes: Vec<u8>,
    start: usize,
    heads: Vec<u32>,
    entries: Vec<Entry>,
}

impl Records {
    pub fn new(header: &[u8]) -> Self {
        Self {
            bytes: header.to_vec(),
            start: header.len(),
            heads: vec![0; BUCKETS],
            entries: Vec::new(),
        }
    }

    /// The contents of a file, without its checksum.
    pub fn parse(bytes: Vec<u8>, start: usize) -> Option<Self> {
        let expected = bytes.len() / 512;
        let mut records = Self {
            bytes: Vec::new(),
            start,
            heads: vec![0; expected.next_power_of_two().max(BUCKETS)],
            entries: Vec::with_capacity(expected),
        };
        let mut end = start;
        for (at, record) in walk(&bytes, start) {
            records.index(at, record, false, false);
            end = at + record.len();
        }
        records.bytes = bytes;
        (end == records.bytes.len()).then_some(records)
    }

    fn index(&mut self, at: usize, record: &[u8], used: bool, new: bool) {
        let tag = Tag(word(record, TAG).unwrap());
        self.entries.push(Entry {
            at: at as u32,
            next: 0,
            tag,
            used,
            new,
        });
        if self.entries.len() <= 2 * self.heads.len() {
            return self.chain_up(self.entries.len() - 1);
        }
        self.heads = vec![0; 4 * self.heads.len()];
        for index in 0..self.entries.len() {
            self.chain_up(index);
        }
    }

    /// Puts an entry in front of the others in its bucket.
    fn chain_up(&mut self, index: usize) {
        let bucket = self.entries[index].tag.bucket(self.heads.len());
        self.entries[index].next = self.heads[bucket];
        self.heads[bucket] = index as u32 + 1;
    }

    /// The records of a tag, newest first.
    fn chain(&self, tag: Tag) -> impl Iterator<Item = (usize, &[u8])> {
        let mut next = self.heads[tag.bucket(self.heads.len())];
        core::iter::from_fn(move || {
            let index = next.checked_sub(1)? as usize;
            next = self.entries[index].next;
            Some(index)
        })
        .filter(move |&index| self.entries[index].tag == tag)
        .map(|index| {
            let at = self.entries[index].at as usize;
            let len = word(&self.bytes, at + LENGTH).unwrap() as usize;
            (index, &self.bytes[at..at + len])
        })
    }

    /// The newest unit of a tag that `fits` what this process has observed
    /// and that `accept` takes. A damaged one does not hide an older one.
    pub fn find<T>(
        &mut self,
        tag: Tag,
        limit: usize,
        fits: impl Fn(&Observations) -> bool,
        mut accept: impl FnMut(Unit) -> Option<T>,
    ) -> Option<T> {
        let (index, found) = self.chain(tag).find_map(|(index, record)| {
            let mut body = &record[BODY..];
            if tag.hot() {
                let (observed, size) = format::decode_observations(body)?;
                if !fits(&observed) {
                    return None;
                }
                body = &body[size..];
            }
            let (mut unit, size) = Unit::decode(body, limit)?;
            if !unit.text.code.is_empty() || size == body.len() {
                return None;
            }
            unit.text.code.extend_from_slice(&body[size..]);
            Some((index, accept(unit)?))
        })?;
        self.entries[index].used = true;
        Some(found)
    }

    /// Adds the records that are not here yet, and says how many bytes
    /// they take.
    pub fn merge(&mut self, more: &[u8]) -> usize {
        let before = self.bytes.len();
        for (_, record) in walk(more, 0) {
            let tag = Tag(word(record, TAG).unwrap());
            let print = &record[PRINT..BODY];
            if self.chain(tag).any(|(_, r)| &r[PRINT..BODY] == print) {
                continue;
            }
            self.index(self.bytes.len(), record, true, true);
            self.bytes.extend_from_slice(record);
        }
        self.bytes.len() - before
    }

    /// Keeps to a number of bytes by leaving out what this process did not
    /// use, and then the newest. A program with more code than fits so
    /// finds the same part of it every time.
    pub fn trim(&mut self, limit: usize) {
        if self.bytes.len() <= limit {
            return;
        }
        let mut kept = Self::new(&self.bytes[..self.start]);
        for entry in self.entries.iter().filter(|entry| entry.used) {
            let at = entry.at as usize;
            let record = &self.bytes[at..at + word(&self.bytes, at).unwrap() as usize];
            if kept.bytes.len() + record.len() > limit {
                break;
            }
            kept.index(kept.bytes.len(), record, true, entry.new);
            kept.bytes.extend_from_slice(record);
        }
        *self = kept;
    }

    /// Another process had a use for each of them.
    pub fn keep(&mut self) {
        for entry in &mut self.entries {
            entry.used = true;
        }
    }

    /// Whether the file is worth writing again: it costs its whole size,
    /// and saves the next process the translation of what is new.
    pub fn grown(&self) -> bool {
        const PART: usize = 32;
        let new = self.entries.iter().filter(|entry| entry.new);
        let new: usize = new
            .map(|entry| word(&self.bytes, entry.at as usize).unwrap() as usize)
            .sum();
        new != 0 && new >= (self.bytes.len() - self.start) / PART
    }

    /// The file has all of them.
    pub fn saved(&mut self) {
        for entry in &mut self.entries {
            entry.new = false;
        }
    }

    pub fn records(&self) -> &[u8] {
        &self.bytes[self.start..]
    }

    /// Passes the whole file to `f`, with its checksum.
    pub fn sealed<T>(&mut self, f: impl FnOnce(&[u8]) -> T) -> T {
        let len = self.bytes.len();
        format::seal(&mut self.bytes);
        let result = f(&self.bytes);
        self.bytes.truncate(len);
        result
    }
}

/// How many files fit in `limit` bytes together, and one in any case.
pub fn within(sizes: impl Iterator<Item = usize>, limit: usize) -> usize {
    let mut total = 0usize;
    let fits = |&size: &usize| {
        total = total.saturating_add(size);
        total <= limit
    };
    sizes.take_while(fits).count().max(1)
}

/// Which files have to go for `room` more bytes to fit in `limit`: those
/// used longest ago. The sizes and times come from the directory alone.
pub fn evict<N>(files: &mut [(i64, u64, N)], room: u64, limit: u64) -> usize {
    files.sort_by_key(|&(used, ..)| used);
    let mut total = files
        .iter()
        .fold(room, |sum, &(_, size, _)| sum.saturating_add(size));
    let mut gone = 0;
    while total > limit && gone < files.len() {
        total -= files[gone].1;
        gone += 1;
    }
    gone
}

#[cfg(test)]
mod tests {
    use super::*;
    use translate::{tiered_unit, Arch::*, Features, Tier};

    const HEADER: &[u8] = b"header";
    const LIMIT: usize = 1 << 20;

    /// A unit of a RET after some number of NOPs, as a record.
    fn unit(pc: u64, nops: usize, observed: Option<&Observations>) -> (Tag, Vec<u8>) {
        let mut code = vec![0x90; nops];
        code.push(0xc3);
        let features = Features {
            relocatable: true,
            ..Default::default()
        };
        let read = |a: u64| code.get(a.wrapping_sub(pc) as usize..);
        let mut unit = tiered_unit(X86, Arm, features, pc, 0x10000, Tier::Cold, read).unwrap();
        let tag = Tag::new(pc, code[0], true, observed.is_some());
        let text = core::mem::take(&mut unit.text.code);
        let mut out = Vec::new();
        let none = Observations::new();
        write(
            &mut out,
            tag,
            observed.unwrap_or(&none),
            &unit,
            &text,
            |_| Some(()),
        )
        .unwrap();
        (tag, out)
    }

    fn found(records: &mut Records, tag: Tag) -> Option<usize> {
        records.find(tag, LIMIT, |_| true, |u| Some(u.sources[0].1.len()))
    }

    fn reread(records: &mut Records) -> Records {
        let file = records.sealed(<[u8]>::to_vec);
        Records::parse(format::verify(file, HEADER).unwrap(), HEADER.len()).unwrap()
    }

    #[test]
    fn finds_what_it_was_given() {
        let mut records = Records::new(HEADER);
        let (one, a) = unit(0x4000, 1, None);
        let (two, b) = unit(0x4010, 2, None);
        assert_eq!(
            records.merge(&[a.clone(), b].concat()),
            records.records().len()
        );
        let mut records = reread(&mut records);
        assert_eq!(found(&mut records, one), Some(2));
        assert_eq!(found(&mut records, two), Some(3));
        assert_eq!(
            found(&mut records, Tag::new(0x4020, 0x90, true, false)),
            None
        );
        // The same instructions at another load address are the same unit.
        assert_eq!(records.merge(&unit(0x7000, 1, None).1), 0);
        assert_eq!(records.merge(&a), 0);
        assert_ne!(records.merge(&unit(0x4000, 5, None).1), 0);
    }

    #[test]
    fn two_processes_keep_the_units_of_both() {
        let mut first = Records::new(HEADER);
        let mut second = Records::new(HEADER);
        let (one, a) = unit(0x4000, 1, None);
        let (two, b) = unit(0x4010, 2, None);
        let (both, c) = unit(0x4020, 3, None);
        first.merge(&[a, c.clone()].concat());
        second.merge(&[c, b].concat());
        assert_ne!(second.merge(first.records()), 0);
        assert_eq!(second.merge(first.records()), 0);
        assert_eq!(second.entries.len(), 3);
        for (tag, len) in [(one, 2), (two, 3), (both, 4)] {
            assert_eq!(found(&mut second, tag), Some(len));
        }
    }

    #[test]
    fn a_few_new_units_are_not_worth_a_file() {
        let mut records = Records::new(HEADER);
        assert!(!records.grown());
        for i in 0..64 {
            records.merge(&unit(0x4000 + 16 * i, 1, None).1);
        }
        assert!(records.grown());
        records.saved();
        assert!(!records.grown());
        records.merge(&unit(0x4000, 2, None).1);
        assert!(!records.grown());
        records.merge(&unit(0x4000, 3, None).1);
        records.merge(&unit(0x4000, 4, None).1);
        assert!(records.grown());
    }

    #[test]
    fn a_hot_unit_needs_the_same_successors_and_not_their_counts() {
        let mut records = Records::new(HEADER);
        let observed = vec![(4, true), (9, false)];
        let (tag, record) = unit(0x4000, 1, Some(&observed));
        records.merge(&record);
        let mut find = |entered: [u64; 2]| {
            let fits = |seen: &Observations| {
                assert_eq!(seen, &observed);
                seen.iter().zip(entered).all(|(s, now)| s.1 == (now > 0))
            };
            records.find(tag, LIMIT, fits, |_| Some(())).is_some()
        };
        assert!(find([1, 0]) && find([500, 0]));
        assert!(!find([1, 1]) && !find([0, 0]));
    }

    #[test]
    fn too_much_code_drops_the_unused_first_and_then_stays_the_same() {
        let mut records = Records::new(HEADER);
        let units: Vec<_> = (0..64).map(|i| unit(0x4000 + 16 * i, 1, None)).collect();
        for (_, record) in &units {
            records.merge(record);
        }
        let limit = HEADER.len() + units[0].1.len() * 40;
        let mut records = reread(&mut records);
        for (tag, _) in units.iter().skip(1).step_by(2) {
            found(&mut records, *tag).unwrap();
        }
        records.trim(limit);
        assert!(records.bytes.len() <= limit);
        for (i, (tag, _)) in units.iter().enumerate() {
            assert_eq!(found(&mut records, *tag).is_some(), i % 2 == 1);
        }
        // Every run needs all of them, and there is room for 40.
        for run in 0..3 {
            let mut hits = 0;
            for (tag, record) in &units {
                match found(&mut records, *tag) {
                    Some(_) => hits += 1,
                    None => {
                        records.merge(record);
                    }
                }
            }
            records.trim(limit);
            // The second run fills the room that the first one left. After
            // that a run has nothing to write.
            assert_eq!(
                (hits, records.grown()),
                if run == 0 { (32, true) } else { (40, false) }
            );
            records = reread(&mut records);
        }
        let hits = units.iter().filter(|u| found(&mut records, u.0).is_some());
        assert_eq!(hits.count(), 40);
    }

    #[test]
    fn a_damaged_record_hides_no_other() {
        for observed in [None, Some(vec![(0, true)])] {
            let (tag, good) = unit(0x4000, 1, observed.as_ref());
            let mut file = [HEADER, &good].concat();
            for (print, junk) in [&[0xffu8; 3][..], &u32::MAX.to_le_bytes()]
                .iter()
                .enumerate()
            {
                file.extend_from_slice(&((BODY + junk.len()) as u32).to_le_bytes());
                file.extend_from_slice(&tag.0.to_le_bytes());
                file.extend_from_slice(&(print as u64).to_le_bytes());
                file.extend_from_slice(junk);
            }
            let mut records = Records::parse(file.clone(), HEADER.len()).unwrap();
            assert_eq!(records.entries.len(), 3);
            assert_eq!(found(&mut records, tag), Some(2));
            // A length that leads out of the file spoils all of it.
            for len in [0, BODY as u32, u32::MAX] {
                file[HEADER.len()..][..4].copy_from_slice(&len.to_le_bytes());
                assert!(Records::parse(file.clone(), HEADER.len()).is_none());
            }
        }
    }

    #[test]
    fn any_number_of_units_is_found_newest_first() {
        let mut records = Records::new(HEADER);
        let units: Vec<_> = (0..700)
            .map(|i| unit(0x4000 + i % 350, 1 + i as usize / 350, None))
            .collect();
        for (n, (_, record)) in units.iter().enumerate() {
            records.merge(record);
            assert_eq!(records.entries.len(), n + 1);
        }
        assert!(records.heads.len() > BUCKETS);
        for (tag, _) in &units {
            assert_eq!(found(&mut records, *tag), Some(3));
        }
    }

    #[test]
    fn the_end_of_a_process_writes_a_bounded_number_of_bytes() {
        let count = |sizes: &[usize]| within(sizes.iter().copied(), 10);
        assert_eq!(count(&[4, 6, 1]), 2);
        assert_eq!(count(&[4, 7, 1]), 1);
        assert_eq!(count(&[11, 1]), 1);
        assert_eq!(count(&[usize::MAX, usize::MAX]), 1);
        assert_eq!(count(&[1; 5]), 5);
    }

    #[test]
    fn the_files_used_longest_ago_make_room() {
        let mut files = vec![(30, 5, 'c'), (10, 5, 'a'), (20, 5, 'b')];
        assert_eq!(evict(&mut files, 5, 20), 0);
        assert_eq!(evict(&mut files, 6, 20), 1);
        assert_eq!(files[0].2, 'a');
        assert_eq!(evict(&mut files, 11, 20), 2);
        assert_eq!(evict(&mut files, 100, 20), 3);
        assert_eq!(evict(&mut files, u64::MAX, 20), 3);
    }
}
