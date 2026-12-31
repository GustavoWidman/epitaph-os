//! Containers keyed by a page's index in a file: a set of pages and a map
//! from pages to values, both made for runs of neighbouring pages.
//!
//! A file is written and read in runs, so both keep neighbours together: a
//! tree node stands for 64 pages of a set and 16 of a map, and walking a run
//! searches the tree once per node instead of once per page.

use alloc::{boxed::Box, collections::BTreeMap};
use core::{mem, ops::Range, slice};

const WORD: u64 = u64::BITS as u64;

/// A set of page indexes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PageSet {
    /// One bit per page, 64 pages to a word; no word is zero.
    words: BTreeMap<u64, u64>,
    len: usize,
}

impl PageSet {
    pub const fn new() -> PageSet {
        PageSet {
            words: BTreeMap::new(),
            len: 0,
        }
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn contains(&self, index: u64) -> bool {
        self.words
            .get(&(index / WORD))
            .is_some_and(|word| word >> (index % WORD) & 1 == 1)
    }

    /// Adds the pages of `range`; returns how many were not in the set.
    pub fn insert(&mut self, range: Range<u64>) -> usize {
        let mut added = 0;
        let mut at = range.start;
        while at < range.end {
            let (key, mask, next) = word_part(at, range.end);
            let word = self.words.entry(key).or_insert(0);
            added += (mask & !*word).count_ones() as usize;
            *word |= mask;
            at = next;
        }
        self.len += added;
        added
    }

    /// Takes the pages of `range` out; returns how many were in the set.
    /// Allocates nothing.
    pub fn remove(&mut self, range: Range<u64>) -> usize {
        let mut removed = 0;
        let mut at = range.start;
        while at < range.end {
            // The next word the set has, so an open-ended range is cheap.
            let Some((&key, _)) = self.words.range(at / WORD..).next() else {
                break;
            };
            at = at.max(key * WORD);
            if at >= range.end {
                break;
            }
            let (key, mask, next) = word_part(at, range.end);
            if let Some(word) = self.words.get_mut(&key) {
                removed += (mask & *word).count_ones() as usize;
                *word &= !mask;
                if *word == 0 {
                    self.words.remove(&key);
                }
            }
            at = next;
        }
        self.taken_out(removed);
        removed
    }

    /// Counts `count` pages that were taken out. An empty tree keeps its last
    /// node, which a set without pages has no use for.
    fn taken_out(&mut self, count: usize) {
        self.len -= count;
        if self.len == 0 {
            self.words = BTreeMap::new();
        }
    }

    /// Adds every page of `other`.
    pub fn union(&mut self, other: &PageSet) {
        self.union_in(other, 0..u64::MAX);
    }

    /// Adds the pages of `other` that are in `range`.
    pub fn union_in(&mut self, other: &PageSet, range: Range<u64>) {
        let words = range.start / WORD..range.end.div_ceil(WORD).max(range.start / WORD);
        for (&key, &bits) in other.words.range(words) {
            let start = range.start.max(key * WORD);
            let bits = match start < range.end {
                true => bits & word_part(start, range.end).1,
                false => 0,
            };
            if bits == 0 {
                continue;
            }
            let word = self.words.entry(key).or_insert(0);
            self.len += (bits & !*word).count_ones() as usize;
            *word |= bits;
        }
    }

    /// Takes the first `count` pages out, or all if there are fewer.
    pub fn take_first(&mut self, count: usize) -> PageSet {
        let mut taken = PageSet::new();
        while taken.len < count {
            let Some((key, word)) = self.words.pop_first() else {
                break;
            };
            let first = lowest(word, count - taken.len);
            taken.words.insert(key, first);
            taken.len += first.count_ones() as usize;
            if first != word {
                self.words.insert(key, word & !first);
            }
        }
        self.taken_out(taken.len);
        taken
    }

    /// The first `count` pages, or all if there are fewer.
    pub fn first_pages(&self, count: usize) -> PageSet {
        let mut pages = PageSet::new();
        for (&key, &word) in &self.words {
            if pages.len == count {
                break;
            }
            let first = lowest(word, count - pages.len);
            pages.words.insert(key, first);
            pages.len += first.count_ones() as usize;
        }
        pages
    }

    /// Takes the pages of `range` out, and returns them.
    pub fn take_in(&mut self, range: Range<u64>) -> PageSet {
        let last = self.words.last_key_value();
        let end = last.map_or(0, |(&key, word)| {
            (key + 1) * WORD - u64::from(word.leading_zeros())
        });
        if range.start == 0 && end <= range.end {
            return core::mem::take(self);
        }
        let mut taken = PageSet::new();
        taken.union_in(self, range.clone());
        self.remove(range);
        taken
    }

    /// Takes the pages that are in `other` too out, and returns them.
    pub fn take_common(&mut self, other: &PageSet) -> PageSet {
        let mut taken = PageSet::new();
        for (&key, &bits) in &other.words {
            let Some(word) = self.words.get_mut(&key) else {
                continue;
            };
            let common = *word & bits;
            if common == 0 {
                continue;
            }
            *word &= !common;
            if *word == 0 {
                self.words.remove(&key);
            }
            taken.words.insert(key, common);
            taken.len += common.count_ones() as usize;
        }
        self.taken_out(taken.len);
        taken
    }

    /// The runs of consecutive pages of the set inside `range`, in order.
    pub fn runs(&self, range: Range<u64>) -> impl Iterator<Item = Range<u64>> + '_ {
        let mut at = range.start;
        core::iter::from_fn(move || {
            let start = self.first(at).filter(|&start| start < range.end)?;
            let end = self.first_absent(start).min(range.end);
            at = end;
            Some(start..end)
        })
    }

    /// The first page of the set at `from` or after it.
    pub fn first(&self, from: u64) -> Option<u64> {
        let key = from / WORD;
        self.words.range(key..).find_map(|(&at, &word)| {
            let bits = match at == key {
                true => word & (u64::MAX << (from % WORD)),
                false => word,
            };
            (bits != 0).then(|| at * WORD + u64::from(bits.trailing_zeros()))
        })
    }

    /// The first page at `from` or after it that is not in the set.
    fn first_absent(&self, from: u64) -> u64 {
        let mut key = from / WORD;
        let mut skip = from % WORD;
        for (&at, &word) in self.words.range(key..) {
            let free = !word & (u64::MAX << skip);
            if at != key {
                break;
            }
            if free != 0 {
                return key * WORD + u64::from(free.trailing_zeros());
            }
            key += 1;
            skip = 0;
        }
        key * WORD + skip
    }
}

/// The lowest `count` bits that are set in `word`, or all if there are fewer.
fn lowest(word: u64, count: usize) -> u64 {
    let mut rest = word;
    for _ in 0..count.min(word.count_ones() as usize) {
        rest &= rest - 1;
    }
    word & !rest
}

/// The word `at` falls in, its bits from `at` up to `end`, and where the
/// next word starts.
fn word_part(at: u64, end: u64) -> (u64, u64, u64) {
    let key = at / WORD;
    let count = (end - at).min(WORD - at % WORD);
    let mask = (u64::MAX >> (WORD - count)) << (at % WORD);
    (key, mask, at + count)
}

/// How many neighbouring pages one node of a [`PageMap`] stands for. It takes
/// as much memory for one of them as for all.
pub const CHUNK: usize = 16;

type Chunk<T> = [Option<T>; CHUNK];

fn new_chunk<T>() -> Box<Chunk<T>> {
    Box::new([const { None }; CHUNK])
}

/// A map from page indexes to values. Most files are small, so it takes no
/// memory of its own for a value at index 0 alone, and one node for those of
/// the first [`CHUNK`] indexes.
#[derive(Debug)]
pub struct PageMap<T> {
    values: Values<T>,
    len: usize,
}

/// What a [`PageMap`] has.
#[derive(Debug)]
enum Values<T> {
    /// Nothing but what is at index 0.
    First(Option<T>),
    /// What is in the first chunk. Only [`PageMap::get_if`] leaves one that is
    /// empty, here or below.
    Few(Box<Chunk<T>>),
    /// The chunks by number. The map itself would make every file larger.
    #[allow(clippy::box_collection)]
    Many(Box<BTreeMap<u64, Box<Chunk<T>>>>),
}

impl<T> Values<T> {
    /// What is at the first indexes of the chunk `key`. There is nothing at
    /// those that it does not reach.
    fn chunk(&self, key: u64) -> Option<&[Option<T>]> {
        match self {
            Values::First(value) if key == 0 => Some(slice::from_ref(value)),
            Values::Few(chunk) if key == 0 => Some(&chunk[..]),
            Values::Many(chunks) => chunks.get(&key).map(|chunk| &chunk[..]),
            _ => None,
        }
    }

    fn chunk_mut(&mut self, key: u64) -> Option<&mut [Option<T>]> {
        match self {
            Values::Many(chunks) => chunks.get_mut(&key).map(|chunk| &mut chunk[..]),
            values => values.next_chunk_mut(key).map(|(_, chunk)| chunk),
        }
    }

    /// The first chunk from `key` on, and its key.
    fn next_chunk_mut(&mut self, key: u64) -> Option<(u64, &mut [Option<T>])> {
        match self {
            Values::First(value) if key == 0 => Some((0, slice::from_mut(value))),
            Values::Few(chunk) if key == 0 => Some((0, &mut chunk[..])),
            Values::Many(chunks) => {
                let (&key, chunk) = chunks.range_mut(key..).next()?;
                Some((key, &mut chunk[..]))
            }
            _ => None,
        }
    }

    /// The whole chunk `key`, for a value that is about to go there. One at
    /// index 0 goes to a chunk of its own if it was in none.
    fn chunk_to_fill(&mut self, key: u64) -> &mut Chunk<T> {
        if let Values::First(value) = self {
            *self = match value.take() {
                None if key != 0 => Values::Many(Box::default()),
                first => {
                    let mut chunk = new_chunk();
                    chunk[0] = first;
                    Values::Few(chunk)
                }
            };
        }
        if key != 0 && matches!(self, Values::Few(_)) {
            let few = mem::replace(self, Values::Many(Box::default()));
            if let (Values::Few(chunk), Values::Many(chunks)) = (few, &mut *self) {
                chunks.insert(0, chunk);
            }
        }
        match self {
            Values::Few(chunk) => chunk,
            Values::Many(chunks) => chunks.entry(key).or_insert_with(new_chunk),
            Values::First(_) => unreachable!("it has made way for a chunk"),
        }
    }

    /// Drops the chunk `key`, which has nothing.
    fn drop_chunk(&mut self, key: u64) {
        if let Values::Many(chunks) = self {
            chunks.remove(&key);
            if !chunks.is_empty() {
                return;
            }
        }
        *self = Values::First(None);
    }
}

impl<T> Default for PageMap<T> {
    fn default() -> Self {
        Self::new()
    }
}

/// The chunk `index` falls in, and its place there.
fn place(index: u64) -> (u64, usize) {
    (index / CHUNK as u64, (index % CHUNK as u64) as usize)
}

impl<T> PageMap<T> {
    pub const fn new() -> PageMap<T> {
        PageMap {
            values: Values::First(None),
            len: 0,
        }
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn get(&self, index: u64) -> Option<&T> {
        let (key, at) = place(index);
        self.values.chunk(key)?.get(at)?.as_ref()
    }

    pub fn get_mut(&mut self, index: u64) -> Option<&mut T> {
        let (key, at) = place(index);
        self.values.chunk_mut(key)?.get_mut(at)?.as_mut()
    }

    /// The value at `index`, which goes if `keep` refuses it. The node it was
    /// in stays, though it may be empty.
    pub fn get_if(&mut self, index: u64, keep: impl FnOnce(&mut T) -> bool) -> Option<&mut T> {
        let (key, at) = place(index);
        let slot = self.values.chunk_mut(key)?.get_mut(at)?;
        if !keep(slot.as_mut()?) {
            *slot = None;
            self.len -= 1;
        }
        slot.as_mut()
    }

    /// What is at `index` and at the indexes after it, as far as the one search
    /// for `index` reaches, which is 16 of them at most.
    pub fn near_mut(&mut self, index: u64) -> impl Iterator<Item = Option<&mut T>> {
        let (key, at) = place(index);
        let chunk = self.values.chunk_mut(key);
        let mut values = chunk.and_then(|chunk| Some(chunk.get_mut(at..)?.iter_mut()));
        (at..CHUNK).map(move |_| values.as_mut()?.next()?.as_mut())
    }

    /// Puts `value` at `index` unless a value is there; returns whether it
    /// did.
    pub fn insert(&mut self, index: u64, value: T) -> bool {
        let (key, at) = place(index);
        let slot = match &mut self.values {
            Values::First(first) if index == 0 => first,
            values => &mut values.chunk_to_fill(key)[at],
        };
        if slot.is_some() {
            return false;
        }
        *slot = Some(value);
        self.len += 1;
        true
    }

    /// Takes the value at `index` out. Allocates nothing.
    pub fn remove(&mut self, index: u64) -> Option<T> {
        let (key, at) = place(index);
        let chunk = self.values.chunk_mut(key)?;
        let value = chunk.get_mut(at)?.take()?;
        if chunk.iter().all(Option::is_none) {
            self.values.drop_chunk(key);
        }
        self.len -= 1;
        Some(value)
    }

    /// The values at the indexes of `range`, in order.
    pub fn range(&self, range: Range<u64>) -> impl Iterator<Item = (u64, &T)> {
        let keys = range.start / CHUNK as u64..range.end.div_ceil(CHUNK as u64);
        let keys = keys.start..keys.end.max(keys.start);
        let (first, chunks) = match &self.values {
            Values::Many(chunks) => (None, Some(chunks.range(keys))),
            values => (values.chunk(0), None),
        };
        let chunks = chunks.into_iter().flatten();
        let chunks = chunks.map(|(&key, chunk)| (key, &chunk[..]));
        first
            .map(|chunk| (0, chunk))
            .into_iter()
            .chain(chunks)
            .flat_map(|(key, chunk)| (key * CHUNK as u64..).zip(chunk))
            .filter(move |(index, _)| range.contains(index))
            .filter_map(|(index, slot)| Some((index, slot.as_ref()?)))
    }

    /// Drops the values at the indexes of `range` that `keep` refuses.
    pub fn retain(&mut self, range: Range<u64>, mut keep: impl FnMut(u64, &mut T) -> bool) {
        let mut next = range.start / CHUNK as u64;
        while let Some((key, chunk)) = self.values.next_chunk_mut(next) {
            let first = key * CHUNK as u64;
            if first >= range.end {
                break;
            }
            for (index, slot) in (first..).zip(chunk.iter_mut()) {
                if !range.contains(&index) {
                    continue;
                }
                if slot.as_mut().is_some_and(|value| !keep(index, value)) {
                    *slot = None;
                    self.len -= 1;
                }
            }
            if chunk.iter().all(Option::is_none) {
                self.values.drop_chunk(key);
            }
            next = key + 1;
        }
    }
}
