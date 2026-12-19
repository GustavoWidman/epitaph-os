//! One entry and its indexes. The first reference to a DATA object lives
//! in that object. All further references and the main index use arrays.

use std::sync::atomic::{fence, AtomicU32, AtomicU64, Ordering};

use unit::journal::valid_clock;
use unit::manager::Clock;

use super::*;

const ENTRIES: usize = 152;
const TAIL_SEQUENCE: usize = 160;
const HEAD_SEQUENCE: usize = 168;
const MAIN: usize = 176;
const HEAD_REALTIME: usize = 184;
const TAIL_REALTIME: usize = 192;
const TAIL_MONOTONIC: usize = 200;
const ARRAYS: usize = 232;
const MAIN_TAIL: usize = 256;
const TAIL_ENTRY: usize = 264;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cursor {
    pub boot: Id,
    pub sequence: u64,
    pub clock: Clock,
    pub xor: u64,
}

impl std::fmt::Display for Cursor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "s={};i={:x};b={};m={:x};t={:x};x={:x}",
            self.boot,
            self.sequence,
            self.boot,
            self.clock.monotonic,
            self.clock.realtime,
            self.xor
        )
    }
}

/// The on-disk tables remain authoritative on cache misses. Keep only
/// short fields, charging the key and the hash table slot on insertion.
#[derive(Default)]
struct Cache {
    fields: HashMap<Box<[u8]>, (usize, u64)>,
    bytes: usize,
    budget: usize,
}

impl Cache {
    const MAX_FIELD: usize = 512;

    fn remember(&mut self, image: &[u8], at: usize, xor: u64) {
        // The cache keys are uncompressed fields, never codec frames.
        if image[at + 1] != 0 {
            return;
        }
        let size = get(image, at + 8) as usize;
        let bytes = &image[at + 72..at + size];
        if bytes.len() > Self::MAX_FIELD || self.fields.contains_key(bytes) {
            return;
        }
        let cost = bytes.len() + 96;
        if cost > self.budget {
            return;
        }
        if self.bytes + cost > self.budget {
            self.fields.clear();
            self.bytes = 0;
        }
        self.fields.insert(bytes.into(), (at, xor));
        self.bytes += cost;
    }
}

pub struct Encoder {
    layout: Layout,
    boot_field: String,
    cache: Cache,
}

impl Encoder {
    pub fn new(layout: Layout) -> Self {
        Self {
            boot_field: format!("_BOOT_ID={}", layout.boot),
            layout,
            cache: Cache {
                budget: 2 << 20,
                ..Cache::default()
            },
        }
    }

    pub(crate) fn set_cache_budget(&mut self, bytes: usize) {
        self.cache = Cache {
            budget: bytes,
            ..Cache::default()
        };
    }

    pub fn layout(&self) -> &Layout {
        &self.layout
    }

    /// Plan against this encoder's last published image. A gap in sequence
    /// numbers is normal when different files receive different records.
    pub fn plan<'a>(
        &self,
        image: &[u8],
        sequence: u64,
        clock: Clock,
        fields: impl IntoIterator<Item = &'a [u8]>,
    ) -> Result<Append> {
        let mut plan = Plan::new(&self.layout, image)?;
        let previous = get(image, TAIL_SEQUENCE);
        if sequence <= previous || !valid_clock(clock) {
            return Err(Error::Invalid);
        }
        if clock.realtime < get(image, TAIL_REALTIME)
            || clock.monotonic < get(image, TAIL_MONOTONIC)
        {
            return Err(Error::Regressed);
        }
        let fields = fields.into_iter();
        let mut offsets = Vec::with_capacity(fields.size_hint().0.min(1088) + 1);
        let mut remember = Vec::new();
        let mut xor = 0;
        let mut boot_seen = false;
        let boot = self.boot_field.as_bytes();
        let mut add = |bytes: &[u8]| -> Result<()> {
            // Allow room for trusted metadata in addition to the client's
            // 1024 fields. The compact offsets must fit the entry object.
            if offsets.len() >= 1088 {
                return Err(Error::Invalid);
            }
            // Large binary values can never hit the short-field cache.
            // Avoid hashing them a third time just to learn that.
            let (at, hash) = if bytes.len() > Cache::MAX_FIELD {
                (plan.data(bytes)?, hash::jenkins(bytes))
            } else {
                match self.cache.fields.get(bytes) {
                    Some(&pair) => pair,
                    None => {
                        let pair = (plan.data(bytes)?, hash::jenkins(bytes));
                        remember.push(pair);
                        pair
                    }
                }
            };
            // Exact repetitions cancel in the cursor, even though only
            // one reference to the DATA object goes into the entry.
            xor ^= hash;
            offsets.push(at);
            Ok(())
        };
        for bytes in fields {
            if bytes.starts_with(b"_BOOT_ID=") {
                if bytes != boot {
                    return Err(Error::Invalid);
                }
                boot_seen = true;
            }
            add(bytes)?;
        }
        if !boot_seen {
            add(boot)?;
        }
        offsets.sort_unstable();
        offsets.dedup();
        let cursor = Cursor {
            boot: self.layout.boot,
            sequence,
            clock,
            xor,
        };
        let entry = plan.object(3, 64 + 4 * offsets.len())?;
        plan.set(entry + 16, sequence);
        plan.set(entry + 24, clock.realtime);
        plan.set(entry + 32, clock.monotonic);
        plan.set(entry + 56, xor);
        let pos = entry - plan.changes.start;
        let object = &mut plan.changes.objects[pos..];
        object[40..56].copy_from_slice(&cursor.boot.bytes());
        for (slot, &at) in object[64..].as_chunks_mut::<4>().0.iter_mut().zip(&offsets) {
            slot.copy_from_slice(&(at as u32).to_le_bytes());
        }

        let mut indexes = Indexes {
            end: plan.changes.start + plan.changes.objects.len(),
            entry: entry as u32,
            arrays: Vec::new(),
            // Each existing DATA index usually needs a slot, a tail count
            // and a reference count, followed by the main index and header.
            writes: Vec::with_capacity(3 * offsets.len() + 8),
        };
        for data in offsets {
            let count = plan.word(data + 56);
            if count == 0 {
                plan.set(data + 40, entry as u64);
                plan.set(data + 56, 1);
            } else {
                indexes.link(&plan, data + 48, data + 64)?;
                indexes.writes.push(Write::Wide(data + 56, count + 1));
            }
        }
        indexes.link(&plan, MAIN, MAIN_TAIL)?;
        plan.set(ARRAYS, plan.word(ARRAYS) + indexes.arrays.len() as u64);
        if let Some(&(tail, _)) = indexes.arrays.last() {
            plan.set(TAIL_OBJECT, tail as u64);
            plan.set(OBJECTS, plan.word(OBJECTS) + indexes.arrays.len() as u64);
        }
        let writes = &mut indexes.writes;
        if previous == 0 {
            for (i, part) in cursor.boot.bytes().as_chunks::<8>().0.iter().enumerate() {
                writes.push(Write::Wide(56 + 8 * i, get(part, 0)));
            }
            writes.push(Write::Wide(HEAD_SEQUENCE, sequence));
            writes.push(Write::Wide(HEAD_REALTIME, clock.realtime));
        }
        writes.push(Write::Wide(ENTRIES, plan.word(ENTRIES) + 1));
        writes.push(Write::Wide(TAIL_SEQUENCE, sequence));
        writes.push(Write::Wide(TAIL_REALTIME, clock.realtime));
        writes.push(Write::Wide(TAIL_MONOTONIC, clock.monotonic));
        writes.push(Write::Wide(TAIL_ENTRY, entry as u64));
        Ok(Append {
            changes: plan.finish(),
            indexes,
            remember,
            cursor,
            previous,
            file: self.layout.file,
        })
    }

    /// The caller may grow the image between planning and publication.
    /// No fallible work remains once links into the new objects are stored.
    pub fn publish(&mut self, image: &mut [u8], append: Append) -> Result<Cursor> {
        if image.len() < append.end()
            || image.len() > self.layout.limit
            || !image.len().is_multiple_of(self.layout.page)
        {
            return Err(Error::Full);
        }
        if !(image.as_ptr() as usize).is_multiple_of(8)
            || self.layout.file != append.file
            || image[24..40] != append.file.bytes()
            || get(image, TAIL_SEQUENCE) != append.previous
        {
            return Err(Error::Invalid);
        }
        let Append {
            changes,
            indexes,
            remember,
            cursor,
            ..
        } = append;
        image[changes.start..changes.start + changes.objects.len()]
            .copy_from_slice(&changes.objects);
        for (at, size) in indexes.arrays {
            // Unused slots in the newly allocated arena are already zero.
            image[at] = 6;
            put(image, at + 8, size as u64);
            image[at + 24..at + 28].copy_from_slice(&indexes.entry.to_le_bytes());
        }
        fence(Ordering::Release);
        Write::Wide(ARENA, (image.len() - HEADER) as u64).apply(image);
        for (at, value) in changes.links {
            Write::Wide(at, value).apply(image);
        }
        for write in indexes.writes {
            write.apply(image);
        }
        for (at, hash) in remember {
            self.cache.remember(image, at, hash);
        }
        Ok(cursor)
    }
}

/// A complete reservation. Dropping it has no effect on the image or cache.
pub struct Append {
    changes: Changes,
    indexes: Indexes,
    remember: Vec<(usize, u64)>,
    cursor: Cursor,
    previous: u64,
    file: Id,
}

impl Append {
    pub fn end(&self) -> usize {
        self.indexes.end
    }
}

struct Indexes {
    end: usize,
    entry: u32,
    /// Just the offset and size. Even a large array needs one slot at first.
    arrays: Vec<(usize, usize)>,
    writes: Vec<Write>,
}

fn compact(bytes: &[u8], at: usize) -> usize {
    u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()) as usize
}

impl Indexes {
    fn link(&mut self, plan: &Plan<'_>, root: usize, cache: usize) -> Result<()> {
        let tail = compact(plan.image, cache);
        let used = compact(plan.image, cache + 4);
        let capacity = if tail == 0 {
            0
        } else {
            (get(plan.image, tail + 8) as usize - 24) / 4
        };
        if used < capacity {
            self.writes
                .push(Write::Small(tail + 24 + 4 * used, self.entry));
            self.writes.push(Write::Small(cache + 4, (used + 1) as u32));
        } else {
            let size = capacity
                .checked_mul(8)
                .and_then(|n| n.max(16).checked_add(24))
                .ok_or(Error::Full)?;
            let at = self.end;
            self.end = at
                .checked_add(size)
                .filter(|end| *end <= plan.layout.limit)
                .ok_or(Error::Full)?;
            self.arrays.push((at, size));
            self.writes.push(Write::Wide(
                if tail == 0 { root } else { tail + 16 },
                at as u64,
            ));
            self.writes.push(Write::Small(cache, at as u32));
            self.writes.push(Write::Small(cache + 4, 1));
        }
        Ok(())
    }
}

enum Write {
    Small(usize, u32),
    Wide(usize, u64),
}

impl Write {
    fn apply(self, bytes: &mut [u8]) {
        // SAFETY: the image starts on an eight-byte boundary and each
        // slice is aligned for its field. Only the writer mutates the file.
        // Release stores publish complete offsets to concurrent readers.
        match self {
            Self::Small(at, value) => {
                let ptr = bytes[at..at + 4].as_mut_ptr().cast::<u32>();
                assert!(ptr.is_aligned());
                unsafe { AtomicU32::from_ptr(ptr) }.store(value.to_le(), Ordering::Release);
            }
            Self::Wide(at, value) => {
                let ptr = bytes[at..at + 8].as_mut_ptr().cast::<u64>();
                assert!(ptr.is_aligned());
                unsafe { AtomicU64::from_ptr(ptr) }.store(value.to_le(), Ordering::Release);
            }
        }
    }
}
