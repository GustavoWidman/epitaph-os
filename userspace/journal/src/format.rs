//! Little-endian offsets and objects of the compact journal file format.
//! Only the writer's own image is used for lookup. An append builds the new
//! objects and records changes to existing links before touching that image.

use std::collections::HashMap;
use unit::journal::Id;

use crate::hash;

mod entry;
pub use entry::{Append, Cursor, Encoder};

pub const HEADER: usize = 272;
pub const STATE: usize = 16;
const ARENA: usize = 96;
const TAIL_OBJECT: usize = 136;
const OBJECTS: usize = 144;
const FIELD_BUCKETS: usize = 1023;
const HASH_ITEM: usize = 16;
const FIELD_TABLE: usize = HEADER + 16;
const DATA_TABLE: usize = FIELD_TABLE + FIELD_BUCKETS * HASH_ITEM + 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Full,
    Regressed,
    Invalid,
}

type Result<T> = std::result::Result<T, Error>;

/// All offsets are absolute. Even the page-rounded file must fit in u32.
pub struct Layout {
    file: Id,
    machine: Id,
    boot: Id,
    pub(crate) compress: Option<u64>,
    buckets: usize,
    page: usize,
    limit: usize,
}

fn align(n: usize, alignment: usize) -> Result<usize> {
    n.checked_next_multiple_of(alignment).ok_or(Error::Full)
}

fn put(bytes: &mut [u8], at: usize, value: u64) {
    bytes[at..at + 8].copy_from_slice(&value.to_le_bytes());
}

fn get(bytes: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap())
}

// Short compact entries can fill the DATA table with less than half
// the file in use. Above 1 MiB, let the minimum table grow by at most
// one byte per 16 additional bytes, up to one more 32 KiB table.
// Large journals already have enough slots under the usual sizing rule.
fn data_buckets(bytes: u64) -> usize {
    let extra = bytes.saturating_sub(1 << 20) / (16 * HASH_ITEM as u64);
    (bytes / 576).max(2047 + extra.min(2048)) as usize
}

impl Layout {
    pub fn new(file: Id, machine: Id, boot: Id, limit: u64, page: usize) -> Result<Self> {
        if !page.is_power_of_two() || !(8..=u32::MAX as usize).contains(&page) {
            return Err(Error::Invalid);
        }
        let limit = limit.min(u64::from(u32::MAX)) as usize;
        let layout = Self {
            file,
            machine,
            boot,
            compress: None,
            buckets: data_buckets(limit as u64),
            page,
            limit: limit - limit % page,
        };
        if layout.minimum() > layout.limit {
            return Err(Error::Full);
        }
        Ok(layout)
    }

    /// Unlimited files use a finite sizing hint for the DATA table.
    pub fn table_limit(mut self, bytes: u64) -> Self {
        self.buckets = self.buckets.min(data_buckets(bytes));
        self
    }

    pub fn minimum(&self) -> usize {
        (DATA_TABLE + self.buckets * HASH_ITEM).next_multiple_of(self.page)
    }

    pub fn page_size(&self) -> usize {
        self.page
    }

    pub fn limit(&self) -> usize {
        self.limit
    }

    /// Initialize an empty OFFLINE file. The hash offsets in the header
    /// address the first bucket, not the containing object's header.
    pub fn initialize(&self, image: &mut [u8]) -> Result<()> {
        let size = image.len();
        if size < self.minimum() || size > self.limit || !size.is_multiple_of(self.page) {
            return Err(Error::Full);
        }
        image[..self.minimum()].fill(0);
        image[..8].copy_from_slice(b"LPKSHHRH");
        image[8..12].copy_from_slice(&2u32.to_le_bytes()); // TAIL_ENTRY_BOOT_ID
        let mut flags = 0x14u32; // KEYED_HASH | COMPACT
        if self.compress.is_some() {
            flags |= 1 << 1; // COMPRESSED_LZ4
        }
        image[12..16].copy_from_slice(&flags.to_le_bytes());
        image[24..40].copy_from_slice(&self.file.bytes());
        image[40..56].copy_from_slice(&self.machine.bytes());
        image[72..88].copy_from_slice(&self.boot.bytes()); // sequence domain
        put(image, 88, HEADER as u64);
        put(image, ARENA, (size - HEADER) as u64);
        for (kind, slot, start, count) in [
            (5, 120, FIELD_TABLE, FIELD_BUCKETS),
            (4, 104, DATA_TABLE, self.buckets),
        ] {
            let bytes = (count * HASH_ITEM) as u64;
            image[start - 16] = kind;
            put(image, start - 8, 16 + bytes);
            put(image, slot, start as u64);
            put(image, slot + 8, bytes);
        }
        put(image, TAIL_OBJECT, (DATA_TABLE - 16) as u64);
        put(image, OBJECTS, 2);
        Ok(())
    }
}

#[derive(Clone, Copy)]
struct Table {
    kind: u8,
    payload: usize,
    first: usize,
    buckets: usize,
    count: usize,
    depth: usize,
}

const FIELDS: Table = Table {
    kind: 2,
    payload: 40,
    first: FIELD_TABLE,
    buckets: FIELD_BUCKETS,
    count: 216,
    depth: 248,
};

/// Writes to existing cells in publication order, separate from new objects.
#[derive(Debug)]
pub struct Changes {
    pub start: usize,
    pub objects: Vec<u8>,
    pub links: Vec<(usize, u64)>,
}

// Most entries patch only a few existing links. Search those in place,
// then index larger plans to bound the cost of records with many fields.
const SMALL_PLAN: usize = 16;

/// Lookups see earlier objects in the same append. The overlay is bounded
/// by the fields in this entry and is discarded when planning finishes.
pub struct Plan<'a> {
    layout: &'a Layout,
    image: &'a [u8],
    changes: Changes,
    pending: HashMap<usize, usize>,
}

impl<'a> Plan<'a> {
    /// The image must have been initialized with this layout and may only
    /// have been changed by applying complete plans for this file.
    pub fn new(layout: &'a Layout, image: &'a [u8]) -> Result<Self> {
        if image.len() < layout.minimum() || image[24..40] != layout.file.bytes() {
            return Err(Error::Invalid);
        }
        let tail = usize::try_from(get(image, TAIL_OBJECT)).map_err(|_| Error::Invalid)?;
        if tail < DATA_TABLE - 16 || tail > image.len() - 16 || !tail.is_multiple_of(8) {
            return Err(Error::Invalid);
        }
        let start = align(
            tail.checked_add(get(image, tail + 8) as usize)
                .ok_or(Error::Full)?,
            8,
        )?;
        if start > image.len() {
            return Err(Error::Invalid);
        }
        Ok(Self {
            layout,
            image,
            changes: Changes {
                start,
                objects: Vec::with_capacity(512),
                links: Vec::with_capacity(SMALL_PLAN),
            },
            pending: HashMap::new(),
        })
    }

    pub fn finish(self) -> Changes {
        self.changes
    }

    fn read(&self, at: usize, len: usize) -> &[u8] {
        if at < self.changes.start {
            &self.image[at..at + len]
        } else {
            let pos = at - self.changes.start;
            &self.changes.objects[pos..pos + len]
        }
    }

    fn link_index(&self, at: usize) -> Option<usize> {
        if self.pending.is_empty() {
            self.changes
                .links
                .iter()
                .position(|&(offset, _)| offset == at)
        } else {
            self.pending.get(&at).copied()
        }
    }

    fn word(&self, at: usize) -> u64 {
        if let Some(i) = self.link_index(at) {
            return self.changes.links[i].1;
        }
        get(self.read(at, 8), 0)
    }

    fn set(&mut self, at: usize, value: u64) {
        if at >= self.changes.start {
            put(&mut self.changes.objects, at - self.changes.start, value);
        } else if let Some(i) = self.link_index(at) {
            self.changes.links[i].1 = value;
        } else {
            let links = &mut self.changes.links;
            if links.len() == SMALL_PLAN {
                self.pending.extend(
                    links
                        .iter()
                        .enumerate()
                        .map(|(i, &(offset, _))| (offset, i)),
                );
            }
            if !self.pending.is_empty() {
                self.pending.insert(at, links.len());
            }
            links.push((at, value));
        }
    }

    fn increment(&mut self, at: usize) {
        self.set(at, self.word(at) + 1);
    }

    fn object(&mut self, kind: u8, size: usize) -> Result<usize> {
        let start = self.changes.start;
        let pos = self.changes.objects.len();
        let at = start + pos;
        let end = align(at.checked_add(size).ok_or(Error::Full)?, 8)?;
        if end > self.layout.limit {
            return Err(Error::Full);
        }
        self.changes.objects.resize(end - start, 0);
        self.changes.objects[pos] = kind;
        self.set(at + 8, size as u64);
        self.set(TAIL_OBJECT, at as u64);
        self.increment(OBJECTS);
        Ok(at)
    }

    /// Find an exact match or append to the bucket's collision chain.
    fn intern(&mut self, table: Table, bytes: &[u8]) -> Result<(usize, bool)> {
        let hash = hash::keyed(self.layout.file, bytes);
        let bucket = table.first + (hash % table.buckets as u64) as usize * HASH_ITEM;
        // The file has a single encoder and immutable settings, so equal
        // inputs have equal representations. Compare those on a hash hit
        // without decompressing potentially large values.
        let mut compressed;
        let (flags, bytes) = if table.kind == 1
            && self
                .layout
                .compress
                .is_some_and(|n| bytes.len() as u64 >= n)
        {
            use lz4_flex::block::{compress_into, get_maximum_output_size};
            // Journal LZ4 objects prefix a raw block with a 64-bit length.
            compressed = vec![0; 8 + get_maximum_output_size(bytes.len())];
            compressed[..8].copy_from_slice(&(bytes.len() as u64).to_le_bytes());
            let size = compress_into(bytes, &mut compressed[8..]).expect("maximum block size");
            if size + 8 < bytes.len() {
                (2, &compressed[..8 + size])
            } else {
                (0, bytes)
            }
        } else {
            (0, bytes)
        };
        let size = table.payload.checked_add(bytes.len()).ok_or(Error::Full)?;
        let mut at = self.word(bucket) as usize;
        let mut depth = 0;
        while at != 0 {
            if self.word(at + 16) == hash
                && self.read(at + 1, 1)[0] == flags
                && self.word(at + 8) == size as u64
                && self.read(at + table.payload, bytes.len()) == bytes
            {
                return Ok((at, false));
            }
            at = self.word(at + 24) as usize;
            depth += 1;
        }
        let at = self.object(table.kind, size)?;
        self.changes.objects[at - self.changes.start + 1] = flags;
        self.set(at + 16, hash);
        let pos = at - self.changes.start + table.payload;
        self.changes.objects[pos..pos + bytes.len()].copy_from_slice(bytes);
        let tail = self.word(bucket + 8) as usize;
        self.set(if tail == 0 { bucket } else { tail + 24 }, at as u64);
        self.set(bucket + 8, at as u64);
        self.increment(table.count);
        if depth > self.word(table.depth) {
            self.set(table.depth, depth);
        }
        Ok((at, true))
    }

    /// DATA are hashed with the '=' and the complete (possibly binary)
    /// value. Each FIELD lists its distinct DATA in reverse creation order.
    pub fn data(&mut self, bytes: &[u8]) -> Result<usize> {
        let end = bytes
            .iter()
            .position(|b| *b == b'=')
            .ok_or(Error::Invalid)?;
        let name = &bytes[..end];
        if !(1..=64).contains(&end)
            || name[0].is_ascii_digit()
            || name.starts_with(b"__")
            || !name
                .iter()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || *b == b'_')
        {
            return Err(Error::Invalid);
        }
        let table = Table {
            kind: 1,
            payload: 72,
            first: DATA_TABLE,
            buckets: self.layout.buckets,
            count: 208,
            depth: 240,
        };
        let (data, new) = self.intern(table, bytes)?;
        if new {
            let (field, _) = self.intern(FIELDS, name)?;
            let head = self.word(field + 32);
            self.set(data + 32, head);
            self.set(field + 32, data as u64);
        }
        Ok(data)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn layout(cap: u64) -> Result<Layout> {
        let id = |n| Id::from_bytes([n; 16]).unwrap();
        Layout::new(id(1), id(2), id(3), cap, 4096)
    }

    #[test]
    fn compression_uses_original_hash_and_stable_data_offsets() {
        let mut layout = layout(1 << 20).unwrap();
        layout.compress = Some(512);
        let mut image = vec![0; layout.minimum()];
        layout.initialize(&mut image).unwrap();
        assert_eq!(image[12], 0x16);
        let mut plan = Plan::new(&layout, &image).unwrap();
        let field = [b"BLOB=".as_slice(), &[0; 507]].concat();
        let short = plan.data(&field[..511]).unwrap();
        assert_eq!(plan.read(short + 1, 1), [0]);
        let at = plan.data(&field).unwrap();
        assert_eq!(plan.read(at + 1, 1), [2]);
        assert!(plan.word(at + 8) < 512);
        assert_eq!(plan.word(at + 16), hash::keyed(layout.file, &field));
        assert_eq!(at, plan.data(&field).unwrap());
        let mut different = field;
        different[511] = 1;
        assert_ne!(at, plan.data(&different).unwrap());
    }

    #[test]
    fn incompressible_binary_data_keeps_the_original_payload() {
        let mut layout = layout(1 << 20).unwrap();
        layout.compress = Some(512);
        let mut image = vec![0; layout.minimum()];
        layout.initialize(&mut image).unwrap();
        let mut plan = Plan::new(&layout, &image).unwrap();
        // Consecutive words give the block no repeated four-byte runs.
        let mut field = b"BLOB=".to_vec();
        field.extend((0..2048u16).flat_map(u16::to_le_bytes));
        let at = plan.data(&field).unwrap();
        assert_eq!(plan.read(at + 1, 1), [0]);
        assert_eq!(plan.read(at + 72, field.len()), field.as_slice());
        assert_eq!(plan.data(&field).unwrap(), at);
    }

    #[test]
    fn compact_table_growth_is_bounded_by_the_sizing_hint() {
        let size = 2 << 20;
        let normal = layout(size).unwrap();
        let base = layout(1 << 20).unwrap();
        assert_eq!(base.buckets, 2047);
        let medium = layout(5 << 18).unwrap();
        assert_eq!((medium.buckets - base.buckets) * HASH_ITEM, (1 << 18) / 16);
        assert_eq!((normal.buckets - base.buckets) * HASH_ITEM, 32 << 10);
        assert_eq!(layout(128 << 20).unwrap().buckets, (128 << 20) / 576);
        assert_eq!(
            layout(128 << 20).unwrap().table_limit(size).buckets,
            normal.buckets
        );
        assert_eq!(
            layout(size).unwrap().table_limit(u64::MAX).buckets,
            normal.buckets
        );
        assert_eq!(layout(size).unwrap().table_limit(0).buckets, 2047);
    }

    #[test]
    fn empty_compact_header_and_tables() {
        let layout = layout(1 << 20).unwrap();
        let mut file = vec![0xff; layout.minimum()];
        layout.initialize(&mut file).unwrap();
        assert_eq!(&file[..8], b"LPKSHHRH");
        assert_eq!(
            &file[8..24],
            &[2, 0, 0, 0, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
        );
        assert_eq!(&file[24..40], &[1; 16]);
        assert_eq!(&file[40..56], &[2; 16]);
        assert_eq!(&file[56..72], &[0; 16]);
        assert_eq!(&file[72..88], &[3; 16]);
        assert_eq!(get(&file, 88), 272);
        assert_eq!(get(&file, 96), file.len() as u64 - 272);
        assert_eq!(get(&file, 144), 2);
        assert_eq!(&file[152..272], &[0; 120]);
        let mut at = 272;
        for (kind, slot, count) in [(5, 120, 1023), (4, 104, 2047)] {
            assert_eq!(file[at], kind);
            assert_eq!(get(&file, at + 8), 16 + count * 16);
            assert_eq!(get(&file, slot), at as u64 + 16);
            assert_eq!(get(&file, slot + 8), count * 16);
            if kind == 4 {
                assert_eq!(get(&file, 136), at as u64);
            }
            let buckets = at + 16;
            at = buckets + count as usize * 16;
            assert!(file[buckets..at].iter().all(|b| *b == 0));
        }
        assert_eq!(at.next_multiple_of(4096), file.len());
    }

    #[test]
    fn collisions_and_repeated_values_have_distinct_links() {
        let layout = layout(1 << 20).unwrap();
        let mut file = vec![0; layout.minimum()];
        layout.initialize(&mut file).unwrap();
        let mut plan = Plan::new(&layout, &file).unwrap();
        let first = b"VALUE=a\0\nb";
        let bucket = |bytes: &[u8]| hash::keyed(layout.file, bytes) % 2047;
        let other = (0..100_000)
            .map(|i| format!("VALUE={i}"))
            .find(|b| bucket(b.as_bytes()) == bucket(first))
            .unwrap();
        let a = plan.data(first).unwrap();
        let b = plan.data(other.as_bytes()).unwrap();
        assert_ne!(a, b);
        assert_eq!(plan.data(first), Ok(a));
        assert_eq!(plan.data(other.as_bytes()), Ok(b));
        let slot = get(&file, 104) as usize + bucket(first) as usize * 16;
        assert_eq!(plan.word(slot), a as u64);
        assert_eq!(plan.word(slot + 8), b as u64);
        assert_eq!(plan.word(a + 24), b as u64);
        assert_eq!(plan.word(b + 32), a as u64);
        assert_eq!(plan.word(208), 2);
        assert_eq!(plan.word(216), 1);
        assert_eq!(plan.word(240), 1);
        assert_eq!(plan.read(a + 72, first.len()), first);
        assert_eq!(plan.word(a + 8), 72 + first.len() as u64);
        for bad in ["", "X", "=v", "0=v", "small=x", "__CURSOR=x"] {
            assert_eq!(plan.data(bad.as_bytes()), Err(Error::Invalid));
        }
    }

    #[test]
    fn pending_links_remain_unique_across_the_index_transition() {
        let layout = layout(1 << 20).unwrap();
        let mut image = vec![0; layout.minimum()];
        layout.initialize(&mut image).unwrap();
        let mut plan = Plan::new(&layout, &image).unwrap();
        for i in 0..SMALL_PLAN * 2 {
            plan.set(DATA_TABLE + i * HASH_ITEM, i as u64 + 1);
            plan.increment(DATA_TABLE);
        }
        for i in (0..SMALL_PLAN * 2).rev() {
            let at = DATA_TABLE + i * HASH_ITEM;
            let value = if i == 0 { SMALL_PLAN * 2 + 1 } else { i + 1 };
            assert_eq!(plan.word(at), value as u64);
            plan.set(at, 7);
            assert_eq!(plan.word(at), 7);
        }
        assert_eq!(plan.finish().links.len(), SMALL_PLAN * 2);
    }

    #[test]
    fn checked_limits_before_allocation() {
        assert_eq!(align(usize::MAX, 8), Err(Error::Full));
        assert!(matches!(layout(4096), Err(Error::Full)));
        assert_eq!(layout(u64::MAX).unwrap().limit(), 0xffff_f000);
        let layout = layout(57343).unwrap();
        assert_eq!(layout.limit(), 53248);
    }
}
