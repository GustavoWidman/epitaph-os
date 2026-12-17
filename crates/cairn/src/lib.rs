//! The host prototype of Cairn. The log addresses 512-byte sectors.
//! Everything else addresses whole 4 KiB blocks.
//! A failed write, flush or checkpoint requires a fresh mount.
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;
use alloc::{collections::BTreeMap, rc::Rc, vec, vec::Vec};
use space::Space;
use tree::{Key, Pointer, Tree};

mod files;
pub use files::Entry;
mod space;
mod tree;

pub const BLOCK: usize = 4096;
pub const ROOT: u64 = 1;
pub const RENAME_NOREPLACE: u32 = 1;
pub const RENAME_EXCHANGE: u32 = 2;
pub const SECTOR: usize = 512;
const SECTORS: u32 = (BLOCK / SECTOR) as u32;
const LOG_START: u64 = 2 * SECTORS as u64;
const LOG: u32 = 65536 * SECTORS;
const BASE: u32 = 2 + LOG / SECTORS;
const SUPER_SIZE: usize = 56; // through the space root
const RECORD_HEADER: usize = 4 + 8 + 4; // length, generation, previous checksum
const RECORD_OVERHEAD: usize = RECORD_HEADER + 4; // trailing checksum
const MAGIC: &[u8; 8] = b"CAIRN003";

pub trait Device {
    fn blocks(&self) -> u32;
    fn read_sectors(&mut self, sector: u64, data: &mut [u8]) -> Result<()>;
    fn write_sectors(&mut self, sector: u64, data: &[u8]) -> Result<()>;
    fn flush(&mut self) -> Result<()>;

    fn read(&mut self, block: u32, data: &mut [u8]) -> Result<()> {
        self.read_sectors(u64::from(block) * u64::from(SECTORS), data)
    }
    fn write(&mut self, block: u32, data: &[u8]) -> Result<()> {
        self.write_sectors(u64::from(block) * u64::from(SECTORS), data)
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Io,
    Full,
    Corrupt,
    Missing,
    Exists,
    Invalid,
    NotEmpty,
}
pub type Result<T> = core::result::Result<T, Error>;

// The host library dispatches to the CPU's CRC-32C instructions.
#[cfg(not(target_os = "none"))]
use crc32c::crc32c as crc;

#[cfg(target_os = "none")]
fn crc(bytes: &[u8]) -> u32 {
    const CRC: crc::Crc<u32, crc::Table<16>> =
        crc::Crc::<u32, crc::Table<16>>::new(&crc::CRC_32_ISCSI);
    CRC.checksum(bytes)
}

fn take<'a>(bytes: &mut &'a [u8], n: usize) -> Result<&'a [u8]> {
    let (value, rest) = bytes.split_at_checked(n).ok_or(Error::Corrupt)?;
    *bytes = rest;
    Ok(value)
}
fn u32le(bytes: &mut &[u8]) -> Result<u32> {
    Ok(u32::from_le_bytes(take(bytes, 4)?.try_into().unwrap()))
}
fn u64le(bytes: &mut &[u8]) -> Result<u64> {
    Ok(u64::from_le_bytes(take(bytes, 8)?.try_into().unwrap()))
}

// The log holds ordinary item replacements and deletions, plus
// operations on data. NEW names a fresh extent already sent to disk.
// LOGGED carries a fresh extent's data, PAGE replaces existing blocks
// in place at checkpoint and FREE retires a run.
const INODE: u8 = 1;
const NAME: u8 = 2;
const INLINE: u8 = 3;
const EXTENT: u8 = 4;
const PARENT: u8 = 5;
const NEW: u8 = 6;
const FREE: u8 = 7;
const PAGE: u8 = 8;
const LOGGED: u8 = 9;
type Change = (Key, Option<Vec<u8>>);

// Keep data in the page cache until a barrier needs a contiguous record.
// A checkpoint can commit fresh allocations without assembling that record.
#[derive(Default)]
struct Pending {
    items: Vec<u8>,
    runs: Vec<(usize, Rc<Vec<u8>>, usize)>,
    data_len: usize,
}

impl Pending {
    fn item(&mut self, key: Key, value: Option<&[u8]>) {
        key.encode(&mut self.items);
        self.items
            .extend(value.map_or(u32::MAX, |v| v.len() as u32).to_le_bytes());
        if !matches!(key.1, PAGE | LOGGED) {
            if let Some(v) = value {
                self.items.extend(v);
            }
        }
    }

    fn data(&mut self, run: Rc<Vec<u8>>, len: usize) {
        self.runs.push((self.items.len(), run, len));
        self.data_len += len;
    }

    fn size(&self) -> usize {
        RECORD_OVERHEAD + self.items.len() + self.data_len
    }

    fn encode(&self, record: &mut Vec<u8>) {
        let mut start = 0;
        for (at, data, len) in &self.runs {
            record.extend_from_slice(&self.items[start..*at]);
            record.extend_from_slice(&data[..*len]);
            start = *at;
        }
        record.extend_from_slice(&self.items[start..]);
    }

    fn clear(&mut self) {
        self.items.clear();
        self.runs.clear();
        self.data_len = 0;
    }
}

struct Super {
    generation: u64,
    next: u64,
    head: u32,
    root: Pointer,
    space: [u8; 8],
}

impl Super {
    fn parse(buf: &[u8], blocks: u32) -> Result<Self> {
        let mut bytes = buf;
        if buf.len() != BLOCK || take(&mut bytes, 8)? != MAGIC {
            return Err(Error::Corrupt);
        }
        let generation = u64le(&mut bytes)?;
        let next = u64le(&mut bytes)?;
        let head = u32le(&mut bytes)?;
        if generation == 0 || next <= ROOT || head >= LOG || u32le(&mut bytes)? != blocks {
            return Err(Error::Corrupt);
        }
        let root = Pointer::decode(&mut bytes)?;
        root.validate(blocks, generation)?;
        let space = take(&mut bytes, 8)?.try_into().unwrap();
        if u32le(&mut bytes)? != crc(&buf[..SUPER_SIZE]) || bytes.iter().any(|&b| b != 0) {
            return Err(Error::Corrupt);
        }
        Ok(Self {
            generation,
            next,
            head,
            root,
            space,
        })
    }
}

fn changes(mut body: &[u8]) -> Result<Vec<Change>> {
    let mut changes = Vec::new();
    while !body.is_empty() {
        let key = Key::decode(&mut body)?;
        let n = u32le(&mut body)?;
        let value = if n == u32::MAX {
            None
        } else {
            Some(take(&mut body, n as usize)?.to_vec())
        };
        changes.push((key, value));
    }
    Ok(changes)
}

pub struct Volume<D> {
    disk: D,
    tree: Tree,
    space: Space,
    // Index each block separately so later writes can replace part of a run.
    pages: BTreeMap<u32, (Rc<Vec<u8>>, usize)>,
    slot: u32,
    generation: u64,
    checkpoint_generation: u64,
    next: u64,
    head: u32,
    used: u32,
    chain: u32,
    pending: Pending,
    buffer: Vec<u8>,
    in_place: bool,
    failed: bool,
}

impl<D: Device> Volume<D> {
    fn empty(disk: D) -> Result<Self> {
        Ok(Self {
            space: Space::new(disk.blocks())?,
            disk,
            tree: Tree::default(),
            pages: BTreeMap::new(),
            slot: 1,
            generation: 0,
            checkpoint_generation: 0,
            next: ROOT + 1,
            head: 0,
            used: 0,
            chain: 0,
            pending: Pending::default(),
            buffer: Vec::new(),
            in_place: false,
            failed: false,
        })
    }

    /// Format a blank device. Both old roots and the start of the log are cleared.
    pub fn format(disk: D) -> Result<Self> {
        let mut fs = Self::empty(disk)?;
        fs.disk.write(0, &[0; 3 * BLOCK])?;
        fs.tree.set(
            Key(ROOT, INODE, 0),
            Some(files::inode(Kind::Directory, 0, 0, false)),
        )?;
        fs.checkpoint()?;
        Ok(fs)
    }

    pub fn into_device(self) -> D {
        self.disk
    }
    pub fn device(&self) -> &D {
        &self.disk
    }

    fn superblock(disk: &mut D) -> Result<(u64, u32, Super)> {
        if disk.blocks() < BASE + 2 * space::MAP + tree::NODE_BLOCKS {
            return Err(Error::Corrupt);
        }
        let mut best = None;
        for slot in 0..2 {
            let mut buf = [0; BLOCK];
            disk.read(slot, &mut buf)?;
            if buf == [0; BLOCK] {
                continue;
            }
            let header = Super::parse(&buf, disk.blocks())?;
            if best.as_ref().is_none_or(|(g, _, _)| header.generation > *g) {
                best = Some((header.generation, slot, header));
            }
        }
        best.ok_or(Error::Corrupt)
    }

    pub fn mount(mut disk: D) -> Result<Self> {
        let (generation, slot, header) = Self::superblock(&mut disk)?;
        let mut fs = Self::empty(disk)?;
        fs.generation = generation;
        fs.checkpoint_generation = generation;
        fs.slot = slot;
        fs.next = header.next;
        fs.head = header.head;
        fs.space.load(&mut fs.disk, &mut &header.space[..])?;
        fs.tree.load(&mut fs.disk, &fs.space, header.root)?;
        fs.replay()?;
        Ok(fs)
    }

    fn writable(&self) -> Result<()> {
        if self.failed {
            return Err(Error::Io);
        }
        Ok(())
    }

    // An error here may leave partial changes in memory or on disk.
    // Only a fresh mount can tell which prefix is safe to build on.
    fn commit(&mut self, f: impl FnOnce(&mut Self) -> Result<()>) -> Result<()> {
        self.writable()?;
        let result = f(self);
        if result.is_err() {
            self.failed = true;
        }
        result
    }

    // A record starts at a sector boundary. Several changes can share the
    // record up to a durability barrier. Never rewrite a flushed tail sector.
    fn record(&mut self, changes: Vec<Change>) -> Result<()> {
        self.commit(|fs| fs.apply(changes, false))?;
        if self.used + self.pending.size().div_ceil(SECTOR) as u32 >= LOG / 3 {
            self.checkpoint()?;
        }
        Ok(())
    }

    fn next_generation(&self) -> Result<u64> {
        self.generation.checked_add(1).ok_or(Error::Corrupt)
    }

    fn write_log(&mut self) -> Result<()> {
        if self.pending.items.is_empty() {
            return Ok(());
        }
        let size = self.pending.size();
        let sectors = size.div_ceil(SECTOR) as u32;
        if sectors > LOG - self.used {
            return Err(Error::Full);
        }
        let generation = self.next_generation()?;
        let record = &mut self.buffer;
        record.clear();
        record.reserve(sectors as usize * SECTOR);
        record.extend((size as u32).to_le_bytes());
        record.extend(generation.to_le_bytes());
        record.extend(self.chain.to_le_bytes());
        self.pending.encode(record);
        self.chain = crc(record);
        record.extend(self.chain.to_le_bytes());
        record.resize(sectors as usize * SECTOR, 0);
        let at = (self.head + self.used) % LOG;
        let split = (LOG - at).min(sectors) as usize * SECTOR;
        self.disk
            .write_sectors(LOG_START + u64::from(at), &record[..split])?;
        if split < record.len() {
            self.disk.write_sectors(LOG_START, &record[split..])?;
        }
        self.pending.clear();
        self.generation += 1;
        self.used += sectors;
        Ok(())
    }

    fn replay(&mut self) -> Result<()> {
        let mut record = vec![0; SECTOR];
        while self.used < LOG {
            let at = (self.head + self.used) % LOG;
            self.disk
                .read_sectors(LOG_START + u64::from(at), &mut record[..SECTOR])?;
            let mut input = &record[..];
            let size = u32le(&mut input)? as usize;
            if size < RECORD_OVERHEAD
                || size > (LOG - self.used) as usize * SECTOR
                || u64le(&mut input)? != self.next_generation()?
                || u32le(&mut input)? != self.chain
            {
                break;
            }
            let sectors = size.div_ceil(SECTOR) as u32;
            record.resize(sectors as usize * SECTOR, 0);
            let split = (LOG - at).min(sectors) as usize * SECTOR;
            if split > SECTOR {
                self.disk
                    .read_sectors(LOG_START + u64::from(at) + 1, &mut record[SECTOR..split])?;
            }
            if split < record.len() {
                self.disk.read_sectors(LOG_START, &mut record[split..])?;
            }
            let sum = crc(&record[..size - 4]);
            if sum != u32le(&mut &record[size - 4..])? {
                break;
            }
            let changes = changes(&record[RECORD_HEADER..size - 4])?;
            for (key, value) in &changes {
                if key.1 == NEW && !self.valid_data(value.as_deref().ok_or(Error::Corrupt)?)? {
                    return Ok(());
                }
            }
            self.apply(changes, true)?;
            self.used += sectors;
            self.chain = sum;
            self.generation += 1;
        }
        Ok(())
    }

    /// The log is ordered, so making one object durable also covers its
    /// directory entry and everything before it.
    pub fn fsync(&mut self, id: u64) -> Result<()> {
        // IDs are consecutive and never reused. A handle may outlive its name.
        if !(ROOT..self.next).contains(&id) {
            return Err(Error::Missing);
        }
        self.commit(|fs| {
            fs.write_log()?;
            fs.disk.flush()
        })
    }

    fn cache_run(
        &mut self,
        block: u32,
        mut data: Vec<u8>,
        start: usize,
        replay: bool,
    ) -> Rc<Vec<u8>> {
        let len = data.len();
        data.resize(start + (len - start).next_multiple_of(BLOCK), 0);
        let run = Rc::new(data);
        if !replay {
            self.pending.data(run.clone(), len);
        }
        for (i, at) in (start..run.len()).step_by(BLOCK).enumerate() {
            self.pages.insert(block + i as u32, (run.clone(), at));
        }
        run
    }

    fn write_pages(&mut self) -> Result<()> {
        let mut pages = core::mem::take(&mut self.pages).into_iter().peekable();
        let mut merged = Vec::new();
        while let Some((block, (run, start))) = pages.next() {
            let mut end = start + BLOCK;
            let mut next = block + 1;
            merged.clear();
            while let Some((_, (other, at))) = pages.next_if(|(b, _)| *b == next) {
                next += 1;
                if merged.is_empty() && Rc::ptr_eq(&run, &other) && at == end {
                    end += BLOCK;
                } else {
                    if merged.is_empty() {
                        merged.extend_from_slice(&run[start..end]);
                    }
                    merged.extend_from_slice(&other[at..at + BLOCK]);
                }
            }
            self.disk.write(
                block,
                if merged.is_empty() {
                    &run[start..end]
                } else {
                    &merged
                },
            )?;
        }
        Ok(())
    }

    pub fn checkpoint(&mut self) -> Result<()> {
        self.commit(Self::save)
    }

    fn save(&mut self) -> Result<()> {
        // A new root can commit fresh blocks directly. Only in-place
        // writes need a durable log to repair the old root after a cut.
        if self.in_place {
            self.write_log()?;
            self.disk.flush()?;
            self.in_place = false;
        } else {
            self.pending.clear();
        }
        self.write_pages()?;
        let slot = 1 - self.slot;
        let generation = self.next_generation()?;
        let root = self
            .tree
            .save(&mut self.disk, &mut self.space, generation)?;
        let head = (self.head + self.used) % LOG;
        let mut header = MAGIC.to_vec();
        header.extend(generation.to_le_bytes());
        header.extend(self.next.to_le_bytes());
        header.extend(head.to_le_bytes());
        header.extend(self.disk.blocks().to_le_bytes());
        root.encode(&mut header);
        self.space.save(&mut self.disk, &mut header)?;
        debug_assert_eq!(header.len(), SUPER_SIZE);
        header.extend(crc(&header).to_le_bytes());
        header.resize(BLOCK, 0);
        self.disk.flush()?;
        self.disk.write(slot, &header)?;
        self.disk.flush()?;
        self.slot = slot;
        self.generation = generation;
        self.checkpoint_generation = generation;
        self.head = head;
        self.chain = 0;
        self.used = 0;
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Directory,
    File,
    Symlink,
}

#[cfg(test)]
mod tests;
