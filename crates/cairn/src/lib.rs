//! Cairn, a copy-on-write filesystem specified in docs/cairn.md. The log
//! addresses 512-byte sectors, everything else whole 4 KiB blocks.
//!
//! The crate has no locks and no clock: whoever holds a [`Volume`] says what
//! time it is. A failed write, flush or checkpoint requires a fresh mount.
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;
use alloc::{boxed::Box, collections::BTreeMap, sync::Arc, vec, vec::Vec};
use core::cmp::Ordering;
use pages::Pages;
use space::Space;
use tree::{Key, Pointer, Tree};

mod attributes;
mod data;
pub use data::Place;
mod inode;
pub use inode::{Inode, Kind, New, MAX_SIZE};
mod leaf;
mod names;
mod pages;
pub use names::Entry;
mod rest;
pub use rest::{NoResume, Rest};
mod saving;
pub use saving::Saving;
mod space;
mod tree;
pub use tree::{Fetched, Wanted};
mod trim;
pub use trim::Trimming;

pub const BLOCK: usize = 4096;
pub const ROOT: u64 = 1;
pub const RENAME_NOREPLACE: u32 = 1;
pub const RENAME_EXCHANGE: u32 = 2;
/// The object whose last name a rename replaces is in use, so it stays
/// until [`Volume::release`].
pub const RENAME_KEEP: u32 = 1 << 31;
pub const SECTOR: usize = 512;
const SECTORS: u32 = (BLOCK / SECTOR) as u32;
const LOG_START: u64 = 2 * SECTORS as u64;
const LOG: u32 = 65536 * SECTORS;
/// How much of the log changes may take before a checkpoint, in bytes: a
/// third.
pub const MOST_LOGGED: usize = LOG as usize / 3 * SECTOR;
const BASE: u32 = 2 + LOG / SECTORS;
/// No volume is shorter.
const LEAST_BLOCKS: u32 = BASE + 2 * space::MAP + tree::NODE_BLOCKS;
/// Bytes of the name of a volume.
pub const LABEL: usize = 64;
/// Where a superblock says which [`FEATURES`] its volume uses.
const FEATURES_AT: usize = 56 + 16 + LABEL + 16;
/// How much of a superblock its checksum is about, which is behind that at the
/// end of the sector. So it stays there when the fields become more.
const SUPER_SIZE: usize = SECTOR - 4;
/// What a volume may use that a mount has to know, a bit each. There is
/// nothing yet.
const FEATURES: u32 = 0;
const RECORD_HEADER: usize = 4 + 8 + 4; // length, generation, previous checksum
const RECORD_OVERHEAD: usize = RECORD_HEADER + 4; // trailing checksum
/// How much goes to the disk in one write of the log or of cached blocks.
const PIECE: usize = 1 << 20;
/// What a superblock of any version begins with.
const ANY_MAGIC: &[u8] = b"CAIRN";
const MAGIC: &[u8; 8] = b"CAIRN006";

pub use cairn_device::{Absent, Block, Device, Error, HeapBlock, Result};

/// The CRC-32C of what has the CRC-32C `sum` with `bytes` after it. The
/// host library finds the CPU's instructions by itself, the kernel's waits
/// to be told of them.
fn crc_on(sum: u32, bytes: &[u8]) -> u32 {
    #[cfg(not(target_os = "none"))]
    return crc32c::crc32c_append(sum, bytes);
    #[cfg(target_os = "none")]
    return !checksum::crc32c(!sum, bytes);
}

fn crc(bytes: &[u8]) -> u32 {
    crc_on(0, bytes)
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
const ATTRIBUTE: u8 = 6;
const ORPHAN: u8 = 7;
const NEW: u8 = 8;
const FREE: u8 = 9;
const PAGE: u8 = 10;
const LOGGED: u8 = 11;
/// An item and what it becomes, or `None` if it goes.
type Item = (Key, Option<Vec<u8>>);

/// Data for blocks that follow each other.
struct Data<B> {
    blocks: Vec<B>,
    /// How many bytes of them, all but a part of the last. Zeros follow.
    len: usize,
}

struct Change<B> {
    key: Key,
    value: Option<Vec<u8>>,
    /// What comes after the value in a record.
    data: Option<Data<B>>,
}

struct Changes<B>(Vec<Change<B>>);

impl<B> Changes<B> {
    fn new() -> Self {
        Self(Vec::new())
    }

    fn push(&mut self, (key, value): Item) {
        self.0.push(Change {
            key,
            value,
            data: None,
        });
    }

    fn push_data(&mut self, key: Key, value: Vec<u8>, data: Data<B>) {
        self.0.push(Change {
            key,
            value: Some(value),
            data: Some(data),
        });
    }

    fn extend(&mut self, items: impl IntoIterator<Item = Item>) {
        items.into_iter().for_each(|item| self.push(item));
    }
}

impl<B, const N: usize> From<[Item; N]> for Changes<B> {
    fn from(items: [Item; N]) -> Self {
        let mut changes = Self::new();
        changes.extend(items);
        changes
    }
}

/// A block in a record.
struct Part<B> {
    /// Where in the items it comes.
    at: usize,
    block: B,
    /// How many bytes of it the record has.
    len: usize,
    /// The CRC-32C of the whole block.
    sum: u32,
}

/// What the next record gets. Data stays where it is until a barrier needs
/// the record. A checkpoint can commit fresh allocations without one.
struct Pending<B> {
    items: Vec<u8>,
    blocks: Vec<Part<B>>,
    data_len: usize,
    // Where the inodes of the record are. A later version takes the place of
    // an earlier one: of a record only its end matters.
    inodes: BTreeMap<u64, usize>,
}

impl<B> Default for Pending<B> {
    fn default() -> Self {
        Self {
            items: Vec::new(),
            blocks: Vec::new(),
            data_len: 0,
            inodes: BTreeMap::new(),
        }
    }
}

impl<B: Block> Pending<B> {
    fn item(&mut self, key: Key, value: Option<&[u8]>) {
        if key.1 == INODE {
            match (value, self.inodes.get(&key.0)) {
                (Some(v), Some(&at)) => {
                    self.items[at..at + v.len()].copy_from_slice(v);
                    return;
                }
                (Some(_), None) => {
                    self.inodes
                        .insert(key.0, self.items.len() + tree::ITEM_HEADER);
                }
                (None, _) => {
                    self.inodes.remove(&key.0);
                }
            }
        }
        key.encode(&mut self.items);
        self.items
            .extend(value.map_or(u32::MAX, |v| v.len() as u32).to_le_bytes());
        self.items.extend(value.unwrap_or_default());
    }

    /// An item with `value` and the bytes of `data` after it, whose blocks
    /// have these `sums`.
    fn data(&mut self, key: Key, value: &[u8], data: &Data<B>, sums: &[u32]) {
        key.encode(&mut self.items);
        let len = value.len() + data.len;
        self.items.extend((len as u32).to_le_bytes());
        self.items.extend(value);
        for (index, (block, &sum)) in data.blocks.iter().zip(sums).enumerate() {
            self.blocks.push(Part {
                at: self.items.len(),
                block: block.clone(),
                len: (data.len - index * BLOCK).min(BLOCK),
                sum,
            });
        }
        self.data_len += data.len;
    }

    fn size(&self) -> usize {
        RECORD_OVERHEAD + self.items.len() + self.data_len
    }

    /// The slices that make its part of the record.
    fn parts(&self) -> impl Iterator<Item = &[u8]> {
        let mut start = 0;
        let blocks = self.blocks.iter().flat_map(move |part| {
            let items = &self.items[start..part.at];
            start = part.at;
            [items, &part.block.bytes()[..part.len]]
        });
        let last = self.blocks.last().map_or(0, |part| part.at);
        blocks.chain([&self.items[last..]])
    }

    /// The CRC-32C of what has the CRC-32C `sum` with the bytes of
    /// [`parts`](Self::parts) after it. Whole blocks are not read again.
    fn sum(&self, mut sum: u32) -> u32 {
        let mut start = 0;
        for part in &self.blocks {
            sum = crc_on(sum, &self.items[start..part.at]);
            sum = match part.len {
                BLOCK => checksum::pass_block(sum) ^ part.sum,
                len => crc_on(sum, &part.block.bytes()[..len]),
            };
            start = part.at;
        }
        crc_on(sum, &self.items[start..])
    }

    fn clear(&mut self) {
        self.items.clear();
        self.blocks.clear();
        self.data_len = 0;
        self.inodes.clear();
    }
}

/// Writes `parts`, which are whole sectors together, to the log from the
/// offset `at` of the ring on.
fn write_ring<'a>(
    disk: &mut impl Device,
    mut at: u32,
    parts: impl Iterator<Item = &'a [u8]>,
) -> Result<()> {
    let room = |at: u32| PIECE.min((LOG - at) as usize * SECTOR);
    let mut piece = Vec::new();
    let mut left = room(at);
    for mut part in parts {
        while !part.is_empty() {
            let (first, rest) = part.split_at(part.len().min(left));
            piece.push(first);
            left -= first.len();
            part = rest;
            if left == 0 {
                disk.write_parts(LOG_START + u64::from(at), &piece)?;
                piece.clear();
                at = (at + (room(at) / SECTOR) as u32) % LOG;
                left = room(at);
            }
        }
    }
    if !piece.is_empty() {
        disk.write_parts(LOG_START + u64::from(at), &piece)?;
    }
    Ok(())
}

/// Zeros for `count` pieces of `size` bytes to read at once, or for one if
/// there is no memory for all of them.
fn room(count: usize, size: usize) -> Result<Vec<u8>> {
    let some = |count: usize| {
        let mut bytes = Vec::new();
        bytes.try_reserve_exact(count * size).ok()?;
        bytes.resize(count * size, 0);
        Some(bytes)
    };
    some(count).or_else(|| some(1)).ok_or(Error::Memory)
}

struct Super {
    /// The CRC-32C of the rest, which has random bits.
    sum: u32,
    /// How long the volume is. The device may be longer.
    blocks: u32,
    generation: u64,
    next: u64,
    head: u32,
    root: Pointer,
    space: [u8; 8],
    uuid: [u8; 16],
    label: [u8; LABEL],
    secret: [u8; 16],
}

impl Super {
    /// The superblock in `buf` of a device with `most` blocks.
    fn parse(buf: &[u8], most: u32) -> Result<Self> {
        if buf.len() != BLOCK {
            return Err(Error::Corrupt);
        }
        let (mut bytes, rest) = buf.split_at(SUPER_SIZE);
        let magic = take(&mut bytes, 8)?;
        if magic != MAGIC {
            return Err(match magic.starts_with(ANY_MAGIC) {
                true => Error::Version,
                false => Error::Corrupt,
            });
        }
        // Of a good one this comes first, as a feature can change what the
        // rest means.
        let (sum, rest) = rest.split_at(4);
        let own = crc(&buf[..SUPER_SIZE]);
        if sum != own.to_le_bytes() {
            return Err(Error::Corrupt);
        }
        let unknown = u32le(&mut &buf[FEATURES_AT..])? & !FEATURES;
        if unknown != 0 {
            return Err(Error::Features(unknown));
        }
        let generation = u64le(&mut bytes)?;
        let next = u64le(&mut bytes)?;
        let head = u32le(&mut bytes)?;
        let blocks = u32le(&mut bytes)?;
        if generation == 0 || next <= ROOT || head >= LOG || blocks < LEAST_BLOCKS {
            return Err(Error::Corrupt);
        }
        if blocks > most {
            return Err(Error::Short(blocks));
        }
        let root = Pointer::decode(&mut bytes)?;
        root.validate(blocks, generation)?;
        let space = take(&mut bytes, 8)?.try_into().unwrap();
        let uuid = take(&mut bytes, 16)?.try_into().unwrap();
        let label = take(&mut bytes, LABEL)?.try_into().unwrap();
        let secret = take(&mut bytes, 16)?.try_into().unwrap();
        take(&mut bytes, 4)?;
        if bytes.iter().chain(rest).any(|&b| b != 0) {
            return Err(Error::Corrupt);
        }
        Ok(Self {
            sum: own,
            blocks,
            generation,
            next,
            head,
            root,
            space,
            uuid,
            label,
            secret,
        })
    }
}

/// What a new volume starts with.
#[derive(Clone, Copy, Debug)]
pub struct Format<'a> {
    pub uuid: [u8; 16],
    /// Up to [`LABEL`] bytes without a zero.
    pub label: &'a [u8],
    /// Random bits for the hashes of names. Who knows them can make names
    /// that keep others out of a directory.
    pub secret: [u8; 16],
    /// The time, in nanoseconds since 1970.
    pub now: i64,
}

/// What a superblock says of its volume, if the block looks like one: the UUID
/// and the label. Only mounting tells whether it is good.
pub fn identify(block: &[u8]) -> Option<([u8; 16], &[u8])> {
    if block.len() != BLOCK || &block[..8] != MAGIC {
        return None;
    }
    let sum = u32::from_le_bytes(block[SUPER_SIZE..][..4].try_into().unwrap());
    if sum != crc(&block[..SUPER_SIZE]) {
        return None;
    }
    let label = &block[72..72 + LABEL];
    let len = label.iter().position(|&b| b == 0).unwrap_or(LABEL);
    Some((block[56..72].try_into().unwrap(), &label[..len]))
}

/// The room of a volume, in blocks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Usage {
    /// For data and nodes, in all.
    pub total: usize,
    /// Free, or free once the next checkpoint is durable.
    pub free: usize,
    /// What of that new data can have. The rest is for the nodes that a
    /// checkpoint writes and for emptying a full volume.
    pub available: usize,
}

/// Data that somebody holds in memory for files and stores later, all of it
/// in blocks that the files do not have yet. [`Volume::fits`] says whether
/// there is room for it, and [`Volume::promised`] keeps that room from other
/// changes. A new file with little data counts as well, though its data
/// becomes an item.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Promise {
    /// Blocks of files.
    pub blocks: usize,
    /// Rows of blocks that follow each other in a file. What comes to a row
    /// while a part of it is being stored makes a row of its own.
    pub rows: usize,
}

/// The least blocks of a row that go to [`Volume::store`] in one call, unless
/// it is the end of the row.
pub const LEAST_STORED: usize = 16;

impl Promise {
    /// Besides its own blocks, a row may need one for data that the file has
    /// as an item. That moves to a block when the file grows.
    fn blocks(self) -> usize {
        self.blocks.saturating_add(self.rows)
    }

    /// How many leaves storing all of it adds at most.
    ///
    /// Storing data that stays an item changes one item, which makes one
    /// leaf at most. The extents of a call for `n` blocks are `n` items at
    /// most of [`EXTENT_ITEM`](data::EXTENT_ITEM) bytes and follow each
    /// other in the order of keys. The leaves in between two others have
    /// nothing but these, so no more than the two at the ends can be full
    /// before, and `2 + n * EXTENT_ITEM / SPLIT` leaves come at most. That is
    /// one for each 8 blocks of a call for [`LEAST_STORED`] or more. The last
    /// call of a row can have fewer, for which the row counts one.
    fn leaves(self) -> usize {
        let blocks = self.blocks.div_ceil(LEAST_STORED / 2);
        self.rows.saturating_add(blocks)
    }

    /// Both together.
    pub fn and(self, other: Self) -> Self {
        Self {
            blocks: self.blocks.saturating_add(other.blocks),
            rows: self.rows.saturating_add(other.rows),
        }
    }
}

const _: () = assert!(LEAST_STORED * data::EXTENT_ITEM <= tree::SPLIT);

/// The most blocks of a file that find room in their place, whatever else the
/// volume has, when one call of [`Volume::store`] overwrites them.
pub const MOST_STORED: usize = 256;

/// The leaves that every change that grows the volume leaves places for, so
/// that a full one can still be emptied and what it has overwritten.
///
/// An unlink writes six leaves and adds one: see [`Needs::REMOVAL`]. An
/// overwrite of [`MOST_STORED`] blocks writes eight. One has the inode and
/// two have the ends of the blocks. Those in between have nothing but extents
/// of these blocks, which are less than three quarters of a node. A
/// checkpoint joins a leaf below a quarter with a neighbour, so at most two
/// have more than that, with one below it before, after and between them.
const SPARE: usize = 8;

const _: () = assert!(MOST_STORED * data::EXTENT_ITEM < tree::NODE * 3 / 4);

/// What [`Volume::at_once`] is at first: 4 MiB of leaves, and a record of 10
/// MiB if each extent in them is a single block.
const AT_ONCE: usize = if cfg!(test) { 2 } else { 256 };

/// The room a change needs.
#[derive(Clone, Copy, Default)]
struct Needs {
    /// Blocks for data.
    blocks: usize,
    /// Leaves it changes besides those of `range`.
    touched: usize,
    /// Items it adds or gives more bytes anywhere but in `range`. Each makes
    /// one leaf more at most.
    items: usize,
    /// Keys that it may change all items of, and the bytes of what it adds to
    /// them.
    range: Option<(Key, Key)>,
    bytes: usize,
    /// Whether it leaves [`SPARE`] places, and what others were promised. One
    /// that only takes items away or changes them in place does not, and
    /// always finds room.
    grows: bool,
    /// What others were promised, or all that was promised for a change that
    /// stores a part of it.
    promised: Promise,
}

impl Needs {
    /// A change of what an inode or the blocks of a file have, all in place.
    const IN_PLACE: Self = Self {
        blocks: 0,
        touched: 1,
        items: 0,
        range: None,
        bytes: 0,
        grows: false,
        promised: Promise { blocks: 0, rows: 0 },
    };

    /// A change that takes items away. An unlink has two names, the inode of
    /// the directory, up to two leaves that lose a part of the object's
    /// items, and the item of an orphan, which is the only one that comes. A
    /// whole leaf that goes is not written.
    const REMOVAL: Self = Self {
        touched: 6,
        items: 1,
        ..Self::IN_PLACE
    };

    /// A change that adds an item to an object, or gives one more bytes. It
    /// can take away another one, and changes the inode.
    const ITEM: Self = Self {
        touched: 3,
        items: 1,
        grows: true,
        ..Self::IN_PLACE
    };

    /// A change of names. An exchange has two names, two inodes of
    /// directories, and of each object an inode and a parent item that moves.
    /// A rename over another object has the leaves of an unlink more. What
    /// they add goes to six places at most.
    const NAMES: Self = Self {
        touched: 17,
        items: 6,
        grows: true,
        ..Self::IN_PLACE
    };

    /// A new object with the number `id`, with `blocks` of data and `bytes`
    /// of other items. Its name or the item of an orphan comes with it, and
    /// the inode of the directory changes.
    fn object(id: u64, blocks: usize, bytes: usize) -> Self {
        Self {
            blocks,
            touched: 2,
            items: 1,
            range: Some((Key(id, 0, 0), Key(id, u8::MAX, u64::MAX))),
            bytes: bytes.saturating_add(blocks.saturating_mul(data::EXTENT_ITEM)),
            grows: true,
            ..Self::IN_PLACE
        }
    }

    /// A change of the blocks `start..end` of a file that adds `blocks` of
    /// data. Each may need an extent of its own. The inode changes, and with
    /// new blocks an item with the content may go.
    fn data(id: u64, start: usize, end: usize, blocks: usize) -> Self {
        Self {
            blocks,
            touched: 1 + usize::from(blocks != 0),
            bytes: blocks.saturating_mul(data::EXTENT_ITEM),
            grows: blocks != 0,
            ..Self::IN_PLACE
        }
        .over(id, start, end)
    }

    /// Has the leaves of the blocks `start..end` of a file changed as well.
    fn over(self, id: u64, start: usize, end: usize) -> Self {
        let range = (Key(id, EXTENT, start as u64), Key(id, EXTENT, end as u64));
        Self {
            range: Some(range),
            ..self
        }
    }
}

pub struct Volume<D: Device> {
    disk: D,
    tree: Tree,
    space: Space,
    pages: Pages<D::Block>,
    /// The checkpoint under way.
    saving: Option<Arc<Saving<D::Block>>>,
    /// The superblock that is known to be durable, or will be with the next
    /// flush. The other one is written first.
    slot: u32,
    /// Whether the other one is the same.
    is_double: bool,
    generation: u64,
    checkpoint_generation: u64,
    /// The greatest birth of an extent that got its data without the log. Up
    /// to the last checkpoint's, no overwrite needs a new one.
    last_direct: u64,
    next: u64,
    head: u32,
    used: u32,
    chain: u32,
    pending: Pending<D::Block>,
    failed: bool,
    // Places for nodes that the change under way leaves free.
    keep: u32,
    // Blocks that files got, less those they lost, since the mount.
    given: u64,
    uuid: [u8; 16],
    label: [u8; LABEL],
    secret: [u8; 16],
    /// What the caller has promised to store and has not yet. Changes that
    /// need its room fail with [`Error::Full`].
    pub promised: Promise,
    /// Whom the data under way is stored for; see [`paid_by`](Self::paid_by).
    payer: u64,
    /// How much memory the index of the tree may take, which has a little for
    /// each leaf and stays in memory as a whole. Changes that make it larger
    /// fail with [`Error::Full`] beyond that. One that others were promised
    /// never does.
    pub most_memory: usize,
    /// How many leaves of a file lose their extents in one record at most,
    /// when a large one goes, becomes shorter or gets a large hole. All of
    /// them are in memory for that, and others wait for the volume meanwhile.
    /// Two at least.
    pub at_once: usize,
    /// The time of the changes to come, in nanoseconds since 1970.
    pub now: i64,
}

impl<D: Device> Volume<D> {
    /// A volume of `blocks` blocks, which the device has or more.
    fn empty(disk: D, blocks: u32) -> Result<Self> {
        Ok(Self {
            space: Space::new(blocks)?,
            disk,
            tree: Tree::default(),
            pages: Pages::default(),
            saving: None,
            slot: 1,
            is_double: false,
            generation: 0,
            checkpoint_generation: 0,
            last_direct: 0,
            next: ROOT + 1,
            head: 0,
            used: 0,
            chain: 0,
            pending: Pending::default(),
            failed: false,
            keep: 0,
            given: 0,
            uuid: [0; 16],
            label: [0; LABEL],
            secret: [0; 16],
            promised: Promise::default(),
            payer: 0,
            most_memory: usize::MAX,
            at_once: AT_ONCE,
            now: 0,
        })
    }

    /// Makes an empty volume on a device, which loses all that it has. The
    /// superuser owns the root directory.
    pub fn format(disk: D, format: &Format<'_>) -> Result<Self> {
        let label = format.label;
        if label.len() > LABEL || label.contains(&0) {
            return Err(Error::Invalid);
        }
        let blocks = disk.blocks();
        let mut fs = Self::empty(disk, blocks)?;
        fs.uuid = format.uuid;
        fs.label[..label.len()].copy_from_slice(label);
        fs.secret = format.secret;
        fs.now = format.now;
        fs.disk.write(0, &[0; 3 * BLOCK])?;
        let root = New::of(Kind::Directory, 0o755).inode(1, 0, format.now);
        fs.tree.set(Key(ROOT, INODE, 0), Some(&root.encode()))?;
        fs.checkpoint()?;
        Ok(fs)
    }

    pub fn into_device(self) -> D {
        self.disk
    }
    pub fn device(&self) -> &D {
        &self.disk
    }
    pub fn uuid(&self) -> [u8; 16] {
        self.uuid
    }
    pub fn label(&self) -> &[u8] {
        let len = self.label.iter().position(|&b| b == 0);
        &self.label[..len.unwrap_or(LABEL)]
    }

    /// The last record that the log has, or the last checkpoint, which may be
    /// under way. A change is in the next one, and durable with it.
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// Whether a change failed halfway, after which the volume takes no more
    /// until it is mounted anew.
    pub fn has_failed(&self) -> bool {
        self.failed
    }

    /// Whether the last checkpoint has every change, and two superblocks.
    pub fn is_saved(&self) -> bool {
        let is_idle = self.saving.is_none() && self.is_double;
        is_idle && self.used == 0 && self.pending.items.is_empty()
    }

    /// Bytes that stay in memory until the next checkpoint, or the end of the
    /// one under way.
    pub fn held(&self) -> usize {
        self.held_data() + self.pending.items.len() + self.memory() - self.clean()
    }

    /// What of that is data in blocks of the device.
    pub fn held_data(&self) -> usize {
        let saving = self.saving.as_ref().map_or(0, |saving| saving.pages.len());
        (self.pages.len() + saving) * BLOCK
    }

    /// A count that grows with each block a file gets and shrinks with each
    /// it loses, and wraps. What a change of one file adds to it is what
    /// that file has more.
    pub fn given(&self) -> u64 {
        self.given
    }

    pub fn usage(&self) -> Usage {
        // As for a new file with a block of data.
        let keep = self.nodes(&Needs::object(self.next, 1, names::SMALL));
        let free = self.space.unused() as usize;
        // Without a checkpoint to come, places do not become more.
        let full = self.space.unused() == self.space.free() && self.space.places() < keep;
        let full = full || !self.has_memory(Promise::default());
        let kept = tree::NODE_BLOCKS as usize * keep as usize;
        Usage {
            total: self.space.total() as usize,
            free,
            available: if full { 0 } else { free.saturating_sub(kept) },
        }
    }

    /// The newest superblock with its slot, and whether both slots have it.
    ///
    /// One good superblock is enough. A power cut can spoil the one that was
    /// being written and no other, for a checkpoint flushes the first before
    /// it writes the second. The other one then still has a root of which
    /// nothing has been used again: a block that a root sets free gets new
    /// data only after the superblock of that root is durable.
    fn superblock(disk: &mut D) -> Result<(u32, bool, Super)> {
        let blocks = disk.blocks();
        if blocks < 2 {
            return Err(Error::Corrupt);
        }
        let mut read = |slot| {
            let mut buf = vec![0; BLOCK];
            disk.read(slot, &mut buf)?;
            Ok((Super::parse(&buf, blocks)?, buf))
        };
        match (read(0), read(1)) {
            // Whichever has the greater generation, what the other one uses
            // may be in the log.
            (Err(err @ Error::Features(_)), _) | (_, Err(err @ Error::Features(_))) => Err(err),
            (Ok((first, a)), Ok((second, b))) => match first.generation.cmp(&second.generation) {
                Ordering::Greater => Ok((0, false, first)),
                Ordering::Less => Ok((1, false, second)),
                Ordering::Equal if a == b => Ok((0, true, first)),
                Ordering::Equal => Err(Error::Corrupt),
            },
            (Ok((first, _)), Err(_)) => Ok((0, false, first)),
            (Err(_), Ok((second, _))) => Ok((1, false, second)),
            (Err(Error::Io), _) | (_, Err(Error::Io)) => Err(Error::Io),
            (Err(Error::Version), _) | (_, Err(Error::Version)) => Err(Error::Version),
            (Err(err @ Error::Short(_)), _) | (_, Err(err @ Error::Short(_))) => Err(err),
            _ => Err(Error::Corrupt),
        }
    }

    pub fn mount(disk: D) -> Result<Self> {
        Self::mount_within(disk, usize::MAX)
    }

    /// Mounts a volume whose index takes no more memory than
    /// [`most_memory`](Self::most_memory), or fails with [`Error::Memory`].
    pub fn mount_within(mut disk: D, most_memory: usize) -> Result<Self> {
        let found = Self::superblock(&mut disk)?;
        let mut fs = Self::load(disk, &found, most_memory)?;
        fs.replay()?;
        Ok(fs)
    }

    /// The volume with this superblock, as the last checkpoint left it.
    fn load(disk: D, found: &(u32, bool, Super), most_memory: usize) -> Result<Self> {
        let (slot, is_double, header) = found;
        let mut fs = Self::empty(disk, header.blocks)?;
        fs.generation = header.generation;
        fs.checkpoint_generation = header.generation;
        fs.slot = *slot;
        fs.is_double = *is_double;
        fs.next = header.next;
        fs.head = header.head;
        fs.uuid = header.uuid;
        fs.label = header.label;
        fs.secret = header.secret;
        fs.space.load(&mut fs.disk, &mut &header.space[..])?;
        fs.most_memory = most_memory;
        fs.tree
            .load(&mut fs.disk, &fs.space, header.root, most_memory)?;
        Ok(fs)
    }

    /// Does what only reads, and reads the leaves of the tree that it needs.
    ///
    /// What takes the volume shared fails with [`Error::Absent`] if a leaf is
    /// not in memory. This is for who has the volume alone.
    pub fn look<T>(&mut self, mut look: impl FnMut(&Self) -> Result<T>) -> Result<T> {
        self.attempt(|fs| look(fs))
    }

    /// Reads leaves that somebody needs, or the first of them if there are
    /// many. If that one cannot be read or is damaged, this fails, and with
    /// it whatever needs the leaf. The volume goes on.
    pub fn fetch(&mut self, absent: &Absent) -> Result<()> {
        let wanted = self.tree.wanted(absent, 0);
        let results = self.tree.read(&mut self.disk, &wanted);
        results.into_iter().next().unwrap_or(Ok(()))
    }

    /// The leaves that [`fetch`](Self::fetch) would read, for who has the
    /// volume together with others and does not want to keep them from it
    /// while the disk reads. With `ahead` there are so many at least, from
    /// the first on, as far as they are not in memory.
    ///
    /// Who has read one gives it to [`put`](Self::put). One that is not
    /// [good](Wanted::check) is damaged if the volume still
    /// [wants](Self::wants) it. If not, a checkpoint has written it anew, and
    /// its blocks may be in use for something else.
    pub fn wanted(&self, absent: &Absent, ahead: usize) -> Vec<Wanted> {
        self.tree.wanted(absent, ahead)
    }

    pub fn wants(&self, wanted: &Wanted) -> bool {
        self.tree.wants(wanted)
    }

    /// Takes a leaf that was read, unless it is there or not wanted any more.
    pub fn put(&mut self, fetched: Fetched) {
        self.tree.put(fetched);
    }

    /// Tries a change, or a part of one, until all leaves that it needs are
    /// there. It must change nothing before it knows that they are, so
    /// everything that takes blocks or makes a record comes last.
    fn attempt<T>(&mut self, mut change: impl FnMut(&mut Self) -> Result<T>) -> Result<T> {
        #[cfg(test)]
        let mut rounds = 0;
        loop {
            #[cfg(test)]
            let before = {
                self.shake(rounds);
                rounds += 1;
                self.state()
            };
            match change(self) {
                Err(Error::Absent(absent)) => {
                    // Finding room may have taken a checkpoint, or ended one.
                    #[cfg(test)]
                    assert!(
                        before == self.state()
                            || before[0] != self.generation
                            || before[6] != u64::from(self.saving.is_some()),
                        "a change began without its leaves"
                    );
                    self.fetch(&absent)?;
                }
                // The change waits for a checkpoint that had no memory.
                Err(Error::Memory) if self.logged() >= MOST_LOGGED => self.checkpoint()?,
                result => {
                    #[cfg(test)]
                    self.calm();
                    return result;
                }
            }
        }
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

    /// Places for nodes that have to be free for a change with these `needs`,
    /// so that a checkpoint can follow it.
    ///
    /// One that grows the volume needs more than that. A checkpoint gives
    /// back the places of the nodes it replaces, but those of leaves that
    /// came since the last are gone for good. What is left after it has to do
    /// for the [`SPARE`] leaves and one more checkpoint, which then gives
    /// back as much as it takes. A checkpoint in between changes nothing about
    /// that.
    fn nodes(&self, needs: &Needs) -> u32 {
        let mut touched = needs.touched;
        let mut added = needs.items + needs.promised.leaves();
        if let Some(range) = needs.range {
            touched += self.tree.leaves_of(range);
            added += self.tree.splits(range, needs.bytes);
        }
        let mut nodes = self.tree.written(touched, added);
        if needs.grows {
            nodes = nodes.max(self.tree.lasting(added, SPARE));
        }
        u32::try_from(nodes).unwrap_or(u32::MAX)
    }

    /// Whether the volume has room for `promise` besides a change of names or
    /// attributes. What it stores of `promise` later finds room whatever
    /// else changes, if [`promised`](Self::promised) says so to the volume.
    /// `false` may become `true` with [`make_room`](Self::make_room).
    pub fn fits(&self, promise: Promise) -> bool {
        self.finds(&Needs {
            promised: promise,
            ..Needs::NAMES
        })
        .is_some()
    }

    /// Has the volume give back what a checkpoint or a trim under way can
    /// set free, if `promise` does not fit. Returns whether it does then.
    pub fn make_room(&mut self, promise: Promise) -> Result<bool> {
        self.writable()?;
        let needs = Needs {
            promised: promise,
            ..Needs::NAMES
        };
        match self.find(needs) {
            Ok(_) => Ok(true),
            Err(Error::Full) => Ok(false),
            Err(err) => Err(err),
        }
    }

    /// About how much memory the leaves of the tree take that are there now.
    pub fn memory(&self) -> usize {
        self.tree.memory()
    }

    /// How much of it [`drop_clean`](Self::drop_clean) can give back.
    pub fn clean(&self) -> usize {
        self.tree.clean()
    }

    /// About how much memory the index takes, which has every leaf.
    pub fn index(&self) -> usize {
        self.tree.index()
    }

    /// Lets go of leaves of the tree that the disk has too, first of those
    /// that nobody used for longest, until they gave back `want` bytes.
    /// Returns how many they did. Whoever needs one of them reads it again.
    /// Allocates nothing.
    pub fn drop_clean(&mut self, want: usize) -> usize {
        self.tree.drop_clean(want)
    }

    fn has_memory(&self, promised: Promise) -> bool {
        let more = Tree::index_of(promised.leaves());
        self.index().saturating_add(more) <= self.most_memory
    }

    /// The places for nodes that a change with these `needs` keeps, if there
    /// is room for it.
    fn finds(&self, needs: &Needs) -> Option<u32> {
        let blocks = needs.blocks.saturating_add(needs.promised.blocks());
        let keep = self.nodes(needs);
        let is_room = self.space.places() >= keep && self.space.room(keep) as usize >= blocks;
        let is_room = is_room && (!needs.grows || self.has_memory(needs.promised));
        is_room.then_some(keep)
    }

    /// Finds room for a change ahead of it, besides what was promised if it
    /// grows. The leaves of its `range` have to be in memory.
    fn reserve(&mut self, mut needs: Needs) -> Result<()> {
        if needs.grows {
            needs.promised = self.promised;
        }
        if let Some((low, high)) = needs.range {
            self.tree.need(low, high)?;
        }
        self.keep = self.find(needs)?;
        Ok(())
    }

    /// Finds room for a part of what was promised, the blocks `start..end` of
    /// a file. It has the leaves it adds from the promise and those it
    /// changes from the [`SPARE`] ones, which also do for the items of a few
    /// thousand orphans that came since the promise.
    fn reserve_promised(&mut self, id: u64, start: usize, end: usize) -> Result<()> {
        self.reserve(Needs {
            touched: 2,
            promised: self.promised,
            ..Needs::data(id, start, end, 0)
        })
    }

    /// Finds room for a change. Takes a checkpoint if what it sets free is
    /// needed, or ends the one under way, and waits for a trim that has too
    /// much.
    fn find(&mut self, needs: Needs) -> Result<u32> {
        let blocks = needs.blocks.saturating_add(needs.promised.blocks());
        let mut saved = false;
        loop {
            if let Some(keep) = self.finds(&needs) {
                return Ok(keep);
            }
            if self.space.is_holding() {
                self.settle_discards();
                continue;
            }
            if self.saving.is_some() {
                self.finish_checkpoint()?;
                continue;
            }
            if needs.grows && !self.has_memory(needs.promised) {
                return Err(Error::Full);
            }
            let better = self.space.unused() - self.space.free() != 0 || self.tree.is_changed();
            if saved || !better || (self.space.unused() as usize) < blocks {
                return Err(Error::Full);
            }
            self.checkpoint()?;
            saved = true;
        }
    }

    // A record starts at a sector boundary. Several changes can share the
    // record up to a durability barrier. Never rewrite a flushed tail sector.
    fn record(&mut self, changes: Changes<D::Block>) -> Result<()> {
        if let Err(err) = self.tree.need_for(&changes) {
            // Nobody takes blocks before the leaves are there. If one does,
            // they come back.
            #[cfg(test)]
            assert!(!changes
                .0
                .iter()
                .any(|change| [NEW, LOGGED].contains(&change.key.1)));
            self.cancel_allocations(&changes)?;
            return Err(err);
        }
        // The last checkpoint found no memory, and the log has to have room for
        // all that comes before the next. `attempt` takes that now.
        if self.logged() >= MOST_LOGGED {
            self.cancel_allocations(&changes)?;
            return Err(Error::Memory);
        }
        self.commit(|fs| fs.apply(changes, false))?;
        if self.logged() >= MOST_LOGGED {
            match self.checkpoint() {
                // The change is made, and the next one tries again.
                Err(Error::Memory) => {}
                result => result?,
            }
        }
        Ok(())
    }

    fn next_generation(&self) -> Result<u64> {
        self.generation.checked_add(1).ok_or(Error::Corrupt)
    }

    fn write_log(&mut self) -> Result<()> {
        // The next record follows the new root, and changes that are in no
        // record are in that.
        self.finish_checkpoint()?;
        if self.pending.items.is_empty() {
            return Ok(());
        }
        let size = self.pending.size();
        let sectors = size.div_ceil(SECTOR) as u32;
        if sectors > LOG - self.used {
            return Err(Error::Full);
        }
        let generation = self.next_generation()?;
        let mut header = [0; RECORD_HEADER];
        header[..4].copy_from_slice(&(size as u32).to_le_bytes());
        header[4..12].copy_from_slice(&generation.to_le_bytes());
        header[12..].copy_from_slice(&self.chain.to_le_bytes());
        let sum = self.pending.sum(crc(&header));
        debug_assert_eq!(sum, self.pending.parts().fold(crc(&header), crc_on));
        let bytes = sum.to_le_bytes();
        let rest = &[0; SECTOR][..size.next_multiple_of(SECTOR) - size];
        let parts = [&header[..]].into_iter().chain(self.pending.parts());
        let parts = parts.chain([&bytes[..], rest]);
        write_ring(&mut self.disk, (self.head + self.used) % LOG, parts)?;
        self.chain = sum;
        self.pending.clear();
        self.generation += 1;
        self.used += sectors;
        Ok(())
    }

    /// The changes that the record has whose items are `body`.
    fn changes(&mut self, mut body: &[u8]) -> Result<Changes<D::Block>> {
        let mut changes = Changes::new();
        while !body.is_empty() {
            let key = Key::decode(&mut body)?;
            if !(INODE..=LOGGED).contains(&key.1) {
                return Err(Error::Corrupt);
            }
            let n = u32le(&mut body)?;
            if n == u32::MAX {
                changes.push((key, None));
                continue;
            }
            let mut data = take(&mut body, n as usize)?;
            let value = match key.1 {
                PAGE => &[],
                LOGGED => take(&mut data, 4)?,
                _ => core::mem::take(&mut data),
            };
            match key.1 {
                PAGE | LOGGED => changes.push_data(key, value.to_vec(), self.data(data)?),
                _ => changes.push((key, Some(value.to_vec()))),
            }
        }
        Ok(changes)
    }

    /// Reads the record that follows `chain` and has this `generation` from the
    /// offset `at` of the ring, where the log has room for `left` sectors more,
    /// and returns the size and the checksum of it if there is one.
    fn read_record(
        disk: &mut D,
        record: &mut Vec<u8>,
        (at, left): (u32, u32),
        generation: u64,
        chain: u32,
    ) -> Result<Option<(usize, u32)>> {
        record.resize(record.len().max(SECTOR), 0);
        disk.read_sectors(LOG_START + u64::from(at), &mut record[..SECTOR])?;
        let mut input = &record[..];
        let size = u32le(&mut input)? as usize;
        if size < RECORD_OVERHEAD
            || size > left as usize * SECTOR
            || u64le(&mut input)? != generation
            || u32le(&mut input)? != chain
        {
            return Ok(None);
        }
        let sectors = size.div_ceil(SECTOR) as u32;
        record.resize(sectors as usize * SECTOR, 0);
        let split = (LOG - at).min(sectors) as usize * SECTOR;
        if split > SECTOR {
            disk.read_sectors(LOG_START + u64::from(at) + 1, &mut record[SECTOR..split])?;
        }
        if split < record.len() {
            disk.read_sectors(LOG_START, &mut record[split..])?;
        }
        let sum = crc(&record[..size - 4]);
        let is_whole = sum == u32le(&mut &record[size - 4..])?;
        Ok(is_whole.then_some((size, sum)))
    }

    fn replay(&mut self) -> Result<()> {
        let mut record = Vec::new();
        while self.used < LOG {
            let place = ((self.head + self.used) % LOG, LOG - self.used);
            let generation = self.next_generation()?;
            let found =
                Self::read_record(&mut self.disk, &mut record, place, generation, self.chain)?;
            let Some((size, sum)) = found else {
                break;
            };
            let changes = self.changes(&record[RECORD_HEADER..size - 4])?;
            for Change { key, value, .. } in &changes.0 {
                if key.1 == NEW && !self.valid_data(value.as_deref().ok_or(Error::Corrupt)?)? {
                    // It is the next record for whoever looks only at the log,
                    // until there is another checkpoint.
                    self.is_double = false;
                    return Ok(());
                }
            }
            self.attempt(|fs| fs.tree.need_for(&changes))?;
            self.apply(changes, true)?;
            self.used += size.div_ceil(SECTOR) as u32;
            self.chain = sum;
            self.generation += 1;
        }
        Ok(())
    }

    /// Sends the changes so far to the log. They are durable once the device
    /// has been flushed, which may take place while others go on.
    pub fn log(&mut self) -> Result<()> {
        self.commit(Self::write_log)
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

    /// Bytes that the next checkpoint has to send to blocks of files.
    pub fn unsent(&self) -> usize {
        self.pages.waiting() * BLOCK
    }

    /// Bytes of the log that the changes since the last checkpoint take, with
    /// those that are not there yet. At [`MOST_LOGGED`] the volume takes a
    /// checkpoint by itself, in the middle of whatever change comes to it.
    pub fn logged(&self) -> usize {
        let pending = match self.pending.items.is_empty() {
            true => 0,
            false => self.pending.size().next_multiple_of(SECTOR),
        };
        self.used as usize * SECTOR + pending
    }

    /// Whether some of them wait for the log, by a call of [`log`](Self::log)
    /// and a flush of the device after it.
    pub fn needs_log(&self) -> bool {
        self.pages.needs_log()
    }

    /// Sends data to blocks of files ahead of the next checkpoint, so that
    /// others can use the volume while the disk writes most of it. Starts at
    /// the block `from`, stops after `most` bytes and returns the block to go
    /// on with, if there is one.
    ///
    /// `durable` is a [`generation`](Self::generation) that a flush of the
    /// device has made durable. Data that later records have stays.
    pub fn write_back(&mut self, durable: u64, from: u32, most: usize) -> Result<Option<u32>> {
        self.writable()?;
        let result = self.pages.send(&mut self.disk, durable, from, most);
        self.failed |= result.is_err();
        result
    }

    /// Writes a new root with every change so far, which is durable then. Its
    /// second superblock is with the next flush.
    pub fn checkpoint(&mut self) -> Result<()> {
        self.begin_checkpoint()?;
        self.finish_checkpoint()
    }

    /// How many bytes of memory a checkpoint takes at most until it is over, of
    /// which it then keeps some for the next: a copy of every bitmap that it
    /// changes, and lists of what it writes and sets free.
    pub fn memory_to_save(&self) -> usize {
        let nodes = self.tree.written(0, 0);
        self.tree.memory_to_save() + self.space.memory_to_save(nodes, self.tree.obsolete())
    }

    /// Ends the checkpoint under way, if there is one, and writes what nobody
    /// else is writing of it.
    fn finish_checkpoint(&mut self) -> Result<()> {
        let Some(saving) = self.saving.clone() else {
            return Ok(());
        };
        // `end_checkpoint` has the volume fail with it.
        let _ = saving.write(&mut self.disk);
        self.end_checkpoint(&saving)
    }

    /// Writes the nodes and bitmaps of a new root with every change so far,
    /// without waiting for the device. Whoever calls [`Saving::write`] next
    /// needs no volume for that, so others can change it meanwhile, and
    /// [`end_checkpoint`](Self::end_checkpoint) follows.
    ///
    /// Until then no blocks come back, and nobody should call
    /// [`log`](Self::log) or [`fsync`](Self::fsync): what needs either ends the
    /// checkpoint first and waits for the device with the volume.
    ///
    /// Fails with [`Error::Memory`] before it changes anything if the device
    /// has not [enough](Self::memory_to_save). The log makes changes durable
    /// all the same, up to [`MOST_LOGGED`] bytes. After that every change
    /// tries a checkpoint first, and fails with that error as long as this
    /// does.
    pub fn begin_checkpoint(&mut self) -> Result<Arc<Saving<D::Block>>> {
        self.writable()?;
        self.finish_checkpoint()?;
        let bytes = self.memory_to_save();
        if !self.disk.has_memory(bytes) {
            return Err(Error::Memory);
        }
        self.tree.tidy();
        // One that cannot be read is not joined with another, and whoever
        // needs it hears of that. The second round has the leaves behind
        // those whose neighbour before them has no room.
        for _ in 0..2 {
            for wanted in self.tree.neighbours().chunks(tree::READ) {
                self.tree.read(&mut self.disk, wanted);
            }
        }
        let mut saving = None;
        self.commit(|fs| {
            saving = Some(fs.save()?);
            Ok(())
        })?;
        saving.ok_or(Error::Corrupt)
    }

    /// Goes on from the new root once [`Saving::write`] is over. If the volume
    /// did so before, as a change needed it, this does nothing.
    pub fn end_checkpoint(&mut self, saving: &Arc<Saving<D::Block>>) -> Result<()> {
        self.writable()?;
        let is_mine = |mine: &mut Arc<Saving<D::Block>>| Arc::ptr_eq(mine, saving);
        let Some(saving) = self.saving.take_if(is_mine) else {
            return Ok(());
        };
        self.commit(|fs| {
            if !saving.is_durable() {
                return Err(Error::Io);
            }
            fs.space.free_saved();
            // Nothing has to wait for this one. Until it is written the older
            // superblock is there, which a mount passes over.
            fs.disk.write(fs.slot, &saving.header)?;
            fs.slot = saving.slot;
            fs.is_double = true;
            Ok(())
        })
    }

    fn save(&mut self) -> Result<Arc<Saving<D::Block>>> {
        // The new nodes may need what a trim has.
        if self.space.places() < self.nodes(&Needs::IN_PLACE) {
            self.settle_discards();
        }
        let needs_flush = self.needs_log();
        if needs_flush {
            self.write_log()?;
        }
        self.pending.clear();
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
        header.extend(self.space.end().to_le_bytes());
        root.encode(&mut header);
        self.space.save(&mut self.disk, &mut header)?;
        header.extend(self.uuid);
        header.extend(self.label);
        header.extend(self.secret);
        debug_assert_eq!(header.len(), FEATURES_AT);
        header.extend(FEATURES.to_le_bytes());
        header.resize(SUPER_SIZE, 0);
        header.extend(crc(&header).to_le_bytes());
        header.resize(BLOCK, 0);
        // From here on changes follow the new root. Those before it are in
        // the log only as long as nothing else is written there.
        self.generation = generation;
        self.checkpoint_generation = generation;
        self.head = head;
        self.chain = 0;
        self.used = 0;
        let pages = core::mem::take(&mut self.pages);
        let saving = Arc::new(Saving::new(pages, needs_flush, slot, header));
        self.saving = Some(saving.clone());
        Ok(saving)
    }
}

#[cfg(feature = "fuzzing")]
pub mod fuzz {
    use super::*;

    pub fn parse_superblock(buf: &[u8], blocks: u32) -> Result<()> {
        Super::parse(buf, blocks).map(|_| ())
    }

    pub fn load_superblock(disk: &mut impl Device) -> Result<u64> {
        Volume::superblock(disk).map(|(_, _, header)| header.generation)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn parse_tree_node(
        node: &[u8],
        block: u32,
        sum: u32,
        generation: u64,
        low: (u64, u8, u64),
        high: Option<(u64, u8, u64)>,
        expected: Option<u8>,
        blocks: u32,
    ) -> Result<()> {
        tree::parse(
            node,
            Pointer(block, sum, generation),
            Key(low.0, low.1, low.2),
            high.map(|k| Key(k.0, k.1, k.2)),
            expected,
            blocks,
        )
        .map(|_| ())
    }

    pub fn load_tree(
        disk: &mut impl Device,
        root_block: u32,
        root_sum: u32,
        root_generation: u64,
    ) -> Result<()> {
        let space = Space::new(disk.blocks())?;
        let mut tree = Tree::default();
        let root = Pointer(root_block, root_sum, root_generation);
        tree.load(disk, &space, root, usize::MAX)?;
        let all = Absent {
            low: (0, 0, 0),
            high: (u64::MAX, u8::MAX, u64::MAX),
        };
        loop {
            let wanted = tree.wanted(&all, 0);
            if wanted.is_empty() {
                return Ok(());
            }
            tree.read(disk, &wanted)
                .into_iter()
                .collect::<Result<()>>()?;
        }
    }

    pub fn parse_log_changes(volume: &mut Volume<impl Device>, body: &[u8]) -> Result<()> {
        volume.changes(body).map(drop)
    }

    pub fn load_map_index(disk: &mut impl Device, root_link: &[u8; 8]) -> Result<()> {
        let mut space = Space::new(disk.blocks())?;
        space.load(disk, &mut &root_link[..])?;
        // A loaded bitmap must only allow valid free blocks to be allocated.
        match space.allocate(1, 0) {
            Ok((block, _)) => {
                space.validate(block, 1)?;
                space.release(block, 1);
            }
            Err(Error::Full) => {}
            Err(err) => panic!("loaded bitmap failed allocation invariant: {err:?}"),
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
