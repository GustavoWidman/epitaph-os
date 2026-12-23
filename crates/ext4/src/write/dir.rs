//! Changing directories: entries in leaf blocks, the htree index over
//! them, and inline directories, which become block directories on their
//! first new entry.
//!
//! An entry goes where it fits: the first leaf with room in a linear
//! directory, the leaf its name hashes to in an indexed one. A full leaf of
//! an indexed directory splits in two by hash; a full one-block linear
//! directory becomes indexed, as Linux does. A removed entry's space joins
//! the entry before it.

use alloc::{boxed::Box, vec, vec::Vec};

use super::extent::Extent;
use crate::dir::{
    dx_checksum, dx_child, dx_limit, dx_search, entry_len, leaf_checksum, walk, Level,
    DX_ENTRY_LEN, ENTRY_HEAD, NODE_ENTRIES_AT, ROOT_ENTRIES_AT, TAIL_FILE_TYPE, TAIL_LEN,
};
use crate::hash::{name_hash, HashKind};
use crate::inode::{Inode, BLOCK_LEN, EXTENTS_FL, INDEX_FL, INLINE_DATA_FL};
use crate::{le16, le32, set16, set32, xattr, BlockSource, Error, FileType, Filesystem};

/// The `rec_len` of `.` in a block that starts with it.
const DOT_LEN: usize = 12;

/// Slots of [`Above`], which take 8 KiB.
const ABOVE_SLOTS: usize = 1 << 10;

/// Where `..` of directories leads, to walk up from one without a look at
/// each inode and block on the way: directories and the ones above them, in
/// a table indexed by inode number where one evicts the one before it.
pub(crate) struct Above(Box<[(u32, u32)]>);

impl Above {
    pub(crate) fn new() -> Self {
        Self(vec![(0, 0); ABOVE_SLOTS].into())
    }

    fn slot(&mut self, dir: u32) -> &mut (u32, u32) {
        &mut self.0[dir as usize % ABOVE_SLOTS]
    }

    fn get(&mut self, dir: u32) -> Option<u32> {
        let (held, above) = *self.slot(dir);
        (held == dir).then_some(above)
    }

    /// Forgets `dir`, which moves or is freed.
    pub(crate) fn forget(&mut self, dir: u32) {
        let slot = self.slot(dir);
        if slot.0 == dir {
            *slot = (0, 0);
        }
    }
}

/// An entry being moved between blocks.
#[derive(Clone)]
struct Moved {
    ino: u32,
    name: Vec<u8>,
    file_type: u8,
    hash: u32,
}

fn put_entry(block: &mut [u8], at: usize, ino: u32, rec_len: usize, name: &[u8], file_type: u8) {
    set32(block, at, ino);
    set16(block, at + 4, rec_len as u16);
    block[at + 6] = name.len() as u8;
    block[at + 7] = file_type;
    block[at + ENTRY_HEAD..at + ENTRY_HEAD + name.len()].copy_from_slice(name);
}

/// The head of the entry at `at` of `entries`.
fn head_at(entries: &[u8], at: usize) -> Head {
    let mut head = [0; ENTRY_HEAD];
    head.copy_from_slice(&entries[at..at + ENTRY_HEAD]);
    head
}

/// An entry of a directory and the inode it names: the region of the
/// directory it is in, its offset there and that of the entry before it.
/// Good until something else in the directory changes than what its entries
/// name.
pub(crate) struct Place {
    pub(crate) ino: u32,
    region: Region,
    at: usize,
    previous: Option<usize>,
}

/// Entries that follow each other: those of a disk block, or of one of the
/// two parts of an inline directory.
#[derive(Clone, Copy)]
enum Region {
    Block(u64),
    Inline(usize),
}

/// An entry's fixed part.
type Head = [u8; ENTRY_HEAD];

/// How [`Filesystem::dir_undo`] takes back a change of one entry.
pub(crate) enum Undo {
    /// The head of the entry at a disk block and offset, and that of the
    /// removed one, if it is about one, with its distance.
    Head(u64, usize, Head, Option<(usize, Head)>),
    /// The change is in the directory's inode only, which the caller drops.
    Inode,
}

/// Where a directory's `..` entry is.
pub(crate) enum Dots {
    Block(u64, usize),
    Inline,
}

/// The index blocks that one more leaf changes.
struct IndexChange {
    /// Index blocks to add.
    new_blocks: usize,
    /// The disk blocks of those that change, from the last level up.
    physical: Vec<u64>,
}

/// Where the entries of an index block at `level` of a path start.
fn entries_at(level: usize) -> usize {
    match level {
        0 => ROOT_ENTRIES_AT,
        _ => NODE_ENTRIES_AT,
    }
}

/// Puts index entry `(hash, child)` after entry `at` of `block`, which has
/// room for it and its entries at `entries`.
fn insert_index(block: &mut [u8], entries: usize, at: usize, (hash, child): (u32, u64)) {
    let count = le16(block, entries + 2);
    let from = entries + (at + 1) * DX_ENTRY_LEN;
    let to = entries + count as usize * DX_ENTRY_LEN;
    block.copy_within(from..to, from + DX_ENTRY_LEN);
    set32(block, from, hash);
    set32(block, from + 4, child as u32);
    set16(block, entries + 2, count + 1);
}

impl<S: BlockSource> Filesystem<S> {
    fn csum(&self) -> bool {
        self.sb.csum_seed.is_some()
    }

    /// Bytes of a leaf block that hold entries: all but the checksum tail.
    fn leaf_region(&self) -> usize {
        self.sb.block_size as usize - if self.csum() { TAIL_LEN } else { 0 }
    }

    /// The `file_type` byte a directory entry records for `file_type`.
    pub(crate) fn dirent_type(&self, file_type: FileType) -> u8 {
        if self.sb.filetype {
            file_type.dirent_code()
        } else {
            0
        }
    }

    /// A leaf read from the transaction is already trusted. A hundred
    /// edits to the same leaf need just one checksum, before commit.
    fn changed_leaf(&mut self, dir: &Inode, physical: u64) -> Result<(), Error> {
        if self.csum() {
            self.state()?.txn.leaves.insert(physical, dir.csum_seed);
        }
        Ok(())
    }

    /// Finds room and inserts in one pass. Take a writable copy only if
    /// the name fits, so a full leaf stays out of the transaction.
    fn add_to_leaf(
        &mut self,
        dir: &Inode,
        logical: u64,
        name: &[u8],
        ino: u32,
        file_type: u8,
    ) -> Result<bool, Error> {
        let physical = self.dir_physical(dir, logical)?;
        let need = entry_len(name.len());
        let mut space = None;
        {
            let block = self.read_block(physical)?;
            self.check_leaf(dir, logical, &block)?;
            let region = self.leaf_entries(dir, &block)?;
            walk(region, self.sb.inodes_count, |at, entry| {
                let used = if entry.ino == 0 {
                    0
                } else {
                    entry_len(entry.name.len())
                };
                if entry.len - used >= need {
                    space = Some((at, used, entry.len - used));
                    return Ok(false);
                }
                Ok(true)
            })?;
        }
        let Some((at, used, len)) = space else {
            return Ok(false);
        };
        let block = self.block_mut(physical)?;
        if used != 0 {
            set16(block, at + 4, used as u16);
        }
        put_entry(block, at + used, ino, len, name, file_type);
        self.changed_leaf(dir, physical)?;
        Ok(true)
    }

    /// Writes the checksum tail of leaf block `block` of `dir`.
    fn seal_leaf(&self, dir: &Inode, block: &mut [u8]) {
        if !self.csum() {
            return;
        }
        let at = block.len() - TAIL_LEN;
        let tail = &mut block[at..];
        tail.fill(0);
        set16(tail, 4, TAIL_LEN as u16);
        tail[7] = TAIL_FILE_TYPE;
        let sum = leaf_checksum(dir.csum_seed, &block[..at]);
        set32(block, at + 8, sum);
    }

    /// Writes the checksum of index block `block` of `dir`, whose count and
    /// limit are at `at`.
    fn seal_index(&self, dir: &Inode, block: &mut [u8], at: usize) {
        if !self.csum() {
            return;
        }
        let limit = le16(block, at) as usize;
        let count = le16(block, at + 2) as usize;
        let tail = at + limit * DX_ENTRY_LEN;
        set32(block, tail, 0);
        let sum = dx_checksum(dir.csum_seed, block, at, count, limit);
        set32(block, tail + 4, sum);
    }

    /// Fills leaf block `block` with `entries`, the last spanning the rest
    /// of the entry region, and seals it.
    fn pack_leaf(&self, dir: &Inode, block: &mut [u8], entries: &[Moved]) {
        let region = self.leaf_region();
        block.fill(0);
        let mut at = 0;
        for (i, entry) in entries.iter().enumerate() {
            let len = if i + 1 == entries.len() {
                region - at
            } else {
                entry_len(entry.name.len())
            };
            put_entry(block, at, entry.ino, len, &entry.name, entry.file_type);
            at += len;
        }
        if entries.is_empty() {
            set16(block, 4, region as u16);
        }
        self.seal_leaf(dir, block);
    }

    /// The disk block of directory block `logical`.
    fn dir_physical(&self, dir: &Inode, logical: u64) -> Result<u64, Error> {
        self.map(dir, logical)?
            .physical
            .ok_or(Error::Corrupt("directory hole"))
    }

    /// Adds `count` blocks at the end of `dir` and returns the logical and
    /// the disk block of each, for the caller to fill with
    /// [`Filesystem::block_new`]. Changes nothing when it fails.
    fn dir_grow(&mut self, dir: &mut Inode, count: usize) -> Result<Vec<(u64, u64)>, Error> {
        let bs = self.sb.block_size as u64;
        let first = dir.size / bs;
        let end = first + count as u64;
        if end > u32::MAX as u64 {
            return Err(Error::FileTooBig);
        }
        let mut goal = match first {
            0 => self.inode_goal(dir.ino),
            _ => self.dir_physical(dir, first - 1)? + 1,
        };
        let mut extents: Vec<Extent> = Vec::new();
        let mut logical = first;
        let mut grown = Ok(());
        while logical < end && grown.is_ok() {
            grown = self
                .alloc_blocks(goal, end - logical)
                .map(|(physical, len)| {
                    extents.push(Extent {
                        logical,
                        len,
                        physical,
                        unwritten: false,
                    });
                    logical += len;
                    goal = physical + len;
                });
        }
        if let Err(err) = grown.and_then(|()| self.insert_extents(dir, &extents)) {
            for extent in extents {
                self.free_blocks(extent.physical, extent.len)?;
            }
            return Err(err);
        }
        dir.blocks += count as u64 * self.sectors_per_block();
        dir.size += count as u64 * bs;
        let blocks = extents
            .iter()
            .flat_map(|e| (0..e.len).map(|i| (e.logical + i, e.physical + i)));
        Ok(blocks.collect())
    }

    /// Adds one block at the end of `dir`, with `block` in it.
    fn dir_append(&mut self, dir: &mut Inode, block: &[u8]) -> Result<(), Error> {
        for (_, physical) in self.dir_grow(dir, 1)? {
            self.block_new(physical)?.copy_from_slice(block);
        }
        Ok(())
    }

    /// The first block of the group inode `ino` is in, where its data
    /// starts looking for room.
    pub(crate) fn inode_goal(&self, ino: u32) -> u64 {
        let group = (ino - 1) / self.sb.inodes_per_group;
        self.sb.first_data_block as u64 + group as u64 * self.sb.blocks_per_group as u64
    }

    /// Gives the new directory `dir` its first block, with `.` and `..`.
    pub(crate) fn dir_init(&mut self, dir: &mut Inode, parent: u32) -> Result<(), Error> {
        let region = self.leaf_region();
        let kind = self.dirent_type(FileType::Directory);
        let mut block = alloc::vec![0u8; self.sb.block_size as usize];
        put_entry(&mut block, 0, dir.ino, DOT_LEN, b".", kind);
        put_entry(&mut block, DOT_LEN, parent, region - DOT_LEN, b"..", kind);
        self.seal_leaf(dir, &mut block);
        self.dir_append(dir, &block)
    }

    /// Turns the inline directory `dir` into one with a block holding its
    /// entries. On a failure `dir` may hold some of them already.
    fn dir_uninline(&mut self, dir: &mut Inode) -> Result<(), Error> {
        let parent = le32(&dir.block, 0);
        let mut entries = Vec::new();
        for (region, _) in self.inline_regions(dir)? {
            walk(region, self.sb.inodes_count, |_, raw| {
                if raw.ino != 0 {
                    entries.push(Moved {
                        ino: raw.ino,
                        name: raw.name.to_vec(),
                        file_type: raw.file_type,
                        hash: 0,
                    });
                }
                Ok(true)
            })?;
        }
        self.drop_inline_data(dir)?;
        dir.flags = (dir.flags & !INLINE_DATA_FL) | EXTENTS_FL;
        dir.block = super::inode::empty_extent_root();
        dir.size = 0;
        self.dir_init(dir, parent)?;
        for entry in entries {
            self.dir_add(dir, &entry.name, entry.ino, entry.file_type)?;
        }
        Ok(())
    }

    /// Adds entry `name` for inode `ino` of type byte `file_type`. The
    /// caller has checked that the name is new. Updates `dir`'s size and
    /// blocks; the caller writes it. The entries stay as they were when it
    /// fails.
    pub(crate) fn dir_add(
        &mut self,
        dir: &mut Inode,
        name: &[u8],
        ino: u32,
        file_type: u8,
    ) -> Result<(), Error> {
        if name.is_empty() || name.len() > crate::dir::NAME_MAX {
            return Err(Error::NameTooLong);
        }
        if dir.is_inline() {
            let before = dir.clone();
            let added = self
                .dir_uninline(dir)
                .and_then(|()| self.dir_add(dir, name, ino, file_type));
            if added.is_err() {
                // It has blocks only once its entries are out of the inode.
                if !dir.is_inline() {
                    self.remove_extents(dir, 0, u32::MAX as u64)?;
                }
                *dir = before;
            }
            return added;
        }
        if self.indexed(dir) {
            return self.htree_add(dir, name, ino, file_type);
        }
        let bs = self.sb.block_size as u64;
        let region = self.leaf_region();
        let blocks = dir.size / bs;
        for logical in 0..blocks {
            if self.add_to_leaf(dir, logical, name, ino, file_type)? {
                return Ok(());
            }
        }
        if self.sb.dir_index && blocks == 1 {
            return self.make_indexed(dir, name, ino, file_type);
        }
        let mut block = alloc::vec![0u8; bs as usize];
        put_entry(&mut block, 0, ino, region, name, file_type);
        self.seal_leaf(dir, &mut block);
        self.dir_append(dir, &block)
    }

    fn hash_kind(&self) -> HashKind {
        HashKind::from_version(self.sb.def_hash_version).unwrap_or(HashKind::HalfMd4)
    }

    fn hash(&self, kind: HashKind, name: &[u8]) -> u32 {
        name_hash(kind, self.sb.unsigned_hash, self.sb.hash_seed, name)
    }

    /// Turns the one-block linear directory `dir` into an indexed one with
    /// its entries and the new one spread over new leaves, block 0 becoming
    /// the index root.
    fn make_indexed(
        &mut self,
        dir: &mut Inode,
        name: &[u8],
        ino: u32,
        file_type: u8,
    ) -> Result<(), Error> {
        let kind = self.hash_kind();
        let root_physical = self.dir_physical(dir, 0)?;
        let (parent, mut entries) = {
            let block = self.read_block(root_physical)?;
            let region = self.leaf_entries(dir, &block)?;
            let mut entries = Vec::new();
            walk(region, self.sb.inodes_count, |_, raw| {
                if raw.ino != 0 && raw.name != b"." && raw.name != b".." {
                    entries.push(Moved {
                        ino: raw.ino,
                        name: raw.name.to_vec(),
                        file_type: raw.file_type,
                        hash: 0,
                    });
                }
                Ok(true)
            })?;
            (self.parent(dir)?, entries)
        };
        entries.push(Moved {
            ino,
            name: name.to_vec(),
            file_type,
            hash: 0,
        });
        for entry in &mut entries {
            entry.hash = self.hash(kind, &entry.name);
        }
        entries.sort_unstable_by_key(|entry| entry.hash);
        // Leaves filled to three quarters, so the next names fit.
        let budget = self.leaf_region() * 3 / 4;
        let mut leaves: Vec<Vec<Moved>> = Vec::new();
        let mut used = usize::MAX;
        for entry in entries {
            let len = entry_len(entry.name.len());
            if used.saturating_add(len) > budget {
                leaves.push(Vec::new());
                used = 0;
            }
            used += len;
            leaves.last_mut().expect("pushed").push(entry);
        }
        let mut index: Vec<(u32, u64)> = Vec::new();
        let mut previous_last: Option<u32> = None;
        // All that can fail comes before the first change.
        self.block_mut(root_physical)?;
        let blocks = self.dir_grow(dir, leaves.len())?;
        for (leaf, (logical, physical)) in leaves.iter().zip(blocks) {
            let mut block = alloc::vec![0u8; self.sb.block_size as usize];
            self.pack_leaf(dir, &mut block, leaf);
            self.block_new(physical)?.copy_from_slice(&block);
            let first = leaf[0].hash;
            let key = first | u32::from(previous_last == Some(first));
            index.push((key, logical));
            previous_last = Some(leaf[leaf.len() - 1].hash);
        }
        dir.flags |= INDEX_FL;
        let mut root = alloc::vec![0u8; self.sb.block_size as usize];
        let kind_byte = self.dirent_type(FileType::Directory);
        let bs = self.sb.block_size as usize;
        put_entry(&mut root, 0, dir.ino, DOT_LEN, b".", kind_byte);
        put_entry(&mut root, DOT_LEN, parent, bs - DOT_LEN, b"..", kind_byte);
        root[24..32].fill(0);
        root[28] = self.sb.def_hash_version;
        root[29] = 8;
        let limit = dx_limit(bs, ROOT_ENTRIES_AT, self.csum());
        set16(&mut root, ROOT_ENTRIES_AT, limit as u16);
        set16(&mut root, ROOT_ENTRIES_AT + 2, index.len() as u16);
        for (i, &(key, logical)) in index.iter().enumerate() {
            let at = ROOT_ENTRIES_AT + i * DX_ENTRY_LEN;
            if i > 0 {
                set32(&mut root, at, key);
            }
            set32(&mut root, at + 4, logical as u32);
        }
        self.seal_index(dir, &mut root, ROOT_ENTRIES_AT);
        self.block_new(root_physical)?.copy_from_slice(&root);
        Ok(())
    }

    /// The htree path to the leaf for `hash`: each index level's block,
    /// followed entry and count, and the leaf's logical block.
    fn htree_path(&self, dir: &Inode, hash: u32) -> Result<(Vec<Level>, u64), Error> {
        let root = self.dir_block(dir, 0)?;
        let (_, levels, count) = self.dx_root(dir, &root)?;
        let mut path = Vec::with_capacity(levels + 1);
        let at = dx_search(&root, ROOT_ENTRIES_AT, count, hash);
        path.push(Level {
            block: 0,
            at,
            count,
        });
        let mut child = dx_child(&root, ROOT_ENTRIES_AT, at);
        drop(root);
        for _ in 0..levels {
            let (node, count) = self.dx_node(dir, child)?;
            let at = dx_search(&node, NODE_ENTRIES_AT, count, hash);
            path.push(Level {
                block: child,
                at,
                count,
            });
            child = dx_child(&node, NODE_ENTRIES_AT, at);
        }
        Ok((path, child))
    }

    fn htree_add(
        &mut self,
        dir: &mut Inode,
        name: &[u8],
        ino: u32,
        file_type: u8,
    ) -> Result<(), Error> {
        let kind = {
            let root = self.dir_block(dir, 0)?;
            self.dx_root(dir, &root)?.0
        };
        let hash = self.hash(kind, name);
        let (path, leaf) = self.htree_path(dir, hash)?;
        let region = self.leaf_region();
        if self.add_to_leaf(dir, leaf, name, ino, file_type)? {
            return Ok(());
        }
        let physical = self.dir_physical(dir, leaf)?;
        let block = self.read_block(physical)?;
        // Split the leaf by hash, about half the bytes each way.
        let mut entries = Vec::new();
        walk(&block[..region], self.sb.inodes_count, |_, raw| {
            if raw.ino != 0 {
                entries.push(Moved {
                    ino: raw.ino,
                    name: raw.name.to_vec(),
                    file_type: raw.file_type,
                    hash: self.hash(kind, raw.name),
                });
            }
            Ok(true)
        })?;
        drop(block);
        entries.push(Moved {
            ino,
            name: name.to_vec(),
            file_type,
            hash,
        });
        entries.sort_unstable_by_key(|entry| entry.hash);
        let total: usize = entries.iter().map(|e| entry_len(e.name.len())).sum();
        let mut split = 0;
        let mut lower = 0;
        while split < entries.len() - 1 && lower + entry_len(entries[split].name.len()) <= total / 2
        {
            lower += entry_len(entries[split].name.len());
            split += 1;
        }
        let split = split.max(1);
        let upper = entries.split_off(split);
        let key = upper[0].hash | u32::from(entries[entries.len() - 1].hash == upper[0].hash);
        // All that can fail comes before the first change: the blocks that
        // change are in the transaction, and those the split needs are there.
        let index = self.index_change(dir, &path)?;
        self.block_mut(physical)?;
        let mut blocks = self.dir_grow(dir, 1 + index.new_blocks)?.into_iter();
        let mut new_block = || blocks.next().ok_or(Error::Corrupt("htree split"));
        let (new_leaf, new_physical) = new_block()?;
        let mut block = alloc::vec![0u8; self.sb.block_size as usize];
        self.pack_leaf(dir, &mut block, &entries);
        self.block_mut(physical)?.copy_from_slice(&block);
        self.pack_leaf(dir, &mut block, &upper);
        self.block_new(new_physical)?.copy_from_slice(&block);
        self.dx_insert(dir, &path, &index, (key, new_leaf), &mut new_block)
    }

    /// What indexing one more leaf after the one `path` leads to changes.
    /// Brings the index blocks concerned into the transaction. `NoSpace`
    /// when the index is full.
    fn index_change(&mut self, dir: &Inode, path: &[Level]) -> Result<IndexChange, Error> {
        let bs = self.sb.block_size as usize;
        let is_full =
            |level: usize| path[level].count >= dx_limit(bs, entries_at(level), self.csum());
        let full = (0..path.len())
            .rev()
            .take_while(|&level| is_full(level))
            .count();
        if full == path.len() && path.len() >= self.max_levels() {
            return Err(Error::NoSpace);
        }
        let mut change = IndexChange {
            // A full root moves into a node below it, others split in two.
            new_blocks: full,
            physical: Vec::with_capacity(full + 1),
        };
        for level in path.iter().rev().take(full + 1) {
            let physical = self.dir_physical(dir, level.block)?;
            self.block_mut(physical)?;
            change.physical.push(physical);
        }
        Ok(change)
    }

    /// Inserts index entry `new`, a hash and a block, after the entry the
    /// last level of `path` followed, splitting full index blocks and
    /// growing the tree a level when the root is full. `change` is what
    /// [`Filesystem::index_change`] found, and `new_block` hands out the
    /// blocks it asked for.
    fn dx_insert(
        &mut self,
        dir: &Inode,
        path: &[Level],
        change: &IndexChange,
        mut new: (u32, u64),
        mut new_block: impl FnMut() -> Result<(u64, u64), Error>,
    ) -> Result<(), Error> {
        let bs = self.sb.block_size as usize;
        for (level, &physical) in (0..path.len()).rev().zip(&change.physical) {
            let Level { at, count, .. } = path[level];
            let entries = entries_at(level);
            let mut block = self.read_block(physical)?.to_vec();
            if count < dx_limit(bs, entries, self.csum()) {
                insert_index(&mut block, entries, at, new);
                self.seal_index(dir, &mut block, entries);
                self.block_mut(physical)?.copy_from_slice(&block);
                return Ok(());
            }
            let (node_logical, node_physical) = new_block()?;
            // A full root keeps one entry, for the node that takes all of
            // them; a full node moves its upper half to a new one.
            let kept = if level == 0 { 0 } else { count / 2 };
            let moved = kept..count;
            let mut node = alloc::vec![0u8; bs];
            set16(&mut node, 4, bs as u16);
            let limit = dx_limit(bs, NODE_ENTRIES_AT, self.csum());
            set16(&mut node, NODE_ENTRIES_AT, limit as u16);
            set16(&mut node, NODE_ENTRIES_AT + 2, moved.len() as u16);
            // The count and limit are where the first entry has its hash.
            node[NODE_ENTRIES_AT + 4..NODE_ENTRIES_AT + moved.len() * DX_ENTRY_LEN]
                .copy_from_slice(
                    &block[entries + moved.start * DX_ENTRY_LEN + 4
                        ..entries + moved.end * DX_ENTRY_LEN],
                );
            if level == 0 {
                block[30] += 1;
                set16(&mut block, entries + 2, 1);
                set32(&mut block, entries + 4, node_logical as u32);
            } else {
                set16(&mut block, entries + 2, kept as u16);
            }
            let moved_key = le32(&block, entries + kept * DX_ENTRY_LEN);
            match at.checked_sub(kept) {
                Some(at) => insert_index(&mut node, NODE_ENTRIES_AT, at, new),
                None => insert_index(&mut block, entries, at, new),
            }
            self.seal_index(dir, &mut node, NODE_ENTRIES_AT);
            self.block_new(node_physical)?.copy_from_slice(&node);
            self.seal_index(dir, &mut block, entries);
            self.block_mut(physical)?.copy_from_slice(&block);
            new = (moved_key, node_logical);
        }
        Ok(())
    }

    /// Finds entry `name` in `dir`, to change it.
    pub(crate) fn find_entry(&self, dir: &Inode, name: &[u8]) -> Result<Option<Place>, Error> {
        if name.len() > crate::dir::NAME_MAX {
            return Err(Error::NameTooLong);
        }
        let find = |entries: &[u8], region| {
            let mut previous = None;
            let mut found = None;
            walk(entries, self.sb.inodes_count, |at, raw| {
                if raw.ino != 0 && raw.name == name {
                    found = Some(Place {
                        ino: raw.ino,
                        region,
                        at,
                        previous,
                    });
                    return Ok(false);
                }
                previous = Some(at);
                Ok(true)
            })?;
            Ok(found)
        };
        if dir.is_inline() {
            for (part, (entries, _)) in self.inline_regions(dir)?.into_iter().enumerate() {
                if let Some(found) = find(entries, Region::Inline(part))? {
                    return Ok(Some(found));
                }
            }
            return Ok(None);
        }
        let bs = self.sb.block_size as u64;
        let mut candidates: Vec<u64> = Vec::new();
        if self.indexed(dir) {
            let root = self.dir_block(dir, 0)?;
            let kind = self.dx_root(dir, &root)?.0;
            drop(root);
            let hash = self.hash(kind, name);
            let (mut path, leaf) = self.htree_path(dir, hash)?;
            candidates.push(leaf);
            let blocks = dir.size / bs;
            while let Some(next) = self.dx_next(dir, &mut path, hash)? {
                candidates.push(next);
                if candidates.len() as u64 > blocks {
                    return Err(Error::Corrupt("htree loop"));
                }
            }
        } else {
            candidates.extend(0..dir.size / bs);
        }
        for logical in candidates {
            let physical = self.dir_physical(dir, logical)?;
            let block = self.read_block(physical)?;
            if self.is_index_block(dir, logical, &block) {
                continue;
            }
            let entries = self.leaf_entries(dir, &block)?;
            if let Some(found) = find(entries, Region::Block(physical))? {
                return Ok(Some(found));
            }
        }
        Ok(None)
    }

    /// Changes the entry at `at` of `region`, of which `edit` gets the bytes
    /// from there on, and says how to take that back. `edit` returns the head
    /// of the entry that it removes, with its distance.
    fn edit_entry(
        &mut self,
        dir: &mut Inode,
        region: Region,
        at: usize,
        edit: impl FnOnce(&mut [u8]) -> Option<(usize, Head)>,
    ) -> Result<Undo, Error> {
        match region {
            Region::Block(physical) => {
                let entries = &mut self.block_mut(physical)?[at..];
                let old = head_at(entries, 0);
                let removed = edit(entries);
                self.changed_leaf(dir, physical)?;
                Ok(Undo::Head(physical, at, old, removed))
            }
            Region::Inline(0) => {
                edit(&mut dir.block[4 + at..]);
                Ok(Undo::Inode)
            }
            Region::Inline(_) => {
                let mut attrs = self.ibody_attrs(dir)?;
                let data = attrs
                    .iter_mut()
                    .find(|attr| {
                        attr.index == xattr::INDEX_SYSTEM && attr.name == xattr::INLINE_DATA_NAME
                    })
                    .ok_or(Error::Corrupt("inline directory"))?;
                edit(&mut data.value[at..]);
                self.put_ibody(dir, &attrs)?;
                Ok(Undo::Inode)
            }
        }
    }

    /// Removes `entry` from `dir`; the caller writes `dir`. Nothing of its
    /// name stays: the entry before it takes its place, which is zeros then,
    /// or its own length if there is none before it.
    pub(crate) fn dir_remove(&mut self, dir: &mut Inode, entry: Place) -> Result<Undo, Error> {
        let start = entry.previous.unwrap_or(entry.at);
        let distance = entry.at - start;
        self.edit_entry(dir, entry.region, start, |entries| {
            let head = head_at(entries, distance);
            let len = le16(&head, 4);
            entries[distance..distance + len as usize].fill(0);
            // Without one before it, its own length is what was just cleared.
            let joined = le16(entries, 4) + len;
            set16(entries, 4, joined);
            Some((distance, head))
        })
    }

    /// Points `entry` of `dir` at inode `ino` of type byte `file_type`; the
    /// caller writes `dir`.
    pub(crate) fn dir_retarget(
        &mut self,
        dir: &mut Inode,
        entry: Place,
        ino: u32,
        file_type: u8,
    ) -> Result<Undo, Error> {
        self.edit_entry(dir, entry.region, entry.at, |entries| {
            set32(entries, 0, ino);
            entries[7] = file_type;
            None
        })
    }

    /// Takes back a change of the entry `name`, the last that its block had.
    pub(crate) fn dir_undo(&mut self, undo: Undo, name: &[u8]) -> Result<(), Error> {
        if let Undo::Head(physical, at, old, removed) = undo {
            let entries = &mut self.block_mut(physical)?[at..];
            entries[..ENTRY_HEAD].copy_from_slice(&old);
            if let Some((distance, head)) = removed {
                let entry = &mut entries[distance..];
                entry[..ENTRY_HEAD].copy_from_slice(&head);
                entry[ENTRY_HEAD..ENTRY_HEAD + name.len()].copy_from_slice(name);
            }
        }
        Ok(())
    }

    /// Finds `..` of directory `dir` and brings its block into the
    /// transaction, so that [`Filesystem::dir_set_parent`] cannot fail
    /// after other changes.
    pub(crate) fn dir_dots(&mut self, dir: &Inode) -> Result<Dots, Error> {
        if dir.is_inline() {
            return Ok(Dots::Inline);
        }
        self.parent(dir)?;
        let physical = self.dir_physical(dir, 0)?;
        let second = le16(self.block_mut(physical)?, 4) as usize;
        Ok(Dots::Block(physical, second))
    }

    /// The directory that `..` of directory `dir` leads to.
    pub(crate) fn dir_above(&mut self, dir: u32) -> Result<u32, Error> {
        if let Some(above) = self.state()?.above.get(dir) {
            return Ok(above);
        }
        let above = self.parent(&self.read_inode(dir, false)?)?;
        *self.state()?.above.slot(dir) = (dir, above);
        Ok(above)
    }

    /// Points `..` of directory `dir`, which is at `dots`, at `parent`; the
    /// caller writes `dir`.
    pub(crate) fn dir_set_parent(
        &mut self,
        dir: &mut Inode,
        dots: Dots,
        parent: u32,
    ) -> Result<(), Error> {
        self.state()?.above.forget(dir.ino);
        let Dots::Block(physical, second) = dots else {
            set32(&mut dir.block, 0, parent);
            return Ok(());
        };
        let mut block = self.read_block(physical)?.to_vec();
        set32(&mut block, second, parent);
        if self.indexed(dir) {
            self.seal_index(dir, &mut block, ROOT_ENTRIES_AT);
        } else {
            self.seal_leaf(dir, &mut block);
        }
        self.block_mut(physical)?.copy_from_slice(&block);
        Ok(())
    }

    /// Whether `dir` holds nothing but `.` and `..`.
    pub(crate) fn dir_is_empty(&self, dir: &Inode) -> Result<bool, Error> {
        let mut empty = true;
        self.read_dir(dir, 0, &mut |_| {
            empty = false;
            false
        })?;
        Ok(empty)
    }

    /// Removes `inode`'s inline data attribute, `system.data`.
    pub(crate) fn drop_inline_data(&mut self, inode: &mut Inode) -> Result<(), Error> {
        let mut attrs = self.ibody_attrs(inode)?;
        attrs.retain(|attr| {
            !(attr.index == xattr::INDEX_SYSTEM && attr.name == xattr::INLINE_DATA_NAME)
        });
        self.put_ibody(inode, &attrs)?;
        inode.block = [0; BLOCK_LEN];
        Ok(())
    }
}
