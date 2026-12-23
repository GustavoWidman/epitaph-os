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
use crate::{le16, le32, set16, set32, xattr};
use crate::{BlockSource, Error, FileType, Filesystem, Lock, Locks, Rank};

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

/// How many locks the layouts of directories share.
const LAYOUTS: usize = 64;

/// Who changes where the blocks of a directory are, or what they are for, has
/// its layout until the inode says so too. A directory whose blocks and inode
/// do not fit together looks damaged to who reads it without holding it: that
/// is a rename on its way up from its new directory, which looks at one after
/// another.
///
/// The holder may wait for the disk, and with it that one rename, of which
/// there is only one at a time, and those who add a block to a directory with
/// the same lock. Nobody has two layouts.
pub(crate) struct Layouts<L: Locks>(Box<[L::Mutex<()>]>);

impl<L: Locks> Layouts<L> {
    pub(crate) fn new() -> Self {
        let layout = |_| Lock::new((), Rank::Layout);
        Self((0..LAYOUTS).map(layout).collect())
    }

    /// Runs `use_it` while the layout of `dir` is the caller's.
    fn with<R>(&self, dir: u32, use_it: impl FnOnce() -> R) -> R {
        self.0[dir as usize % LAYOUTS].with(|()| use_it())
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

/// An entry of a directory and the inode it names: the region of the
/// directory it is in, its offset there, its length, and the offset of the
/// entry before it.
/// Good until something else in the directory changes than what its entries
/// name.
pub(crate) struct Place {
    pub(crate) ino: u32,
    region: Region,
    at: usize,
    len: u16,
    previous: Option<usize>,
}

/// Whether a name found room in the blocks that a directory has.
enum Added {
    Done,
    /// It did not. The way to its leaf, if the directory has an index.
    NoRoom(Option<Way>),
}

/// The first block of a directory's index, good for more than one name as long
/// as the caller has the directory to itself and no block is added.
pub(crate) struct Root<B> {
    block: crate::Bytes<B>,
    kind: HashKind,
    levels: usize,
    count: usize,
}

/// Where the index of a directory leads for a name.
struct Way {
    kind: HashKind,
    hash: u32,
    /// One level for each index block on the way, the root first.
    path: Vec<Level>,
    /// The leaf below the last of them.
    leaf: u64,
}

/// Entries that follow each other: those of a disk block, or of one of the
/// two parts of an inline directory.
#[derive(Clone, Copy)]
enum Region {
    Block(u64),
    Inline(usize),
}

/// How [`Filesystem::dir_undo`] takes back a change of one entry.
pub(crate) enum Undo {
    /// The head of the entry at a disk block and offset.
    Head(u64, usize, [u8; ENTRY_HEAD]),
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

    /// [`Filesystem::edit`] for the leaf of `dir` in block `physical`. A leaf
    /// read from the transaction is already trusted. A hundred edits to the
    /// same leaf need just one checksum, before commit.
    fn edit_leaf<R>(
        &self,
        dir: &Inode,
        physical: u64,
        edit: impl FnOnce(&mut [u8]) -> R,
    ) -> Result<R, Error> {
        if !self.csum() {
            return self.edit(physical, edit);
        }
        let txn = &self.running()?.txn;
        let edit = match txn.edit_leaf(physical, dir.csum_seed, edit) {
            Ok(done) => return Ok(done),
            Err(edit) => edit,
        };
        self.ready(physical)?;
        let done = txn.edit_leaf(physical, dir.csum_seed, edit);
        Ok(done.unwrap_or_else(|_| unreachable!("the block was brought")))
    }

    /// Finds room and inserts in one pass. Take a writable copy only if
    /// the name fits, so a full leaf stays out of the transaction.
    fn add_to_leaf(
        &self,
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
        self.edit_leaf(dir, physical, |block| {
            if used != 0 {
                set16(block, at + 4, used as u16);
            }
            put_entry(block, at + used, ino, len, name, file_type);
        })?;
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
    /// [`Filesystem::put`]. Changes nothing when it fails.
    fn dir_grow(&self, dir: &mut Inode, count: usize) -> Result<Vec<(u64, u64)>, Error> {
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
    fn dir_append(&self, dir: &mut Inode, block: Vec<u8>) -> Result<(), Error> {
        let grown = self.dir_grow(dir, 1)?.pop();
        let (_, physical) = grown.ok_or(Error::Corrupt("directory size"))?;
        self.put(physical, block)
    }

    /// The first block of the group inode `ino` is in, where its data
    /// starts looking for room.
    pub(crate) fn inode_goal(&self, ino: u32) -> u64 {
        let group = (ino - 1) / self.sb.inodes_per_group;
        self.sb.first_data_block as u64 + group as u64 * self.sb.blocks_per_group as u64
    }

    /// Gives the new directory `dir` its first block, with `.` and `..`.
    pub(crate) fn dir_init(&self, dir: &mut Inode, parent: u32) -> Result<(), Error> {
        let region = self.leaf_region();
        let kind = self.dirent_type(FileType::Directory);
        let mut block = alloc::vec![0u8; self.sb.block_size as usize];
        put_entry(&mut block, 0, dir.ino, DOT_LEN, b".", kind);
        put_entry(&mut block, DOT_LEN, parent, region - DOT_LEN, b"..", kind);
        self.seal_leaf(dir, &mut block);
        self.dir_append(dir, block)
    }

    /// Turns the inline directory `dir` into one with a block holding its
    /// entries. On a failure `dir` may hold some of them already.
    fn dir_uninline(&self, dir: &mut Inode) -> Result<(), Error> {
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
            self.dir_add_to_new(dir, &entry.name, entry.ino, entry.file_type)?;
        }
        Ok(())
    }

    /// Adds entry `name` for inode `ino` of type byte `file_type`. The
    /// caller has checked that the name is new. The inode of `dir` is in the
    /// transaction, and gets what changes of its blocks; the caller writes
    /// the rest. The entries stay as they were when it fails.
    pub(crate) fn dir_add(
        &self,
        dir: &mut Inode,
        name: &[u8],
        ino: u32,
        file_type: u8,
    ) -> Result<(), Error> {
        let root = self.dir_root(dir)?;
        self.dir_add_from(dir, root, name, ino, file_type)
    }

    /// [`Filesystem::dir_add`] with what [`Filesystem::dir_root`] returned.
    pub(crate) fn dir_add_from(
        &self,
        dir: &mut Inode,
        root: Option<Root<S::Bytes>>,
        name: &[u8],
        ino: u32,
        file_type: u8,
    ) -> Result<(), Error> {
        if name.is_empty() || name.len() > crate::dir::NAME_MAX {
            return Err(Error::NameTooLong);
        }
        let way = match self.add_where_room(dir, root, name, ino, file_type)? {
            Added::Done => return Ok(()),
            Added::NoRoom(way) => way,
        };
        self.running()?.layouts.with(dir.ino, || {
            self.add_with_blocks(dir, name, ino, file_type, way)?;
            self.change_inode(dir, |inode| inode.take_layout(dir))?;
            Ok(())
        })
    }

    /// [`Filesystem::dir_add`] to a directory with blocks that no inode on the
    /// disk names yet.
    fn dir_add_to_new(
        &self,
        dir: &mut Inode,
        name: &[u8],
        ino: u32,
        file_type: u8,
    ) -> Result<(), Error> {
        let root = self.dir_root(dir)?;
        match self.add_where_room(dir, root, name, ino, file_type)? {
            Added::Done => Ok(()),
            Added::NoRoom(way) => self.add_with_blocks(dir, name, ino, file_type, way),
        }
    }

    /// The part of [`Filesystem::dir_add`] that needs no new block.
    fn add_where_room(
        &self,
        dir: &Inode,
        root: Option<Root<S::Bytes>>,
        name: &[u8],
        ino: u32,
        file_type: u8,
    ) -> Result<Added, Error> {
        if dir.is_inline() {
            return Ok(Added::NoRoom(None));
        }
        if let Some(root) = root {
            let way = self.htree_path(dir, &root, name)?;
            drop(root);
            return Ok(
                match self.add_to_leaf(dir, way.leaf, name, ino, file_type)? {
                    true => Added::Done,
                    false => Added::NoRoom(Some(way)),
                },
            );
        }
        for logical in 0..dir.size / u64::from(self.sb.block_size) {
            if self.add_to_leaf(dir, logical, name, ino, file_type)? {
                return Ok(Added::Done);
            }
        }
        Ok(Added::NoRoom(None))
    }

    /// The part of [`Filesystem::dir_add`] that adds blocks to `dir`, whose
    /// `way` to the leaf for the name leads to a full one.
    fn add_with_blocks(
        &self,
        dir: &mut Inode,
        name: &[u8],
        ino: u32,
        file_type: u8,
        way: Option<Way>,
    ) -> Result<(), Error> {
        if dir.is_inline() {
            let before = dir.clone();
            let added = self
                .dir_uninline(dir)
                .and_then(|()| self.dir_add_to_new(dir, name, ino, file_type));
            if added.is_err() {
                // It has blocks only once its entries are out of the inode.
                if !dir.is_inline() {
                    self.remove_extents(dir, 0, u32::MAX as u64)?;
                }
                *dir = before;
            }
            return added;
        }
        if let Some(way) = way {
            return self.htree_split(dir, name, ino, file_type, way);
        }
        let bs = self.sb.block_size as u64;
        if self.sb.dir_index && dir.size / bs == 1 {
            return self.make_indexed(dir, name, ino, file_type);
        }
        let mut block = alloc::vec![0u8; bs as usize];
        put_entry(&mut block, 0, ino, self.leaf_region(), name, file_type);
        self.seal_leaf(dir, &mut block);
        self.dir_append(dir, block)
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
        &self,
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
        self.ready(root_physical)?;
        let blocks = self.dir_grow(dir, leaves.len())?;
        for (leaf, (logical, physical)) in leaves.iter().zip(blocks) {
            let mut block = alloc::vec![0u8; self.sb.block_size as usize];
            self.pack_leaf(dir, &mut block, leaf);
            self.put(physical, block)?;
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
        self.put(root_physical, root)
    }

    /// The way through the index of `dir` to the leaf for `name`.
    fn htree_path(&self, dir: &Inode, root: &Root<S::Bytes>, name: &[u8]) -> Result<Way, Error> {
        let (kind, count) = (root.kind, root.count);
        let hash = self.hash(kind, name);
        let mut path = Vec::with_capacity(root.levels + 1);
        let at = dx_search(&root.block, ROOT_ENTRIES_AT, count, hash);
        path.push(Level {
            block: 0,
            at,
            count,
        });
        let mut child = dx_child(&root.block, ROOT_ENTRIES_AT, at);
        for _ in 0..root.levels {
            let (node, count) = self.dx_node(dir, child)?;
            let at = dx_search(&node, NODE_ENTRIES_AT, count, hash);
            path.push(Level {
                block: child,
                at,
                count,
            });
            child = dx_child(&node, NODE_ENTRIES_AT, at);
        }
        Ok(Way {
            kind,
            hash,
            path,
            leaf: child,
        })
    }

    /// Splits the full leaf that `way` leads to, and puts the new entry in
    /// one of the two.
    fn htree_split(
        &self,
        dir: &mut Inode,
        name: &[u8],
        ino: u32,
        file_type: u8,
        way: Way,
    ) -> Result<(), Error> {
        let Way {
            kind,
            hash,
            path,
            leaf,
        } = way;
        let region = self.leaf_region();
        let physical = self.dir_physical(dir, leaf)?;
        let block = self.read_block(physical)?;
        // By hash, about half the bytes each way.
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
        self.ready(physical)?;
        let mut blocks = self.dir_grow(dir, 1 + index.new_blocks)?.into_iter();
        let mut new_block = || blocks.next().ok_or(Error::Corrupt("htree split"));
        let (new_leaf, new_physical) = new_block()?;
        for (physical, entries) in [(physical, &entries), (new_physical, &upper)] {
            let mut block = alloc::vec![0u8; self.sb.block_size as usize];
            self.pack_leaf(dir, &mut block, entries);
            self.put(physical, block)?;
        }
        self.dx_insert(dir, &path, &index, (key, new_leaf), &mut new_block)
    }

    /// What indexing one more leaf after the one `path` leads to changes.
    /// Brings the index blocks concerned into the transaction. `NoSpace`
    /// when the index is full.
    fn index_change(&self, dir: &Inode, path: &[Level]) -> Result<IndexChange, Error> {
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
            self.ready(physical)?;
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
        &self,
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
                return self.put(physical, block);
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
            self.put(node_physical, node)?;
            self.seal_index(dir, &mut block, entries);
            self.put(physical, block)?;
            new = (moved_key, node_logical);
        }
        Ok(())
    }

    /// The root of `dir`'s index, if it has one.
    pub(crate) fn dir_root(&self, dir: &Inode) -> Result<Option<Root<S::Bytes>>, Error> {
        if dir.is_inline() || !self.indexed(dir) {
            return Ok(None);
        }
        let block = self.dir_block(dir, 0)?;
        let (kind, levels, count) = self.dx_root(dir, &block)?;
        Ok(Some(Root {
            block,
            kind,
            levels,
            count,
        }))
    }

    /// Finds entry `name` in `dir`, to change it.
    pub(crate) fn find_entry(&self, dir: &Inode, name: &[u8]) -> Result<Option<Place>, Error> {
        self.find_entry_from(dir, &self.dir_root(dir)?, name)
    }

    /// [`Filesystem::find_entry`] with what [`Filesystem::dir_root`]
    /// returned.
    pub(crate) fn find_entry_from(
        &self,
        dir: &Inode,
        root: &Option<Root<S::Bytes>>,
        name: &[u8],
    ) -> Result<Option<Place>, Error> {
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
                        len: raw.len as u16,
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
        if let Some(root) = root {
            let Way {
                hash,
                mut path,
                leaf,
                ..
            } = self.htree_path(dir, root, name)?;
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

    /// Changes the head of the entry at `at` of `region`, and says how to
    /// take that back.
    fn edit_head(
        &self,
        dir: &mut Inode,
        region: Region,
        at: usize,
        edit: impl FnOnce(&mut [u8]),
    ) -> Result<Undo, Error> {
        match region {
            Region::Block(physical) => {
                let old = self.edit_leaf(dir, physical, |block| {
                    let head = &mut block[at..at + ENTRY_HEAD];
                    let mut old = [0; ENTRY_HEAD];
                    old.copy_from_slice(head);
                    edit(head);
                    old
                })?;
                Ok(Undo::Head(physical, at, old))
            }
            Region::Inline(0) => {
                edit(&mut dir.block[4 + at..4 + at + ENTRY_HEAD]);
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
                edit(&mut data.value[at..at + ENTRY_HEAD]);
                self.put_ibody(dir, &attrs)?;
                Ok(Undo::Inode)
            }
        }
    }

    /// Brings the block of `entry` into the transaction, so that
    /// [`Filesystem::dir_remove`] and [`Filesystem::dir_retarget`] cannot fail
    /// after other changes.
    pub(crate) fn ready_entry(&self, entry: &Place) -> Result<(), Error> {
        match entry.region {
            Region::Block(physical) => self.ready(physical),
            Region::Inline(_) => Ok(()),
        }
    }

    /// Removes `entry` from `dir`; the caller writes `dir`.
    pub(crate) fn dir_remove(&self, dir: &mut Inode, entry: Place) -> Result<Undo, Error> {
        let Place {
            region,
            at,
            len,
            previous,
            ..
        } = entry;
        match previous {
            Some(before) => self.edit_head(dir, region, before, |head| {
                let merged = le16(head, 4) + len;
                set16(head, 4, merged);
            }),
            None => self.edit_head(dir, region, at, |head| set32(head, 0, 0)),
        }
    }

    /// Points `entry` of `dir` at inode `ino` of type byte `file_type`; the
    /// caller writes `dir`.
    pub(crate) fn dir_retarget(
        &self,
        dir: &mut Inode,
        entry: Place,
        ino: u32,
        file_type: u8,
    ) -> Result<Undo, Error> {
        self.edit_head(dir, entry.region, entry.at, |head| {
            set32(head, 0, ino);
            head[7] = file_type;
        })
    }

    /// Takes back a change of one entry, the last that its block had.
    pub(crate) fn dir_undo(&self, undo: Undo) -> Result<(), Error> {
        if let Undo::Head(physical, at, old) = undo {
            self.edit(physical, |block| {
                block[at..at + ENTRY_HEAD].copy_from_slice(&old)
            })?;
        }
        Ok(())
    }

    /// Finds `..` of directory `dir` and brings its block into the
    /// transaction, so that [`Filesystem::dir_set_parent`] cannot fail
    /// after other changes.
    pub(crate) fn dir_dots(&self, dir: &Inode) -> Result<Dots, Error> {
        if dir.is_inline() {
            return Ok(Dots::Inline);
        }
        self.parent(dir)?;
        let physical = self.dir_physical(dir, 0)?;
        let second = self.edit(physical, |block| le16(block, 4))? as usize;
        Ok(Dots::Block(physical, second))
    }

    /// The directory that `..` of directory `dir` leads to.
    pub(crate) fn dir_above(&self, dir: u32) -> Result<u32, Error> {
        let known = &self.running()?.above;
        if let Some(above) = known.with(|known| known.get(dir)) {
            return Ok(above);
        }
        // Nobody keeps the directory from getting another name meanwhile.
        let read = || self.parent(&self.read_inode(dir, false)?);
        let above = self.running()?.layouts.with(dir, read)?;
        known.with(|known| *known.slot(dir) = (dir, above));
        Ok(above)
    }

    /// Points `..` of directory `dir`, which is at `dots`, at `parent`.
    pub(crate) fn dir_set_parent(&self, dir: &Inode, dots: Dots, parent: u32) -> Result<(), Error> {
        self.running()?.above.with(|above| above.forget(dir.ino));
        let Dots::Block(physical, second) = dots else {
            let change = |inode: &mut Inode| set32(&mut inode.block, 0, parent);
            return self.change_inode(dir, change).map(drop);
        };
        let mut block = self.read_block(physical)?.to_vec();
        set32(&mut block, second, parent);
        if self.indexed(dir) {
            self.seal_index(dir, &mut block, ROOT_ENTRIES_AT);
        } else {
            self.seal_leaf(dir, &mut block);
        }
        self.put(physical, block)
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
    pub(crate) fn drop_inline_data(&self, inode: &mut Inode) -> Result<(), Error> {
        let mut attrs = self.ibody_attrs(inode)?;
        attrs.retain(|attr| {
            !(attr.index == xattr::INDEX_SYSTEM && attr.name == xattr::INLINE_DATA_NAME)
        });
        self.put_ibody(inode, &attrs)?;
        inode.block = [0; BLOCK_LEN];
        Ok(())
    }
}
