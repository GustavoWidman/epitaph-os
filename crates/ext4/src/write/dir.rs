//! Changing directories: entries in leaf blocks, the htree index over
//! them, and inline directories, which become block directories on their
//! first change.
//!
//! An entry goes where it fits: the first leaf with room in a linear
//! directory, the leaf its name hashes to in an indexed one. A full leaf of
//! an indexed directory splits in two by hash; a full one-block linear
//! directory becomes indexed, as Linux does. A removed entry's space joins
//! the entry before it.

use alloc::vec::Vec;

use super::extent::Extent;
use crate::dir::{
    dx_checksum, dx_child, dx_limit, dx_search, entry_len, leaf_checksum, walk, Level,
    DX_ENTRY_LEN, ENTRY_HEAD, MAX_LEVELS, NODE_ENTRIES_AT, ROOT_ENTRIES_AT, TAIL_FILE_TYPE,
    TAIL_LEN,
};
use crate::hash::{name_hash, HashKind};
use crate::inode::{Inode, BLOCK_LEN, EXTENTS_FL, INDEX_FL, INLINE_DATA_FL};
use crate::{le16, le32, set16, set32, xattr, BlockSource, Error, FileType, Filesystem};

/// The `rec_len` of `.` in a block that starts with it.
const DOT_LEN: usize = 12;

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

/// Adds an entry to the leaf entries `region` where some entry has room,
/// and says whether it did.
fn leaf_add(region: &mut [u8], name: &[u8], ino: u32, file_type: u8) -> Result<bool, Error> {
    let need = entry_len(name.len());
    let mut at = 0;
    while at < region.len() {
        let current = le32(region, at);
        let rec_len = le16(region, at + 4) as usize;
        let used = if current == 0 {
            0
        } else {
            entry_len(region[at + 6] as usize)
        };
        if rec_len < entry_len(1) || at + rec_len > region.len() {
            return Err(Error::Corrupt("directory entry"));
        }
        if current == 0 && rec_len >= need {
            put_entry(region, at, ino, rec_len, name, file_type);
            return Ok(true);
        }
        if current != 0 && rec_len - used >= need {
            set16(region, at + 4, used as u16);
            put_entry(region, at + used, ino, rec_len - used, name, file_type);
            return Ok(true);
        }
        at += rec_len;
    }
    Ok(false)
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

    /// Adds a zeroed block at the end of `dir` and returns its logical and
    /// disk block.
    fn dir_append(&mut self, dir: &mut Inode) -> Result<(u64, u64), Error> {
        let bs = self.sb.block_size as u64;
        let logical = dir.size / bs;
        if logical >= u32::MAX as u64 {
            return Err(Error::FileTooBig);
        }
        let goal = match logical {
            0 => self.inode_goal(dir.ino),
            _ => self.dir_physical(dir, logical - 1)? + 1,
        };
        let (physical, _) = self.alloc_blocks(goal, 1)?;
        dir.blocks += self.sectors_per_block();
        self.insert_extent(
            dir,
            Extent {
                logical,
                len: 1,
                physical,
                unwritten: false,
            },
        )?;
        dir.size += bs;
        self.block_new(physical)?;
        Ok((logical, physical))
    }

    /// The first block of the group inode `ino` is in, where its data
    /// starts looking for room.
    pub(crate) fn inode_goal(&self, ino: u32) -> u64 {
        let group = (ino - 1) / self.sb.inodes_per_group;
        self.sb.first_data_block as u64 + group as u64 * self.sb.blocks_per_group as u64
    }

    /// Gives the new directory `dir` its first block, with `.` and `..`.
    pub(crate) fn dir_init(&mut self, dir: &mut Inode, parent: u32) -> Result<(), Error> {
        let (_, physical) = self.dir_append(dir)?;
        let region = self.leaf_region();
        let kind = self.dirent_type(FileType::Directory);
        let mut block = alloc::vec![0u8; self.sb.block_size as usize];
        put_entry(&mut block, 0, dir.ino, DOT_LEN, b".", kind);
        put_entry(&mut block, DOT_LEN, parent, region - DOT_LEN, b"..", kind);
        self.seal_leaf(dir, &mut block);
        self.block_mut(physical)?.copy_from_slice(&block);
        Ok(())
    }

    /// Turns the inline directory `dir` into one with a block holding its
    /// entries.
    pub(crate) fn dir_uninline(&mut self, dir: &mut Inode) -> Result<(), Error> {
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
    /// blocks; the caller writes it.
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
            self.dir_uninline(dir)?;
        }
        if self.indexed(dir) {
            return self.htree_add(dir, name, ino, file_type);
        }
        let bs = self.sb.block_size as u64;
        let region = self.leaf_region();
        let blocks = dir.size / bs;
        for logical in 0..blocks {
            let physical = self.dir_physical(dir, logical)?;
            let fits = {
                let block = self.read_block(physical)?;
                self.leaf_entries(dir, &block)?;
                has_room(&block[..region], name.len())?
            };
            if fits {
                let mut block = self.block_mut(physical)?.to_vec();
                leaf_add(&mut block[..region], name, ino, file_type)?;
                self.seal_leaf(dir, &mut block);
                self.block_mut(physical)?.copy_from_slice(&block);
                return Ok(());
            }
        }
        if self.sb.dir_index && blocks == 1 {
            return self.make_indexed(dir, name, ino, file_type);
        }
        let (_, physical) = self.dir_append(dir)?;
        let mut block = alloc::vec![0u8; bs as usize];
        put_entry(&mut block, 0, ino, region, name, file_type);
        self.seal_leaf(dir, &mut block);
        self.block_mut(physical)?.copy_from_slice(&block);
        Ok(())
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
        for leaf in &leaves {
            let (logical, physical) = self.dir_append(dir)?;
            let mut block = alloc::vec![0u8; self.sb.block_size as usize];
            self.pack_leaf(dir, &mut block, leaf);
            self.block_mut(physical)?.copy_from_slice(&block);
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
        self.block_mut(root_physical)?.copy_from_slice(&root);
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
        let physical = self.dir_physical(dir, leaf)?;
        let mut block = {
            let block = self.read_block(physical)?;
            if self.is_index_block(dir, leaf, &block) {
                return Err(Error::Corrupt("htree leaf"));
            }
            self.leaf_entries(dir, &block)?;
            block.to_vec()
        };
        if leaf_add(&mut block[..region], name, ino, file_type)? {
            self.seal_leaf(dir, &mut block);
            self.block_mut(physical)?.copy_from_slice(&block);
            return Ok(());
        }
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
        let (new_logical, new_physical) = self.dir_append(dir)?;
        let mut low_block = alloc::vec![0u8; self.sb.block_size as usize];
        self.pack_leaf(dir, &mut low_block, &entries);
        self.block_mut(physical)?.copy_from_slice(&low_block);
        let mut high_block = alloc::vec![0u8; self.sb.block_size as usize];
        self.pack_leaf(dir, &mut high_block, &upper);
        self.block_mut(new_physical)?.copy_from_slice(&high_block);
        self.dx_insert(dir, path, key, new_logical)
    }

    /// Inserts index entry `(key, child)` after the entry the last level of
    /// `path` followed, splitting full index blocks and growing the tree a
    /// level when the root is full.
    fn dx_insert(
        &mut self,
        dir: &mut Inode,
        mut path: Vec<Level>,
        key: u32,
        child: u64,
    ) -> Result<(), Error> {
        let level = path.len() - 1;
        let Level {
            block: logical,
            at: index,
            ..
        } = path[level];
        let entries_at = if level == 0 {
            ROOT_ENTRIES_AT
        } else {
            NODE_ENTRIES_AT
        };
        let physical = self.dir_physical(dir, logical)?;
        let mut block = self.read_block(physical)?.to_vec();
        let limit = le16(&block, entries_at) as usize;
        let count = le16(&block, entries_at + 2) as usize;
        if count < limit {
            let from = entries_at + (index + 1) * DX_ENTRY_LEN;
            let to = entries_at + count * DX_ENTRY_LEN;
            block.copy_within(from..to, from + DX_ENTRY_LEN);
            set32(&mut block, from, key);
            set32(&mut block, from + 4, child as u32);
            set16(&mut block, entries_at + 2, count as u16 + 1);
            self.seal_index(dir, &mut block, entries_at);
            self.block_mut(physical)?.copy_from_slice(&block);
            return Ok(());
        }
        let bs = self.sb.block_size as usize;
        let node_limit = dx_limit(bs, NODE_ENTRIES_AT, self.csum());
        if level == 0 {
            // The root is full: move its entries to a new node below it.
            let levels = block[30] as usize;
            let most = if self.sb.largedir {
                MAX_LEVELS
            } else {
                MAX_LEVELS - 1
            };
            if levels + 1 >= most {
                return Err(Error::NoSpace);
            }
            let (node_logical, node_physical) = self.dir_append(dir)?;
            let mut node = alloc::vec![0u8; bs];
            set16(&mut node, 4, bs as u16);
            set16(&mut node, NODE_ENTRIES_AT, node_limit as u16);
            set16(&mut node, NODE_ENTRIES_AT + 2, count as u16);
            node[NODE_ENTRIES_AT + 4..NODE_ENTRIES_AT + count * DX_ENTRY_LEN].copy_from_slice(
                &block[ROOT_ENTRIES_AT + 4..ROOT_ENTRIES_AT + count * DX_ENTRY_LEN],
            );
            self.seal_index(dir, &mut node, NODE_ENTRIES_AT);
            self.block_mut(node_physical)?.copy_from_slice(&node);
            block[30] = levels as u8 + 1;
            set16(&mut block, ROOT_ENTRIES_AT + 2, 1);
            set32(&mut block, ROOT_ENTRIES_AT + 4, node_logical as u32);
            self.seal_index(dir, &mut block, ROOT_ENTRIES_AT);
            self.block_mut(physical)?.copy_from_slice(&block);
            path[0] = Level {
                block: 0,
                at: 0,
                count: 1,
            };
            path.insert(
                1,
                Level {
                    block: node_logical,
                    at: index,
                    count,
                },
            );
            return self.dx_insert(dir, path, key, child);
        }
        // A full node: move its upper half to a new node, and index that
        // one in the level above.
        let half = count / 2;
        let (new_logical, new_physical) = self.dir_append(dir)?;
        let moved_key = le32(&block, NODE_ENTRIES_AT + half * DX_ENTRY_LEN);
        let mut node = alloc::vec![0u8; bs];
        set16(&mut node, 4, bs as u16);
        set16(&mut node, NODE_ENTRIES_AT, node_limit as u16);
        set16(&mut node, NODE_ENTRIES_AT + 2, (count - half) as u16);
        node[NODE_ENTRIES_AT + 4..NODE_ENTRIES_AT + (count - half) * DX_ENTRY_LEN].copy_from_slice(
            &block
                [NODE_ENTRIES_AT + half * DX_ENTRY_LEN + 4..NODE_ENTRIES_AT + count * DX_ENTRY_LEN],
        );
        set16(&mut block, NODE_ENTRIES_AT + 2, half as u16);
        self.seal_index(dir, &mut block, NODE_ENTRIES_AT);
        self.block_mut(physical)?.copy_from_slice(&block);
        self.seal_index(dir, &mut node, NODE_ENTRIES_AT);
        self.block_mut(new_physical)?.copy_from_slice(&node);
        // Index the new node above, then insert into the half that holds
        // the followed entry.
        let mut above = path[..level].to_vec();
        self.dx_insert(dir, above.clone(), moved_key, new_logical)?;
        if index >= half {
            let parent = above.last_mut().expect("a node has a parent");
            parent.at += 1;
            above.push(Level {
                block: new_logical,
                at: index - half,
                count: count - half,
            });
        } else {
            above.push(Level {
                block: logical,
                at: index,
                count: half,
            });
        }
        self.dx_insert(dir, above, key, child)
    }

    /// Finds entry `name` in `dir`: the disk block holding it, its offset
    /// and the offset of the entry before it in the block.
    fn find_entry(
        &self,
        dir: &Inode,
        name: &[u8],
    ) -> Result<Option<(u64, usize, Option<usize>)>, Error> {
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
            let region = self.leaf_entries(dir, &block)?;
            let mut previous = None;
            let mut found = None;
            walk(region, self.sb.inodes_count, |at, raw| {
                if raw.ino != 0 && raw.name == name {
                    found = Some((physical, at, previous));
                    return Ok(false);
                }
                previous = Some(at);
                Ok(true)
            })?;
            if found.is_some() {
                return Ok(found);
            }
        }
        Ok(None)
    }

    /// Removes entry `name` from `dir` and returns the inode it named and
    /// its type byte.
    pub(crate) fn dir_remove(&mut self, dir: &mut Inode, name: &[u8]) -> Result<(u32, u8), Error> {
        if dir.is_inline() {
            self.dir_uninline(dir)?;
        }
        let (physical, at, previous) = self.find_entry(dir, name)?.ok_or(Error::NotFound)?;
        let mut block = self.read_block(physical)?.to_vec();
        let ino = le32(&block, at);
        let file_type = block[at + 7];
        let rec_len = le16(&block, at + 4);
        match previous {
            Some(before) => {
                let merged = le16(&block, before + 4) + rec_len;
                set16(&mut block, before + 4, merged);
            }
            None => set32(&mut block, at, 0),
        }
        self.seal_leaf(dir, &mut block);
        self.block_mut(physical)?.copy_from_slice(&block);
        Ok((ino, file_type))
    }

    /// Points entry `name` of `dir` at inode `ino` of type byte
    /// `file_type`; returns the inode it named before.
    pub(crate) fn dir_retarget(
        &mut self,
        dir: &mut Inode,
        name: &[u8],
        ino: u32,
        file_type: u8,
    ) -> Result<u32, Error> {
        if dir.is_inline() {
            self.dir_uninline(dir)?;
        }
        let (physical, at, _) = self.find_entry(dir, name)?.ok_or(Error::NotFound)?;
        let mut block = self.read_block(physical)?.to_vec();
        let old = le32(&block, at);
        set32(&mut block, at, ino);
        block[at + 7] = file_type;
        self.seal_leaf(dir, &mut block);
        self.block_mut(physical)?.copy_from_slice(&block);
        Ok(old)
    }

    /// Points `..` of directory `dir` at `parent`.
    pub(crate) fn dir_set_parent(&mut self, dir: &mut Inode, parent: u32) -> Result<(), Error> {
        if dir.is_inline() {
            set32(&mut dir.block, 0, parent);
            return Ok(());
        }
        let physical = self.dir_physical(dir, 0)?;
        let mut block = self.read_block(physical)?.to_vec();
        let second = le16(&block, 4) as usize;
        if second + entry_len(2) > block.len()
            || &block[second + ENTRY_HEAD..second + ENTRY_HEAD + 2] != b".."
        {
            return Err(Error::Corrupt("directory dots"));
        }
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

/// Whether some entry of leaf entries `region` has room for a name of
/// `name_len` bytes.
fn has_room(region: &[u8], name_len: usize) -> Result<bool, Error> {
    let need = entry_len(name_len);
    let mut at = 0;
    while at + ENTRY_HEAD <= region.len() {
        let ino = le32(region, at);
        let rec_len = le16(region, at + 4) as usize;
        if rec_len < entry_len(1) || at + rec_len > region.len() {
            return Err(Error::Corrupt("directory entry"));
        }
        let used = if ino == 0 {
            0
        } else {
            entry_len(region[at + 6] as usize)
        };
        if rec_len - used >= need {
            return Ok(true);
        }
        at += rec_len;
    }
    Ok(false)
}
