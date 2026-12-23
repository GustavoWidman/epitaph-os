//! Directories: linear blocks, the htree index over them, and inline
//! directories.

use crate::crc::crc32c;
use crate::hash::{name_hash, HashKind};
use crate::inode::{Inode, BLOCK_LEN};
use crate::{le16, le32, xattr, BlockSource, Error, FileType, Filesystem};

pub(crate) const NAME_MAX: usize = 255;
/// An entry's fixed part, before its name.
pub(crate) const ENTRY_HEAD: usize = 8;
/// The fake entry at the end of a leaf block that holds its checksum.
pub(crate) const TAIL_LEN: usize = 12;
pub(crate) const TAIL_FILE_TYPE: u8 = 0xDE;
/// Where the count and limit of the index entries start in a `dx_root`
/// (after `.`, `..` and the root info) and in a `dx_node` (after a fake
/// empty entry spanning the block).
pub(crate) const ROOT_ENTRIES_AT: usize = 32;
pub(crate) const NODE_ENTRIES_AT: usize = 8;
pub(crate) const DX_ENTRY_LEN: usize = 8;
/// The most index levels an htree has, the root's included.
const MAX_LEVELS: usize = 3;

/// What a lookup finds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DirEntry {
    pub ino: u32,
    /// The type the entry records, when the filesystem records types.
    pub file_type: Option<FileType>,
}

/// One entry `read_dir` emits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Entry<'a> {
    pub ino: u32,
    pub file_type: FileType,
    pub name: &'a [u8],
    /// The cookie that resumes right after this entry.
    pub next: u64,
}

/// The bytes a directory entry with a `name_len`-byte name takes, at least.
pub(crate) fn entry_len(name_len: usize) -> usize {
    (ENTRY_HEAD + name_len + 3) & !3
}

/// One directory entry as stored. `ino` 0 marks a free one.
pub(crate) struct Raw<'a> {
    pub(crate) ino: u32,
    pub(crate) len: usize,
    pub(crate) name: &'a [u8],
    pub(crate) file_type: u8,
}

/// Calls `f` with the offset of each entry of `region`, which the entries
/// must cover exactly, until it returns `false`. Returns whether it ran to
/// the end.
pub(crate) fn walk<'a>(
    region: &'a [u8],
    inodes: u32,
    mut f: impl FnMut(usize, Raw<'a>) -> Result<bool, Error>,
) -> Result<bool, Error> {
    let mut at = 0;
    while at < region.len() {
        let head = region
            .get(at..at + ENTRY_HEAD)
            .ok_or(Error::Corrupt("directory entry"))?;
        let ino = le32(head, 0);
        let len = le16(head, 4) as usize;
        let name_len = head[6] as usize;
        if len < entry_len(1)
            || !len.is_multiple_of(4)
            || len < entry_len(name_len)
            || len > region.len() - at
        {
            return Err(Error::Corrupt("directory entry"));
        }
        if ino > inodes || (ino != 0 && name_len == 0) {
            return Err(Error::Corrupt("directory entry"));
        }
        let raw = Raw {
            ino,
            len,
            name: &region[at + ENTRY_HEAD..at + ENTRY_HEAD + name_len],
            file_type: head[7],
        };
        if !f(at, raw)? {
            return Ok(false);
        }
        at += len;
    }
    Ok(true)
}

fn is_dot(name: &[u8]) -> bool {
    name == b"." || name == b".."
}

/// The checksum of a leaf block's entries, `block` without its tail.
pub(crate) fn leaf_checksum(inode_seed: u32, entries: &[u8]) -> u32 {
    crc32c(inode_seed, entries)
}

/// The checksum of an index block whose count and limit are at `at`.
pub(crate) fn dx_checksum(
    inode_seed: u32,
    block: &[u8],
    at: usize,
    count: usize,
    limit: usize,
) -> u32 {
    let tail = at + limit * DX_ENTRY_LEN;
    let crc = crc32c(inode_seed, &block[..at + count * DX_ENTRY_LEN]);
    crc32c(crc32c(crc, &block[tail..tail + 4]), &[0; 4])
}

/// The index entries an index block of a `bs`-byte block holds, with its
/// entries at `at`.
pub(crate) fn dx_limit(bs: usize, at: usize, csum: bool) -> usize {
    (bs - at) / DX_ENTRY_LEN - csum as usize
}

/// The hash of index entry `i` of a block whose entries start at `at`; entry
/// 0 holds the count and limit instead and covers every hash below entry 1.
pub(crate) fn dx_hash_at(block: &[u8], at: usize, i: usize) -> u32 {
    le32(block, at + i * DX_ENTRY_LEN)
}

pub(crate) fn dx_child(block: &[u8], at: usize, i: usize) -> u64 {
    (le32(block, at + i * DX_ENTRY_LEN + 4) & 0x0FFF_FFFF) as u64
}

/// The last index entry whose hash is at most `hash`.
pub(crate) fn dx_search(block: &[u8], at: usize, count: usize, hash: u32) -> usize {
    let (mut low, mut high) = (1, count);
    while low < high {
        let middle = (low + high) / 2;
        if dx_hash_at(block, at, middle) > hash {
            high = middle;
        } else {
            low = middle + 1;
        }
    }
    low - 1
}

/// One level of an htree walk: the index block at directory block `block`,
/// and the entry `at` of its `count` that the walk followed.
#[derive(Clone, Copy, Default)]
pub(crate) struct Level {
    pub(crate) block: u64,
    pub(crate) at: usize,
    pub(crate) count: usize,
    /// The hash and the child of the entry after it, if there is one.
    next: Option<(u32, u64)>,
}

impl Level {
    /// The level of the entry `at` of `count`, which begin at `entries` of
    /// `bytes`, the index block at directory block `block`.
    pub(crate) fn new(block: u64, bytes: &[u8], entries: usize, at: usize, count: usize) -> Self {
        let next = at + 1;
        let next = (next < count).then(|| {
            let hash = dx_hash_at(bytes, entries, next);
            (hash, dx_child(bytes, entries, next))
        });
        Self {
            block,
            at,
            count,
            next,
        }
    }
}

impl<S: BlockSource> Filesystem<S> {
    /// `name` in directory `dir`: through the htree index when the directory
    /// has a well-formed one, else by scanning its blocks or its inline
    /// entries. `.` is the directory itself and `..` its parent. Costs one
    /// source read per block visited: the index depth plus one with an
    /// index, every block without.
    pub fn lookup(&self, dir: &Inode, name: &[u8]) -> Result<Option<DirEntry>, Error> {
        if dir.file_type() != FileType::Directory {
            return Err(Error::NotDir);
        }
        if name.len() > NAME_MAX {
            return Err(Error::NameTooLong);
        }
        let directory = |ino| {
            Some(DirEntry {
                ino,
                file_type: Some(FileType::Directory),
            })
        };
        match name {
            b"" => return Ok(None),
            b"." => return Ok(directory(dir.ino)),
            b".." => return Ok(directory(self.parent(dir)?)),
            _ => {}
        }
        let mut found = None;
        let mut visit = |_, raw: Raw<'_>| -> Result<bool, Error> {
            if raw.ino != 0 && raw.name == name {
                found = Some(self.dir_entry(&raw));
                return Ok(false);
            }
            Ok(true)
        };
        if dir.is_inline() {
            for (region, _) in self.inline_regions(dir)? {
                if !walk(region, self.sb.inodes_count, &mut visit)? {
                    break;
                }
            }
        } else {
            if self.indexed(dir) {
                match self.htree_lookup(dir, name) {
                    // As in Linux, a malformed index costs only the speed it
                    // buys: the leaves still hold every entry. Checksum and
                    // I/O errors stand.
                    Err(Error::Corrupt(_)) => {}
                    result => return result,
                }
            }
            self.for_each_leaf(dir, 0, |_, region| {
                walk(region, self.sb.inodes_count, &mut visit)
            })?;
        }
        Ok(found)
    }

    /// Emits the entries of `dir` from `cookie` on, without `.` and `..`,
    /// until `emit` returns false. Cookie 0 starts; each entry's `next`
    /// resumes right after it. Cookies are byte positions in the directory
    /// (for an inline one, in `i_block` followed by `system.data`), so they
    /// stay valid as long as the filesystem does not change.
    ///
    /// Without the `filetype` feature, each entry's type costs an inode read.
    pub fn read_dir(
        &self,
        dir: &Inode,
        cookie: u64,
        emit: &mut dyn FnMut(Entry<'_>) -> bool,
    ) -> Result<(), Error> {
        if dir.file_type() != FileType::Directory {
            return Err(Error::NotDir);
        }
        let mut visit = |base: u64, at: usize, raw: Raw<'_>| -> Result<bool, Error> {
            let position = base + at as u64;
            if position < cookie || raw.ino == 0 || is_dot(raw.name) {
                return Ok(true);
            }
            let file_type = match self.dir_entry(&raw).file_type {
                Some(file_type) => file_type,
                None => self.inode(raw.ino)?.file_type(),
            };
            Ok(emit(Entry {
                ino: raw.ino,
                file_type,
                name: raw.name,
                next: position + raw.len as u64,
            }))
        };
        if dir.is_inline() {
            for (region, base) in self.inline_regions(dir)? {
                if !walk(region, self.sb.inodes_count, |at, raw| visit(base, at, raw))? {
                    break;
                }
            }
            return Ok(());
        }
        let bs = self.sb.block_size as u64;
        self.for_each_leaf(dir, cookie / bs, |block, region| {
            walk(region, self.sb.inodes_count, |at, raw| {
                visit(block * bs, at, raw)
            })
        })
    }

    fn dir_entry(&self, raw: &Raw<'_>) -> DirEntry {
        DirEntry {
            ino: raw.ino,
            file_type: if self.sb.filetype {
                FileType::from_dirent(raw.file_type)
            } else {
                None
            },
        }
    }

    pub(crate) fn indexed(&self, dir: &Inode) -> bool {
        self.sb.dir_index && dir.is_indexed()
    }

    /// The `..` entry of `dir`: the second entry of its first block, or the
    /// first word of an inline directory.
    pub(crate) fn parent(&self, dir: &Inode) -> Result<u32, Error> {
        let parent = if dir.is_inline() {
            le32(&dir.block, 0)
        } else {
            let block = self.dir_block(dir, 0)?;
            if self.indexed(dir) {
                // A root too malformed to checksum still holds the dots,
                // which Linux reads without checking the index at all.
                match self.dx_root(dir, &block) {
                    Ok(_) | Err(Error::Corrupt(_)) => {}
                    Err(error) => return Err(error),
                }
            } else {
                self.leaf_entries(dir, &block)?;
            }
            let first = le16(&block, 4) as usize;
            let second = block
                .get(first..first + entry_len(2))
                .ok_or(Error::Corrupt("directory dots"))?;
            if block[6] != 1 || block[8] != b'.' || second[6] != 2 || &second[8..10] != b".." {
                return Err(Error::Corrupt("directory dots"));
            }
            le32(second, 0)
        };
        if parent == 0 || parent > self.sb.inodes_count {
            return Err(Error::Corrupt("directory parent"));
        }
        Ok(parent)
    }

    /// The entry regions of an inline directory with the cookie of their
    /// first byte: `i_block` after the parent's inode number, then the
    /// `system.data` value.
    pub(crate) fn inline_regions<'a>(&self, dir: &'a Inode) -> Result<[(&'a [u8], u64); 2], Error> {
        Ok([
            (&dir.block[4..BLOCK_LEN], 4),
            (xattr::inline_tail(dir)?, BLOCK_LEN as u64),
        ])
    }

    /// Directory block `block`, which must be mapped.
    pub(crate) fn dir_block(
        &self,
        dir: &Inode,
        block: u64,
    ) -> Result<crate::Bytes<S::Bytes>, Error> {
        if block >= dir.size.div_ceil(self.sb.block_size as u64) {
            return Err(Error::Corrupt("directory block"));
        }
        match self.map(dir, block)?.physical {
            Some(physical) => self.read_block(physical),
            None => Err(Error::Corrupt("directory hole")),
        }
    }

    /// The entry region of leaf block `block`, its checksum verified: the
    /// whole block, or all but its tail with `metadata_csum`.
    pub(crate) fn leaf_entries<'b>(
        &self,
        dir: &Inode,
        bytes: &'b crate::Bytes<S::Bytes>,
    ) -> Result<&'b [u8], Error> {
        let block: &'b [u8] = bytes;
        if self.sb.csum_seed.is_none() {
            return Ok(block);
        }
        let (entries, tail) = block.split_at(block.len() - TAIL_LEN);
        if le32(tail, 0) != 0
            || le16(tail, 4) as usize != TAIL_LEN
            || tail[6] != 0
            || tail[7] != TAIL_FILE_TYPE
        {
            return Err(Error::Corrupt("directory block tail"));
        }
        let sum = le32(tail, 8);
        self.verify(bytes, "directory block", |_| {
            leaf_checksum(dir.csum_seed, entries) == sum
        })?;
        Ok(entries)
    }

    /// Whether block `number` of an indexed directory is an index block,
    /// which holds no entries: the root, or a node, whose fake first entry
    /// is free and spans the block.
    pub(crate) fn is_index_block(&self, dir: &Inode, number: u64, block: &[u8]) -> bool {
        self.indexed(dir)
            && (number == 0 || (le32(block, 0) == 0 && le16(block, 4) as usize == block.len()))
    }

    /// Checks that block `number`, which the index of `dir` names as a leaf,
    /// is none of the index. Without checksums, whose tail ends the entries
    /// of a leaf earlier, a leaf that lost all its names looks the same as
    /// an index node.
    pub(crate) fn check_leaf(&self, dir: &Inode, number: u64, block: &[u8]) -> Result<(), Error> {
        let has_tail = self.sb.csum_seed.is_some();
        if self.is_index_block(dir, number, block) && (number == 0 || has_tail) {
            return Err(Error::Corrupt("htree leaf"));
        }
        Ok(())
    }

    /// Calls `f` with each leaf block's number and verified entries from
    /// block `first` on, skipping holes and index blocks, until it returns
    /// `false`.
    pub(crate) fn for_each_leaf(
        &self,
        dir: &Inode,
        first: u64,
        mut f: impl FnMut(u64, &[u8]) -> Result<bool, Error>,
    ) -> Result<(), Error> {
        let blocks = dir.size.div_ceil(self.sb.block_size as u64);
        let mut number = first;
        while number < blocks {
            let mapping = self.map(dir, number)?;
            let Some(physical) = mapping.physical else {
                number = number.saturating_add(mapping.len);
                continue;
            };
            for k in 0..mapping.len.min(blocks - number) {
                let block = self.read_block(physical + k)?;
                if self.is_index_block(dir, number + k, &block) {
                    continue;
                }
                if !f(number + k, self.leaf_entries(dir, &block)?)? {
                    return Ok(());
                }
            }
            number = number.saturating_add(mapping.len);
        }
        Ok(())
    }

    /// Checks an index block's count, limit and checksum, with its entries
    /// at `at`, and returns the count.
    fn dx_entries(
        &self,
        dir: &Inode,
        bytes: &crate::Bytes<S::Bytes>,
        at: usize,
    ) -> Result<usize, Error> {
        let block: &[u8] = bytes;
        let csum = self.sb.csum_seed.is_some();
        let limit = le16(block, at) as usize;
        let count = le16(block, at + 2) as usize;
        if limit != dx_limit(block.len(), at, csum) || count == 0 || count > limit {
            return Err(Error::Corrupt("htree count"));
        }
        if csum {
            let tail = at + limit * DX_ENTRY_LEN;
            let sum = le32(block, tail + 4);
            self.verify(bytes, "htree block", |block| {
                dx_checksum(dir.csum_seed, block, at, count, limit) == sum
            })?;
        }
        Ok(count)
    }

    /// The most index levels an htree of this filesystem has, the root's
    /// included.
    pub(crate) fn max_levels(&self) -> usize {
        MAX_LEVELS - usize::from(!self.sb.largedir)
    }

    /// Checks a `dx_root` and returns its hash kind, depth below the root
    /// and entry count.
    pub(crate) fn dx_root(
        &self,
        dir: &Inode,
        bytes: &crate::Bytes<S::Bytes>,
    ) -> Result<(HashKind, usize, usize), Error> {
        let block: &[u8] = bytes;
        let bs = block.len();
        let info = &block[24..ROOT_ENTRIES_AT];
        if le16(block, 4) as usize != entry_len(1)
            || le16(block, 12 + 4) as usize != bs - entry_len(1)
            || le32(info, 0) != 0
            || info[5] != 8
        {
            return Err(Error::Corrupt("htree root"));
        }
        let kind = HashKind::from_version(info[4]).ok_or(Error::Corrupt("htree hash version"))?;
        let levels = info[6] as usize;
        if levels >= self.max_levels() {
            return Err(Error::Corrupt("htree depth"));
        }
        Ok((kind, levels, self.dx_entries(dir, bytes, ROOT_ENTRIES_AT)?))
    }

    /// Checks the `dx_node` at directory block `number` and returns it with
    /// its entry count.
    pub(crate) fn dx_node(
        &self,
        dir: &Inode,
        number: u64,
    ) -> Result<(crate::Bytes<S::Bytes>, usize), Error> {
        let block = self.dir_block(dir, number)?;
        if !self.is_index_block(dir, number, &block) || number == 0 {
            return Err(Error::Corrupt("htree node"));
        }
        let count = self.dx_entries(dir, &block, NODE_ENTRIES_AT)?;
        Ok((block, count))
    }

    fn htree_lookup(&self, dir: &Inode, name: &[u8]) -> Result<Option<DirEntry>, Error> {
        let root = self.dir_block(dir, 0)?;
        let (kind, levels, count) = self.dx_root(dir, &root)?;
        let hash = name_hash(kind, self.sb.unsigned_hash, self.sb.hash_seed, name);

        let mut path = [Level::default(); MAX_LEVELS];
        let at = dx_search(&root, ROOT_ENTRIES_AT, count, hash);
        path[0] = Level::new(0, &root, ROOT_ENTRIES_AT, at, count);
        let mut leaf = dx_child(&root, ROOT_ENTRIES_AT, at);
        drop(root);
        for level in &mut path[1..=levels] {
            let (node, count) = self.dx_node(dir, leaf)?;
            let at = dx_search(&node, NODE_ENTRIES_AT, count, hash);
            *level = Level::new(leaf, &node, NODE_ENTRIES_AT, at, count);
            leaf = dx_child(&node, NODE_ENTRIES_AT, at);
        }

        // Entries with the same hash may continue into the following leaves;
        // a directory has no more leaves than blocks.
        let path = &mut path[..=levels];
        for _ in 0..dir.size.div_ceil(self.sb.block_size as u64) {
            let block = self.dir_block(dir, leaf)?;
            self.check_leaf(dir, leaf, &block)?;
            let mut found = None;
            walk(
                self.leaf_entries(dir, &block)?,
                self.sb.inodes_count,
                |_, raw| {
                    if raw.ino != 0 && raw.name == name {
                        found = Some(self.dir_entry(&raw));
                        return Ok(false);
                    }
                    Ok(true)
                },
            )?;
            if found.is_some() {
                return Ok(found);
            }
            match self.dx_next(dir, path, hash)? {
                Some(next) => leaf = next,
                None => return Ok(None),
            }
        }
        Err(Error::Corrupt("htree loop"))
    }

    /// Moves `path` to the next leaf when that leaf continues `hash`.
    pub(crate) fn dx_next(
        &self,
        dir: &Inode,
        path: &mut [Level],
        hash: u32,
    ) -> Result<Option<u64>, Error> {
        let mut levels = path.iter().enumerate().rev();
        let next = levels.find_map(|(level, held)| Some((level, held.next?)));
        let Some((level, (next_hash, mut child))) = next else {
            return Ok(None);
        };
        if next_hash & !1 != hash {
            return Ok(None);
        }
        let Level { block, at, .. } = path[level];
        path[level] = if level == 0 {
            let root = self.dir_block(dir, 0)?;
            let (_, _, count) = self.dx_root(dir, &root)?;
            Level::new(0, &root, ROOT_ENTRIES_AT, at + 1, count)
        } else {
            let (node, count) = self.dx_node(dir, block)?;
            Level::new(block, &node, NODE_ENTRIES_AT, at + 1, count)
        };
        for deeper in &mut path[level + 1..] {
            let (node, count) = self.dx_node(dir, child)?;
            *deeper = Level::new(child, &node, NODE_ENTRIES_AT, 0, count);
            child = dx_child(&node, NODE_ENTRIES_AT, 0);
        }
        Ok(Some(child))
    }
}
