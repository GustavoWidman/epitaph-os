//! File data: extent trees, block maps, inline data and symlink targets.

use alloc::vec::Vec;
use core::ops::Range;

use crate::crc::crc32c;
use crate::inode::{Inode, BLOCK_LEN};
use crate::{le16, le32, xattr, BlockSource, Error, FileType, Filesystem, Run};

pub(crate) const EXTENT_MAGIC: u16 = 0xF30A;
pub(crate) const EXTENT_LEN: usize = 12;
const MAX_DEPTH: u16 = 5;
/// An extent longer than this is unwritten, and this much longer than its
/// length.
pub(crate) const INIT_MAX_LEN: u32 = 32768;
/// Logical blocks are 32-bit.
pub(crate) const LOGICAL_LIMIT: u64 = 1 << 32;
/// How many blocks a file may have. One with the last logical block too would
/// have an extent whose end does not fit 32 bits, which Linux takes for damage.
pub const FILE_BLOCKS_MAX: u64 = LOGICAL_LIMIT - 1;
/// `i_block` words of a block map: twelve direct blocks, then the single,
/// double and triple indirect ones.
const DIRECT_BLOCKS: usize = 12;

/// Where a run of a file's logical blocks lives.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Mapping {
    /// The filesystem block of the first logical block, or `None` for a hole
    /// or an unwritten extent, which read as zeros.
    pub physical: Option<u64>,
    /// Blocks in the run, at least 1. A mapped run continues on disk
    /// block by block.
    pub len: u64,
}

/// The extent that `entry` of a leaf describes.
fn extent(entry: &[u8]) -> Run {
    let len = le16(entry, 4) as u32;
    let unwritten = len > INIT_MAX_LEN;
    Run {
        logical: le32(entry, 0).into(),
        physical: (le16(entry, 6) as u64) << 32 | le32(entry, 8) as u64,
        len: if unwritten { len - INIT_MAX_LEN } else { len }.into(),
        unwritten,
        fresh: false,
    }
}

/// The room for entries that extent tree node `node` has after its header.
fn node_entries(node: &[u8]) -> &[[u8; EXTENT_LEN]] {
    node[EXTENT_LEN..].as_chunks().0
}

/// What one extent tree node says about the logical block sought.
enum Step {
    Found(Mapping, bool),
    /// Nothing maps it; `next` is the first logical block mapped after it,
    /// as far as this node knows.
    Hole {
        next: u64,
    },
    /// Descend to the node at `block`, which must have `depth` and cover the
    /// logical blocks `range`.
    Child {
        block: u64,
        depth: u16,
        range: (u64, u64),
    },
}

impl Inode {
    /// The extents of the file, in order, if the inode itself has all of them,
    /// which takes no look at the filesystem. `None` if they are in blocks of
    /// the tree, or damaged: out of order, or not `within` the blocks that
    /// files have their data in, [`Filesystem::data_blocks`].
    pub fn extents(&self, within: &Range<u64>) -> Option<impl Iterator<Item = Run> + Clone + '_> {
        let root = &self.block;
        let is_leaf = self.has_extents() && !self.is_inline() && le16(root, 6) == 0;
        if !is_leaf || le16(root, 0) != EXTENT_MAGIC {
            return None;
        }
        let (entries, _) = root[EXTENT_LEN..].as_chunks::<EXTENT_LEN>();
        let count = usize::from(le16(root, 2));
        let runs = entries.get(..count)?.iter().map(|entry| extent(entry));
        let mut last = 0;
        let are_sound = runs.clone().all(|run| {
            let follows = run.len != 0 && run.logical >= last;
            last = run.logical + run.len;
            follows
                && last <= LOGICAL_LIMIT
                && run.physical >= within.start
                && run.physical + run.len <= within.end
        });
        are_sound.then_some(runs)
    }

    /// A symlink whose target fills `i_block`: no blocks besides an
    /// extended attribute block.
    fn is_fast_symlink(&self, block_size: u64) -> bool {
        let xattr_sectors = if self.file_acl != 0 {
            block_size / 512
        } else {
            0
        };
        self.file_type() == FileType::Symlink && !self.is_inline() && self.blocks == xattr_sectors
    }

    /// Checks the symlink and borrows its target when it lives in
    /// `i_block`. Only other targets need a read through the filesystem.
    pub fn fast_symlink(&self, block_size: u64) -> Result<Option<&[u8]>, Error> {
        if self.file_type() != FileType::Symlink {
            return Err(Error::Corrupt("not a symlink"));
        }
        if self.size == 0 || self.size >= block_size {
            return Err(Error::Corrupt("symlink size"));
        }
        if !self.is_fast_symlink(block_size) {
            return Ok(None);
        }
        if self.size >= BLOCK_LEN as u64 {
            return Err(Error::Corrupt("symlink size"));
        }
        Ok(Some(&self.block[..self.size as usize]))
    }
}

impl<S: BlockSource> Filesystem<S> {
    /// The mapping of logical block `block` of a regular file, directory or
    /// slow symlink: where it lives on disk and how many blocks after it
    /// continue the same way, so a caller reads a run with one request. A
    /// hole or an unwritten extent maps to `physical: None`, with `len` up to
    /// the next mapped block, or the end of the file if the block is before
    /// it.
    ///
    /// Costs one source read per extent tree level or indirect block.
    pub fn map(&self, inode: &Inode, block: u64) -> Result<Mapping, Error> {
        let (mut mapping, unwritten) = self.allocation(inode, block)?;
        if unwritten {
            mapping.physical = None;
        }
        Ok(mapping)
    }

    /// The disk blocks that belong to the file, including preallocation.
    /// An unwritten run has an address but its contents must never be read.
    pub fn allocation(&self, inode: &Inode, block: u64) -> Result<(Mapping, bool), Error> {
        if !self.has_blocks(inode) {
            return Err(Error::Corrupt("inode without a block map"));
        }
        let end = inode.size.div_ceil(self.sb.block_size as u64);
        if inode.has_extents() {
            self.map_extents(inode, block, end)
        } else {
            self.map_indirect(inode, block, end)
                .map(|mapping| (mapping, false))
        }
    }

    /// The byte range holding inline data or extended attributes and
    /// whether it lies in the inode table.
    pub fn resident_extent(
        &self,
        inode: &Inode,
        xattrs: bool,
    ) -> Result<Option<(u64, u64, bool)>, Error> {
        let bs = u64::from(self.sb.block_size);
        let (offset, length) = if !xattrs {
            (crate::inode::BLOCK_AT as u64, inode.size)
        } else if !inode.ibody.is_empty() {
            let length = self.ibody_len(inode) as u64;
            (u64::from(self.sb.inode_size) - length, length)
        } else if inode.file_acl != 0 {
            return Ok(Some((self.data_block(inode.file_acl, 1)? * bs, bs, false)));
        } else {
            return Ok(None);
        };
        let (block, within) = self.inode_location(inode.ino)?;
        Ok(Some((block * bs + within as u64 + offset, length, true)))
    }

    /// Reads `buf.len()` bytes of `inode` from byte `offset`, or fewer at the
    /// end of the file. Holes read as zeros. For host tests and small reads:
    /// the kernel maps runs itself and reads them through its page cache.
    pub fn read(&self, inode: &Inode, offset: u64, buf: &mut [u8]) -> Result<usize, Error> {
        if inode.is_inline() {
            return self.read_inline(inode, offset, buf);
        }
        if offset >= inode.size {
            return Ok(0);
        }
        let want = buf
            .len()
            .min((inode.size - offset).min(usize::MAX as u64) as usize);
        let bs = self.sb.block_size as u64;
        let mut done = 0;
        while done < want {
            let position = offset + done as u64;
            let block = position / bs;
            let within = (position % bs) as usize;
            let mapping = self.map(inode, block)?;
            let run = (mapping.len.min(LOGICAL_LIMIT) * bs - within as u64)
                .min((want - done) as u64) as usize;
            let out = &mut buf[done..done + run];
            match mapping.physical {
                None => out.fill(0),
                Some(physical) => {
                    // The run spans whole blocks of the mapping, the first
                    // from `within`.
                    let (mut copied, mut start, mut block) = (0, within, physical);
                    while copied < run {
                        let bytes = self.read_block(block)?;
                        let n = (bytes.len() - start).min(run - copied);
                        out[copied..copied + n].copy_from_slice(&bytes[start..start + n]);
                        copied += n;
                        start = 0;
                        block += 1;
                    }
                }
            }
            done += run;
        }
        Ok(want)
    }

    /// Reads bytes of a file whose data lives in the inode (`inline_data`):
    /// the 60 bytes of `i_block`, continued by the `system.data` attribute.
    pub fn read_inline(&self, inode: &Inode, offset: u64, buf: &mut [u8]) -> Result<usize, Error> {
        if !inode.is_inline() {
            return Err(Error::Corrupt("inode without inline data"));
        }
        let tail = xattr::inline_tail(inode)?;
        if inode.size > (BLOCK_LEN + tail.len()) as u64 {
            return Err(Error::Corrupt("inline data size"));
        }
        let size = inode.size as usize;
        let Ok(offset) = usize::try_from(offset) else {
            return Ok(0);
        };
        let mut done = 0;
        let mut position = offset;
        while position < size && done < buf.len() {
            let (source, at) = if position < BLOCK_LEN {
                (&inode.block[..], position)
            } else {
                (tail, position - BLOCK_LEN)
            };
            let source_end = if position < BLOCK_LEN {
                BLOCK_LEN.min(size)
            } else {
                size - BLOCK_LEN
            };
            let n = (source_end - at).min(buf.len() - done);
            buf[done..done + n].copy_from_slice(&source[at..at + n]);
            done += n;
            position += n;
        }
        Ok(done)
    }

    /// A symlink's target: from `i_block` for a fast symlink, from inline
    /// data, or from the first block of a slow one.
    pub fn read_link(&self, inode: &Inode) -> Result<Vec<u8>, Error> {
        if let Some(target) = inode.fast_symlink(u64::from(self.sb.block_size))? {
            return Ok(target.to_vec());
        }
        let mut target = alloc::vec![0; inode.size as usize];
        self.read(inode, 0, &mut target)?;
        Ok(target)
    }

    /// Whether `inode`'s data lives in blocks it maps.
    fn has_blocks(&self, inode: &Inode) -> bool {
        matches!(
            inode.file_type(),
            FileType::Regular | FileType::Directory | FileType::Symlink
        ) && !inode.is_inline()
            && !inode.is_fast_symlink(u64::from(self.sb.block_size))
    }

    /// The blocks of the filesystem that files may have their data in.
    pub fn data_blocks(&self) -> Range<u64> {
        u64::from(self.sb.first_data_block) + 1..self.sb.blocks_count
    }

    /// A data block number: inside the filesystem and past its first
    /// superblock.
    fn data_block(&self, block: u64, len: u64) -> Result<u64, Error> {
        if block <= self.sb.first_data_block as u64
            || block.saturating_add(len) > self.sb.blocks_count
        {
            return Err(Error::Corrupt("block location"));
        }
        Ok(block)
    }

    fn map_extents(&self, inode: &Inode, block: u64, end: u64) -> Result<(Mapping, bool), Error> {
        if block >= LOGICAL_LIMIT {
            return Ok((hole(block, u64::MAX, end), false));
        }
        let mut step =
            self.extent_node(inode, &inode.block, None, None, (0, LOGICAL_LIMIT), block)?;
        // Each child is one level shallower, so this descends at most
        // MAX_DEPTH times.
        loop {
            match step {
                Step::Found(mapping, unwritten) => return Ok((mapping, unwritten)),
                Step::Hole { next } => return Ok((hole(block, next, end), false)),
                Step::Child {
                    block: child,
                    depth,
                    range,
                } => {
                    let node = self.read_block(child)?;
                    step =
                        self.extent_node(inode, &node, Some(&node), Some(depth), range, block)?;
                }
            }
        }
    }

    /// Checks that the entries of an extent tree node, `depth` levels above
    /// the leaves, are in order, and that the data of a leaf is where files
    /// have theirs.
    fn check_order(&self, entries: &[[u8; EXTENT_LEN]], depth: u16) -> Result<(), Error> {
        if depth > 0 {
            let starts = entries.iter().map(|entry| le32(entry, 0));
            return match starts.is_sorted_by(|a, b| a < b) {
                true => Ok(()),
                false => Err(Error::Corrupt("extent index order")),
            };
        }
        let mut end = 0;
        for run in entries.iter().map(|entry| extent(entry)) {
            if run.len == 0 || run.logical < end {
                return Err(Error::Corrupt("extent order"));
            }
            end = run.logical + run.len;
            self.data_block(run.physical, run.len)?;
        }
        Ok(())
    }

    /// Checks the checksum of a block of `inode`'s extent tree and the order
    /// of its `entries` entries, once for as long as the block stays as it
    /// is. The header must have been checked.
    pub(crate) fn check_extents(
        &self,
        inode: &Inode,
        bytes: &crate::Bytes<S::Bytes>,
        entries: usize,
    ) -> Result<(), Error> {
        self.check_once(bytes, |node| {
            let tail = EXTENT_LEN * (le16(node, 4) as usize + 1);
            if self.sb.csum_seed.is_some()
                && crc32c(inode.csum_seed, &node[..tail]) != le32(node, tail)
            {
                return Err(Error::Checksum("extent block"));
            }
            self.check_order(&node_entries(node)[..entries], le16(node, 6))
        })
    }

    /// Checks extent tree node `node` (the root in `i_block` when `depth` is
    /// `None`) and finds `block` in it. Every entry must lie inside `range`,
    /// in order, so a node reached through two parents fails under one.
    fn extent_node(
        &self,
        inode: &Inode,
        node: &[u8],
        bytes: Option<&crate::Bytes<'_, S::Bytes>>,
        depth: Option<u16>,
        range: (u64, u64),
        block: u64,
    ) -> Result<Step, Error> {
        let (low, high) = range;
        if le16(node, 0) != EXTENT_MAGIC {
            return Err(Error::Corrupt("extent header"));
        }
        let count = le16(node, 2) as usize;
        let max = le16(node, 4) as usize;
        let node_depth = le16(node, 6);
        if max > (node.len() - EXTENT_LEN) / EXTENT_LEN || count > max {
            return Err(Error::Corrupt("extent header"));
        }
        match depth {
            None if node_depth > MAX_DEPTH => return Err(Error::Corrupt("extent depth")),
            Some(depth) if node_depth != depth => return Err(Error::Corrupt("extent depth")),
            _ => {}
        }
        let entries = &node_entries(node)[..count];
        match bytes {
            Some(bytes) => self.check_extents(inode, bytes, count)?,
            None => self.check_order(entries, node_depth)?,
        }
        let (Some(first), Some(last)) = (entries.first(), entries.last()) else {
            return match depth.is_some() || node_depth > 0 {
                true => Err(Error::Corrupt("empty extent node")),
                false => Ok(Step::Hole { next: high }),
            };
        };
        let start = |entry: &[u8; EXTENT_LEN]| u64::from(le32(entry, 0));
        // The entries from `after` on start past the block.
        let after = entries.partition_point(|entry| start(entry) <= block);
        let next = entries.get(after).map_or(high, start);
        let before = after.checked_sub(1).map(|at| &entries[at]);

        if node_depth > 0 {
            if start(first) < low || start(last) >= high {
                return Err(Error::Corrupt("extent index order"));
            }
            let Some(entry) = before else {
                return Ok(Step::Hole { next });
            };
            let child = le32(entry, 4) as u64 | (le16(entry, 8) as u64) << 32;
            return Ok(Step::Child {
                block: self.data_block(child, 1)?,
                depth: node_depth - 1,
                range: (start(entry), next),
            });
        }

        let last = extent(last);
        if start(first) < low || last.logical + last.len > high {
            return Err(Error::Corrupt("extent order"));
        }
        let run = before.map(|entry| extent(entry));
        let Some(run) = run.filter(|run| block < run.logical + run.len) else {
            return Ok(Step::Hole { next });
        };
        let physical = self.data_block(run.physical, run.len)?;
        let into = block - run.logical;
        let mapping = Mapping {
            physical: Some(physical + into),
            len: run.len - into,
        };
        Ok(Step::Found(mapping, run.unwritten))
    }

    fn map_indirect(&self, inode: &Inode, block: u64, end: u64) -> Result<Mapping, Error> {
        if block < DIRECT_BLOCKS as u64 {
            return self.indirect_run(
                &inode.block[..4 * DIRECT_BLOCKS],
                block as usize,
                block,
                end,
            );
        }
        let per_block = self.sb.block_size as u64 / 4;
        // Find the tree that holds the block: single, double or triple
        // indirect, covering `span` blocks from `first`.
        let mut first = DIRECT_BLOCKS as u64;
        let mut span = per_block;
        let mut level = 0;
        while block - first >= span {
            first += span;
            span *= per_block;
            level += 1;
            if level == 3 {
                return Ok(hole(block, u64::MAX, end));
            }
        }
        let mut pointer = le32(&inode.block, 4 * (DIRECT_BLOCKS + level)) as u64;
        let mut within = block - first;
        if pointer == 0 {
            return Ok(hole(block, block + (span - within), end));
        }
        // Descend: each level splits `span` among the block's pointers. A
        // hole spans the zero pointers that follow at the level it starts.
        loop {
            let node = self.read_block(self.data_block(pointer, 1)?)?;
            span /= per_block;
            let index = (within / span) as usize;
            within %= span;
            if span == 1 {
                return self.indirect_run(&node, index, block, end);
            }
            pointer = le32(&node, 4 * index) as u64;
            if pointer == 0 {
                let zeros = (index..per_block as usize)
                    .take_while(|&i| le32(&node, 4 * i) == 0)
                    .count() as u64;
                return Ok(hole(block, block + (zeros * span - within), end));
            }
        }
    }

    /// The run starting at entry `index` of the block pointers `words`.
    fn indirect_run(
        &self,
        words: &[u8],
        index: usize,
        block: u64,
        end: u64,
    ) -> Result<Mapping, Error> {
        let pointer = |i: usize| le32(words, 4 * i) as u64;
        let count = words.len() / 4;
        let first = pointer(index);
        if first == 0 {
            let zeros = (index..count).take_while(|&i| pointer(i) == 0).count() as u64;
            return Ok(hole(block, block + zeros, end));
        }
        let mut len = 1;
        while index + (len as usize) < count && pointer(index + len as usize) == first + len {
            len += 1;
        }
        Ok(Mapping {
            physical: Some(self.data_block(first, len)?),
            len,
        })
    }
}

/// A hole at `block` up to `next`, or to the file's `end` if that comes
/// between them, and at least one block long.
fn hole(block: u64, next: u64, end: u64) -> Mapping {
    let stop = if block < end { next.min(end) } else { next };
    Mapping {
        physical: None,
        len: stop.saturating_sub(block).max(1),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inode::{Time, EXTENTS_FL};
    use crate::{set16, set32};

    /// An inode with the extents `(logical, physical, len)`.
    fn inode(extents: &[(u32, u32, u16)]) -> Inode {
        let mut block = [0; BLOCK_LEN];
        set16(&mut block, 0, EXTENT_MAGIC);
        set16(&mut block, 2, extents.len() as u16);
        for (at, &(logical, physical, len)) in (1..).zip(extents) {
            let entry = &mut block[at * EXTENT_LEN..];
            set32(entry, 0, logical);
            set16(entry, 4, len);
            set32(entry, 8, physical);
        }
        let time = Time { sec: 0, nsec: 0 };
        Inode {
            ino: 12,
            mode: 0o100_644,
            uid: 0,
            gid: 0,
            size: 0,
            links: 1,
            blocks: 0,
            atime: time,
            mtime: time,
            ctime: time,
            crtime: None,
            flags: EXTENTS_FL,
            generation: 0,
            rdev: (0, 0),
            file_type: FileType::Regular,
            block,
            file_acl: 0,
            ibody: Vec::new(),
            csum_seed: 0,
            dtime: 0,
            extra_isize: 0,
        }
    }

    #[test]
    fn a_damaged_map_is_not_followed() {
        let count = |inode: Inode| inode.extents(&(100..200)).map(Iterator::count);
        let sound = [(0, 100, 10), (10, 150, 10), (30, 190, 10)];
        assert_eq!(count(inode(&[])), Some(0));
        assert_eq!(count(inode(&sound)), Some(3));
        for damaged in [
            // Empty, out of order, over each other.
            [(0, 100, 0), sound[1], sound[2]],
            [sound[1], sound[0], sound[2]],
            [(0, 100, 11), sound[1], sound[2]],
            // Before and after the blocks that files have.
            [(0, 99, 10), sound[1], sound[2]],
            [sound[0], sound[1], (30, 191, 10)],
            // Past the last block of a file.
            [sound[0], sound[1], (u32::MAX, 190, 2)],
        ] {
            assert_eq!(count(inode(&damaged)), None, "{damaged:?}");
        }
        // More than there is room for, and a tree of blocks.
        let mut inode = inode(&sound);
        set16(&mut inode.block, 2, 5);
        assert_eq!(count(inode.clone()), None);
        set16(&mut inode.block, 2, 3);
        set16(&mut inode.block, 6, 1);
        assert_eq!(count(inode), None);
    }
}
