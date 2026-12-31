//! The content of files and symbolic links.
//!
//! What fits an item is one. A larger file has extents, and what no extent
//! covers reads as zeros. The bytes of the last block after the end of a
//! file are zero, so a file can grow without a look at them.

use super::*;
use core::ops::Range;

const EXTENT_HEADER: usize = 4 + 8; // block, birth generation
/// The item of an extent of one block.
pub(super) const EXTENT_ITEM: usize = tree::ITEM_HEADER + EXTENT_HEADER + 4;
pub(super) const INLINE_LIMIT: usize = BLOCK - 1;
/// Writes from this size on go to new blocks instead of the log.
pub(super) const DIRECT: usize = 64 * 1024;
const RUN: usize = 256 * BLOCK;

// One CRC per block. The birth generation tells whether replay still needs
// the original data to validate a NEW record.
pub(super) struct Extent<'a> {
    pub block: u32,
    birth: u64,
    sums: &'a [u8],
}

impl<'a> Extent<'a> {
    pub fn parse(mut v: &'a [u8]) -> Result<Self> {
        let block = u32le(&mut v)?;
        let birth = u64le(&mut v)?;
        if v.is_empty() || !v.len().is_multiple_of(4) || v.len() > RUN / BLOCK * 4 {
            return Err(Error::Corrupt);
        }
        Ok(Self {
            block,
            birth,
            sums: v,
        })
    }

    pub fn count(&self) -> usize {
        self.sums.len() / 4
    }

    fn slice(&self, start: usize, end: usize) -> Vec<u8> {
        let mut v = (self.block + start as u32).to_le_bytes().to_vec();
        v.extend(self.birth.to_le_bytes());
        v.extend(&self.sums[4 * start..4 * end]);
        v
    }

    /// What sets the blocks from `start` on free.
    pub fn free(&self, start: usize) -> Item {
        self.free_part(start, self.count())
    }

    fn free_part(&self, start: usize, end: usize) -> Item {
        (
            Key(0, FREE, u64::from(self.block) + start as u64),
            Some(((end - start) as u32).to_le_bytes().to_vec()),
        )
    }

    fn check(&self, data: &[u8]) -> bool {
        self.sums
            .as_chunks::<4>()
            .0
            .iter()
            .zip(data.as_chunks::<BLOCK>().0)
            .all(|(sum, page)| *sum == crc(page).to_le_bytes())
    }
}

/// The CRC-32C of each block.
fn sums<B: Block>(blocks: &[B]) -> Vec<u32> {
    blocks.iter().map(|block| crc(block.bytes())).collect()
}

/// Where the content of a file is from one block of it on.
#[derive(Debug, PartialEq, Eq)]
pub enum Place<'a> {
    /// The whole file.
    Inline(&'a [u8]),
    /// Nothing for this many blocks, which read as zeros.
    Hole(usize),
    /// One block that the disk may not have yet.
    Memory(&'a [u8]),
    /// Blocks of the disk from this one on, with a CRC-32C of each.
    Disk(u32, &'a [[u8; 4]]),
}

/// Blocks of a file, and the first block and the number of blocks of the
/// extent that has them, unless they are a hole.
type Piece = (usize, Option<(usize, usize)>);

/// How one write changes what a file has.
struct Write {
    offset: usize,
    end: usize,
    /// The size before.
    size: usize,
    /// The data goes to the log rather than to its blocks.
    logged: bool,
    /// Blocks keep their place, as there is no room for others.
    stay: bool,
}

impl Write {
    /// Whether an extent of `count` blocks at `start` gives way to a new
    /// one rather than taking the data in its place.
    fn replaces(&self, start: usize, count: usize) -> bool {
        let whole =
            self.offset <= start * BLOCK && self.end >= self.size.min((start + count) * BLOCK);
        !self.stay && (whole || !self.logged)
    }
}

/// Data to store.
enum Source<'a, B> {
    Bytes(&'a [u8]),
    /// This many bytes of the blocks.
    Blocks(&'a [B], usize),
}

impl<B> Clone for Source<'_, B> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<B> Copy for Source<'_, B> {}

impl<'a, B: Block> Source<'a, B> {
    fn len(&self) -> usize {
        match self {
            Self::Bytes(bytes) => bytes.len(),
            Self::Blocks(_, len) => *len,
        }
    }

    /// Bytes `start..end`, which are in one block.
    fn part(&self, start: usize, end: usize) -> &'a [u8] {
        match self {
            Self::Bytes(bytes) => &bytes[start..end],
            Self::Blocks(blocks, _) => {
                let first = start / BLOCK * BLOCK;
                &blocks[start / BLOCK].bytes()[start - first..end - first]
            }
        }
    }
}

impl<D: Device> Volume<D> {
    pub(super) fn cancel_allocations(&mut self, changes: &Changes<D::Block>) -> Result<()> {
        // One overwrite may have reserved runs in several extents.
        // None of these changes has reached the log or tree. But a device
        // may still be writing direct data, so nobody gets those blocks
        // before the flush of a checkpoint.
        for change in &changes.0 {
            let mut bytes = change.value.as_deref().unwrap_or_default();
            match change.key.1 {
                NEW => {
                    let e = Extent::parse(bytes)?;
                    self.space.retire(e.block, e.count() as u32)?;
                }
                LOGGED => {
                    let block = u32le(&mut bytes)?;
                    let count = change.data.as_ref().map_or(0, |data| data.blocks.len());
                    self.space.release(block, count as u32);
                }
                _ => {}
            }
        }
        Ok(())
    }

    /// Copies `bytes` to blocks in memory.
    pub(super) fn data(&mut self, bytes: &[u8]) -> Result<Data<D::Block>> {
        let blocks = bytes.chunks(BLOCK).map(|bytes| self.disk.block(bytes));
        Ok(Data {
            blocks: blocks.collect::<Result<_>>()?,
            len: bytes.len(),
        })
    }

    /// Gives `blocks` a place each from the block `index` of a file on. The
    /// file has the first `len` bytes of them, which end in the last.
    pub(super) fn allocate(
        &mut self,
        id: u64,
        mut index: usize,
        mut blocks: &[D::Block],
        mut len: usize,
        logged: bool,
        changes: &mut Changes<D::Block>,
    ) -> Result<()> {
        while !blocks.is_empty() {
            let want = blocks.len().min(RUN / BLOCK);
            let (block, count) = match self.space.allocate(want as u32, self.keep) {
                Ok(run) => run,
                Err(err) => {
                    self.cancel_allocations(changes)?;
                    return Err(err);
                }
            };
            let count = count as usize;
            let (run, rest) = blocks.split_at(count);
            let bytes = len.min(count * BLOCK);
            if logged {
                let data = Data {
                    blocks: run.to_vec(),
                    len: bytes,
                };
                changes.push_data(
                    Key(id, LOGGED, index as u64),
                    block.to_le_bytes().to_vec(),
                    data,
                );
            } else {
                self.commit(|fs| fs.disk.write_data(block, run.to_vec(), fs.payer))?;
                changes.push((
                    Key(id, NEW, index as u64),
                    Some(self.descriptor(block, &sums(run))?),
                ));
            }
            index += count;
            blocks = rest;
            len -= bytes;
        }
        Ok(())
    }

    fn descriptor(&self, block: u32, sums: &[u32]) -> Result<Vec<u8>> {
        let mut v = Vec::with_capacity(EXTENT_HEADER + 4 * sums.len());
        v.extend(block.to_le_bytes());
        v.extend((self.next_generation()?).to_le_bytes());
        v.extend(sums.iter().flat_map(|sum| sum.to_le_bytes()));
        Ok(v)
    }

    /// The extent that has the block `index` of a file, if one does, with
    /// its key and where the block is in it.
    fn extent(&self, id: u64, index: usize) -> Result<Option<(Key, Extent<'_>, usize)>> {
        let found = self.tree.floor(Key(id, EXTENT, index as u64))?;
        self.covering(id, index, found)
    }

    /// The same for who has `found` the last item up to that block.
    fn covering<'a>(
        &self,
        id: u64,
        index: usize,
        found: Option<(Key, &'a [u8])>,
    ) -> Result<Option<(Key, Extent<'a>, usize)>> {
        let Some((key, v)) = found else {
            return Ok(None);
        };
        if key.0 != id || key.1 != EXTENT {
            return Ok(None);
        }
        let e = Extent::parse(v)?;
        self.space.validate(e.block, e.count() as u32)?;
        let pos = index - key.2 as usize;
        Ok((pos < e.count()).then_some((key, e, pos)))
    }

    /// Where the next extent of a file starts from the block `index` on, or
    /// `end` if there is none before that.
    fn next_extent(&self, id: u64, index: usize, end: usize) -> Result<usize> {
        let (low, high) = (Key(id, EXTENT, index as u64), Key(id, EXTENT, end as u64));
        let next = self.tree.range(low, high).next().transpose()?;
        Ok(next.map_or(end, |(key, _)| key.2 as usize))
    }

    /// The first blocks of a file in `start..end` that have no place on the
    /// disk, if there are any. None has while an item has the content.
    pub fn next_hole(&self, id: u64, start: usize, end: usize) -> Result<Option<Range<usize>>> {
        let mut index = start;
        while index < end {
            let found = self.tree.floor(Key(id, EXTENT, index as u64))?;
            if matches!(found, Some((Key(of, INLINE, _), _)) if of == id) {
                return Ok(Some(index..end));
            }
            match self.covering(id, index, found)? {
                Some((_, e, pos)) => index += e.count() - pos,
                None => return Ok(Some(index..self.next_extent(id, index, end)?)),
            }
        }
        Ok(None)
    }

    /// Where the block `index` of a file or symbolic link is.
    pub fn place(&self, id: u64, index: usize) -> Result<Place<'_>> {
        // An item with the content comes before the extents, which a file
        // with one does not have.
        let found = self.tree.floor(Key(id, EXTENT, index as u64))?;
        if let Some((Key(_, INLINE, _), data)) = found.filter(|(key, _)| key.0 == id) {
            return Ok(Place::Inline(data));
        }
        let Some((_, e, pos)) = self.covering(id, index, found)? else {
            let next = self.next_extent(id, index, usize::MAX)?;
            return Ok(Place::Hole(next - index));
        };
        let block = e.block + pos as u32;
        let mut end = block + (e.count() - pos) as u32;
        // Those of a checkpoint under way are older than the others.
        let saving = self.saving.as_ref().map(|saving| &saving.pages);
        for pages in [Some(&self.pages), saving].into_iter().flatten() {
            if let Some(page) = pages.get(block) {
                return Ok(Place::Memory(page));
            }
            end = pages.first(block..end).unwrap_or(end);
        }
        let count = end - block;
        let sums = &e.sums[4 * pos..4 * (pos + count as usize)];
        Ok(Place::Disk(block, sums.as_chunks::<4>().0))
    }

    /// Reads one block of a file that has extents.
    fn page(&mut self, id: u64, index: usize) -> Result<Vec<u8>> {
        let (block, sum) = match self.place(id, index)? {
            Place::Inline(_) => return Err(Error::Corrupt),
            Place::Hole(_) => return Ok(vec![0; BLOCK]),
            Place::Memory(page) => return Ok(page.to_vec()),
            Place::Disk(block, sums) => (block, sums[0]),
        };
        let mut data = vec![0; BLOCK];
        self.disk.read(block, &mut data)?;
        if crc(&data).to_le_bytes() != sum {
            return Err(Error::Corrupt);
        }
        Ok(data)
    }

    pub fn read(&mut self, id: u64, offset: usize, out: &mut [u8]) -> Result<usize> {
        self.attempt(|fs| fs.copy(id, offset, out))
    }

    /// [`read`](Self::read) as a part of a change.
    fn copy(&mut self, id: u64, offset: usize, out: &mut [u8]) -> Result<usize> {
        let inode = self.inode(id)?;
        if !inode.kind.holds_data() {
            return Err(Error::Invalid);
        }
        let n = out.len().min(inode.size.saturating_sub(offset));
        if n == 0 {
            return Ok(0);
        }
        if let Some(data) = self.tree.get(Key(id, INLINE, 0))? {
            out[..n].copy_from_slice(data.get(offset..offset + n).ok_or(Error::Corrupt)?);
            return Ok(n);
        }
        let mut done = 0;
        while done < n {
            let at = offset + done;
            let page = self.page(id, at / BLOCK)?;
            let len = (n - done).min(BLOCK - at % BLOCK);
            out[done..done + len].copy_from_slice(&page[at % BLOCK..][..len]);
            done += len;
        }
        Ok(n)
    }

    /// How many blocks a file has.
    pub fn blocks(&self, id: u64) -> Result<usize> {
        let extents = self
            .tree
            .range(Key(id, EXTENT, 0), Key(id, EXTENT, u64::MAX));
        extents
            .map(|item| Ok(Extent::parse(item?.1)?.count()))
            .sum()
    }

    pub fn append(&mut self, id: u64, data: &[u8]) -> Result<()> {
        let size = self.look(|fs| fs.inode(id))?.size;
        self.write(id, size, data)
    }

    /// Whether a [`store`](Self::store) of `len` bytes at `offset` begins with
    /// a checkpoint, for which the caller waits with the volume. One that is
    /// taken before spares others that wait. A full volume may need one
    /// although this says no.
    ///
    /// Fails with [`Error::Absent`] if [`store`](Self::store) would need leaves
    /// that are not in memory.
    pub fn needs_checkpoint(&self, id: u64, offset: usize, len: usize) -> Result<bool> {
        let end = offset.saturating_add(len);
        let (start, last) = (offset / BLOCK, end.div_ceil(BLOCK));
        self.tree
            .need(Key(id, EXTENT, start as u64), Key(id, EXTENT, last as u64))?;
        let write = Write {
            offset,
            end,
            size: self.inode(id)?.size,
            logged: len < DIRECT,
            stay: false,
        };
        self.is_unsettled(id, start, last, &write)
    }

    fn settle(&mut self, id: u64, start: usize, end: usize, write: &Write) -> Result<()> {
        match self.is_unsettled(id, start, end, write)? {
            true => self.checkpoint(),
            false => Ok(()),
        }
    }

    /// Replay checks the data of a direct write that is in the log, so
    /// nothing may change in its place before a checkpoint has it. Whether
    /// `write` would do that in the blocks `start..end`. It looks at the
    /// extents only if there was a direct write since the last checkpoint.
    fn is_unsettled(&self, id: u64, start: usize, end: usize, write: &Write) -> Result<bool> {
        if self.last_direct <= self.checkpoint_generation {
            return Ok(false);
        }
        let mut index = start;
        while index < end {
            let Some((key, e, pos)) = self.extent(id, index)? else {
                index = self.next_extent(id, index, end)?;
                continue;
            };
            if !write.replaces(key.2 as usize, e.count())
                && e.birth > self.checkpoint_generation
                && self.pages.get(e.block + pos as u32).is_none()
            {
                #[cfg(test)]
                assert!(e.birth <= self.last_direct);
                return Ok(true);
            }
            index += e.count() - pos;
        }
        Ok(false)
    }

    /// The blocks `start..end` of a file in pieces: how many blocks each has,
    /// and where the extent that has them starts and how many it has in all.
    fn pieces(&self, id: u64, start: usize, end: usize) -> Result<Vec<Piece>> {
        let mut pieces = Vec::new();
        let mut index = start;
        while index < end {
            let (count, extent) = match self.extent(id, index)? {
                Some((key, e, pos)) => (
                    (e.count() - pos).min(end - index),
                    Some((key.2 as usize, e.count())),
                ),
                None => (self.next_extent(id, index, end)? - index, None),
            };
            pieces.push((count, extent));
            index += count;
        }
        Ok(pieces)
    }

    /// Writes to a file. A write past its end leaves a hole.
    pub fn write(&mut self, id: u64, offset: usize, data: &[u8]) -> Result<()> {
        self.store(id, offset, data, Some(self.now), false)
    }

    /// Runs `store`, and tells the device that all data which that stores is
    /// there for `payer`: with the [writes](Device::write_data) of what goes to
    /// its blocks at once, and in [one sum](Device::shares) for what goes through
    /// the log. The volume's own nodes, records and bitmaps are nobody's.
    pub fn paid_by<T>(&mut self, payer: u64, store: impl FnOnce(&mut Self) -> T) -> T {
        self.payer = payer;
        let stored = store(self);
        self.payer = 0;
        stored
    }

    /// Writes to a file what somebody put in it at an earlier time, or
    /// leaves its times as they are if they are right already. All of the
    /// data or none of it `is_promised`: then it is a part of what
    /// [`promised`](Self::promised) says, and the caller takes it from there
    /// once it is stored. Beside the promised blocks it may have some that the
    /// file has already, but no others without one.
    ///
    /// Blocks that the file has can always be written again, up to
    /// [`MOST_STORED`] in one call. A full volume keeps them in their place.
    pub fn store(
        &mut self,
        id: u64,
        offset: usize,
        data: &[u8],
        time: Option<i64>,
        is_promised: bool,
    ) -> Result<()> {
        self.attempt(|fs| fs.store_part(id, offset, Source::Bytes(data), time, is_promised))
    }

    /// [`store`](Self::store) for data from the block `start` of a file on that
    /// is in blocks of the device already, of which the file gets the first
    /// `len` bytes. They end in the last block. Nothing is copied on the way to
    /// the blocks of the file.
    pub fn store_blocks(
        &mut self,
        id: u64,
        start: usize,
        blocks: &[D::Block],
        len: usize,
        time: Option<i64>,
        is_promised: bool,
    ) -> Result<()> {
        if len.div_ceil(BLOCK) != blocks.len() {
            return Err(Error::Invalid);
        }
        let offset = start.checked_mul(BLOCK).ok_or(Error::TooLarge)?;
        let source = Source::Blocks(blocks, len);
        self.attempt(|fs| fs.store_part(id, offset, source, time, is_promised))
    }

    fn store_part(
        &mut self,
        id: u64,
        offset: usize,
        data: Source<'_, D::Block>,
        time: Option<i64>,
        is_promised: bool,
    ) -> Result<()> {
        self.writable()?;
        let before = self.inode(id)?;
        let mut inode = before;
        let size = inode.size;
        if inode.kind != Kind::File {
            return Err(Error::Invalid);
        }
        if data.len() == 0 {
            return Ok(());
        }
        let end = offset
            .checked_add(data.len())
            .filter(|&end| end <= MAX_SIZE)
            .ok_or(Error::TooLarge)?;
        inode.size = size.max(end);
        if let Some(time) = time {
            inode.mtime = time;
            inode.ctime = inode.ctime.max(time);
        }
        let mut changes = Changes::new();
        let inline = Key(id, INLINE, 0);
        let old = if size <= INLINE_LIMIT {
            let old = self.tree.get(inline)?.ok_or(Error::Corrupt)?;
            if old.len() != size {
                return Err(Error::Corrupt);
            }
            let mut v = old.to_vec();
            v.resize(BLOCK, 0);
            Some(v)
        } else {
            None
        };
        if let Some(mut v) = old.clone().filter(|_| inode.size <= INLINE_LIMIT) {
            match end > size {
                false => self.reserve(Needs::IN_PLACE)?,
                true if is_promised => self.reserve_promised(id, 0, 1)?,
                true => self.reserve(Needs::ITEM)?,
            }
            v.truncate(inode.size);
            v[offset..end].copy_from_slice(data.part(0, end - offset));
            changes.push((inline, Some(v)));
            changes.push(self.inode_change(id, inode)?);
            self.record(changes)?;
            self.disk.shares(self.payer, data.len());
            return Ok(());
        }

        let (start, last) = (offset / BLOCK, end.div_ceil(BLOCK));
        // An old block that the write does not reach leaves the inode's node.
        let head = old.as_ref().is_some_and(|_| size != 0 && start != 0);
        let mut write = Write {
            offset,
            end,
            size,
            logged: data.len() < DIRECT,
            stay: false,
        };
        self.settle(id, start, last, &write)?;
        let first = if head { 0 } else { start };
        // A checkpoint on the way leaves the extents as they are.
        let pieces = self.pieces(id, start, last)?;
        let holes = pieces.iter().filter(|(_, extent)| extent.is_none());
        let holes = holes.map(|(count, _)| count).sum::<usize>();
        let blocks = match is_promised {
            // Those that the file has may get others.
            true => last - start - holes,
            false => last - start + usize::from(head),
        };
        let found = match is_promised && blocks == 0 {
            true => self.reserve_promised(id, first, last),
            false => self.reserve(Needs::data(id, first, last, blocks)),
        };
        match found {
            Err(Error::Full) if old.is_none() => {
                write.stay = true;
                self.settle(id, start, last, &write)?;
                if is_promised {
                    self.reserve_promised(id, first, last)?;
                } else {
                    self.reserve(Needs::data(id, start, last, holes))?;
                }
            }
            result => result?,
        }

        let mut blocks = Vec::with_capacity(last - start);
        for index in start..last {
            let at = index * BLOCK;
            // What the write has of the block.
            let (low, high) = (offset.max(at), end.min(at + BLOCK));
            let bytes = data.part(low - offset, high - offset);
            let is_whole = low == at && (high == at + BLOCK || high >= size);
            blocks.push(match (is_whole, &data) {
                (true, Source::Blocks(blocks, _)) => blocks[index - start].clone(),
                (true, Source::Bytes(_)) => self.disk.block(bytes)?,
                (false, _) => {
                    let mut block = match &old {
                        Some(old) if index == 0 => old.clone(),
                        Some(_) => vec![0; BLOCK],
                        None => self.page(id, index)?,
                    };
                    block[low - at..high - at].copy_from_slice(bytes);
                    self.disk.block(&block)?
                }
            });
        }
        if let Some(old) = &old {
            changes.push((inline, None));
            if head {
                let old = self.data(&old[..size])?;
                self.allocate(id, 0, &old.blocks, old.len, true, &mut changes)?;
            }
        }
        // New blocks are filled up with zeros past the end of the file.
        let used = match end >= size {
            true => end - start * BLOCK,
            false => (last - start) * BLOCK,
        };
        // How much of the data goes through the log.
        let mut logged = 0;
        let mut index = start;
        for (count, extent) in pieces {
            let at = index - start;
            let part = |count: usize| &blocks[at..at + count];
            let len = |count: usize| (used - at * BLOCK).min(count * BLOCK);
            let gives_way = extent.is_some_and(|(first, count)| write.replaces(first, count));
            if gives_way {
                self.unmap(id, index, index + count, &mut changes)?;
            }
            let has_new = gives_way || extent.is_none();
            if write.logged || !has_new {
                logged += len(count);
            }
            if has_new {
                self.allocate(
                    id,
                    index,
                    part(count),
                    len(count),
                    write.logged,
                    &mut changes,
                )?;
            } else {
                let data = Data {
                    blocks: part(count).to_vec(),
                    len: count * BLOCK,
                };
                changes.push_data(Key(id, PAGE, index as u64), Vec::new(), data);
            }
            index += count;
        }
        // Another write of the same record may have said all of it.
        inode.generation = self.next_generation()?;
        if inode != before {
            changes.push(self.inode_change(id, inode)?);
        }
        self.record(changes)?;
        if logged != 0 {
            self.disk.shares(self.payer, logged);
        }
        Ok(())
    }

    /// Takes the blocks `start..end` out of a file.
    fn unmap(
        &self,
        id: u64,
        start: usize,
        end: usize,
        changes: &mut Changes<D::Block>,
    ) -> Result<()> {
        if start >= end {
            return Ok(());
        }
        let first = self
            .extent(id, start)?
            .map_or(start, |(key, ..)| key.2 as usize);
        let (low, high) = (
            Key(id, EXTENT, first as u64),
            Key(id, EXTENT, end as u64 - 1),
        );
        for item in self.tree.range(low, high) {
            let (key, value) = item?;
            let e = Extent::parse(value)?;
            self.space.validate(e.block, e.count() as u32)?;
            let at = key.2 as usize;
            let from = start.saturating_sub(at);
            let to = (end - at).min(e.count());
            changes.push((key, (from != 0).then(|| e.slice(0, from))));
            if to < e.count() {
                changes.push((
                    Key(id, EXTENT, (at + to) as u64),
                    Some(e.slice(to, e.count())),
                ));
            }
            changes.push(e.free_part(from, to));
        }
        Ok(())
    }

    /// Resizes a regular file. Growing it leaves a hole. One that loses the
    /// extents of more than [`at_once`](Self::at_once) leaves gets there in
    /// several records. If a crash comes between two of them,
    /// [`release_orphans`](Self::release_orphans) does the rest.
    pub fn truncate(&mut self, id: u64, size: usize) -> Result<()> {
        while !self.truncate_part(id, size)? {}
        Ok(())
    }

    /// Does as much of a [`truncate`](Self::truncate) as one record can, and
    /// returns whether the file has the `size` then. Others may have the
    /// volume between two parts, but nobody may change the size of this file
    /// or its data before the last. If one fails, the file stays as long as
    /// the others left it.
    pub fn truncate_part(&mut self, id: u64, size: usize) -> Result<bool> {
        self.writable()?;
        let part = self.next_part(id, size);
        if part.is_err() {
            self.give_up_truncation(id);
        }
        part
    }

    fn next_part(&mut self, id: u64, size: usize) -> Result<bool> {
        let inode = self.look(|fs| fs.inode(id))?;
        if inode.kind != Kind::File {
            return Err(Error::Invalid);
        }
        if size > MAX_SIZE {
            return Err(Error::TooLarge);
        }
        let old = inode.size;
        let part = self
            .last_part(id, size.div_ceil(BLOCK))
            .filter(|_| size < old);
        let Some(block) = part else {
            if size != old {
                self.attempt(|fs| fs.resize(id, size, None))?;
            }
            return Ok(true);
        };
        // A damaged volume may have extents past the end of the file, where
        // no part makes it shorter.
        if block >= old.div_ceil(BLOCK) {
            return Err(Error::Corrupt);
        }
        if (1..=INLINE_LIMIT).contains(&size) {
            // The last part needs room, unlike the others. If there is none,
            // the file should stay whole.
            self.reserve(Needs::ITEM)?;
        }
        self.attempt(|fs| fs.resize(id, block * BLOCK, Some(size)))?;
        Ok(false)
    }

    /// Has no mount go on with a truncation that failed after a part. The
    /// file may get other data until then, which it would lose.
    fn give_up_truncation(&mut self, id: u64) {
        let item = Key(0, ORPHAN, id);
        let given_up = self.attempt(|fs| {
            // One without a value is a file without a name.
            if fs.tree.get(item)?.is_none_or(|goal| goal.is_empty()) {
                return Ok(());
            }
            fs.reserve(Needs::REMOVAL)?;
            fs.record([(item, None)].into())
        });
        self.failed |= given_up.is_err();
    }

    /// Fails with [`Error::Absent`] unless the leaves are in memory that the
    /// next [`truncate_part`](Self::truncate_part) needs.
    pub fn need_to_truncate(&self, id: u64, size: usize) -> Result<()> {
        self.inode(id)?;
        self.tree.get(Key(id, INLINE, 0))?;
        let keep = size.div_ceil(BLOCK);
        let first = self.last_part(id, keep).unwrap_or(keep.saturating_sub(1));
        self.tree
            .need(Key(id, EXTENT, first as u64), Key(id, EXTENT, u64::MAX))
    }

    /// Sets the size of a file. If that is a part of a truncation to `goal`,
    /// the record says so, unless the file has no name and goes after a crash.
    pub(super) fn resize(&mut self, id: u64, size: usize, goal: Option<usize>) -> Result<()> {
        let mut inode = self.inode(id)?;
        let old = inode.size;
        let mut changes = Changes::new();
        let truncation = Key(0, ORPHAN, id);
        if inode.links != 0 {
            match goal {
                Some(goal) => {
                    changes.push((truncation, Some((goal as u64).to_le_bytes().to_vec())))
                }
                None if self.tree.get(truncation)?.is_some() => changes.push((truncation, None)),
                None => {}
            }
        }
        let inline = Key(id, INLINE, 0);
        if size <= INLINE_LIMIT {
            // Data that moves from a block to an item takes more of a node
            // than the extent did.
            self.reserve(match size {
                _ if size <= old && old <= INLINE_LIMIT => Needs::IN_PLACE,
                0 => Needs::REMOVAL,
                // The item of a truncation can go as well.
                _ => Needs {
                    touched: Needs::ITEM.touched + 1,
                    ..Needs::ITEM
                },
            })?;
            let mut bytes = vec![0; size];
            self.copy(id, 0, &mut bytes)?;
            if old > INLINE_LIMIT {
                self.unmap(id, 0, old.div_ceil(BLOCK), &mut changes)?;
            }
            changes.push((inline, Some(bytes)));
        } else if old <= INLINE_LIMIT {
            self.reserve(Needs::data(id, 0, 1, 1))?;
            let mut bytes = vec![0; old];
            self.copy(id, 0, &mut bytes)?;
            changes.push((inline, None));
            let data = self.data(&bytes)?;
            self.allocate(id, 0, &data.blocks, data.len, true, &mut changes)?;
        } else if size < old {
            let keep = size.div_ceil(BLOCK);
            let part = !size.is_multiple_of(BLOCK);
            if part {
                let write = Write {
                    offset: size,
                    end: keep * BLOCK,
                    size: old,
                    logged: true,
                    stay: true,
                };
                self.settle(id, keep - 1, keep, &write)?;
            }
            self.reserve(Needs::REMOVAL)?;
            self.unmap(id, keep, old.div_ceil(BLOCK), &mut changes)?;
            // PAGE updates the checksums of the retained slice.
            if part && self.extent(id, keep - 1)?.is_some() {
                let mut page = self.page(id, keep - 1)?;
                page[size % BLOCK..].fill(0);
                let data = self.data(&page)?;
                changes.push_data(Key(id, PAGE, keep as u64 - 1), Vec::new(), data);
            }
        } else {
            self.reserve(Needs::IN_PLACE)?;
        }
        inode.size = size;
        inode.mtime = self.now;
        inode.ctime = self.now;
        changes.push(self.inode_change(id, inode)?);
        self.record(changes)
    }

    /// Makes `len` bytes of a file from `offset` on read as zeros, and frees
    /// the whole blocks among them. The size stays. Extents in more than
    /// [`at_once`](Self::at_once) leaves go in several records.
    pub fn punch(&mut self, id: u64, offset: usize, len: usize) -> Result<()> {
        self.writable()?;
        let inode = self.look(|fs| fs.inode(id))?;
        if inode.kind != Kind::File {
            return Err(Error::Invalid);
        }
        let end = offset.saturating_add(len).min(inode.size);
        if offset >= end {
            return Ok(());
        }
        if inode.size <= INLINE_LIMIT {
            return self.write(id, offset, &vec![0; end - offset]);
        }
        let first = offset.div_ceil(BLOCK);
        let last = if end == inode.size {
            end.div_ceil(BLOCK)
        } else {
            end / BLOCK
        };
        // The parts of blocks at both ends, which are one if the range is
        // inside a block. They go with the first extents.
        let edges = [
            (offset, end.min(first * BLOCK)),
            ((last * BLOCK).max(first * BLOCK), end),
        ];
        let mut start = self.attempt(|fs| fs.punch_part(id, first, last, &edges))?;
        while start < last {
            start = self.attempt(|fs| fs.punch_part(id, start, last, &[]))?;
        }
        Ok(())
    }

    /// Frees as many of the blocks `start..last` of a file as one record can
    /// and returns the first that is left. The bytes of `edges`, each a part
    /// of a block outside of these, read as zeros after it.
    fn punch_part(
        &mut self,
        id: u64,
        start: usize,
        last: usize,
        edges: &[(usize, usize)],
    ) -> Result<usize> {
        let mut inode = self.inode(id)?;
        let edges = || edges.iter().filter(|(from, to)| from < to);
        for &(from, to) in edges() {
            let write = Write {
                offset: from,
                end: to,
                size: inode.size,
                logged: true,
                stay: true,
            };
            self.settle(id, from / BLOCK, from / BLOCK + 1, &write)?;
        }
        // A hole inside an extent leaves two. Any other takes items away or
        // shortens them.
        let splits = start < last
            && self
                .extent(id, start)?
                .is_some_and(|(key, e, pos)| pos != 0 && last < key.2 as usize + e.count());
        self.reserve(match splits {
            true => Needs::ITEM,
            false => Needs::REMOVAL,
        })?;
        let mut stop = last;
        if start < last {
            let range = (
                Key(id, EXTENT, start as u64),
                Key(id, EXTENT, last as u64 - 1),
            );
            let next = self.tree.first_of(range, self.at_once);
            if let Some(key) = next {
                stop = key.2 as usize;
                // An extent that begins before that leaf and ends after goes
                // as a whole, so that no item moves to the next leaf.
                if let Some((key, e, _)) = self.extent(id, stop)? {
                    if (key.2 as usize) < stop {
                        stop = last.min(key.2 as usize + e.count());
                    }
                }
            }
        }
        let mut changes = Changes::new();
        self.unmap(id, start, stop, &mut changes)?;
        // They go after the cut in the record, which copies the checksums of
        // what it leaves of an extent.
        for &(from, to) in edges() {
            let index = from / BLOCK;
            if self.extent(id, index)?.is_some() {
                let mut page = self.page(id, index)?;
                page[from % BLOCK..][..to - from].fill(0);
                let data = self.data(&page)?;
                changes.push_data(Key(id, PAGE, index as u64), Vec::new(), data);
            }
        }
        if !changes.0.is_empty() {
            inode.mtime = self.now;
            inode.ctime = self.now;
            changes.push(self.inode_change(id, inode)?);
            self.record(changes)?;
        }
        Ok(stop)
    }

    pub(super) fn valid_data(&mut self, v: &[u8]) -> Result<bool> {
        let e = Extent::parse(v)?;
        self.space.validate(e.block, e.count() as u32)?;
        let mut buf = vec![0; e.count() * BLOCK];
        self.disk.read(e.block, &mut buf)?;
        Ok(e.check(&buf))
    }

    /// Has `data` in memory for the blocks from `block` on. It goes there once
    /// the record `after` is durable.
    fn keep_blocks(&mut self, block: u32, data: Vec<D::Block>, after: u64) {
        for (block, data) in (block..).zip(data) {
            self.pages.insert(block, data, after);
        }
    }

    pub(super) fn apply(&mut self, changes: Changes<D::Block>, replay: bool) -> Result<()> {
        for change in changes.0 {
            let Change {
                mut key,
                value,
                data,
            } = change;
            let sums = data.as_ref().map_or(Vec::new(), |data| sums(&data.blocks));
            if !replay {
                match &data {
                    Some(data) => {
                        let value = value.as_deref().unwrap_or_default();
                        self.pending.data(key, value, data, &sums);
                    }
                    None => self.pending.item(key, value.as_deref()),
                }
            }
            match key.1 {
                LOGGED => {
                    let data = data.ok_or(Error::Corrupt)?;
                    let block = u32le(&mut value.as_deref().ok_or(Error::Corrupt)?)?;
                    let count = data.blocks.len();
                    if count == 0 || count > RUN / BLOCK {
                        return Err(Error::Corrupt);
                    }
                    self.given = self.given.wrapping_add(count as u64);
                    if replay {
                        self.space.claim(block, count as u32)?;
                    }
                    let v = self.descriptor(block, &sums)?;
                    // No durable root knows the blocks.
                    self.keep_blocks(block, data.blocks, 0);
                    key.1 = EXTENT;
                    self.tree.set(key, Some(&v))?;
                    continue;
                }
                NEW => {
                    let e = Extent::parse(value.as_deref().ok_or(Error::Corrupt)?)?;
                    self.given = self.given.wrapping_add(e.count() as u64);
                    self.last_direct = self.last_direct.max(e.birth);
                    if replay {
                        self.space.claim(e.block, e.count() as u32)?;
                    }
                    key.1 = EXTENT;
                }
                FREE => {
                    let count = u32le(&mut value.as_deref().ok_or(Error::Corrupt)?)?;
                    let block = u32::try_from(key.2).map_err(|_| Error::Corrupt)?;
                    self.space.retire(block, count)?;
                    self.given = self.given.wrapping_sub(u64::from(count));
                    self.pages.remove(block..block + count);
                    continue;
                }
                PAGE => {
                    let data = data.ok_or(Error::Corrupt)?;
                    let (first, v) = self.tree.edit(Key(key.0, EXTENT, key.2))?;
                    if first.0 != key.0 || first.1 != EXTENT {
                        return Err(Error::Corrupt);
                    }
                    let e = Extent::parse(v)?;
                    self.space.validate(e.block, e.count() as u32)?;
                    let pos = (key.2 - first.2) as usize;
                    let count = data.blocks.len();
                    let is_whole = count != 0 && data.len == count * BLOCK;
                    if !is_whole || pos >= e.count() || count > e.count() - pos {
                        return Err(Error::Corrupt);
                    }
                    let block = e.block + pos as u32;
                    let old = v[EXTENT_HEADER + 4 * pos..].as_chunks_mut::<4>().0;
                    for (old, new) in old.iter_mut().zip(sums) {
                        *old = new.to_le_bytes();
                    }
                    self.keep_blocks(block, data.blocks, self.next_generation()?);
                    continue;
                }
                INODE => self.next = self.next.max(key.0.checked_add(1).ok_or(Error::Corrupt)?),
                _ => {}
            }
            self.tree.set(key, value.as_deref())?;
        }
        Ok(())
    }
}
