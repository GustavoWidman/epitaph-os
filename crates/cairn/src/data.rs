//! The content of files and symbolic links.
//!
//! What fits an item is one. A larger file has extents, and what no extent
//! covers reads as zeros. The bytes of the last block after the end of a
//! file are zero, so a file can grow without a look at them.

use super::*;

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
    pub fn free(&self, start: usize) -> Change {
        self.free_part(start, self.count())
    }

    fn free_part(&self, start: usize, end: usize) -> Change {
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

impl<D: Device> Volume<D> {
    pub(super) fn cancel_allocations(&mut self, changes: &[Change]) -> Result<()> {
        // One overwrite may have reserved runs in several extents.
        // None of these changes has reached the log or tree. But a device
        // may still be writing direct data, so nobody gets those blocks
        // before the flush of a checkpoint.
        for (key, value) in changes {
            let mut bytes = value.as_deref().unwrap_or_default();
            match key.1 {
                NEW => {
                    let e = Extent::parse(bytes)?;
                    self.space.retire(e.block, e.count() as u32)?;
                }
                LOGGED => {
                    let block = u32le(&mut bytes)?;
                    self.space
                        .release(block, bytes.len().div_ceil(BLOCK) as u32);
                }
                _ => {}
            }
        }
        Ok(())
    }

    /// Gives `data` blocks from the block `index` of a file on.
    pub(super) fn allocate(
        &mut self,
        id: u64,
        mut index: usize,
        mut data: &[u8],
        logged: bool,
        changes: &mut Vec<Change>,
    ) -> Result<()> {
        while !data.is_empty() {
            let want = data.len().min(RUN).div_ceil(BLOCK);
            let (block, count) = match self.space.allocate(want as u32, self.keep) {
                Ok(run) => run,
                Err(err) => {
                    self.cancel_allocations(changes)?;
                    return Err(err);
                }
            };
            let count = count as usize;
            let (bytes, rest) = data.split_at(data.len().min(count * BLOCK));
            if logged {
                let mut v = Vec::with_capacity(4 + count * BLOCK);
                v.extend(block.to_le_bytes());
                v.extend(bytes);
                changes.push((Key(id, LOGGED, index as u64), Some(v)));
            } else {
                let mut padded;
                let bytes = if bytes.len().is_multiple_of(BLOCK) {
                    bytes
                } else {
                    padded = Vec::with_capacity(count * BLOCK);
                    padded.extend(bytes);
                    padded.resize(count * BLOCK, 0);
                    &padded
                };
                self.commit(|fs| fs.disk.write(block, bytes))?;
                changes.push((
                    Key(id, NEW, index as u64),
                    Some(self.descriptor(block, bytes)?),
                ));
            }
            index += count;
            data = rest;
        }
        Ok(())
    }

    fn descriptor(&self, block: u32, data: &[u8]) -> Result<Vec<u8>> {
        let mut v = Vec::with_capacity(EXTENT_HEADER + 4 * (data.len() / BLOCK));
        v.extend(block.to_le_bytes());
        v.extend((self.next_generation()?).to_le_bytes());
        for page in data.as_chunks::<BLOCK>().0 {
            v.extend(crc(page).to_le_bytes());
        }
        Ok(v)
    }

    /// The extent that has the block `index` of a file, if one does, with
    /// its key and where the block is in it.
    fn extent(&self, id: u64, index: usize) -> Result<Option<(Key, Extent<'_>, usize)>> {
        let Some((key, v)) = self.tree.floor(Key(id, EXTENT, index as u64))? else {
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

    /// Where the block `index` of a file or symbolic link is.
    pub fn place(&self, id: u64, index: usize) -> Result<Place<'_>> {
        if let Some(data) = self.tree.get(Key(id, INLINE, 0))? {
            return Ok(Place::Inline(data));
        }
        let Some((_, e, pos)) = self.extent(id, index)? else {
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
    /// It looks at the extents only if there is data since the last checkpoint
    /// that did not go through the log.
    pub fn needs_checkpoint(&self, id: u64, offset: usize, len: usize) -> Result<bool> {
        if self.last_direct <= self.checkpoint_generation {
            return Ok(false);
        }
        let end = offset.saturating_add(len);
        let write = Write {
            offset,
            end,
            size: self.inode(id)?.size,
            logged: len < DIRECT,
            stay: false,
        };
        self.is_unsettled(id, offset / BLOCK, end.div_ceil(BLOCK), &write)
    }

    fn settle(&mut self, id: u64, start: usize, end: usize, write: &Write) -> Result<()> {
        match self.is_unsettled(id, start, end, write)? {
            true => self.checkpoint(),
            false => Ok(()),
        }
    }

    /// Replay checks the data of a direct write that is in the log, so
    /// nothing may change in its place before a checkpoint has it. Whether
    /// `write` would do that in the blocks `start..end`.
    fn is_unsettled(&self, id: u64, start: usize, end: usize, write: &Write) -> Result<bool> {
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

    /// Blocks of a file in `start..end` that no extent has.
    fn holes(&self, id: u64, start: usize, end: usize) -> Result<usize> {
        let mut index = start;
        let mut holes = 0;
        while index < end {
            if let Some((_, e, pos)) = self.extent(id, index)? {
                index += e.count() - pos;
            } else {
                let next = self.next_extent(id, index, end)?;
                holes += next - index;
                index = next;
            }
        }
        Ok(holes)
    }

    /// Writes to a file. A write past its end leaves a hole.
    pub fn write(&mut self, id: u64, offset: usize, data: &[u8]) -> Result<()> {
        self.store(id, offset, data, Some(self.now), false)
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
        self.attempt(|fs| fs.store_part(id, offset, data, time, is_promised))
    }

    fn store_part(
        &mut self,
        id: u64,
        offset: usize,
        data: &[u8],
        time: Option<i64>,
        is_promised: bool,
    ) -> Result<()> {
        self.writable()?;
        let mut inode = self.inode(id)?;
        let size = inode.size;
        if inode.kind != Kind::File {
            return Err(Error::Invalid);
        }
        if data.is_empty() {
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
        let mut changes = Vec::new();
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
            v[offset..end].copy_from_slice(data);
            changes.push((inline, Some(v)));
            changes.push(self.inode_change(id, inode)?);
            return self.record(changes);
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
        let blocks = match is_promised {
            // Those that the file has may get others.
            true => last - start - self.holes(id, start, last)?,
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
                    let holes = self.holes(id, start, last)?;
                    self.reserve(Needs::data(id, start, last, holes))?;
                }
            }
            result => result?,
        }

        let mut padded;
        let buf = if offset.is_multiple_of(BLOCK) && end.is_multiple_of(BLOCK) {
            data
        } else {
            padded = vec![0; (last - start) * BLOCK];
            match &old {
                Some(old) if start == 0 => padded[..BLOCK].copy_from_slice(old),
                Some(_) => {}
                None => {
                    if !offset.is_multiple_of(BLOCK) {
                        padded[..BLOCK].copy_from_slice(&self.page(id, start)?);
                    }
                    if !end.is_multiple_of(BLOCK) && end < size {
                        padded[(last - start - 1) * BLOCK..]
                            .copy_from_slice(&self.page(id, last - 1)?);
                    }
                }
            }
            padded[offset % BLOCK..][..data.len()].copy_from_slice(data);
            &padded
        };
        if let Some(old) = &old {
            changes.push((inline, None));
            if head {
                self.allocate(id, 0, &old[..size], true, &mut changes)?;
            }
        }
        // New blocks are filled up with zeros past the end of the file.
        let used = if end >= size {
            end - start * BLOCK
        } else {
            buf.len()
        };
        let mut index = start;
        while index < last {
            let part = |count: usize| &buf[(index - start) * BLOCK..][..count * BLOCK];
            let new = |count: usize| {
                let at = (index - start) * BLOCK;
                &buf[at..used.min(at + count * BLOCK)]
            };
            let Some((key, e, pos)) = self.extent(id, index)? else {
                let count = self.next_extent(id, index, last)? - index;
                self.allocate(id, index, new(count), write.logged, &mut changes)?;
                index += count;
                continue;
            };
            let count = (last - index).min(e.count() - pos);
            if write.replaces(key.2 as usize, e.count()) {
                self.unmap(id, index, index + count, &mut changes)?;
                self.allocate(id, index, new(count), write.logged, &mut changes)?;
            } else {
                changes.push((Key(id, PAGE, index as u64), Some(part(count).to_vec())));
            }
            index += count;
        }
        changes.push(self.inode_change(id, inode)?);
        self.record(changes)
    }

    /// Takes the blocks `start..end` out of a file.
    fn unmap(&self, id: u64, start: usize, end: usize, changes: &mut Vec<Change>) -> Result<()> {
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
            fs.record(vec![(item, None)])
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
        let mut changes = Vec::new();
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
            if old != 0 {
                self.allocate(id, 0, &bytes, true, &mut changes)?;
            }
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
                changes.push((Key(id, PAGE, keep as u64 - 1), Some(page)));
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
        let mut changes = Vec::new();
        self.unmap(id, start, stop, &mut changes)?;
        // They go after the cut in the record, which copies the checksums of
        // what it leaves of an extent.
        for &(from, to) in edges() {
            let index = from / BLOCK;
            if self.extent(id, index)?.is_some() {
                let mut page = self.page(id, index)?;
                page[from % BLOCK..][..to - from].fill(0);
                changes.push((Key(id, PAGE, index as u64), Some(page)));
            }
        }
        if !changes.is_empty() {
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

    pub(super) fn apply(&mut self, changes: Vec<Change>, replay: bool) -> Result<()> {
        for (mut key, value) in changes {
            if !replay {
                self.pending.item(key, value.as_deref());
            }
            match key.1 {
                LOGGED => {
                    let data = value.ok_or(Error::Corrupt)?;
                    let mut bytes = data.as_slice();
                    let block = u32le(&mut bytes)?;
                    if bytes.is_empty() || bytes.len() > RUN {
                        return Err(Error::Corrupt);
                    }
                    let count = bytes.len().div_ceil(BLOCK);
                    self.given = self.given.wrapping_add(count as u64);
                    if replay {
                        self.space.claim(block, count as u32)?;
                    }
                    let run = self.cache_run(block, data, 4, 0, replay);
                    let v = self.descriptor(block, &run[4..])?;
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
                    let data = value.ok_or(Error::Corrupt)?;
                    let (key, e, pos) =
                        self.extent(key.0, key.2 as usize)?.ok_or(Error::Corrupt)?;
                    let (pages, tail) = data.as_chunks::<BLOCK>();
                    if pages.is_empty() || !tail.is_empty() || pos + pages.len() > e.count() {
                        return Err(Error::Corrupt);
                    }
                    let block = e.block + pos as u32;
                    let v = self.tree.edit(key)?;
                    for (i, page) in pages.iter().enumerate() {
                        let at = EXTENT_HEADER + 4 * (pos + i);
                        v[at..at + 4].copy_from_slice(&crc(page).to_le_bytes());
                    }
                    self.cache_run(block, data, 0, self.next_generation()?, replay);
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
