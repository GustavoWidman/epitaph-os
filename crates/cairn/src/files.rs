use super::*;

const EXECUTABLE: usize = 1 + 8 + 8; // kind, size, generation
const EXTENT_HEADER: usize = 4 + 8; // block, birth generation
const INLINE_LIMIT: usize = BLOCK - 1;
const DIRECT: usize = 64 * 1024;
const RUN: usize = 256 * BLOCK;

fn kind(tag: u8) -> Result<Kind> {
    match tag {
        0 => Ok(Kind::Directory),
        1 => Ok(Kind::File),
        2 => Ok(Kind::Symlink),
        _ => Err(Error::Corrupt),
    }
}

pub(super) fn inode(kind: Kind, size: usize, generation: u64, executable: bool) -> Vec<u8> {
    let mut v = Vec::with_capacity(EXECUTABLE + 1);
    v.push(kind as u8);
    v.extend((size as u64).to_le_bytes());
    v.extend(generation.to_le_bytes());
    v.push(u8::from(executable));
    v
}

pub(super) fn name_key(parent: u64, name: &[u8]) -> Key {
    let hash = name.iter().fold(0xcbf29ce484222325u64, |h, b| {
        (h ^ u64::from(*b)).wrapping_mul(0x100000001b3)
    });
    Key(parent, NAME, hash)
}

pub struct Entry {
    pub name: Vec<u8>,
    pub id: u64,
    pub kind: Kind,
}

// Names cannot contain NUL. Only colliding entries need a separator.
fn entry<'a>(bytes: &mut &'a [u8]) -> Result<(u64, Kind, &'a [u8])> {
    let id = u64le(bytes)?;
    let kind = kind(take(bytes, 1)?[0])?;
    let len = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    if !(1..=255).contains(&len) || bytes.len() == len + 1 {
        return Err(Error::Corrupt);
    }
    let name = take(bytes, len)?;
    if !bytes.is_empty() {
        take(bytes, 1)?;
    }
    Ok((id, kind, name))
}

fn push_entry(bytes: &mut Vec<u8>, id: u64, kind: Kind, name: &[u8]) {
    if !bytes.is_empty() {
        bytes.push(0);
    }
    bytes.extend(id.to_le_bytes());
    bytes.push(kind as u8);
    bytes.extend(name);
}

fn without_name(mut bytes: &[u8], name: &[u8]) -> Result<Vec<u8>> {
    let mut remaining = Vec::new();
    while !bytes.is_empty() {
        let (id, kind, candidate) = entry(&mut bytes)?;
        if candidate != name {
            push_entry(&mut remaining, id, kind, candidate);
        }
    }
    Ok(remaining)
}

// One CRC per block. The birth generation tells whether replay still needs
// the original data to validate a NEW record.
struct Extent<'a> {
    block: u32,
    birth: u64,
    sums: &'a [u8],
}

impl<'a> Extent<'a> {
    fn parse(mut v: &'a [u8]) -> Result<Self> {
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

    fn count(&self) -> usize {
        self.sums.len() / 4
    }

    fn slice(&self, start: usize, end: usize) -> Vec<u8> {
        let mut v = (self.block + start as u32).to_le_bytes().to_vec();
        v.extend(self.birth.to_le_bytes());
        v.extend(&self.sums[4 * start..4 * end]);
        v
    }

    fn check(&self, offset: usize, data: &[u8]) -> bool {
        self.sums
            .as_chunks::<4>()
            .0
            .iter()
            .skip(offset)
            .zip(data.as_chunks::<BLOCK>().0.iter())
            .all(|(sum, page)| *sum == crc(page).to_le_bytes())
    }
}

impl<D: Device> Volume<D> {
    pub fn stat(&self, id: u64) -> Result<(Kind, usize)> {
        let mut v = self.tree.get(Key(id, INODE, 0)).ok_or(Error::Missing)?;
        Ok((kind(take(&mut v, 1)?[0])?, u64le(&mut v)? as usize))
    }

    pub fn lookup(&self, parent: u64, name: &[u8]) -> Result<u64> {
        let mut bytes = self
            .tree
            .get(name_key(parent, name))
            .ok_or(Error::Missing)?;
        while !bytes.is_empty() {
            let (id, _, candidate) = entry(&mut bytes)?;
            if candidate == name {
                return Ok(id);
            }
        }
        Err(Error::Missing)
    }

    pub fn list(&self, parent: u64) -> Result<Vec<Entry>> {
        if self.stat(parent)?.0 != Kind::Directory {
            return Err(Error::Invalid);
        }
        let mut entries = Vec::new();
        for (_, v) in self
            .tree
            .range(Key(parent, NAME, 0), Key(parent, NAME, u64::MAX))
        {
            let mut bytes = v.as_slice();
            while !bytes.is_empty() {
                let (id, kind, name) = entry(&mut bytes)?;
                entries.push(Entry {
                    name: name.to_vec(),
                    id,
                    kind,
                });
            }
        }
        Ok(entries)
    }

    pub fn mkdir(&mut self, parent: u64, name: &[u8]) -> Result<u64> {
        self.create(parent, name, Kind::Directory, &[], false)
    }

    pub fn file(&mut self, parent: u64, name: &[u8], data: &[u8]) -> Result<u64> {
        self.file_with_mode(parent, name, data, false)
    }
    pub fn file_with_mode(
        &mut self,
        parent: u64,
        name: &[u8],
        data: &[u8],
        executable: bool,
    ) -> Result<u64> {
        self.create(parent, name, Kind::File, data, executable)
    }
    pub fn executable(&self, id: u64) -> Result<bool> {
        let v = self.tree.get(Key(id, INODE, 0)).ok_or(Error::Missing)?;
        Ok(*v.get(EXECUTABLE).ok_or(Error::Corrupt)? != 0)
    }

    pub fn symlink(&mut self, parent: u64, name: &[u8], target: &[u8]) -> Result<u64> {
        if target.len() > INLINE_LIMIT {
            return Err(Error::Invalid);
        }
        self.create(parent, name, Kind::Symlink, target, false)
    }

    fn create(
        &mut self,
        parent: u64,
        name: &[u8],
        kind: Kind,
        data: &[u8],
        executable: bool,
    ) -> Result<u64> {
        self.writable()?;
        self.check_name(parent, name)?;
        let key = name_key(parent, name);
        let bucket = self.tree.get(key).unwrap_or_default();
        let mut bytes = bucket;
        while !bytes.is_empty() {
            if entry(&mut bytes)?.2 == name {
                return Err(Error::Exists);
            }
        }
        let id = self.next;
        let mut v = Vec::with_capacity(bucket.len() + 10 + name.len());
        v.extend(bucket);
        push_entry(&mut v, id, kind, name);
        if v.len() > tree::MAX_VALUE {
            return Err(Error::Full);
        }
        let mut changes = vec![
            (key, Some(v)),
            (Key(id, PARENT, parent), Some(name.to_vec())),
            (
                Key(id, INODE, 0),
                Some(inode(kind, data.len(), self.next_generation()?, executable)),
            ),
        ];
        if kind != Kind::Directory {
            if data.len() <= INLINE_LIMIT {
                changes.push((Key(id, INLINE, 0), Some(data.to_vec())));
            } else {
                self.allocate(id, 0, data, data.len() < DIRECT, &mut changes)?;
            }
        }
        self.record(changes)?;
        Ok(id)
    }

    fn cancel_allocations(&mut self, changes: &[Change]) -> Result<()> {
        // One overwrite may have reserved runs in several extents.
        // None of these changes has reached the log or tree.
        for (key, value) in changes {
            let mut bytes = value.as_deref().unwrap_or_default();
            match key.1 {
                NEW => {
                    let e = Extent::parse(bytes)?;
                    self.space.release(e.block, e.count() as u32);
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

    fn allocate(
        &mut self,
        id: u64,
        start: usize,
        data: &[u8],
        logged: bool,
        changes: &mut Vec<Change>,
    ) -> Result<()> {
        for (i, bytes) in data.chunks(RUN).enumerate() {
            let count = bytes.len().div_ceil(BLOCK);
            let block = match self.space.allocate(count as u32) {
                Ok(block) => block,
                Err(err) => {
                    self.cancel_allocations(changes)?;
                    return Err(err);
                }
            };
            let index = (start + i * (RUN / BLOCK)) as u64;
            if logged {
                let mut v = Vec::with_capacity(4 + count * BLOCK);
                v.extend(block.to_le_bytes());
                v.extend(bytes);
                changes.push((Key(id, LOGGED, index), Some(v)));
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
                changes.push((Key(id, NEW, index), Some(self.descriptor(block, bytes)?)));
            }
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

    fn extent(&self, id: u64, index: usize) -> Result<(Key, Extent<'_>, usize)> {
        let (key, v) = self
            .tree
            .floor(Key(id, EXTENT, index as u64))
            .ok_or(Error::Corrupt)?;
        if key.0 != id || key.1 != EXTENT {
            return Err(Error::Corrupt);
        }
        let e = Extent::parse(v)?;
        self.space.validate(e.block, e.count() as u32)?;
        let pos = index - key.2 as usize;
        if pos >= e.count() {
            return Err(Error::Corrupt);
        }
        Ok((key, e, pos))
    }

    fn page(&mut self, id: u64, index: usize) -> Result<Vec<u8>> {
        let (_, e, pos) = self.extent(id, index)?;
        let block = e.block + pos as u32;
        let sum: [u8; 4] = e.sums[pos * 4..pos * 4 + 4].try_into().unwrap();
        if let Some((run, at)) = self.pages.get(&block) {
            return Ok(run[*at..*at + BLOCK].to_vec());
        }
        let mut data = vec![0; BLOCK];
        self.disk.read(block, &mut data)?;
        if crc(&data).to_le_bytes() != sum {
            return Err(Error::Corrupt);
        }
        Ok(data)
    }

    pub fn read(&mut self, id: u64, offset: usize, out: &mut [u8]) -> Result<usize> {
        let (kind, size) = self.stat(id)?;
        if kind == Kind::Directory {
            return Err(Error::Invalid);
        }
        let n = out.len().min(size.saturating_sub(offset));
        if n == 0 {
            return Ok(0);
        }
        if let Some(data) = self.tree.get(Key(id, INLINE, 0)) {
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

    pub fn append(&mut self, id: u64, data: &[u8]) -> Result<()> {
        self.write(id, self.stat(id)?.1, data)
    }

    /// Writes may extend the file. The prototype has no sparse files.
    pub fn write(&mut self, id: u64, offset: usize, data: &[u8]) -> Result<()> {
        self.writable()?;
        let (kind, size) = self.stat(id)?;
        if kind != Kind::File || offset > size {
            return Err(Error::Invalid);
        }
        if data.is_empty() {
            return Ok(());
        }
        let end = offset.checked_add(data.len()).ok_or(Error::Invalid)?;
        let logged = data.len() < DIRECT;
        let mut changes = Vec::new();
        let inline = Key(id, INLINE, 0);
        if let Some(old) = self.tree.get(inline) {
            if old.len() != size {
                return Err(Error::Corrupt);
            }
            let mut v = old.to_vec();
            v.resize(end.max(size), 0);
            v[offset..end].copy_from_slice(data);
            if v.len() <= INLINE_LIMIT {
                changes.push((inline, Some(v)));
            } else {
                changes.push((inline, None));
                self.allocate(id, 0, &v, logged, &mut changes)?;
            }
        } else if offset == size && offset.is_multiple_of(BLOCK) {
            self.allocate(id, offset / BLOCK, data, logged, &mut changes)?;
        } else {
            let start = offset / BLOCK;
            let last = end.div_ceil(BLOCK);
            let old_end = last.min(size.div_ceil(BLOCK));
            // Replay must still be able to verify the original allocation if
            // a checkpoint stops half way through writing pages in place.
            if logged {
                let mut index = start;
                while index < old_end {
                    let (_, e, pos) = self.extent(id, index)?;
                    let whole = pos == 0
                        && offset <= index * BLOCK
                        && end >= size.min((index + e.count()) * BLOCK);
                    if !whole
                        && e.birth > self.checkpoint_generation
                        && !self.pages.contains_key(&(e.block + pos as u32))
                    {
                        self.checkpoint()?;
                        break;
                    }
                    index += e.count() - pos;
                }
            }
            let mut padded;
            let buf = if offset.is_multiple_of(BLOCK) && end.is_multiple_of(BLOCK) {
                data
            } else {
                padded = vec![0; (last - start) * BLOCK];
                if !offset.is_multiple_of(BLOCK) {
                    padded[..BLOCK].copy_from_slice(&self.page(id, start)?);
                }
                if !end.is_multiple_of(BLOCK) && end < size {
                    padded[(last - start - 1) * BLOCK..].copy_from_slice(&self.page(id, last - 1)?);
                }
                padded[offset % BLOCK..][..data.len()].copy_from_slice(data);
                &padded
            };
            let mut index = start;
            while index < old_end {
                let (key, e, pos) = self.extent(id, index)?;
                let count = (old_end - index).min(e.count() - pos);
                let complete = pos == 0
                    && offset <= index * BLOCK
                    && end >= size.min((index + e.count()) * BLOCK);
                if complete || !logged {
                    changes.push((key, None));
                    if pos != 0 {
                        changes.push((key, Some(e.slice(0, pos))));
                    }
                    if pos + count < e.count() {
                        changes.push((
                            Key(id, EXTENT, (index + count) as u64),
                            Some(e.slice(pos + count, e.count())),
                        ));
                    }
                    changes.push((
                        Key(0, FREE, (e.block + pos as u32) as u64),
                        Some((count as u32).to_le_bytes().to_vec()),
                    ));
                    self.allocate(
                        id,
                        index,
                        &buf[(index - start) * BLOCK..][..count * BLOCK],
                        logged,
                        &mut changes,
                    )?;
                } else {
                    changes.push((
                        Key(id, PAGE, index as u64),
                        Some(buf[(index - start) * BLOCK..][..count * BLOCK].to_vec()),
                    ));
                }
                index += count;
            }
            if last > old_end {
                self.allocate(
                    id,
                    old_end,
                    &buf[(old_end - start) * BLOCK..],
                    logged,
                    &mut changes,
                )?;
            }
        }
        changes.push((
            Key(id, INODE, 0),
            Some(inode(
                kind,
                size.max(end),
                self.next_generation()?,
                self.executable(id)?,
            )),
        ));
        self.record(changes)
    }

    /// Resize a regular file. Unused bytes in its last block are zero,
    /// so growing within that block needs only an inode change.
    pub fn truncate(&mut self, id: u64, size: usize) -> Result<()> {
        self.writable()?;
        let (kind, old) = self.stat(id)?;
        if kind != Kind::File {
            return Err(Error::Invalid);
        }
        if old == size {
            return Ok(());
        }
        if size.div_ceil(BLOCK) > self.disk.blocks() as usize {
            return Err(Error::Full);
        }
        let mut changes = Vec::new();
        let inline = Key(id, INLINE, 0);
        if size <= INLINE_LIMIT {
            let mut bytes = vec![0; size];
            self.read(id, 0, &mut bytes)?;
            changes.push((inline, Some(bytes)));
        }
        if size < old && old > INLINE_LIMIT {
            let keep = if size <= INLINE_LIMIT {
                0
            } else {
                size.div_ceil(BLOCK)
            };
            let first = self.extent(id, keep.saturating_sub(1))?.0;
            for (&key, value) in self.tree.range(first, Key(id, EXTENT, u64::MAX)) {
                let e = Extent::parse(value)?;
                let retained = keep.saturating_sub(key.2 as usize);
                if retained >= e.count() {
                    continue;
                }
                changes.push((key, (retained != 0).then(|| e.slice(0, retained))));
                changes.push((
                    Key(0, FREE, u64::from(e.block) + retained as u64),
                    Some(((e.count() - retained) as u32).to_le_bytes().to_vec()),
                ));
            }
            // PAGE updates the checksums of the retained slice.
            if keep != 0 && !size.is_multiple_of(BLOCK) {
                let index = keep - 1;
                let (_, extent, pos) = self.extent(id, index)?;
                // Replay verifies a direct allocation before applying PAGE.
                if extent.birth > self.checkpoint_generation
                    && !self.pages.contains_key(&(extent.block + pos as u32))
                {
                    self.checkpoint()?;
                }
                let mut page = self.page(id, index)?;
                page[size % BLOCK..].fill(0);
                changes.push((Key(id, PAGE, index as u64), Some(page)));
            }
        } else if size > INLINE_LIMIT {
            let mut start = old.div_ceil(BLOCK) * BLOCK;
            if old <= INLINE_LIMIT {
                start = 0;
                changes.push((inline, None));
            }
            // Bound the zero buffer even for a multi-gigabyte extension.
            let mut bytes = vec![0; size.saturating_sub(start).min(RUN)];
            if start == 0 {
                self.read(id, 0, &mut bytes)?;
            }
            while start < size {
                let len = (size - start).min(RUN);
                self.allocate(
                    id,
                    start / BLOCK,
                    &bytes[..len],
                    size - old < DIRECT,
                    &mut changes,
                )?;
                if start == 0 {
                    bytes[..old].fill(0);
                }
                start += len;
            }
        }
        changes.push((
            Key(id, INODE, 0),
            Some(inode(
                kind,
                size,
                self.next_generation()?,
                self.executable(id)?,
            )),
        ));
        self.record(changes)
    }

    fn check_name(&self, parent: u64, name: &[u8]) -> Result<()> {
        if self.stat(parent)?.0 != Kind::Directory
            || name.is_empty()
            || name.len() > 255
            || matches!(name, b"." | b"..")
            || name.contains(&b'/')
            || name.contains(&0)
        {
            return Err(Error::Invalid);
        }
        Ok(())
    }

    // A move and the reverse half of an exchange must both leave a tree.
    fn check_move(&self, id: u64, mut parent: u64) -> Result<()> {
        let mut seen = alloc::collections::BTreeSet::new();
        while parent != ROOT {
            if parent == id {
                return Err(Error::Invalid);
            }
            if !seen.insert(parent) {
                return Err(Error::Corrupt);
            }
            let (key, _) = self
                .tree
                .range(Key(parent, PARENT, 0), Key(parent, PARENT, u64::MAX))
                .next()
                .ok_or(Error::Corrupt)?;
            parent = key.2;
        }
        Ok(())
    }

    /// Move a name, replacing the destination by default. The flags use
    /// Linux renameat2 values and are mutually exclusive.
    pub fn rename(&mut self, from: u64, old: &[u8], to: u64, new: &[u8], flags: u32) -> Result<()> {
        self.writable()?;
        if !matches!(flags, 0 | RENAME_NOREPLACE | RENAME_EXCHANGE) {
            return Err(Error::Invalid);
        }
        self.check_name(from, old)?;
        self.check_name(to, new)?;
        let source = self.lookup(from, old)?;
        let target = match self.lookup(to, new) {
            Ok(_) if flags == RENAME_NOREPLACE => return Err(Error::Exists),
            Ok(id) if id == source => return Ok(()),
            Ok(id) => Some(id),
            Err(Error::Missing) if flags != RENAME_EXCHANGE => None,
            Err(e) => return Err(e),
        };
        let mut changes = Vec::new();
        let mut moves = vec![(source, from, to, new)];
        if let Some(id) = target {
            if flags == RENAME_EXCHANGE {
                moves.push((id, to, from, old));
            } else {
                if (self.stat(id)?.0 == Kind::Directory)
                    != (self.stat(source)?.0 == Kind::Directory)
                {
                    return Err(Error::Invalid);
                }
                self.delete_object(id, &mut changes)?;
            }
        }
        // Both names may be in one hash bucket. Strip both before
        // inserting either, then publish one change per bucket.
        let mut buckets = BTreeMap::new();
        for (parent, name) in [(from, old), (to, new)] {
            let key = name_key(parent, name);
            let bucket = buckets
                .entry(key)
                .or_insert_with(|| self.tree.get(key).unwrap_or_default().to_vec());
            *bucket = without_name(bucket, name)?;
        }
        for (id, before, after, name) in moves {
            let (kind, size) = self.stat(id)?;
            if before != after {
                if kind == Kind::Directory {
                    self.check_move(id, after)?;
                }
                changes.push((Key(id, PARENT, before), None));
            }
            let bucket = buckets.get_mut(&name_key(after, name)).unwrap();
            push_entry(bucket, id, kind, name);
            if bucket.len() > tree::MAX_VALUE {
                return Err(Error::Full);
            }
            changes.push((Key(id, PARENT, after), Some(name.to_vec())));
            changes.push((
                Key(id, INODE, 0),
                Some(inode(
                    kind,
                    size,
                    self.next_generation()?,
                    self.executable(id)?,
                )),
            ));
        }
        for (key, value) in buckets {
            changes.push((key, (!value.is_empty()).then_some(value)));
        }
        self.record(changes)
    }

    pub fn remove(&mut self, parent: u64, name: &[u8]) -> Result<()> {
        self.writable()?;
        let id = self.lookup(parent, name)?;
        let key = name_key(parent, name);
        let remaining = without_name(self.tree.get(key).ok_or(Error::Missing)?, name)?;
        let mut changes = vec![(key, (!remaining.is_empty()).then_some(remaining))];
        self.delete_object(id, &mut changes)?;
        self.record(changes)
    }

    fn delete_object(&self, id: u64, changes: &mut Vec<Change>) -> Result<()> {
        for (&k, v) in self.tree.range(Key(id, 0, 0), Key(id, u8::MAX, u64::MAX)) {
            match k.1 {
                NAME => return Err(Error::NotEmpty),
                EXTENT => {
                    let e = Extent::parse(v)?;
                    changes.push((
                        Key(0, FREE, e.block as u64),
                        Some((e.count() as u32).to_le_bytes().to_vec()),
                    ));
                }
                _ => {}
            }
            changes.push((k, None));
        }
        Ok(())
    }

    pub(super) fn valid_data(&mut self, v: &[u8]) -> Result<bool> {
        let e = Extent::parse(v)?;
        self.space.validate(e.block, e.count() as u32)?;
        let mut buf = vec![0; e.count() * BLOCK];
        self.disk.read(e.block, &mut buf)?;
        Ok(e.check(0, &buf))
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
                    if replay {
                        self.space.claim(block, count as u32)?;
                    }
                    let run = self.cache_run(block, data, 4, replay);
                    let v = self.descriptor(block, &run[4..])?;
                    key.1 = EXTENT;
                    self.tree.set(key, Some(v))?;
                    continue;
                }
                NEW => {
                    let e = Extent::parse(value.as_deref().ok_or(Error::Corrupt)?)?;
                    if replay {
                        self.space.claim(e.block, e.count() as u32)?;
                    }
                    key.1 = EXTENT;
                }
                FREE => {
                    let count = u32le(&mut value.as_deref().ok_or(Error::Corrupt)?)?;
                    let block = u32::try_from(key.2).map_err(|_| Error::Corrupt)?;
                    self.space.retire(block, count)?;
                    for b in block..block + count {
                        self.pages.remove(&b);
                    }
                    continue;
                }
                PAGE => {
                    let data = value.ok_or(Error::Corrupt)?;
                    let (key, e, pos) = self.extent(key.0, key.2 as usize)?;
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
                    self.cache_run(block, data, 0, replay);
                    self.in_place = true;
                    continue;
                }
                INODE => self.next = self.next.max(key.0.checked_add(1).ok_or(Error::Corrupt)?),
                _ => {}
            }
            self.tree.set(key, value)?;
        }
        Ok(())
    }
}
