//! Directories, links and the objects behind them.
//!
//! What is found by a name or by a hash has a key made of the hash and a
//! slot, which tells apart what shares the hash. Nothing moves to another
//! key while it exists, so a key is a position in a directory that stays
//! good whatever comes and goes around it.

use super::*;
// The format needs exactly SipHash 2-4, which only this hasher promises.
#[allow(deprecated)]
use core::hash::{Hasher, SipHasher};

/// Slots of one hash.
const SLOTS: u64 = 128;
/// More than the inode and the parent item of an object with one name take,
/// with the header of an item for its content.
pub(super) const SMALL: usize = 512;
/// A device node of this kind and number covers a name of a lower layer.
const WHITEOUT: Kind = Kind::CharDevice;

/// The first key argument for what `bytes` hash to with the `secret` of a
/// volume. It keeps to 62 bits, so a position fits a file offset with room
/// for `.` and `..`.
#[allow(deprecated)]
pub(super) fn hash(secret: &[u8; 16], bytes: &[u8]) -> u64 {
    let [first, second] =
        [0, 8].map(|at| u64::from_le_bytes(secret[at..][..8].try_into().unwrap()));
    let mut hasher = SipHasher::new_with_keys(first, second);
    hasher.write(bytes);
    (hasher.finish() >> 2) & !(SLOTS - 1)
}

/// One name in a directory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Entry<'a> {
    pub name: &'a [u8],
    pub id: u64,
    pub kind: Kind,
    /// Where the name is in the order of the directory. Names after it have
    /// greater positions, and it keeps this one for as long as it exists.
    pub position: u64,
}

fn entry(key: Key, mut v: &[u8]) -> Result<Entry<'_>> {
    let id = u64le(&mut v)?;
    let kind = Kind::decode(take(&mut v, 1)?[0])?;
    if !(1..=255).contains(&v.len()) {
        return Err(Error::Corrupt);
    }
    Ok(Entry {
        name: v,
        id,
        kind,
        position: key.2,
    })
}

fn name_value(id: u64, kind: Kind, name: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(9 + name.len());
    v.extend(id.to_le_bytes());
    v.push(kind as u8);
    v.extend(name);
    v
}

fn parent_value(parent: u64, name: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(8 + name.len());
    v.extend(parent.to_le_bytes());
    v.extend(name);
    v
}

/// Where an item is that a hash leads to, or where it can go.
pub(super) enum Slot {
    Taken(Key),
    /// The first free key, if there is one.
    Free(Option<Key>),
}

impl Slot {
    /// The key of the item, which has to be there or else `err` is right.
    pub fn taken(self, err: Error) -> Result<Key> {
        match self {
            Self::Taken(key) => Ok(key),
            Self::Free(_) => Err(err),
        }
    }

    /// The key for a new item, which nobody else has added.
    fn free(self) -> Result<Key> {
        match self {
            Self::Taken(_) => Err(Error::Corrupt),
            Self::Free(key) => key.ok_or(Error::Full),
        }
    }
}

impl<D: Device> Volume<D> {
    /// The item in the slots from `first` on whose value `is` the one, or
    /// else the first free slot.
    pub(super) fn slot(&self, first: Key, is: impl Fn(&[u8]) -> bool) -> Result<Slot> {
        let last = Key(first.0, first.1, first.2 + SLOTS - 1);
        let mut free = Some(first);
        for item in self.tree.range(first, last) {
            let (key, value) = item?;
            if is(value) {
                return Ok(Slot::Taken(key));
            }
            if free == Some(key) {
                free = (key < last).then_some(Key(key.0, key.1, key.2 + 1));
            }
        }
        Ok(Slot::Free(free))
    }

    pub(super) fn name_slot(&self, parent: u64, name: &[u8]) -> Result<Slot> {
        self.slot(Key(parent, NAME, hash(&self.secret, name)), |v| {
            v.get(9..) == Some(name)
        })
    }

    fn parent_slot(&self, id: u64, parent: u64, name: &[u8]) -> Result<Slot> {
        let value = parent_value(parent, name);
        self.slot(Key(id, PARENT, hash(&self.secret, &value)), |v| v == value)
    }

    fn entry(&self, parent: u64, name: &[u8]) -> Result<Entry<'_>> {
        let key = self.name_slot(parent, name)?.taken(Error::Missing)?;
        entry(key, self.tree.get(key)?.ok_or(Error::Missing)?)
    }

    pub fn lookup(&self, parent: u64, name: &[u8]) -> Result<u64> {
        Ok(self.entry(parent, name)?.id)
    }

    /// The names of a directory from the position `from` on, in order.
    pub fn list(&self, parent: u64, from: u64) -> Result<impl Iterator<Item = Result<Entry<'_>>>> {
        if self.inode(parent)?.kind != Kind::Directory {
            return Err(Error::Invalid);
        }
        let (low, high) = (Key(parent, NAME, from), Key(parent, NAME, u64::MAX));
        Ok(self
            .tree
            .range(low, high)
            .map(|item| item.and_then(|(key, value)| entry(key, value))))
    }

    /// The directories that an object is in, with its name there.
    pub fn names(&self, id: u64) -> impl Iterator<Item = Result<(u64, &[u8])>> {
        self.tree
            .range(Key(id, PARENT, 0), Key(id, PARENT, u64::MAX))
            .map(|item| {
                let (_, mut v) = item?;
                Ok((u64le(&mut v)?, v))
            })
    }

    /// Makes a directory that everybody can read.
    pub fn mkdir(&mut self, parent: u64, name: &[u8]) -> Result<u64> {
        self.create(parent, name, &New::of(Kind::Directory, 0o755), &[])
    }

    /// Makes a file that everybody can read.
    pub fn file(&mut self, parent: u64, name: &[u8], data: &[u8]) -> Result<u64> {
        self.create(parent, name, &New::of(Kind::File, 0o644), data)
    }

    pub fn symlink(&mut self, parent: u64, name: &[u8], target: &[u8]) -> Result<u64> {
        self.create(parent, name, &New::of(Kind::Symlink, 0o777), target)
    }

    /// Makes an object with a name and its content, and gives its number.
    pub fn create(&mut self, parent: u64, name: &[u8], new: &New, data: &[u8]) -> Result<u64> {
        self.writable()?;
        self.attempt(|fs| {
            fs.check_name(parent, name)?;
            fs.check_free(parent, name)?;
            fs.make(Some((parent, name)), new, data)
        })
    }

    /// Makes an object without a name: [`link`](Self::link) can give it
    /// one, [`release`](Self::release) and a crash free it.
    pub fn unnamed(&mut self, new: &New) -> Result<u64> {
        self.writable()?;
        if new.kind == Kind::Directory {
            return Err(Error::Invalid);
        }
        self.attempt(|fs| fs.make(None, new, &[]))
    }

    fn make(&mut self, name: Option<(u64, &[u8])>, new: &New, data: &[u8]) -> Result<u64> {
        if (!new.kind.holds_data() && !data.is_empty())
            || (new.kind == Kind::Symlink && data.len() > data::INLINE_LIMIT)
        {
            return Err(Error::Invalid);
        }
        let blocks = if data.len() <= data::INLINE_LIMIT {
            0
        } else {
            data.len().div_ceil(BLOCK)
        };
        let mut items = SMALL + if blocks == 0 { data.len() } else { 0 };
        let attributes = attributes::items(&self.secret, self.next, new.attributes)?;
        items += attributes
            .iter()
            .map(|(_, v)| tree::ITEM_HEADER + v.len())
            .sum::<usize>();
        self.reserve(Needs::object(self.next, blocks, items))?;
        let id = self.next;
        let mut changes = Changes::new();
        let links = u32::from(name.is_some());
        changes.push(self.inode_change(id, new.inode(links, data.len(), self.now))?);
        match name {
            Some((parent, name)) => {
                self.insert_name(id, new.kind, parent, name, &mut changes)?;
                changes.push(self.touch(parent)?);
            }
            None => changes.push((Key(0, ORPHAN, id), Some(Vec::new()))),
        }
        changes.extend(attributes.into_iter().map(|(key, v)| (key, Some(v))));
        if new.kind.holds_data() {
            if blocks == 0 {
                changes.push((Key(id, INLINE, 0), Some(data.to_vec())));
            } else {
                let is_logged = data.len() < data::DIRECT;
                let data = self.data(data)?;
                self.allocate(id, 0, &data.blocks, data.len, is_logged, &mut changes)?;
            }
        }
        self.record(changes)?;
        Ok(id)
    }

    /// Both items of a name that is not in use.
    fn insert_name(
        &self,
        id: u64,
        kind: Kind,
        parent: u64,
        name: &[u8],
        changes: &mut Changes<D::Block>,
    ) -> Result<()> {
        let key = self.name_slot(parent, name)?.free()?;
        changes.push((key, Some(name_value(id, kind, name))));
        let key = self.parent_slot(id, parent, name)?.free()?;
        changes.push((key, Some(parent_value(parent, name))));
        Ok(())
    }

    /// The inode of a directory in which a name came, went or changed.
    fn touch(&self, directory: u64) -> Result<Item> {
        let mut inode = self.inode(directory)?;
        inode.mtime = self.now;
        inode.ctime = self.now;
        self.inode_change(directory, inode)
    }

    /// Gives an object one more name. A directory has only one.
    pub fn link(&mut self, id: u64, parent: u64, name: &[u8]) -> Result<()> {
        self.writable()?;
        self.attempt(|fs| fs.add_name(id, parent, name))
    }

    fn add_name(&mut self, id: u64, parent: u64, name: &[u8]) -> Result<()> {
        self.check_name(parent, name)?;
        self.check_free(parent, name)?;
        let mut inode = self.inode(id)?;
        if inode.kind == Kind::Directory {
            return Err(Error::Invalid);
        }
        self.reserve(Needs::NAMES)?;
        let mut changes = Changes::new();
        if inode.links == 0 {
            changes.push((Key(0, ORPHAN, id), None));
        }
        inode.links = inode.links.checked_add(1).ok_or(Error::Full)?;
        inode.ctime = self.now;
        changes.push(self.inode_change(id, inode)?);
        self.insert_name(id, inode.kind, parent, name, &mut changes)?;
        changes.push(self.touch(parent)?);
        self.record(changes)
    }

    fn check_free(&self, parent: u64, name: &[u8]) -> Result<()> {
        match self.name_slot(parent, name)? {
            Slot::Taken(_) => Err(Error::Exists),
            Slot::Free(_) => Ok(()),
        }
    }

    fn check_name(&self, parent: u64, name: &[u8]) -> Result<()> {
        let parent = self.inode(parent)?;
        // A directory that is in use without a name gets nothing in it.
        if parent.links == 0 {
            return Err(Error::Missing);
        }
        if parent.kind != Kind::Directory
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
            parent = self.names(parent).next().ok_or(Error::Corrupt)??.0;
        }
        Ok(())
    }

    /// Moves a name, replacing the destination by default. The flags use
    /// Linux renameat2 values. An object whose last name is replaced is
    /// freed, or stays without a name if [`RENAME_KEEP`] says so.
    pub fn rename(&mut self, from: u64, old: &[u8], to: u64, new: &[u8], flags: u32) -> Result<()> {
        self.rename_over(from, old, to, new, flags, None)
    }

    /// Moves a name and leaves a whiteout of `owner`, a user and a group, in
    /// its old place, if there is one.
    pub fn rename_over(
        &mut self,
        from: u64,
        old: &[u8],
        to: u64,
        new: &[u8],
        flags: u32,
        owner: Option<(u32, u32)>,
    ) -> Result<()> {
        self.writable()?;
        let large = self.attempt(|fs| fs.move_name(from, old, to, new, flags, owner))?;
        large.map_or(Ok(()), |id| self.release(id))
    }

    /// Moves a name in one record. Returns the object that lost its last one
    /// if it has more content than the record can set free.
    fn move_name(
        &mut self,
        from: u64,
        old: &[u8],
        to: u64,
        new: &[u8],
        flags: u32,
        owner: Option<(u32, u32)>,
    ) -> Result<Option<u64>> {
        let keep = flags & RENAME_KEEP != 0;
        let flags = flags & !RENAME_KEEP;
        if !matches!(flags, 0 | RENAME_NOREPLACE | RENAME_EXCHANGE)
            || (flags == RENAME_EXCHANGE && owner.is_some())
        {
            return Err(Error::Invalid);
        }
        self.check_name(from, old)?;
        self.check_name(to, new)?;
        let source = self.entry(from, old)?;
        let (source, kind, source_key) = (source.id, source.kind, source.position);
        let target = match self.entry(to, new) {
            Ok(_) if flags == RENAME_NOREPLACE => return Err(Error::Exists),
            Ok(target) if target.id == source => return Ok(None),
            Ok(target) => Some((target.id, target.kind, target.position)),
            Err(Error::Missing) if flags != RENAME_EXCHANGE => None,
            Err(e) => return Err(e),
        };
        if kind == Kind::Directory && from != to {
            self.check_move(source, to)?;
        }
        if let Some((id, other, _)) = target {
            if flags == RENAME_EXCHANGE {
                if other == Kind::Directory && from != to {
                    self.check_move(id, from)?;
                }
            } else {
                if (other == Kind::Directory) != (kind == Kind::Directory) {
                    return Err(Error::Invalid);
                }
                self.check_empty(id)?;
            }
        }
        self.reserve(Needs::NAMES)?;
        let large = match target {
            Some((id, ..)) if flags != RENAME_EXCHANGE && !keep && self.goes_in_parts(id)? => {
                Some(id)
            }
            _ => None,
        };

        let mut changes = Changes::new();
        let old_key = Key(from, NAME, source_key);
        // The parent items of the source, then those of the other side.
        let gone = self.parent_slot(source, from, old)?;
        changes.push((gone.taken(Error::Corrupt)?, None));
        let mut inode = self.inode(source)?;
        inode.ctime = self.now;
        changes.push(self.inode_change(source, inode)?);
        if owner.is_none() && flags != RENAME_EXCHANGE {
            changes.push((old_key, None));
        }
        let Some((id, other, position)) = target else {
            self.insert_name(source, kind, to, new, &mut changes)?;
            self.finish_rename(from, to, owner.map(|o| (o, old_key, old)), &mut changes)?;
            self.record(changes)?;
            return Ok(None);
        };
        // A name that stays in its place takes another object.
        let new_key = Key(to, NAME, position);
        changes.push((new_key, Some(name_value(source, kind, new))));
        let slot = self.parent_slot(source, to, new)?.free()?;
        changes.push((slot, Some(parent_value(to, new))));
        if flags == RENAME_EXCHANGE {
            changes.push((old_key, Some(name_value(id, other, old))));
            let gone = self.parent_slot(id, to, new)?;
            changes.push((gone.taken(Error::Corrupt)?, None));
            let slot = self.parent_slot(id, from, old)?.free()?;
            changes.push((slot, Some(parent_value(from, old))));
            let mut inode = self.inode(id)?;
            inode.ctime = self.now;
            changes.push(self.inode_change(id, inode)?);
        } else {
            self.drop_name(id, to, new, keep || large.is_some(), &mut changes)?;
        }
        self.finish_rename(from, to, owner.map(|o| (o, old_key, old)), &mut changes)?;
        self.record(changes)?;
        Ok(large)
    }

    fn finish_rename(
        &self,
        from: u64,
        to: u64,
        whiteout: Option<((u32, u32), Key, &[u8])>,
        changes: &mut Changes<D::Block>,
    ) -> Result<()> {
        if let Some(((uid, gid), key, name)) = whiteout {
            let id = self.next;
            let new = New {
                uid,
                gid,
                ..New::of(WHITEOUT, 0)
            };
            changes.push(self.inode_change(id, new.inode(1, 0, self.now))?);
            changes.push((key, Some(name_value(id, WHITEOUT, name))));
            let value = parent_value(from, name);
            changes.push((Key(id, PARENT, hash(&self.secret, &value)), Some(value)));
        }
        changes.push(self.touch(from)?);
        if from != to {
            changes.push(self.touch(to)?);
        }
        Ok(())
    }

    /// Takes a name away and frees the object if it was the last one.
    pub fn remove(&mut self, parent: u64, name: &[u8]) -> Result<()> {
        self.unlink(parent, name, false)
    }

    /// Takes a name away. An object without any is freed, or stays for
    /// [`release`](Self::release) to free if `keep` says so, as it is in use
    /// or [large](Self::is_large).
    pub fn unlink(&mut self, parent: u64, name: &[u8], keep: bool) -> Result<()> {
        self.writable()?;
        let large = self.attempt(|fs| fs.take_name(parent, name, keep))?;
        large.map_or(Ok(()), |id| self.release(id))
    }

    /// Takes a name away in one record. Returns the object if it was the last
    /// and there is more content than the record can set free.
    fn take_name(&mut self, parent: u64, name: &[u8], keep: bool) -> Result<Option<u64>> {
        let entry = self.entry(parent, name)?;
        let (id, key) = (entry.id, Key(parent, NAME, entry.position));
        self.check_empty(id)?;
        self.reserve(Needs::REMOVAL)?;
        let large = !keep && self.goes_in_parts(id)?;
        let mut changes = Changes::from([(key, None)]);
        self.drop_name(id, parent, name, keep || large, &mut changes)?;
        changes.push(self.touch(parent)?);
        self.record(changes)?;
        Ok(large.then_some(id))
    }

    /// Whether an object would go with its last name and is large. It loses
    /// the name first, so that a crash in between leaves no part of a file
    /// under it.
    fn goes_in_parts(&self, id: u64) -> Result<bool> {
        Ok(self.inode(id)?.links == 1 && self.is_large(id))
    }

    /// What takes the parent item of a name away and the object with it if
    /// it has no other name.
    fn drop_name(
        &self,
        id: u64,
        parent: u64,
        name: &[u8],
        keep: bool,
        changes: &mut Changes<D::Block>,
    ) -> Result<()> {
        let mut inode = self.inode(id)?;
        inode.links = inode.links.checked_sub(1).ok_or(Error::Corrupt)?;
        if inode.links == 0 && !keep {
            return self.delete_object(id, changes);
        }
        let gone = self.parent_slot(id, parent, name)?;
        changes.push((gone.taken(Error::Corrupt)?, None));
        if inode.links == 0 {
            changes.push((Key(0, ORPHAN, id), Some(Vec::new())));
        }
        inode.ctime = self.now;
        changes.push(self.inode_change(id, inode)?);
        Ok(())
    }

    fn check_empty(&self, id: u64) -> Result<()> {
        let mut names = self.tree.range(Key(id, NAME, 0), Key(id, NAME, u64::MAX));
        match names.next().transpose()? {
            Some(_) => Err(Error::NotEmpty),
            None => Ok(()),
        }
    }

    /// Whether an object has extents in more than [`at_once`](Self::at_once)
    /// leaves, so that it takes several records to free it. Needs no leaf.
    pub fn is_large(&self, id: u64) -> bool {
        self.last_part(id, 0).is_some()
    }

    /// The block that the last part begins with of what an object has from
    /// the block `keep` on, if that is more than one record can free.
    pub(super) fn last_part(&self, id: u64, keep: usize) -> Option<usize> {
        let range = (Key(id, EXTENT, keep as u64), Key(id, EXTENT, u64::MAX));
        let key = self.tree.last_of(range, self.at_once)?;
        Some(key.2 as usize)
    }

    /// Fails with [`Error::Absent`] unless the leaves are in memory that the
    /// next [`shrink`](Self::shrink) of an object needs, or its release if it
    /// is not large.
    pub fn need_to_shrink(&self, id: u64) -> Result<()> {
        self.inode(id)?;
        match self.last_part(id, 0) {
            Some(block) => self
                .tree
                .need(Key(id, EXTENT, block as u64), Key(id, EXTENT, u64::MAX)),
            None => self.tree.need(Key(id, 0, 0), Key(id, u8::MAX, u64::MAX)),
        }
    }

    /// Frees the last part of a large object without a name that nothing
    /// uses, in one record, and returns whether there was one. Others may
    /// have the volume between two parts, before
    /// [`release`](Self::release) frees the rest.
    pub fn shrink(&mut self, id: u64) -> Result<bool> {
        self.writable()?;
        let inode = self.look(|fs| fs.inode(id))?;
        if inode.links != 0 {
            return Err(Error::Invalid);
        }
        let Some(block) = self.last_part(id, 0) else {
            return Ok(false);
        };
        // As for a truncation.
        if block >= inode.size.div_ceil(BLOCK) {
            return Err(Error::Corrupt);
        }
        self.attempt(|fs| fs.resize(id, block * BLOCK, None))?;
        Ok(true)
    }

    /// Frees an object without a name, once nothing uses it.
    pub fn release(&mut self, id: u64) -> Result<()> {
        self.writable()?;
        if self.look(|fs| fs.inode(id))?.links != 0 {
            return Err(Error::Invalid);
        }
        while self.shrink(id)? {}
        self.attempt(|fs| {
            fs.reserve(Needs::REMOVAL)?;
            let mut changes = Changes::new();
            fs.delete_object(id, &mut changes)?;
            fs.record(changes)
        })
    }

    /// Ends what a crash cut off: frees every object that lost its last name
    /// in use, and gives each file its size that was being
    /// [truncated](Self::truncate). Returns how many there were. Mounting
    /// alone does not, as it changes nothing. Call it before any other
    /// change: a crash that left the device its power can have left the last
    /// root and records in its cache only, and what they set free must not be
    /// written before they are durable.
    pub fn release_orphans(&mut self) -> Result<usize> {
        self.commit(|fs| fs.disk.flush())?;
        let orphans = self.look(Self::orphans)?;
        for &(id, goal) in &orphans {
            match goal {
                Some(size) => self.end_truncation(id, size)?,
                None => self.release(id)?,
            }
        }
        Ok(orphans.len())
    }

    /// The objects without a name, and the files that are being truncated,
    /// each of these with the size it is to have.
    pub(super) fn orphans(&self) -> Result<Vec<(u64, Option<usize>)>> {
        let items = self.tree.range(Key(0, ORPHAN, 0), Key(0, ORPHAN, u64::MAX));
        items
            .map(|item| {
                let (key, mut value) = item?;
                let goal = match value.is_empty() {
                    true => None,
                    false => Some(u64le(&mut value)?),
                };
                let goal = goal.map(usize::try_from).transpose();
                Ok((key.2, goal.map_err(|_| Error::Corrupt)?))
            })
            .collect()
    }

    /// The files that a crash left halfway through a truncation, until
    /// [`release_orphans`](Self::release_orphans) shortens them.
    pub fn truncations(&self) -> Result<Vec<u64>> {
        let orphans = self.orphans()?.into_iter();
        Ok(orphans.filter_map(|(id, goal)| goal.map(|_| id)).collect())
    }

    fn end_truncation(&mut self, id: u64, size: usize) -> Result<()> {
        let inode = self.look(|fs| fs.inode(id))?;
        if inode.links == 0 || size >= inode.size {
            return Err(Error::Corrupt);
        }
        // The file changed when the truncation began.
        let now = core::mem::replace(&mut self.now, inode.mtime);
        let truncated = self.truncate(id, size);
        self.now = now;
        truncated
    }

    fn delete_object(&self, id: u64, changes: &mut Changes<D::Block>) -> Result<()> {
        let orphan = Key(0, ORPHAN, id);
        if self.tree.get(orphan)?.is_some() {
            changes.push((orphan, None));
        }
        for item in self.tree.range(Key(id, 0, 0), Key(id, u8::MAX, u64::MAX)) {
            let (key, value) = item?;
            match key.1 {
                NAME => return Err(Error::NotEmpty),
                EXTENT => changes.push(data::Extent::parse(value)?.free(0)),
                _ => {}
            }
            changes.push((key, None));
        }
        Ok(())
    }
}
