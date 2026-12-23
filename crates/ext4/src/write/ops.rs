//! The changes a mounted filesystem takes. Each one leaves the transaction
//! consistent, so a commit between any two of them is safe. One that fails
//! leaves the filesystem as it was: it reads and allocates what it needs
//! before it changes what others see, and takes back what it cannot finish.
//!
//! Changes of names other than `link` may run side by side. The caller keeps
//! the directories of a call to itself meanwhile: those whose names it
//! changes, those it removes, and those it moves to another directory. It has
//! only one call at a time that renames from one directory to another. A call
//! returns the inodes it changed, and others may have changed them again by
//! the time the caller gets them: see [`Newest`](crate::Newest).

use alloc::vec::Vec;
use core::ops::Range;
use core::slice;

use super::dir::{Place, Root};
use super::extent::Extent;
use super::room::Change;
use super::search::Request;
use super::{Attr, Named, NewNode, NodeKind, Orphans, Rename, Renamed, Run, XattrSet};
use crate::data::LOGICAL_LIMIT;
use crate::inode::{
    inherited_flags, Inode, BLOCK_LEN, CHANGEABLE_FLAGS, EXTENTS_FL, INLINE_DATA_FL,
};
use crate::xattr::{inline_tail, INDEX_SYSTEM, INLINE_DATA_NAME};
use crate::{
    le16, le32, set16, set32, BlockDevice, BlockSource, Error, FileType, Filesystem, Lock, Time,
    Xattr,
};

/// The most links an inode takes; a directory with `dir_nlink` counts as
/// 1 past it.
const LINK_MAX: u16 = 65_000;
const RO_COMPAT_DIR_NLINK: u32 = 0x20;
/// How many blocks a run has room for where a file that grows at its end goes
/// on. With less, a file that grows by a block at a time ends up in many
/// pieces, and with more, small files use up the runs that large ones need.
const GROWTH: u64 = 16;

/// The name that [`Filesystem::move_entry`] gives an inode.
struct NewEntry<'a, B> {
    /// Its directory, if that is another than the one the entry is in.
    dir: Option<&'a mut Inode>,
    /// What [`Filesystem::dir_root`] returned for its directory.
    root: Option<Root<B>>,
    name: &'a [u8],
    /// The entry that has the name already.
    taken: Option<Place>,
    ino: u32,
    file_type: u8,
}

impl<S: BlockSource> Filesystem<S> {
    /// An inode to change: in use, links or not.
    fn load(&self, ino: u32) -> Result<Inode, Error> {
        self.read_inode(ino, true)
    }

    /// [`Filesystem::load`], with the inode's block in the transaction.
    fn load_to_change(&self, ino: u32) -> Result<Inode, Error> {
        let inode = self.load(ino)?;
        self.ready_inode(&inode)?;
        Ok(inode)
    }

    /// Directory `ino`, to change its entries; `NotFound` once it was
    /// removed, as someone may still hold it.
    fn directory(&self, ino: u32) -> Result<Inode, Error> {
        let dir = self.load(ino)?;
        if dir.links == 0 {
            return Err(Error::NotFound);
        }
        if dir.file_type() != FileType::Directory {
            return Err(Error::NotDir);
        }
        Ok(dir)
    }

    fn check_name(name: &[u8]) -> Result<(), Error> {
        if name.len() > crate::dir::NAME_MAX {
            return Err(Error::NameTooLong);
        }
        if name.is_empty() || name == b"." || name == b".." || name.contains(&b'/') {
            return Err(Error::Invalid);
        }
        Ok(())
    }

    /// Counts one more link to directory `dir`: past the limit a directory
    /// with `dir_nlink` stays at 1, which means "many".
    fn add_dir_link(&self, dir: &mut Inode) -> Result<(), Error> {
        if dir.links == 1 && self.sb.ro_compat & RO_COMPAT_DIR_NLINK != 0 {
            return Ok(());
        }
        if dir.links >= LINK_MAX - 1 {
            if self.sb.ro_compat & RO_COMPAT_DIR_NLINK == 0 {
                return Err(Error::TooManyLinks);
            }
            dir.links = 1;
            return Ok(());
        }
        dir.links += 1;
        Ok(())
    }

    fn drop_dir_link(dir: &mut Inode) {
        if dir.links > 2 {
            dir.links -= 1;
        }
    }

    /// Creates `node` as entry `name` of directory `dir`.
    pub fn create(
        &self,
        dir: u32,
        name: &[u8],
        node: NewNode<'_>,
        now: Time,
    ) -> Result<Named, Error> {
        self.stamp(now)?;
        Self::check_name(name)?;
        let mut parent = self.directory(dir)?;
        if self.lookup(&parent, name)?.is_some() {
            return Err(Error::Exists);
        }
        let file_type = match node.kind {
            NodeKind::Regular => FileType::Regular,
            NodeKind::Directory => FileType::Directory,
            NodeKind::Symlink(_) => FileType::Symlink,
            NodeKind::CharDevice(..) => FileType::CharDevice,
            NodeKind::BlockDevice(..) => FileType::BlockDevice,
            NodeKind::Fifo => FileType::Fifo,
            NodeKind::Socket => FileType::Socket,
        };
        if let NodeKind::Symlink(target) = node.kind {
            self.check_target(target)?;
        }
        if file_type == FileType::Directory {
            self.add_dir_link(&mut parent)?;
        }
        let _room = self.room_for(Change::Create(&parent, node.kind))?;
        self.ready_inode(&parent)?;
        let mut inode = self.new_inode(&parent, file_type, &node, now)?;
        let kind = self.dirent_type(file_type);
        let named = self
            .fill_new(&mut inode, dir, &node, now)
            .and_then(|()| self.dir_add(&mut parent, name, inode.ino, kind));
        if let Err(err) = named {
            self.erase_inode(&mut inode, now)?;
            return Err(err);
        }
        let dir = self.names_changed(&parent, now)?;
        Ok(Named { inode, dir })
    }

    /// Writes what a change of the names in directory `dir` changed of its
    /// inode: what the caller, which keeps others from the names, changed in
    /// `dir`, and the times.
    fn names_changed(&self, dir: &Inode, now: Time) -> Result<Inode, Error> {
        self.change_inode(dir, |inode| {
            inode.take_layout(dir);
            inode.links = dir.links;
            inode.mtime = now;
            inode.ctime = now;
        })
    }

    /// An inode of `file_type` with the owner and permissions of `node`,
    /// for a child of directory `parent`. It has nothing else yet.
    fn new_inode(
        &self,
        parent: &Inode,
        file_type: FileType,
        node: &NewNode<'_>,
        now: Time,
    ) -> Result<Inode, Error> {
        let is_dir = file_type == FileType::Directory;
        let ino = self.alloc_inode(parent.ino, is_dir)?;
        match self.fresh_inode(ino, file_type, node.perm, node.uid, node.gid, now) {
            Ok(mut inode) => {
                inode.flags |= inherited_flags(file_type, parent.flags);
                Ok(inode)
            }
            Err(err) => {
                self.free_inode(ino, is_dir)?;
                Err(err)
            }
        }
    }

    /// Gives `inode`, which was made just now, its attributes and contents
    /// as `node` in directory `dir`, and its links. The caller erases it
    /// if this fails.
    fn fill_new(
        &self,
        inode: &mut Inode,
        dir: u32,
        node: &NewNode<'_>,
        now: Time,
    ) -> Result<(), Error> {
        self.start_with(inode, node.xattrs)?;
        inode.ctime = now;
        inode.links = 1;
        match node.kind {
            NodeKind::Directory => {
                inode.links = 2;
                self.dir_init(inode, dir)?;
            }
            NodeKind::Symlink(target) => self.set_symlink(inode, target)?,
            NodeKind::CharDevice(major, minor) | NodeKind::BlockDevice(major, minor) => {
                encode_dev(&mut inode.block, major, minor);
                inode.rdev = (major, minor);
            }
            _ => {}
        }
        self.write_inode(inode)
    }

    /// Gives `inode` its first attributes.
    fn start_with(&self, inode: &mut Inode, xattrs: &[Xattr]) -> Result<(), Error> {
        xattrs.iter().try_for_each(|Xattr { name, value }| {
            self.change_xattr(inode, name, Some(value), XattrSet::Any)
        })
    }

    /// Frees an inode that nothing names, and its blocks. When it fails the
    /// inode keeps those not freed yet.
    fn erase_inode(&self, inode: &mut Inode, now: Time) -> Result<(), Error> {
        self.ready_to_erase(inode)?;
        self.erase_ready_inode(inode, now)
    }

    /// Brings into the transaction what is left to change of `inode` and its
    /// group once its blocks are free.
    fn ready_to_erase(&self, inode: &Inode) -> Result<(), Error> {
        self.ready_inode(inode)?;
        self.ready_to_free_inode(inode.ino, inode.file_type() == FileType::Directory)
    }

    /// [`Filesystem::erase_inode`] after [`Filesystem::ready_to_erase`].
    fn erase_ready_inode(&self, inode: &mut Inode, now: Time) -> Result<(), Error> {
        let is_dir = inode.file_type() == FileType::Directory;
        if let Err(err) = self.free_contents(inode) {
            self.write_inode(inode)?;
            return Err(err);
        }
        inode.links = 0;
        inode.dtime = now.sec as u32;
        inode.size = 0;
        self.write_inode(inode)?;
        self.free_inode(inode.ino, is_dir)
    }

    fn check_target(&self, target: &[u8]) -> Result<(), Error> {
        match target.is_empty() || target.len() >= self.sb.block_size as usize {
            true => Err(Error::NameTooLong),
            false => Ok(()),
        }
    }

    /// Stores a symlink's target: in `i_block` when it fits, else in a
    /// block of its own.
    fn set_symlink(&self, inode: &mut Inode, target: &[u8]) -> Result<(), Error> {
        self.check_target(target)?;
        inode.size = target.len() as u64;
        if target.len() < BLOCK_LEN {
            inode.flags &= !EXTENTS_FL;
            inode.block = [0; BLOCK_LEN];
            inode.block[..target.len()].copy_from_slice(target);
            return Ok(());
        }
        let physical = self.map_first_block(inode)?;
        let mut block = target.to_vec();
        block.resize(self.sb.block_size as usize, 0);
        self.put(physical, block)
    }

    /// Gives `inode`, which maps nothing, an extent tree with one new block
    /// at its start, and returns that block.
    fn map_first_block(&self, inode: &mut Inode) -> Result<u64, Error> {
        inode.flags |= EXTENTS_FL;
        inode.block = super::inode::empty_extent_root();
        let goal = self.inode_goal(inode.ino);
        let (physical, _) = self.alloc_blocks(goal, 1)?;
        // An empty root has room.
        self.insert_extent(
            inode,
            Extent {
                logical: 0,
                len: 1,
                physical,
                unwritten: false,
            },
        )?;
        inode.blocks += self.sectors_per_block();
        Ok(physical)
    }

    /// Creates `node`, a regular file, that no directory names, near `dir`,
    /// and returns it. It is on the orphan list, until [`Filesystem::link`]
    /// gives it a name or [`Filesystem::release`] frees it.
    pub fn create_unnamed(&self, dir: u32, node: NewNode<'_>, now: Time) -> Result<Inode, Error> {
        self.stamp(now)?;
        if node.kind != NodeKind::Regular {
            return Err(Error::Invalid);
        }
        let parent = self.directory(dir)?;
        let _room = self.room_for(Change::CreateUnnamed)?;
        let mut inode = self.new_inode(&parent, FileType::Regular, &node, now)?;
        let made = self
            .start_with(&mut inode, node.xattrs)
            .and_then(|()| self.write_inode(&mut inode))
            .and_then(|()| self.orphan(inode.ino));
        if let Err(err) = made {
            self.erase_inode(&mut inode, now)?;
            return Err(err);
        }
        self.load(inode.ino)
    }

    /// Adds entry `name` of directory `dir` for inode `ino`, which is not
    /// a directory, and takes it off the orphan list if it has no other
    /// name. `NotFound` for one with no names that is not on the list.
    pub fn link(&mut self, dir: u32, name: &[u8], ino: u32, now: Time) -> Result<Named, Error> {
        self.stamp(now)?;
        Self::check_name(name)?;
        let mut parent = self.directory(dir)?;
        let inode = self.load(ino)?;
        let orphans = &self.running()?.orphans;
        if inode.links == 0 && !orphans.with(|orphans| orphans.previous.contains_key(&ino)) {
            return Err(Error::NotFound);
        }
        if inode.file_type() == FileType::Directory {
            return Err(Error::IsDir);
        }
        if inode.links >= LINK_MAX {
            return Err(Error::TooManyLinks);
        }
        if self.lookup(&parent, name)?.is_some() {
            return Err(Error::Exists);
        }
        let _room = self.room_for(Change::Link(&parent))?;
        self.ready_inode(&inode)?;
        self.ready_inode(&parent)?;
        if inode.links == 0 {
            self.ready_to_unorphan(ino)?;
        }
        let kind = self.dirent_type(inode.file_type());
        self.dir_add(&mut parent, name, ino, kind)?;
        let dir = self.names_changed(&parent, now)?;
        if inode.links == 0 {
            self.unorphan(ino)?;
        }
        let inode = self.change_inode(&inode, |inode| {
            if inode.links == 0 {
                inode.dtime = 0;
            }
            inode.links += 1;
            inode.ctime = now;
        })?;
        Ok(Named { inode, dir })
    }

    /// Brings into the transaction what one link less changes of `inode`,
    /// and what [`Filesystem::orphan`] changes if it was the last.
    fn ready_to_lose_link(&self, inode: &Inode) -> Result<(), Error> {
        self.ready_inode(inode)?;
        self.edit_sb(|_| ())
    }

    /// Takes a link from `inode`, which is no directory. `Corrupt` if it has
    /// none, as a file with more names than links after others took theirs.
    fn lose_link(&self, inode: &Inode, now: Time) -> Result<Inode, Error> {
        self.try_change_inode(inode, |inode| {
            let left = inode.links.checked_sub(1);
            inode.links = left.ok_or(Error::Corrupt("link count"))?;
            inode.ctime = now;
            Ok(())
        })
    }

    /// Removes entry `name`, not a directory, from `dir`. The inode it named
    /// has one link fewer. At no links the caller frees it
    /// with [`Filesystem::release`] once nothing uses it, after putting it
    /// on the orphan list with [`Filesystem::orphan`] if that may take a
    /// commit.
    pub fn unlink(&self, dir: u32, name: &[u8], now: Time) -> Result<Named, Error> {
        self.stamp(now)?;
        let mut parent = self.directory(dir)?;
        let entry = self.find_entry(&parent, name)?.ok_or(Error::NotFound)?;
        let inode = self.read_inode(entry.ino, false)?;
        if inode.file_type() == FileType::Directory {
            return Err(Error::IsDir);
        }
        let _room = self.room_for(Change::Remove)?;
        self.ready_inode(&parent)?;
        self.ready_entry(&entry)?;
        self.ready_to_lose_link(&inode)?;
        let inode = self.lose_link(&inode, now)?;
        self.dir_remove(&mut parent, entry)?;
        let dir = self.names_changed(&parent, now)?;
        Ok(Named { inode, dir })
    }

    /// Removes the empty directory `name` from `dir`. It has no links left;
    /// the caller frees it as after `unlink`.
    pub fn rmdir(&self, dir: u32, name: &[u8], now: Time) -> Result<Named, Error> {
        self.stamp(now)?;
        let mut parent = self.directory(dir)?;
        let entry = self.find_entry(&parent, name)?.ok_or(Error::NotFound)?;
        let child = self.read_inode(entry.ino, false)?;
        if child.file_type() != FileType::Directory {
            return Err(Error::NotDir);
        }
        if !self.dir_is_empty(&child)? {
            return Err(Error::NotEmpty);
        }
        let _room = self.room_for(Change::Remove)?;
        self.ready_inode(&parent)?;
        self.ready_to_lose_link(&child)?;
        self.dir_remove(&mut parent, entry)?;
        Self::drop_dir_link(&mut parent);
        let dir = self.names_changed(&parent, now)?;
        let inode = self.change_inode(&child, |inode| {
            inode.links = 0;
            inode.ctime = now;
        })?;
        Ok(Named { inode, dir })
    }

    /// Renames entry `old_name` of `old_dir` to `new_name` of `new_dir`.
    /// Returns `None` if both are names of one inode, which changes nothing.
    /// The caller frees an inode that lost its last name as after `unlink`.
    /// `Invalid` for a directory that would come to lie below itself.
    pub fn rename(
        &self,
        old_dir: u32,
        old_name: &[u8],
        new_dir: u32,
        new_name: &[u8],
        mode: Rename,
        now: Time,
    ) -> Result<Option<Renamed>, Error> {
        self.stamp(now)?;
        Self::check_name(new_name)?;
        let mut from = self.directory(old_dir)?;
        // The other directory, if there is one.
        let mut to = match old_dir == new_dir {
            true => None,
            false => Some(self.directory(new_dir)?),
        };
        let root = self.dir_root(&from)?;
        let source = self.find_entry_from(&from, &root, old_name)?;
        let source = source.ok_or(Error::NotFound)?;
        // Good for the search and for the new entry: what comes between
        // changes only leaves.
        let root = match &to {
            Some(to) => self.dir_root(to)?,
            None => root,
        };
        let target = self.find_entry_from(to.as_ref().unwrap_or(&from), &root, new_name)?;
        let moved = self.read_inode(source.ino, false)?;
        if target
            .as_ref()
            .is_some_and(|target| target.ino == source.ino)
        {
            return match mode.spares_target() {
                true => Err(Error::Exists),
                false => Ok(None),
            };
        }
        match target {
            Some(_) if mode.spares_target() => return Err(Error::Exists),
            None if mode == Rename::Exchange => return Err(Error::NotFound),
            _ => {}
        }
        // The inode that loses the name `new_name`.
        let other = match &target {
            Some(target) => Some(self.read_inode(target.ino, false)?),
            None => None,
        };
        let is_dir = |inode: &Inode| inode.file_type() == FileType::Directory;
        let moved_dir = is_dir(&moved);
        let other_dir = other.as_ref().is_some_and(is_dir);
        if let Some(victim) = other.as_ref().filter(|_| mode != Rename::Exchange) {
            match (moved_dir, other_dir) {
                (true, false) => return Err(Error::NotDir),
                (false, true) => return Err(Error::IsDir),
                (true, true) if !self.dir_is_empty(victim)? => return Err(Error::NotEmpty),
                _ => {}
            }
        }

        if to.is_some() {
            let back = other.as_ref();
            let back = back.filter(|_| other_dir && mode == Rename::Exchange);
            if (moved_dir && self.is_within(new_dir, moved.ino)?)
                || back.map_or(Ok(false), |back| self.is_within(old_dir, back.ino))?
            {
                return Err(Error::Invalid);
            }
        }

        // The links that `..` of the directories concerned count for.
        if other_dir {
            Self::drop_dir_link(to.as_mut().unwrap_or(&mut from));
        }
        if let Some(to) = &mut to {
            if moved_dir {
                Self::drop_dir_link(&mut from);
                self.add_dir_link(to)?;
            }
            if other_dir && mode == Rename::Exchange {
                self.add_dir_link(&mut from)?;
            }
        } else if other_dir && mode == Rename::Exchange {
            self.add_dir_link(&mut from)?;
        }

        let _room = self.room_for(Change::Rename(to.as_ref().unwrap_or(&from), mode))?;
        // What the steps after the entries change comes into the
        // transaction first, so that only the entries can fail.
        let inodes = [Some(&from), to.as_ref(), Some(&moved), other.as_ref()];
        for inode in inodes.into_iter().flatten() {
            self.ready_inode(inode)?;
        }
        // Nobody has seen yet that a file loses a link when this takes it
        // away, so nothing after it may fail.
        let loses_link = other
            .as_ref()
            .filter(|_| mode != Rename::Exchange && !other_dir);
        if let Some(victim) = &other {
            self.ready_to_lose_link(victim)?;
        }
        if let (Some(_), Some(target)) = (loses_link, &target) {
            self.ready_entry(&source)?;
            self.ready_entry(target)?;
        }
        let crosses = to.is_some();
        let moved_dots = match crosses && moved_dir {
            true => Some(self.dir_dots(&moved)?),
            false => None,
        };
        let other_dots = match &other {
            Some(other) if crosses && other_dir && mode == Rename::Exchange => {
                Some(self.dir_dots(other)?)
            }
            _ => None,
        };

        let mut whiteout = match mode {
            Rename::Whiteout { uid, gid, .. } => Some(self.new_whiteout(&from, uid, gid, now)?),
            _ => None,
        };
        let left = match mode {
            Rename::Exchange => other.as_ref(),
            _ => whiteout.as_ref(),
        }
        .map(|inode| (inode.ino, self.dirent_type(inode.file_type())));
        let lost = loses_link.map(|other| self.lose_link(other, now));
        let entries = lost.transpose().and_then(|lost| {
            let new = NewEntry {
                dir: to.as_mut(),
                root,
                name: new_name,
                taken: target,
                ino: moved.ino,
                file_type: self.dirent_type(moved.file_type()),
            };
            self.move_entry((&mut from, source, left), new)
                .map(|()| lost)
        });
        let lost = match entries {
            Ok(lost) => lost,
            Err(err) => {
                if let Some(whiteout) = &mut whiteout {
                    self.erase_inode(whiteout, now)?;
                }
                return Err(err);
            }
        };

        let left = left.map(|(ino, _)| ino);
        if let Some(dots) = moved_dots {
            self.dir_set_parent(&moved, dots, new_dir)?;
        }
        if let (Some(dots), Some(other)) = (other_dots, &other) {
            self.dir_set_parent(other, dots, old_dir)?;
        }
        let moved = self.change_inode(&moved, |inode| inode.ctime = now)?;
        let other = other.map(|other| match lost {
            Some(lost) => Ok(lost),
            None => self.change_inode(&other, |inode| {
                if mode != Rename::Exchange {
                    inode.links = 0;
                }
                inode.ctime = now;
            }),
        });
        let to = to.map(|to| self.names_changed(&to, now));
        Ok(Some(Renamed {
            from: self.names_changed(&from, now)?,
            to: to.transpose()?,
            moved,
            other: other.transpose()?,
            left,
        }))
    }

    /// Whether directory `dir` is directory `other` or lies below it, as the
    /// `..` of each says.
    fn is_within(&self, mut dir: u32, other: u32) -> Result<bool, Error> {
        // The directories of a damaged tree may go round: the walk then
        // comes back to one it passed, of which it keeps the 1st, the 2nd,
        // the 4th and so on in turn.
        let (mut passed, mut steps, mut keep_at) = (0, 0u64, 1);
        while dir != other {
            if dir == crate::inode::ROOT {
                return Ok(false);
            }
            if dir == passed {
                return Err(Error::Corrupt("directory parent"));
            }
            steps += 1;
            if steps == keep_at {
                (passed, keep_at) = (dir, 2 * keep_at);
            }
            dir = self.dir_above(dir)?;
        }
        Ok(true)
    }

    /// The character device with number 0, 0 that a rename leaves in
    /// directory `dir`, not named yet.
    fn new_whiteout(&self, dir: &Inode, uid: u32, gid: u32, now: Time) -> Result<Inode, Error> {
        let node = NewNode {
            kind: NodeKind::CharDevice(0, 0),
            perm: 0,
            uid,
            gid,
            xattrs: &[],
        };
        let flags = Inode {
            flags: 0,
            ..dir.clone()
        };
        let mut inode = self.new_inode(&flags, FileType::CharDevice, &node, now)?;
        // Writes the inode only, in a block that is in the transaction.
        self.fill_new(&mut inode, dir.ino, &node, now)?;
        Ok(inode)
    }

    /// Makes `entry` of `from` name what is `left` there, an inode and its
    /// type byte, or removes it for `None`, and makes `new`. Both or none, but
    /// for the inodes of the directories, which the caller drops on a failure.
    fn move_entry(
        &self,
        (from, entry, left): (&mut Inode, Place, Option<(u32, u8)>),
        new: NewEntry<'_, S::Bytes>,
    ) -> Result<(), Error> {
        let undo = match left {
            Some((ino, kind)) => self.dir_retarget(from, entry, ino, kind)?,
            None => self.dir_remove(from, entry)?,
        };
        let to = new.dir.unwrap_or(from);
        let named = match new.taken {
            // Whatever the removal above joined, the entry's head is where
            // it was.
            Some(entry) => {
                let undo = self.dir_retarget(to, entry, new.ino, new.file_type);
                undo.map(drop)
            }
            None => self.dir_add_from(to, new.root, new.name, new.ino, new.file_type),
        };
        if named.is_err() {
            self.dir_undo(undo)?;
        }
        named
    }

    /// Gives inode `ino` those of `flags` that are [`CHANGEABLE_FLAGS`].
    pub fn set_flags(&mut self, ino: u32, flags: u32, now: Time) -> Result<Inode, Error> {
        self.stamp(now)?;
        let mut inode = self.load_to_change(ino)?;
        inode.flags = inode.flags & !CHANGEABLE_FLAGS | flags & CHANGEABLE_FLAGS;
        inode.ctime = now;
        self.write_inode(&mut inode)?;
        Ok(inode)
    }

    /// Records that inode `ino` was read, which changes only its access time.
    pub fn accessed(&mut self, ino: u32, now: Time) -> Result<Inode, Error> {
        self.stamp(now)?;
        let mut inode = self.load_to_change(ino)?;
        inode.atime = now;
        self.write_inode(&mut inode)?;
        Ok(inode)
    }

    /// Changes `ino`'s permissions, owner or times, and sets its `ctime`. A
    /// time that inodes cannot hold becomes the nearest that they can.
    pub fn set_attr(&mut self, ino: u32, attr: Attr, now: Time) -> Result<Inode, Error> {
        self.stamp(now)?;
        let mut inode = self.load_to_change(ino)?;
        if let Some(perm) = attr.perm {
            inode.mode = (inode.mode & 0o170000) | (perm & 0o7777);
        }
        if let Some(uid) = attr.uid {
            inode.uid = uid;
        }
        if let Some(gid) = attr.gid {
            inode.gid = gid;
        }
        if let Some(atime) = attr.atime {
            inode.atime = self.storable(atime);
        }
        if let Some(mtime) = attr.mtime {
            inode.mtime = self.storable(mtime);
        }
        inode.ctime = now;
        self.write_inode(&mut inode)?;
        Ok(inode)
    }

    /// Sets `ino`'s size to `size`, as on disk: a shrink frees the blocks
    /// past the new end, a growth leaves a hole. Sets `mtime` and `ctime`.
    /// The caller zeroes the rest of the last block in the file's data.
    pub fn truncate(&mut self, ino: u32, size: u64, now: Time) -> Result<Inode, Error> {
        self.truncate_from(ino, 0, size, now)
    }

    /// Like [`Filesystem::truncate`], for a file that programs see `old`
    /// bytes of, which may be more than the disk knows of while writes wait
    /// in memory: whether the file shrinks goes by the larger size.
    pub fn truncate_from(
        &mut self,
        ino: u32,
        old: u64,
        size: u64,
        now: Time,
    ) -> Result<Inode, Error> {
        self.stamp(now)?;
        let mut inode = self.load_to_change(ino)?;
        self.truncate_inode(&mut inode, old, size)?;
        inode.mtime = now;
        inode.ctime = now;
        self.write_inode(&mut inode)?;
        Ok(inode)
    }

    fn truncate_inode(&mut self, inode: &mut Inode, old: u64, size: u64) -> Result<(), Error> {
        let bs = self.sb.block_size as u64;
        if size.div_ceil(bs) > LOGICAL_LIMIT {
            return Err(Error::FileTooBig);
        }
        if inode.is_inline() {
            let capacity = (BLOCK_LEN + inline_tail(inode)?.len()) as u64;
            if size > capacity {
                return Err(Error::FileTooBig);
            }
            let mut data = alloc::vec![0u8; capacity as usize];
            self.read_inline(inode, 0, &mut data)?;
            data[size.min(inode.size) as usize..].fill(0);
            data.truncate(size as usize);
            inode.size = size;
            return self.put_inline(inode, &data);
        }
        // Like Linux, a size no larger than the file's also drops blocks
        // past it, such as `fallocate` with `KEEP_SIZE` left there.
        if size <= old.max(inode.size) && self.has_data_blocks(inode) {
            self.remove_extents(inode, size.div_ceil(bs), LOGICAL_LIMIT)?;
        }
        inode.size = size;
        Ok(())
    }

    /// Whether `inode` maps data blocks: not a fast symlink, a device or
    /// inline data.
    pub(crate) fn has_data_blocks(&self, inode: &Inode) -> bool {
        matches!(
            inode.file_type(),
            FileType::Regular | FileType::Directory | FileType::Symlink
        ) && !inode.is_inline()
            && (inode.has_extents() || inode.file_type() != FileType::Symlink || inode.blocks > 0)
            && !(inode.file_type() == FileType::Symlink
                && !inode.has_extents()
                && inode.size < BLOCK_LEN as u64)
    }

    /// Writes `data` as `inode`'s inline data: `i_block`, then
    /// `system.data`.
    fn put_inline(&self, inode: &mut Inode, data: &[u8]) -> Result<(), Error> {
        let head = data.len().min(BLOCK_LEN);
        inode.block = [0; BLOCK_LEN];
        inode.block[..head].copy_from_slice(&data[..head]);
        let mut attrs = self.ibody_attrs(inode)?;
        let tail = &data[head..];
        match attrs
            .iter_mut()
            .find(|a| a.index == INDEX_SYSTEM && a.name == INLINE_DATA_NAME)
        {
            Some(attr) => attr.value = tail.to_vec(),
            None => attrs.insert(
                0,
                super::xattr::Stored {
                    index: INDEX_SYSTEM,
                    name: INLINE_DATA_NAME.to_vec(),
                    value: tail.to_vec(),
                },
            ),
        }
        self.put_ibody(inode, &attrs)
    }

    /// Moves the inline data of regular file `ino`, if it has any, out of the
    /// inode into a block of its own, which `write` is given and brings to
    /// the device. Only then does the inode name the block, so that nobody
    /// reads what it held before: if `write` fails, the file keeps its
    /// inline data.
    pub fn uninline(
        &mut self,
        ino: u32,
        now: Time,
        write: impl FnOnce(u64, &[u8]) -> Result<(), Error>,
    ) -> Result<(), Error> {
        self.stamp(now)?;
        let mut inode = self.load_to_change(ino)?;
        if !inode.is_inline() {
            return Ok(());
        }
        let mut data = alloc::vec![0u8; inode.size as usize];
        self.read_inline(&inode, 0, &mut data)?;
        self.drop_inline_data(&mut inode)?;
        inode.flags = (inode.flags & !INLINE_DATA_FL) | EXTENTS_FL;
        inode.block = super::inode::empty_extent_root();
        if !data.is_empty() {
            let physical = self.map_first_block(&mut inode)?;
            data.resize(self.sb.block_size as usize, 0);
            if let Err(err) = write(physical, &data) {
                self.free_blocks(physical, 1)?;
                return Err(err);
            }
        }
        self.write_inode(&mut inode)
    }

    /// Maps the holes of logical blocks `first..first + count` of regular
    /// file `ino` to newly allocated blocks as unwritten extents, which
    /// read as zeros, and returns where every block of the range is. A
    /// commit may come before the data reaches those blocks: until
    /// [`Filesystem::written`] marks them, a crash leaves zeros there and
    /// never what the blocks held before. The size stays.
    ///
    /// `NoSpace` may come after some of the holes got blocks, which they
    /// keep: the file stays whole, and a call after the next commit, which
    /// brings back the blocks freed since the last, goes on from there.
    pub fn allocate_unwritten(
        &mut self,
        ino: u32,
        first: u64,
        count: u64,
    ) -> Result<Vec<Run>, Error> {
        let end = first.checked_add(count).ok_or(Error::FileTooBig)?;
        self.allocate_ranges(ino, slice::from_ref(&(first..end)), 0)
    }

    /// [`Filesystem::allocate_unwritten`] for all of `ranges`, logical
    /// blocks in order and apart, in one pass over the file's extents. The
    /// caller will ask for the `ahead` blocks behind the last range next:
    /// the search looks for a run with room for them too, and leaves them
    /// free.
    pub fn allocate_ranges(
        &mut self,
        ino: u32,
        ranges: &[Range<u64>],
        ahead: u64,
    ) -> Result<Vec<Run>, Error> {
        let mut inode = self.writable_file(ino)?;
        self.map_holes(&mut inode, ranges, ahead)
    }

    /// [`Filesystem::map_ranges`] and the inode it changed, written even
    /// when it failed partway: the tree on disk holds what it mapped.
    fn map_holes(
        &mut self,
        inode: &mut Inode,
        ranges: &[Range<u64>],
        ahead: u64,
    ) -> Result<Vec<Run>, Error> {
        let before = (inode.blocks, inode.block);
        let mapped = self.map_ranges(inode, ranges, ahead);
        // The count alone may stay: one that joins two extents can free a
        // block of the tree.
        if (inode.blocks, inode.block) != before {
            self.write_inode(inode)?;
        }
        mapped
    }

    /// Records that the data of logical blocks `first..first + count` of
    /// regular file `ino` reached the disk: marks the unwritten blocks
    /// among them written, raises the size on disk to `size` if it is
    /// less, and sets the modification time to `mtime` if given. The change
    /// time becomes that too, unless something changed since.
    pub fn written(
        &mut self,
        ino: u32,
        first: u64,
        count: u64,
        size: u64,
        mtime: Option<Time>,
    ) -> Result<Inode, Error> {
        let end = first.checked_add(count).ok_or(Error::FileTooBig)?;
        self.ranges_written(ino, slice::from_ref(&(first..end)), size, mtime)
    }

    /// [`Filesystem::written`] for all of `ranges`, logical blocks in order
    /// and apart, in one pass over the file's extents.
    pub fn ranges_written(
        &mut self,
        ino: u32,
        ranges: &[Range<u64>],
        size: u64,
        mtime: Option<Time>,
    ) -> Result<Inode, Error> {
        let mut inode = self.writable_file(ino)?;
        if ranges.iter().any(|range| !range.is_empty()) {
            self.mark_written(&mut inode, ranges)?;
        }
        if size > inode.size {
            inode.size = size;
        }
        if let Some(now) = mtime {
            self.stamp(now)?;
            inode.mtime = now;
            inode.ctime = inode.ctime.max(now);
        }
        self.write_inode(&mut inode)?;
        Ok(inode)
    }

    /// Regular file `ino`, which keeps its data in blocks, to change.
    fn writable_file(&mut self, ino: u32) -> Result<Inode, Error> {
        self.running()?;
        let inode = self.read_inode(ino, true)?;
        if inode.file_type() != FileType::Regular || inode.is_inline() {
            return Err(Error::Invalid);
        }
        self.ready_inode(&inode)?;
        Ok(inode)
    }

    /// Where the logical blocks `ranges` of `inode` live, the holes among
    /// them given new, unwritten blocks. The caller writes `inode`, whose
    /// tree and block count agree whether it failed or not.
    fn map_ranges(
        &mut self,
        inode: &mut Inode,
        ranges: &[Range<u64>],
        ahead: u64,
    ) -> Result<Vec<Run>, Error> {
        if ranges.iter().any(|range| range.end > LOGICAL_LIMIT) {
            return Err(Error::FileTooBig);
        }
        let (extents, _) = self.load_extents(inode)?;
        let mut runs = Vec::new();
        let mut new = Vec::new();
        let last = ranges.len().saturating_sub(1);
        let found = ranges.iter().enumerate().try_for_each(|(at, range)| {
            let ahead = if at == last { ahead } else { 0 };
            self.find_blocks(inode.ino, &extents, range, ahead, &mut runs, &mut new)
        });
        // The blocks found before there were no more are the file's too.
        if let Err(err) = self.insert_extents(inode, &new) {
            self.free_extents(&new)?;
            return Err(err);
        }
        inode.blocks += total(&new) * self.sectors_per_block();
        found.map(|()| runs)
    }

    /// Adds to `runs` where the logical blocks `range` of file `ino` live,
    /// which has `extents`, and to `new` the blocks allocated for its holes.
    /// The `ahead` blocks behind `range` come next.
    fn find_blocks(
        &mut self,
        ino: u32,
        extents: &[Extent],
        range: &Range<u64>,
        ahead: u64,
        runs: &mut Vec<Run>,
        new: &mut Vec<Extent>,
    ) -> Result<(), Error> {
        let mut block = range.start;
        while block < range.end {
            let at = extents.partition_point(|e| e.end() <= block);
            let next = extents.get(at);
            if let Some(e) = next.filter(|e| e.logical <= block) {
                let len = e.end().min(range.end) - block;
                runs.push(Run {
                    logical: block,
                    physical: e.physical + (block - e.logical),
                    len,
                    unwritten: e.unwritten,
                    fresh: false,
                });
                block += len;
                continue;
            }
            let hole_end = next.map_or(range.end, |e| e.logical.min(range.end));
            let before = at.checked_sub(1).and_then(|at| extents.get(at));
            let before = before
                .into_iter()
                .chain(new.last())
                .max_by_key(|e| e.logical);
            let mut joins = before.is_some_and(|e| e.end() == block);
            let mut goal = before
                .map_or(self.inode_goal(ino), |e| {
                    e.physical + e.len + (block - e.end())
                })
                .min(self.sb.blocks_count - 1);
            let next_end = range.end.saturating_add(ahead);
            let mut ahead = next.map_or(next_end, |e| e.logical.min(next_end)) - hole_end;
            if joins && next.is_none() {
                ahead = ahead.max(GROWTH.saturating_sub(hole_end - block));
            }
            while block < hole_end {
                let (physical, len) = self.alloc_run(Request {
                    goal,
                    joins,
                    want: hole_end - block,
                    ahead,
                })?;
                new.push(Extent {
                    logical: block,
                    len,
                    physical,
                    unwritten: true,
                });
                runs.push(Run {
                    logical: block,
                    physical,
                    len,
                    unwritten: true,
                    fresh: true,
                });
                block += len;
                goal = physical + len;
                joins = true;
            }
        }
        Ok(())
    }

    /// Allocates unwritten blocks for the holes of regular file `ino` in
    /// bytes `offset..offset + len`, which read as zeros until written.
    /// Without `keep_size` the size grows to cover the range. A failure may
    /// come after some of the holes got blocks, which they keep.
    pub fn fallocate(
        &mut self,
        ino: u32,
        offset: u64,
        len: u64,
        keep_size: bool,
        now: Time,
    ) -> Result<Inode, Error> {
        let (mut inode, blocks) = self.load_to_fill(ino, offset, len, now)?;
        let (extents, _) = self.load_extents(&inode)?;
        self.has_room(&extents, &blocks)?;
        self.map_holes(&mut inode, slice::from_ref(&blocks), 0)?;
        if !keep_size {
            inode.size = inode.size.max(offset + len);
        }
        inode.ctime = now;
        self.write_inode(&mut inode)?;
        Ok(inode)
    }

    /// Has the blocks wholly inside bytes `offset..offset + len` of regular
    /// file `ino` read as zeros: those it has become unwritten where they
    /// are, and the holes of the range get unwritten ones, so that only
    /// holes, and a tree that grows, take room. Without `keep_size` the size
    /// grows to cover the range. Changes nothing when it fails. The caller
    /// zeroes the partial blocks at the edges in the file's data.
    pub fn zero(
        &mut self,
        ino: u32,
        offset: u64,
        len: u64,
        keep_size: bool,
        now: Time,
    ) -> Result<Inode, Error> {
        let (mut inode, blocks) = self.load_to_fill(ino, offset, len, now)?;
        let (extents, nodes) = self.load_extents(&inode)?;
        self.has_room(&extents, &blocks)?;
        let bs = u64::from(self.sb.block_size);
        let whole = offset.div_ceil(bs)..(offset + len) / bs;
        let mut new = Vec::new();
        let found = self.find_blocks(ino, &extents, &blocks, 0, &mut Vec::new(), &mut new);
        let zeroed =
            found.and_then(|()| self.zero_extents(&mut inode, (extents, nodes), whole, &new));
        if let Err(err) = zeroed {
            self.free_extents(&new)?;
            return Err(err);
        }
        inode.blocks += total(&new) * self.sectors_per_block();
        if !keep_size {
            inode.size = inode.size.max(offset + len);
        }
        inode.mtime = now;
        inode.ctime = now;
        self.write_inode(&mut inode)?;
        Ok(inode)
    }

    /// Regular file `ino` and the blocks that hold any of its bytes
    /// `offset..offset + len`, for a change that fills holes among them.
    fn load_to_fill(
        &mut self,
        ino: u32,
        offset: u64,
        len: u64,
        now: Time,
    ) -> Result<(Inode, Range<u64>), Error> {
        self.stamp(now)?;
        let inode = self.load_to_change(ino)?;
        if inode.file_type() != FileType::Regular || inode.is_inline() {
            return Err(Error::Invalid);
        }
        let bs = u64::from(self.sb.block_size);
        let end = offset.checked_add(len).ok_or(Error::FileTooBig)?;
        let blocks = offset / bs..end.div_ceil(bs);
        match blocks.end > LOGICAL_LIMIT {
            true => Err(Error::FileTooBig),
            false => Ok((inode, blocks)),
        }
    }

    /// `NoSpace` if there are fewer blocks to take than the holes that
    /// `extents` leave in `blocks`.
    fn has_room(&self, extents: &[Extent], blocks: &Range<u64>) -> Result<(), Error> {
        let inside = |e: &Extent| {
            let end = e.end().min(blocks.end);
            end.saturating_sub(e.logical.max(blocks.start))
        };
        let mapped: u64 = extents.iter().map(inside).sum();
        match blocks.end - blocks.start - mapped > self.stats().takeable_blocks() {
            true => Err(Error::NoSpace),
            false => Ok(()),
        }
    }

    /// Gives back the blocks of `new`, which no file maps.
    fn free_extents(&mut self, new: &[Extent]) -> Result<(), Error> {
        new.iter()
            .try_for_each(|extent| self.free_blocks(extent.physical, extent.len))
    }

    /// Frees the blocks wholly inside bytes `offset..offset + len` of
    /// regular file `ino`, leaving a hole; the size stays. The caller
    /// zeroes the partial blocks at the edges in the file's data.
    pub fn punch(&mut self, ino: u32, offset: u64, len: u64, now: Time) -> Result<Inode, Error> {
        self.stamp(now)?;
        let mut inode = self.load_to_change(ino)?;
        if inode.file_type() != FileType::Regular || inode.is_inline() {
            return Err(Error::Invalid);
        }
        let bs = self.sb.block_size as u64;
        let first = offset.div_ceil(bs);
        let end = (offset.saturating_add(len) / bs).min(LOGICAL_LIMIT);
        if first < end {
            self.remove_extents(&mut inode, first, end)?;
        }
        inode.mtime = now;
        inode.ctime = now;
        self.write_inode(&mut inode)?;
        Ok(inode)
    }

    /// Takes bytes `offset..offset + len`, whole blocks before the end, out
    /// of regular file `ino`, whose rest moves up to `offset`. The change is
    /// part of one transaction.
    pub fn collapse(&mut self, ino: u32, offset: u64, len: u64, now: Time) -> Result<Inode, Error> {
        let (mut inode, blocks) = self.load_to_shift(ino, offset, len, now)?;
        if offset.checked_add(len).is_none_or(|end| end >= inode.size) {
            return Err(Error::Invalid);
        }
        self.cut_extents(&mut inode, blocks.start, blocks.end, true)?;
        inode.size -= len;
        inode.mtime = now;
        inode.ctime = now;
        self.write_inode(&mut inode)?;
        Ok(inode)
    }

    /// Puts a hole of `len` bytes, whole blocks, at `offset`, a block before
    /// the end of regular file `ino`, and moves what was there behind it.
    /// The change is part of one transaction.
    pub fn insert_range(
        &mut self,
        ino: u32,
        offset: u64,
        len: u64,
        now: Time,
    ) -> Result<Inode, Error> {
        let (mut inode, blocks) = self.load_to_shift(ino, offset, len, now)?;
        if offset >= inode.size {
            return Err(Error::Invalid);
        }
        let most = LOGICAL_LIMIT * u64::from(self.sb.block_size);
        let size = inode.size.checked_add(len).filter(|&size| size <= most);
        inode.size = size.ok_or(Error::FileTooBig)?;
        self.insert_hole(&mut inode, blocks.start, blocks.end - blocks.start)?;
        inode.mtime = now;
        inode.ctime = now;
        self.write_inode(&mut inode)?;
        Ok(inode)
    }

    /// Regular file `ino` and the blocks that bytes `offset..offset + len`
    /// are, for a change that moves what follows them.
    fn load_to_shift(
        &mut self,
        ino: u32,
        offset: u64,
        len: u64,
        now: Time,
    ) -> Result<(Inode, Range<u64>), Error> {
        self.stamp(now)?;
        let inode = self.load_to_change(ino)?;
        let bs = u64::from(self.sb.block_size);
        let end = offset.checked_add(len).ok_or(Error::FileTooBig)?;
        let whole = offset.is_multiple_of(bs) && len.is_multiple_of(bs);
        if inode.file_type() != FileType::Regular || inode.is_inline() || !whole || len == 0 {
            return Err(Error::Invalid);
        }
        Ok((inode, offset / bs..end / bs))
    }

    /// Sets attribute `name` of `ino` to `value`.
    pub fn set_xattr(
        &mut self,
        ino: u32,
        name: &[u8],
        value: &[u8],
        how: XattrSet,
        now: Time,
    ) -> Result<(), Error> {
        self.stamp(now)?;
        let mut inode = self.load(ino)?;
        self.change_xattr(&mut inode, name, Some(value), how)?;
        inode.ctime = now;
        self.write_inode(&mut inode)
    }

    /// Removes attribute `name` of `ino`; `NotFound` if it has none.
    pub fn remove_xattr(&mut self, ino: u32, name: &[u8], now: Time) -> Result<(), Error> {
        self.stamp(now)?;
        let mut inode = self.load(ino)?;
        self.change_xattr(&mut inode, name, None, XattrSet::Any)?;
        inode.ctime = now;
        self.write_inode(&mut inode)
    }

    /// Puts inode `ino`, which has no links but is still in use, on the
    /// orphan list, so a crash before [`Filesystem::release`] frees it at
    /// the next mount.
    ///
    /// This changes the inode and the superblock. The calls that take a last
    /// link ([`Filesystem::unlink`], [`Filesystem::rmdir`] and
    /// [`Filesystem::rename`]) bring both into the transaction in the room
    /// they have, so it needs none of its own after them, and reads nothing
    /// that could fail.
    pub fn orphan(&self, ino: u32) -> Result<(), Error> {
        self.running()?.orphans.with(|orphans| {
            if orphans.previous.contains_key(&ino) {
                return Ok(());
            }
            let head = orphans.head;
            self.edit_sb(|_| ())?;
            self.change_inode(&self.load(ino)?, |inode| inode.dtime = head)?;
            self.edit_sb(|sb| set32(sb, 0xE8, ino))?;
            orphans.previous.insert(ino, 0);
            if head != 0 {
                orphans.previous.insert(head, ino);
            }
            orphans.head = ino;
            Ok(())
        })
    }

    /// Checks the neighbours of inode `ino` on the orphan list, if it is on
    /// it, and brings what taking it off changes into the transaction, so that
    /// [`Filesystem::unorphan`] cannot fail after other changes. It may get
    /// another neighbour until then, but only from who changed that one in
    /// the same transaction.
    fn ready_to_unorphan(&self, ino: u32) -> Result<(), Error> {
        let orphans = &self.running()?.orphans;
        orphans
            .with(|orphans| self.neighbours(orphans, ino))
            .map(drop)
    }

    /// The inodes before and after `ino` on the list `orphans`, 0 for none,
    /// if it is on it, with what taking it off changes in the transaction.
    fn neighbours(&self, orphans: &Orphans, ino: u32) -> Result<Option<(u32, u32)>, Error> {
        let Some(&previous) = orphans.previous.get(&ino) else {
            return Ok(None);
        };
        let next = self.load(ino)?.dtime;
        if next != 0 && orphans.previous.get(&next) != Some(&ino) {
            return Err(Error::Corrupt("orphan list"));
        }
        match previous {
            0 => self.edit_sb(|_| ())?,
            before => self.ready_inode(&self.load(before)?)?,
        }
        Ok(Some((previous, next)))
    }

    /// Takes inode `ino` off the orphan list if it is on it. What it holds of
    /// the list, in place of the time it was deleted, stays there.
    fn unorphan(&self, ino: u32) -> Result<(), Error> {
        self.running()?.orphans.with(|orphans| {
            let Some((previous, next)) = self.neighbours(orphans, ino)? else {
                return Ok(());
            };
            if previous == 0 {
                self.edit_sb(|sb| set32(sb, 0xE8, next))?;
            } else {
                self.change_inode(&self.load(previous)?, |before| before.dtime = next)?;
            }
            orphans.previous.remove(&ino);
            if previous == 0 {
                orphans.head = next;
            }
            if next != 0 {
                orphans.previous.insert(next, previous);
            }
            Ok(())
        })
    }

    /// Frees inode `ino`, which has no links: its blocks, its attribute
    /// block and the inode itself, and takes it off the orphan list. One
    /// that cannot be read right now stays on the list, or goes there, for
    /// the next mount to free. See [`Filesystem::room_to_release`] for the
    /// room it takes in the transaction.
    pub fn release(&self, ino: u32, now: Time) -> Result<(), Error> {
        self.stamp(now)?;
        let mut inode = self.load(ino)?;
        if inode.links != 0 {
            return Err(Error::Invalid);
        }
        // With these, it can go back on the list whatever fails.
        self.ready_to_erase(&inode)?;
        self.edit_sb(|_| ())?;
        // Off the list first: from then on nobody else changes the inode.
        self.unorphan(ino)?;
        match self.erase_ready_inode(&mut inode, now) {
            Err(err @ (Error::Io | Error::NoMemory | Error::WouldWait)) => {
                self.orphan(ino)?;
                Err(err)
            }
            erased => erased,
        }
    }

    fn free_contents(&self, inode: &mut Inode) -> Result<(), Error> {
        if self.has_data_blocks(inode) {
            self.remove_extents(inode, 0, LOGICAL_LIMIT)?;
        }
        self.release_xattr_block(inode)?;
        Ok(())
    }

    /// Indexes the list on disk up to its end, or to an inode that cannot be
    /// on it. For that it also returns the inode before, 0 for none.
    pub(super) fn orphan_chain(&self) -> Result<(Orphans, Option<u32>), Error> {
        let mut chain = Orphans::default();
        let mut previous = 0;
        let mut ino = self.sb.last_orphan;
        while ino != 0 {
            let orphan = match chain.previous.contains_key(&ino) {
                true => None,
                false => self.possible_orphan(ino)?,
            };
            let Some(orphan) = orphan else {
                return Ok((chain, Some(previous)));
            };
            if previous == 0 {
                chain.head = ino;
            }
            chain.previous.insert(ino, previous);
            previous = ino;
            ino = orphan.dtime;
        }
        Ok((chain, None))
    }

    /// Inode `ino` if a crash may have left it to be freed or cut: not a
    /// reserved one, one that is free or damaged, or one that has links and no
    /// size.
    fn possible_orphan(&self, ino: u32) -> Result<Option<Inode>, Error> {
        let sb = &self.sb;
        if !(sb.first_ino..=sb.inodes_count).contains(&ino) {
            return Ok(None);
        }
        let (group, index) = (
            (ino - 1) / sb.inodes_per_group,
            (ino - 1) % sb.inodes_per_group,
        );
        if !self.inode_slot(ino)?.1 {
            return Ok(None);
        }
        let group = self.group(group)?;
        let bitmap = self.read_block(group.inode_bitmap)?;
        if bitmap[index as usize / 8] & 1 << (index % 8) == 0 {
            return Ok(None);
        }
        let inode = match self.load(ino) {
            Err(Error::Corrupt(_)) => return Ok(None),
            loaded => loaded?,
        };
        let has_size = matches!(
            inode.file_type(),
            FileType::Regular | FileType::Directory | FileType::Symlink
        );
        Ok((inode.links == 0 || has_size).then_some(inode))
    }

    /// Notes in the superblock that `e2fsck` is to check the filesystem.
    fn has_errors(&self) -> Result<(), Error> {
        self.edit_sb(|sb| {
            let state = le16(sb, 0x3A) | ERROR_FS;
            set16(sb, 0x3A, state);
        })
    }

    /// Ends the orphan list on disk after inode `last`, 0 for none. What the
    /// rest of it named stays in use, so `e2fsck` is to check the filesystem.
    pub(super) fn cut_orphans(&self, last: u32) -> Result<(), Error> {
        if last == 0 {
            self.edit_sb(|sb| set32(sb, 0xE8, 0))?;
        } else {
            self.change_inode(&self.load(last)?, |inode| inode.dtime = 0)?;
        }
        self.has_errors()
    }
}

impl<S: BlockDevice> Filesystem<S> {
    /// Frees the inodes a crash left on the orphan list, or cuts those
    /// that still have links to their size, as Linux does at mount. It
    /// commits as often as the journal asks for.
    pub(crate) fn release_orphans(&mut self) -> Result<(), Error> {
        let now = self.running()?.now.get();
        loop {
            let ino = self.running()?.orphans.with(|orphans| orphans.head);
            if ino == 0 {
                break;
            }
            let inode = self.load(ino)?;
            if inode.links == 0 {
                self.release(ino, now)?;
            } else {
                self.unorphan(ino)?;
                self.cut_to_size(ino)?;
            }
            self.commit_if_full()?;
        }
        Ok(())
    }

    /// Frees the blocks of inode `ino` past its size, which a truncate that
    /// a crash cut short left.
    fn cut_to_size(&mut self, ino: u32) -> Result<(), Error> {
        let mut inode = self.load_to_change(ino)?;
        let size = inode.size;
        self.truncate_inode(&mut inode, 0, size)?;
        inode.dtime = 0;
        self.write_inode(&mut inode)
    }

    fn commit_if_full(&mut self) -> Result<(), Error> {
        match self.pending_blocks() > self.transaction_limit() {
            true => self.commit(),
            false => Ok(()),
        }
    }
}

/// The bit of `s_state` for a filesystem that has errors.
const ERROR_FS: u16 = 2;

/// `orphan_file`: Linux keeps orphans in a file of inode-number slots.
const COMPAT_ORPHAN_FILE: u32 = 0x1000;
/// `orphan_present`: the orphan file may hold entries.
const RO_COMPAT_ORPHAN_PRESENT: u32 = 0x10000;
/// `s_orphan_file_inum`.
const ORPHAN_FILE_INUM_AT: usize = 0x280;
/// The magic of the 8-byte tail of each orphan file block, before its
/// checksum.
const ORPHAN_BLOCK_MAGIC: u32 = 0x0b10_ca04;
const ORPHAN_TAIL_LEN: usize = 8;

impl<S: BlockDevice> Filesystem<S> {
    /// Frees the inodes Linux left in the orphan file when it crashed, or
    /// cuts those that still have links to their size, empties the file
    /// and clears `orphan_present`, as Linux does at mount. This writer
    /// keeps its own orphans on the superblock's list. An inode leaves the
    /// file in the transaction that frees it, and there may be several.
    ///
    /// Linux sets `orphan_present` at every writable mount and clears it
    /// at a clean unmount, so without it the file holds no entries and,
    /// as in e2fsck, none of its blocks are read: a large filesystem's
    /// orphan file runs to hundreds of blocks.
    pub(crate) fn release_orphan_file(&mut self) -> Result<(), Error> {
        if self.sb.compat & COMPAT_ORPHAN_FILE == 0
            || self.sb.ro_compat & RO_COMPAT_ORPHAN_PRESENT == 0
        {
            return Ok(());
        }
        let ino = self.edit_sb(|sb| le32(sb, ORPHAN_FILE_INUM_AT))?;
        if ino == 0 || ino > self.sb.inodes_count {
            return Err(Error::Corrupt("orphan file inode"));
        }
        let file = self.load(ino)?;
        let block_size = self.sb.block_size as usize;
        let slots = (block_size - ORPHAN_TAIL_LEN) / 4;
        let blocks = file.size / block_size as u64;
        if blocks > 1024 {
            return Err(Error::Corrupt("orphan file size"));
        }
        let now = self.running()?.now.get();
        for logical in 0..blocks {
            let physical = self
                .map(&file, logical)?
                .physical
                .ok_or(Error::Corrupt("orphan file hole"))?;
            let found: Vec<(usize, u32)> = {
                let block = self.read_block(physical)?;
                if le32(&block, block_size - ORPHAN_TAIL_LEN) != ORPHAN_BLOCK_MAGIC {
                    return Err(Error::Corrupt("orphan file block magic"));
                }
                (0..slots)
                    .map(|slot| (slot, le32(&block, slot * 4)))
                    .filter(|&(_, orphan)| orphan != 0)
                    .collect()
            };
            for (slot, orphan) in found {
                match self.possible_orphan(orphan)? {
                    Some(inode) if inode.links == 0 => self.release(orphan, now)?,
                    Some(_) if orphan != ino => self.cut_to_size(orphan)?,
                    _ => self.has_errors()?,
                }
                let has_csum = self.sb.csum_seed.is_some();
                self.edit(physical, |block| {
                    set32(block, slot * 4, 0);
                    if has_csum {
                        let sum = crate::crc::crc32c(file.csum_seed, &physical.to_le_bytes());
                        let sum = crate::crc::crc32c(sum, &block[..slots * 4]);
                        set32(block, block_size - 4, sum);
                    }
                })?;
                self.commit_if_full()?;
            }
        }
        self.edit_sb(|sb| {
            let ro_compat = le32(sb, 0x64) & !RO_COMPAT_ORPHAN_PRESENT;
            set32(sb, 0x64, ro_compat);
        })
    }
}

/// How many blocks `extents` have.
fn total(extents: &[Extent]) -> u64 {
    extents.iter().map(|extent| extent.len).sum()
}

/// Stores device number `major:minor` in `i_block` as Linux does: the old
/// 16-bit encoding when both fit a byte, else the new one in word 1.
fn encode_dev(block: &mut [u8; BLOCK_LEN], major: u32, minor: u32) {
    *block = [0; BLOCK_LEN];
    if major < 256 && minor < 256 {
        set32(block, 0, (major << 8) | minor);
    } else {
        set32(
            block,
            4,
            (minor & 0xFF) | (major << 8) | ((minor & !0xFF) << 12),
        );
    }
}
