//! The changes a mounted filesystem takes. Each one leaves the transaction
//! consistent, so a commit between any two of them is safe. One that fails
//! leaves the filesystem as it was: it reads and allocates what it needs
//! before it changes what others see, and takes back what it cannot finish.

use alloc::vec::Vec;
use core::ops::Range;
use core::slice;

use super::dir::Place;
use super::extent::Extent;
use super::search::Request;
use super::steps::Step;
use super::{Attr, Named, NewNode, NodeKind, Orphans, Rename, Renamed, Run, XattrSet};
use super::{ERROR_FS, STATE_AT};
use crate::data::{FILE_BLOCKS_MAX, LOGICAL_LIMIT};
use crate::inode::{
    inherited_flags, Inode, BLOCK_LEN, CHANGEABLE_FLAGS, EXTENTS_FL, INLINE_DATA_FL,
};
use crate::xattr::{inline_tail, INDEX_SYSTEM, INLINE_DATA_NAME};
use crate::{
    le16, le32, set16, set32, BlockDevice, BlockSource, Error, FileType, Filesystem, Time, Xattr,
};

/// The most links an inode takes; a directory with `dir_nlink` counts as
/// 1 past it.
const LINK_MAX: u16 = 65_000;
const RO_COMPAT_DIR_NLINK: u32 = 0x20;
/// How many blocks a run has room for where a file that grows at its end goes
/// on. With less, a file that grows by a block at a time ends up in many
/// pieces, and with more, small files use up the runs that large ones need.
const GROWTH: u64 = 16;

impl<S: BlockSource> Filesystem<S> {
    /// An inode to change: in use, links or not.
    pub(super) fn load(&self, ino: u32) -> Result<Inode, Error> {
        self.read_inode(ino, true)
    }

    /// [`Filesystem::load`], with the inode's block in the transaction.
    fn load_to_change(&mut self, ino: u32) -> Result<Inode, Error> {
        let inode = self.load(ino)?;
        self.ready_inode(ino)?;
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
        if dir.links >= LINK_MAX {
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
        &mut self,
        dir: u32,
        name: &[u8],
        node: NewNode<'_>,
        now: Time,
    ) -> Result<Named, Error> {
        self.state()?;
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
        self.ready_inode(dir)?;
        let mut inode = self.new_inode(&parent, file_type, &node, now)?;
        let kind = self.dirent_type(file_type);
        let named = self
            .fill_new(&mut inode, dir, &node, now)
            .and_then(|()| self.dir_add(&mut parent, name, inode.ino, kind));
        if let Err(err) = named {
            self.erase_inode(&mut inode, now)?;
            return Err(err);
        }
        parent.mtime = now;
        parent.ctime = now;
        self.write_inode(&parent)?;
        Ok(Named { inode, dir: parent })
    }

    /// An inode of `file_type` with the owner and permissions of `node`,
    /// for a child of directory `parent`. It has nothing else yet.
    fn new_inode(
        &mut self,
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
        &mut self,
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
    fn start_with(&mut self, inode: &mut Inode, xattrs: &[Xattr]) -> Result<(), Error> {
        xattrs.iter().try_for_each(|Xattr { name, value }| {
            self.change_xattr(inode, name, Some(value), XattrSet::Any)
        })
    }

    /// Frees an inode that nothing names, and its blocks. When it fails the
    /// inode keeps those not freed yet, and also when the transaction has no
    /// room for more: then it is on the orphan list and one of the `cuts`.
    fn erase_inode(&mut self, inode: &mut Inode, now: Time) -> Result<(), Error> {
        let is_dir = inode.file_type() == FileType::Directory;
        self.ready_inode(inode.ino)?;
        self.ready_to_free_inode(inode.ino, is_dir)?;
        match self.free_contents(inode) {
            Ok(false) => {}
            Ok(true) => {
                inode.size = 0;
                return self.write_inode(inode);
            }
            Err(err) => {
                self.write_inode(inode)?;
                return Err(err);
            }
        }
        self.state()?.cuts.remove(&inode.ino);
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
    fn set_symlink(&mut self, inode: &mut Inode, target: &[u8]) -> Result<(), Error> {
        self.check_target(target)?;
        inode.size = target.len() as u64;
        if target.len() < BLOCK_LEN {
            inode.flags &= !EXTENTS_FL;
            inode.block = [0; BLOCK_LEN];
            inode.block[..target.len()].copy_from_slice(target);
            return Ok(());
        }
        let physical = self.map_first_block(inode)?;
        self.block_new(physical)?[..target.len()].copy_from_slice(target);
        Ok(())
    }

    /// Gives `inode`, which maps nothing, an extent tree with one new block
    /// at its start, and returns that block.
    fn map_first_block(&mut self, inode: &mut Inode) -> Result<u64, Error> {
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
    pub fn create_unnamed(
        &mut self,
        dir: u32,
        node: NewNode<'_>,
        now: Time,
    ) -> Result<Inode, Error> {
        self.state()?;
        self.stamp(now)?;
        if node.kind != NodeKind::Regular {
            return Err(Error::Invalid);
        }
        let parent = self.directory(dir)?;
        let mut inode = self.new_inode(&parent, FileType::Regular, &node, now)?;
        let made = self
            .start_with(&mut inode, node.xattrs)
            .and_then(|()| self.write_inode(&inode))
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
        self.state()?;
        self.stamp(now)?;
        Self::check_name(name)?;
        let mut parent = self.directory(dir)?;
        let mut inode = self.load_to_change(ino)?;
        if inode.links == 0 && !self.state()?.orphans.previous.contains_key(&ino) {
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
        self.ready_inode(dir)?;
        // A file that is being cut stays on the list until that is over.
        let leaves_list = inode.links == 0 && !self.state()?.cuts.contains(&ino);
        if leaves_list {
            self.ready_to_unorphan(&inode)?;
        }
        let kind = self.dirent_type(inode.file_type());
        self.dir_add(&mut parent, name, ino, kind)?;
        parent.mtime = now;
        parent.ctime = now;
        self.write_inode(&parent)?;
        if leaves_list {
            self.unorphan(&inode)?;
            inode.dtime = 0;
        }
        inode.links += 1;
        inode.ctime = now;
        self.write_inode(&inode)?;
        Ok(Named { inode, dir: parent })
    }

    /// Brings into the transaction what one link less changes of `inode`,
    /// and what [`Filesystem::orphan`] changes if it was the last.
    fn ready_to_lose_link(&mut self, inode: &Inode) -> Result<(), Error> {
        self.ready_inode(inode.ino)?;
        self.sb_mut().map(drop)
    }

    /// Removes entry `name`, not a directory, from `dir`. The inode it named
    /// has one link fewer. At no links the caller frees it
    /// with [`Filesystem::release`] once nothing uses it, after putting it
    /// on the orphan list with [`Filesystem::orphan`] if that may take a
    /// commit.
    pub fn unlink(&mut self, dir: u32, name: &[u8], now: Time) -> Result<Named, Error> {
        self.state()?;
        self.stamp(now)?;
        let mut parent = self.directory(dir)?;
        let entry = self.find_entry(&parent, name)?.ok_or(Error::NotFound)?;
        let mut inode = self.read_inode(entry.ino, false)?;
        if inode.file_type() == FileType::Directory {
            return Err(Error::IsDir);
        }
        self.ready_inode(dir)?;
        self.ready_to_lose_link(&inode)?;
        self.dir_remove(&mut parent, entry)?;
        parent.mtime = now;
        parent.ctime = now;
        self.write_inode(&parent)?;
        inode.links -= 1;
        inode.ctime = now;
        self.write_inode(&inode)?;
        Ok(Named { inode, dir: parent })
    }

    /// Removes the empty directory `name` from `dir`. It has no links left;
    /// the caller frees it as after `unlink`.
    pub fn rmdir(&mut self, dir: u32, name: &[u8], now: Time) -> Result<Named, Error> {
        self.state()?;
        self.stamp(now)?;
        let mut parent = self.directory(dir)?;
        let entry = self.find_entry(&parent, name)?.ok_or(Error::NotFound)?;
        let mut child = self.read_inode(entry.ino, false)?;
        if child.file_type() != FileType::Directory {
            return Err(Error::NotDir);
        }
        if !self.dir_is_empty(&child)? {
            return Err(Error::NotEmpty);
        }
        self.ready_inode(dir)?;
        self.ready_to_lose_link(&child)?;
        self.dir_remove(&mut parent, entry)?;
        Self::drop_dir_link(&mut parent);
        parent.mtime = now;
        parent.ctime = now;
        self.write_inode(&parent)?;
        child.links = 0;
        child.ctime = now;
        self.write_inode(&child)?;
        Ok(Named {
            inode: child,
            dir: parent,
        })
    }

    /// Renames entry `old_name` of `old_dir` to `new_name` of `new_dir`.
    /// Returns `None` if both are names of one inode, which changes nothing.
    /// The caller frees an inode that lost its last name as after `unlink`.
    /// `Invalid` for a directory that would come to lie below itself.
    pub fn rename(
        &mut self,
        old_dir: u32,
        old_name: &[u8],
        new_dir: u32,
        new_name: &[u8],
        mode: Rename,
        now: Time,
    ) -> Result<Option<Renamed>, Error> {
        self.state()?;
        self.stamp(now)?;
        Self::check_name(new_name)?;
        let mut from = self.directory(old_dir)?;
        // The other directory, if there is one.
        let mut to = match old_dir == new_dir {
            true => None,
            false => Some(self.directory(new_dir)?),
        };
        let source = self.find_entry(&from, old_name)?.ok_or(Error::NotFound)?;
        let target = self.find_entry(to.as_ref().unwrap_or(&from), new_name)?;
        let mut moved = self.read_inode(source.ino, false)?;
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
        let mut other = match &target {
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

        // What the steps after the entries change comes into the
        // transaction first, so that only the entries can fail.
        let inodes = [Some(&from), to.as_ref(), Some(&moved), other.as_ref()];
        for ino in inodes.into_iter().flatten().map(|inode| inode.ino) {
            self.ready_inode(ino)?;
        }
        if let Some(victim) = &other {
            self.ready_to_lose_link(victim)?;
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
        let new = (moved.ino, self.dirent_type(moved.file_type()));
        let to_dir = to.as_mut();
        let entries = self.move_entry(
            (&mut from, source, old_name, left),
            (to_dir, target, new_name, new),
        );
        if let Err(err) = entries {
            if let Some(whiteout) = &mut whiteout {
                self.erase_inode(whiteout, now)?;
            }
            return Err(err);
        }

        if let Some(dots) = moved_dots {
            self.dir_set_parent(&mut moved, dots, new_dir)?;
        }
        moved.ctime = now;
        self.write_inode(&moved)?;
        if let Some(other) = &mut other {
            if let Some(dots) = other_dots {
                self.dir_set_parent(other, dots, old_dir)?;
            }
            if mode != Rename::Exchange {
                other.links = match other_dir {
                    true => 0,
                    false => other.links - 1,
                };
            }
            other.ctime = now;
            self.write_inode(other)?;
        }
        for dir in [Some(&mut from), to.as_mut()].into_iter().flatten() {
            dir.mtime = now;
            dir.ctime = now;
            self.write_inode(dir)?;
        }
        Ok(Some(Renamed {
            from,
            to,
            moved,
            other,
            left: left.map(|(ino, _)| ino),
        }))
    }

    /// Whether directory `dir` is directory `other` or lies below it, as the
    /// `..` of each says.
    fn is_within(&mut self, mut dir: u32, other: u32) -> Result<bool, Error> {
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
    fn new_whiteout(&mut self, dir: &Inode, uid: u32, gid: u32, now: Time) -> Result<Inode, Error> {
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

    /// Makes `entry` of `from`, called `name`, name what is `left` there, an
    /// inode and its type byte, or removes it for `None`, and gives the inode
    /// `new` the name `new_name` in `to`, or in `from` for `None`, which
    /// `target` has if it is there already. Both or none, but for `from` and
    /// `to` themselves, which the caller drops on a failure.
    fn move_entry(
        &mut self,
        (from, entry, name, left): (&mut Inode, Place, &[u8], Option<(u32, u8)>),
        (to, target, new_name, new): (Option<&mut Inode>, Option<Place>, &[u8], (u32, u8)),
    ) -> Result<(), Error> {
        let undo = match left {
            Some((ino, kind)) => self.dir_retarget(from, entry, ino, kind)?,
            None => self.dir_remove(from, entry)?,
        };
        let to = to.unwrap_or(from);
        let named = match target {
            // Whatever the removal above joined, the entry's head is where
            // it was.
            Some(target) => self.dir_retarget(to, target, new.0, new.1).map(drop),
            None => self.dir_add(to, new_name, new.0, new.1),
        };
        if named.is_err() {
            self.dir_undo(undo, name)?;
        }
        named
    }

    /// Gives inode `ino` those of `flags` that are [`CHANGEABLE_FLAGS`].
    pub fn set_flags(&mut self, ino: u32, flags: u32, now: Time) -> Result<Inode, Error> {
        self.state()?;
        self.stamp(now)?;
        let mut inode = self.load_to_change(ino)?;
        inode.flags = inode.flags & !CHANGEABLE_FLAGS | flags & CHANGEABLE_FLAGS;
        inode.ctime = now;
        self.write_inode(&inode)?;
        Ok(inode)
    }

    /// Records that inode `ino` was read, which changes only its access time.
    pub fn accessed(&mut self, ino: u32, now: Time) -> Result<Inode, Error> {
        self.state()?;
        self.stamp(now)?;
        let mut inode = self.load_to_change(ino)?;
        inode.atime = now;
        self.write_inode(&inode)?;
        Ok(inode)
    }

    /// Changes `ino`'s permissions, owner or times, and sets its `ctime`. A
    /// time that inodes cannot hold becomes the nearest that they can.
    pub fn set_attr(&mut self, ino: u32, attr: Attr, now: Time) -> Result<Inode, Error> {
        self.state()?;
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
        self.write_inode(&inode)?;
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
        self.state()?;
        self.stamp(now)?;
        let mut inode = self.load_to_change(ino)?;
        let goes_on = self.truncate_inode(&mut inode, old, size)?;
        if !goes_on {
            self.finish_cut(&mut inode)?;
        }
        self.end_step(ino, goes_on)?;
        inode.mtime = now;
        inode.ctime = now;
        self.write_inode(&inode)?;
        Ok(inode)
    }

    /// Whether blocks are left to be freed by the next step, which is then to
    /// come before anything else changes the size.
    fn truncate_inode(&mut self, inode: &mut Inode, old: u64, size: u64) -> Result<bool, Error> {
        let bs = self.sb.block_size as u64;
        if size.div_ceil(bs) > FILE_BLOCKS_MAX {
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
            return self.put_inline(inode, &data).map(|()| false);
        }
        // Like Linux, a size no larger than the file's also drops blocks
        // past it, such as `fallocate` with `KEEP_SIZE` left there.
        let mut goes_on = false;
        if size <= old.max(inode.size) && self.has_data_blocks(inode) {
            inode.size = size;
            goes_on = self.cut_tail(inode, size.div_ceil(bs))?;
        } else if self.state()?.cuts.contains(&inode.ino) {
            // The blocks that a cut left past the size are not to show.
            goes_on = self.cut_tail(inode, inode.size.div_ceil(bs))?;
        }
        if !goes_on {
            inode.size = size;
        }
        Ok(goes_on)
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
    fn put_inline(&mut self, inode: &mut Inode, data: &[u8]) -> Result<(), Error> {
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
        self.state()?;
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
        self.write_inode(&inode)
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
    /// brings back the blocks freed since the last, goes on from there. So
    /// does a call after one that ran out of room in the transaction and
    /// returned only the first of the runs, see [`Filesystem::is_unfinished`].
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
        self.write_inode(&inode)?;
        Ok(inode)
    }

    /// Regular file `ino`, which keeps its data in blocks, to change.
    fn writable_file(&mut self, ino: u32) -> Result<Inode, Error> {
        self.state()?;
        let inode = self.read_inode(ino, true)?;
        if inode.file_type() != FileType::Regular || inode.is_inline() {
            return Err(Error::Invalid);
        }
        self.ready_inode(ino)?;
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
        if ranges.iter().any(|range| range.end > FILE_BLOCKS_MAX) {
            return Err(Error::FileTooBig);
        }
        let (extents, _) = self.load_extents(inode)?;
        let mut runs = Vec::new();
        let mut new = Vec::new();
        let mut step = Step::new();
        let mut found = Ok(true);
        for (at, range) in ranges.iter().enumerate() {
            let ahead = if at + 1 == ranges.len() { ahead } else { 0 };
            found = self.find_blocks(
                (inode.ino, &extents),
                (range, ahead),
                &mut step,
                (&mut runs, &mut new),
            );
            if found != Ok(true) {
                break;
            }
        }
        // The blocks found before there were no more are the file's too.
        if let Err(err) = self.insert_extents(inode, &new) {
            self.free_extents(&new)?;
            return Err(err);
        }
        inode.blocks += total(&new) * self.sectors_per_block();
        self.end_step(inode.ino, found == Ok(false))?;
        found.map(|_| runs)
    }

    /// Adds to `runs` where the logical blocks `range` of file `ino` live,
    /// which has `extents`, and to `new` the blocks allocated for its holes.
    /// The `ahead` blocks behind `range` come next. Returns whether `step` had
    /// room for all of `range`.
    fn find_blocks(
        &mut self,
        (ino, extents): (u32, &[Extent]),
        (range, ahead): (&Range<u64>, u64),
        step: &mut Step,
        (runs, new): (&mut Vec<Run>, &mut Vec<Extent>),
    ) -> Result<bool, Error> {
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
                if !self.takes_more(step) {
                    return Ok(false);
                }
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
        Ok(true)
    }

    /// Allocates unwritten blocks for the holes of regular file `ino` in
    /// bytes `offset..offset + len`, which read as zeros until written.
    /// Without `keep_size` the size grows to cover the range. A failure may
    /// come after some of the holes got blocks, which they keep. With more
    /// holes than the transaction has room for, the first of them get theirs
    /// and the size stays, see [`Filesystem::is_unfinished`].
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
        if !keep_size && !self.is_unfinished(ino) {
            inode.size = inode.size.max(offset + len);
        }
        inode.mtime = now;
        inode.ctime = now;
        self.write_inode(&inode)?;
        Ok(inode)
    }

    /// Has the blocks wholly inside bytes `offset..offset + len` of regular
    /// file `ino` read as zeros: those it has become unwritten where they
    /// are, and the holes of the range get unwritten ones, so that only
    /// holes, and a tree that grows, take room. Without `keep_size` the size
    /// grows to cover the range. Changes nothing when it fails. The caller
    /// zeroes the partial blocks at the edges in the file's data. With more
    /// holes than the transaction has room for, the first of them get blocks
    /// and nothing else changes, see [`Filesystem::is_unfinished`].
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
        let found = self.find_blocks(
            (ino, &extents),
            (&blocks, 0),
            &mut Step::new(),
            (&mut Vec::new(), &mut new),
        );
        let is_whole = found == Ok(true);
        let zeroed = found.and_then(|_| match is_whole {
            true => self.zero_extents(&mut inode, (extents, nodes), whole, &new),
            false => self.insert_extents(&mut inode, &new),
        });
        if let Err(err) = zeroed {
            self.free_extents(&new)?;
            return Err(err);
        }
        inode.blocks += total(&new) * self.sectors_per_block();
        self.end_step(ino, !is_whole)?;
        if !keep_size && is_whole {
            inode.size = inode.size.max(offset + len);
        }
        inode.mtime = now;
        inode.ctime = now;
        self.write_inode(&inode)?;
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
        self.state()?;
        self.stamp(now)?;
        let inode = self.load_to_change(ino)?;
        if inode.file_type() != FileType::Regular || inode.is_inline() {
            return Err(Error::Invalid);
        }
        let bs = u64::from(self.sb.block_size);
        let end = offset.checked_add(len).ok_or(Error::FileTooBig)?;
        let blocks = offset / bs..end.div_ceil(bs);
        match blocks.end > FILE_BLOCKS_MAX {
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
        let stats = self.stats();
        match blocks.end - blocks.start - mapped > stats.free_blocks - stats.uncommitted_blocks {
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
    /// zeroes the partial blocks at the edges in the file's data. Of more than
    /// the transaction has room for the last ones go first, see
    /// [`Filesystem::is_unfinished`].
    pub fn punch(&mut self, ino: u32, offset: u64, len: u64, now: Time) -> Result<Inode, Error> {
        self.state()?;
        self.stamp(now)?;
        let mut inode = self.load_to_change(ino)?;
        if inode.file_type() != FileType::Regular || inode.is_inline() {
            return Err(Error::Invalid);
        }
        let bs = self.sb.block_size as u64;
        let first = offset.div_ceil(bs);
        let end = (offset.saturating_add(len) / bs).min(LOGICAL_LIMIT);
        if first < end {
            self.punch_blocks(&mut inode, first..end)?;
        }
        inode.mtime = now;
        inode.ctime = now;
        self.write_inode(&inode)?;
        Ok(inode)
    }

    /// Frees logical blocks `range` of `inode`, or as many as the transaction
    /// has room for.
    fn punch_blocks(&mut self, inode: &mut Inode, range: Range<u64>) -> Result<(), Error> {
        let map = self.load_extents(inode)?;
        let from = self.first_with_place(&map, &range);
        self.cut_loaded(inode, map, from..range.end, false)?;
        self.end_step(inode.ino, from > range.start)
    }

    /// Takes bytes `offset..offset + len`, whole blocks before the end, out
    /// of regular file `ino`, whose rest moves up to `offset`. The change is
    /// part of one transaction. One that has no room for freeing all of the
    /// blocks begins as [`Filesystem::punch`] does, see
    /// [`Filesystem::is_unfinished`].
    pub fn collapse(&mut self, ino: u32, offset: u64, len: u64, now: Time) -> Result<Inode, Error> {
        let (mut inode, blocks) = self.load_to_shift(ino, offset, len, now)?;
        if offset.checked_add(len).is_none_or(|end| end >= inode.size) {
            return Err(Error::Invalid);
        }
        let map = self.load_extents(&inode)?;
        if self.first_with_place(&map, &blocks) > blocks.start {
            self.punch_blocks(&mut inode, blocks)?;
            self.end_step(ino, true)?;
        } else {
            self.cut_loaded(&mut inode, map, blocks, true)?;
            self.end_step(ino, false)?;
            inode.size -= len;
        }
        inode.mtime = now;
        inode.ctime = now;
        self.write_inode(&inode)?;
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
        let most = FILE_BLOCKS_MAX * u64::from(self.sb.block_size);
        let size = inode.size.checked_add(len).filter(|&size| size <= most);
        inode.size = size.ok_or(Error::FileTooBig)?;
        self.insert_hole(&mut inode, blocks.start, blocks.end - blocks.start)?;
        self.end_step(ino, false)?;
        inode.mtime = now;
        inode.ctime = now;
        self.write_inode(&inode)?;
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
        self.state()?;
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
        self.state()?;
        self.stamp(now)?;
        let mut inode = self.load(ino)?;
        self.change_xattr(&mut inode, name, Some(value), how)?;
        inode.ctime = now;
        self.write_inode(&inode)
    }

    /// Removes attribute `name` of `ino`; `NotFound` if it has none.
    pub fn remove_xattr(&mut self, ino: u32, name: &[u8], now: Time) -> Result<(), Error> {
        self.state()?;
        self.stamp(now)?;
        let mut inode = self.load(ino)?;
        self.change_xattr(&mut inode, name, None, XattrSet::Any)?;
        inode.ctime = now;
        self.write_inode(&inode)
    }

    /// Puts inode `ino`, which has no links but is still in use, on the
    /// orphan list, so a crash before [`Filesystem::release`] frees it at
    /// the next mount.
    pub fn orphan(&mut self, ino: u32) -> Result<(), Error> {
        let state = self.state()?;
        if state.orphans.previous.contains_key(&ino) {
            return Ok(());
        }
        let head = state.orphans.head;
        self.sb_mut()?;
        let mut inode = self.load_to_change(ino)?;
        inode.dtime = head;
        self.write_inode(&inode)?;
        set32(self.sb_mut()?, 0xE8, ino);
        let orphans = &mut self.state()?.orphans;
        orphans.previous.insert(ino, 0);
        if head != 0 {
            orphans.previous.insert(head, ino);
        }
        orphans.head = ino;
        Ok(())
    }

    /// Checks the neighbours of `inode` on the orphan list, if it is on it,
    /// and brings what taking it off changes into the transaction, so that
    /// [`Filesystem::unorphan`] cannot fail after other changes. Returns
    /// the inode before it, 0 for the first.
    fn ready_to_unorphan(&mut self, inode: &Inode) -> Result<Option<u32>, Error> {
        let orphans = &self.state()?.orphans;
        let Some(&previous) = orphans.previous.get(&inode.ino) else {
            return Ok(None);
        };
        let next = inode.dtime;
        if next != 0 && orphans.previous.get(&next) != Some(&inode.ino) {
            return Err(Error::Corrupt("orphan list"));
        }
        match previous {
            0 => self.sb_mut().map(drop)?,
            before => self.load_to_change(before).map(drop)?,
        }
        Ok(Some(previous))
    }

    /// Takes a freshly loaded inode off the orphan list if it is on it.
    pub(super) fn unorphan(&mut self, inode: &Inode) -> Result<(), Error> {
        let Some(previous) = self.ready_to_unorphan(inode)? else {
            return Ok(());
        };
        let next = inode.dtime;
        if previous == 0 {
            set32(self.sb_mut()?, 0xE8, next);
        } else {
            let mut before = self.load(previous)?;
            before.dtime = next;
            self.write_inode(&before)?;
        }
        let orphans = &mut self.state()?.orphans;
        orphans.previous.remove(&inode.ino);
        if previous == 0 {
            orphans.head = next;
        }
        if next != 0 {
            orphans.previous.insert(next, previous);
        }
        Ok(())
    }

    /// Frees inode `ino`, which has no links: its blocks, its attribute
    /// block and the inode itself, and takes it off the orphan list. One
    /// that cannot be read right now stays on the list, or goes there, for
    /// the next mount to free; so does one with more blocks than fit into the
    /// transaction, see [`Filesystem::is_unfinished`].
    pub fn release(&mut self, ino: u32, now: Time) -> Result<(), Error> {
        self.state()?;
        self.stamp(now)?;
        let mut inode = self.load_to_change(ino)?;
        if inode.links != 0 {
            return Err(Error::Invalid);
        }
        self.end_step(ino, false)?;
        self.ready_to_unorphan(&inode)?;
        let listed = inode.clone();
        match self.erase_inode(&mut inode, now) {
            Err(err @ (Error::Io | Error::NoMemory | Error::WouldWait)) => {
                self.orphan(ino)?;
                Err(err)
            }
            Ok(()) if self.state()?.cuts.contains(&ino) => self.end_step(ino, true),
            erased => {
                // One that went on the list only now failed there.
                let listed = match self.state()?.cuts.remove(&ino) {
                    true => self.load(ino)?,
                    false => listed,
                };
                self.unorphan(&listed)?;
                erased
            }
        }
    }

    /// Frees the blocks of `inode`. Whether some are left for the next step.
    fn free_contents(&mut self, inode: &mut Inode) -> Result<bool, Error> {
        if self.has_data_blocks(inode) && self.cut_tail(inode, 0)? {
            return Ok(true);
        }
        self.release_xattr_block(inode)?;
        Ok(false)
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

    /// Ends the orphan list on disk after inode `last`, 0 for none. What the
    /// rest of it named stays in use, so `e2fsck` is to check the filesystem.
    pub(super) fn cut_orphans(&mut self, last: u32) -> Result<(), Error> {
        if last == 0 {
            set32(self.sb_mut()?, 0xE8, 0);
        } else {
            let mut inode = self.load_to_change(last)?;
            inode.dtime = 0;
            self.write_inode(&inode)?;
        }
        self.mark_errors()
    }

    /// Has the superblock say that the filesystem has errors, so that the next
    /// `e2fsck` looks at all of it.
    pub(super) fn mark_errors(&mut self) -> Result<(), Error> {
        let sb = self.sb_mut()?;
        let state = le16(sb, STATE_AT) | ERROR_FS;
        set16(sb, STATE_AT, state);
        Ok(())
    }
}

impl<S: BlockDevice> Filesystem<S> {
    /// Frees the inodes a crash left on the orphan list, or cuts those
    /// that still have links to their size, as Linux does at mount. It
    /// commits as often as the journal asks for.
    pub(crate) fn release_orphans(&mut self) -> Result<(), Error> {
        let now = self.state()?.now;
        loop {
            let ino = self.state()?.orphans.head;
            if ino == 0 {
                break;
            }
            let inode = self.load(ino)?;
            let freed = match inode.links {
                0 => self.release(ino, now),
                _ => self.cut_to_size(ino),
            };
            if self.state()?.orphans.head == ino {
                freed?;
            } else {
                self.pass_damage(freed)?;
            }
            self.commit_if_full()?;
        }
        Ok(())
    }

    /// Goes on after an orphan that is off the list, whatever came of it. One
    /// with damage keeps the blocks that could not be freed, for `e2fsck` to
    /// find: as on Linux, a mount does not fail for a file that nobody has.
    fn pass_damage(&mut self, freed: Result<(), Error>) -> Result<(), Error> {
        match freed {
            Err(Error::Corrupt(_) | Error::Checksum(_)) => self.mark_errors(),
            freed => freed,
        }
    }

    /// Frees the blocks of inode `ino` past its size, which a truncate that
    /// a crash cut short left, and takes it off the orphan list unless that
    /// needs another step.
    fn cut_to_size(&mut self, ino: u32) -> Result<(), Error> {
        let mut inode = self.load_to_change(ino)?;
        let end = inode.size.div_ceil(u64::from(self.sb.block_size));
        let cut = match self.has_data_blocks(&inode) {
            true => self.cut_tail(&mut inode, end),
            false => Ok(false),
        };
        if cut == Ok(true) {
            return self.write_inode(&inode);
        }
        if cut.is_err() {
            inode = self.load(ino)?;
        }
        self.state()?.cuts.remove(&ino);
        self.unorphan(&inode)?;
        inode.dtime = 0;
        self.write_inode(&inode)?;
        cut.map(drop)
    }

    fn commit_if_full(&mut self) -> Result<(), Error> {
        match self.pending_blocks() > self.transaction_limit() {
            true => self.commit(),
            false => Ok(()),
        }
    }
}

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
        let ino = le32(self.sb_mut()?, ORPHAN_FILE_INUM_AT);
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
        let now = self.state()?.now;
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
                    Some(inode) if inode.links == 0 => {
                        let freed = self.release(orphan, now);
                        self.pass_damage(freed)?;
                    }
                    Some(_) if orphan != ino => {
                        let cut = self.cut_to_size(orphan);
                        self.pass_damage(cut)?;
                    }
                    _ => self.mark_errors()?,
                }
                let has_csum = self.sb.csum_seed.is_some();
                let block = self.block_mut(physical)?;
                set32(block, slot * 4, 0);
                if has_csum {
                    let sum = crate::crc::crc32c(file.csum_seed, &physical.to_le_bytes());
                    let sum = crate::crc::crc32c(sum, &block[..slots * 4]);
                    set32(block, block_size - 4, sum);
                }
                self.commit_if_full()?;
            }
        }
        let sb = self.sb_mut()?;
        let ro_compat = le32(sb, 0x64) & !RO_COMPAT_ORPHAN_PRESENT;
        set32(sb, 0x64, ro_compat);
        Ok(())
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
