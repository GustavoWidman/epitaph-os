//! The changes a mounted filesystem takes. Each one leaves the transaction
//! consistent, so a commit between any two of them is safe.

use alloc::vec::Vec;

use super::extent::Extent;
use super::{Attr, NewNode, NodeKind, Orphans, Rename, Run, XattrSet};
use crate::inode::{
    inherited_flags, Inode, BLOCK_LEN, CHANGEABLE_FLAGS, EXTENTS_FL, INLINE_DATA_FL,
};
use crate::xattr::{inline_tail, INDEX_SYSTEM, INLINE_DATA_NAME};
use crate::{le32, set32, BlockSource, Error, FileType, Filesystem, Time, Xattr};

/// The most links an inode takes; a directory with `dir_nlink` counts as
/// 1 past it.
const LINK_MAX: u16 = 65_000;
const RO_COMPAT_DIR_NLINK: u32 = 0x20;
/// Logical blocks are 32-bit.
const LOGICAL_LIMIT: u64 = 1 << 32;

impl<S: BlockSource> Filesystem<S> {
    /// An inode to change: in use, links or not.
    fn load(&self, ino: u32) -> Result<Inode, Error> {
        self.read_inode(ino, true)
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

    /// Creates `node` as entry `name` of directory `dir` and returns it.
    pub fn create(
        &mut self,
        dir: u32,
        name: &[u8],
        node: NewNode<'_>,
        now: Time,
    ) -> Result<Inode, Error> {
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
        let is_dir = file_type == FileType::Directory;
        if is_dir {
            self.add_dir_link(&mut parent)?;
        }
        let ino = self.alloc_inode(dir, is_dir)?;
        let mut inode = self.fresh_inode(ino, file_type, node.perm, node.uid, node.gid, now)?;
        inode.flags |= inherited_flags(file_type, parent.flags);
        self.start_with(&mut inode, node.xattrs, now)?;
        inode.links = 1;
        match node.kind {
            NodeKind::Directory => {
                inode.links = 2;
                self.dir_init(&mut inode, dir)?;
            }
            NodeKind::Symlink(target) => self.set_symlink(&mut inode, target)?,
            NodeKind::CharDevice(major, minor) | NodeKind::BlockDevice(major, minor) => {
                encode_dev(&mut inode.block, major, minor);
                inode.rdev = (major, minor);
            }
            _ => {}
        }
        self.write_inode(&inode)?;
        let kind = self.dirent_type(file_type);
        self.dir_add(&mut parent, name, ino, kind)?;
        parent.mtime = now;
        parent.ctime = now;
        self.write_inode(&parent)?;
        Ok(inode)
    }

    /// Gives `inode`, which was made just now and has nothing else yet, its
    /// first attributes, or frees it if they have no room.
    fn start_with(&mut self, inode: &mut Inode, xattrs: &[Xattr], now: Time) -> Result<(), Error> {
        for Xattr { name, value } in xattrs {
            let set = self.change_xattr(inode, name, Some(value), XattrSet::Any);
            if set.is_err() {
                self.erase_inode(inode, now)?;
                return set;
            }
        }
        Ok(())
    }

    /// Frees an inode that nothing names, and its blocks.
    fn erase_inode(&mut self, inode: &mut Inode, now: Time) -> Result<(), Error> {
        self.free_contents(inode)?;
        inode.dtime = now.sec as u32;
        inode.size = 0;
        self.write_inode(inode)?;
        self.free_inode(inode.ino, inode.file_type() == FileType::Directory)
    }

    /// Stores a symlink's target: in `i_block` when it fits, else in a
    /// block of its own.
    fn set_symlink(&mut self, inode: &mut Inode, target: &[u8]) -> Result<(), Error> {
        let bs = self.sb.block_size as usize;
        if target.is_empty() || target.len() >= bs {
            return Err(Error::NameTooLong);
        }
        inode.size = target.len() as u64;
        if target.len() < BLOCK_LEN {
            inode.flags &= !EXTENTS_FL;
            inode.block = [0; BLOCK_LEN];
            inode.block[..target.len()].copy_from_slice(target);
            return Ok(());
        }
        inode.flags |= EXTENTS_FL;
        inode.block = super::inode::empty_extent_root();
        let goal = self.inode_goal(inode.ino);
        let (physical, _) = self.alloc_blocks(goal, 1)?;
        inode.blocks += self.sectors_per_block();
        self.insert_extent(
            inode,
            Extent {
                logical: 0,
                len: 1,
                physical,
                unwritten: false,
            },
        )?;
        self.block_new(physical)?[..target.len()].copy_from_slice(target);
        Ok(())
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
        let ino = self.alloc_inode(dir, false)?;
        let mut inode =
            self.fresh_inode(ino, FileType::Regular, node.perm, node.uid, node.gid, now)?;
        inode.flags |= inherited_flags(FileType::Regular, parent.flags);
        self.start_with(&mut inode, node.xattrs, now)?;
        self.write_inode(&inode)?;
        self.orphan(ino)?;
        self.load(ino)
    }

    /// Adds entry `name` of directory `dir` for inode `ino`, which is not
    /// a directory, and takes it off the orphan list if it has no other
    /// name. `NotFound` for one with no names that is not on the list.
    pub fn link(&mut self, dir: u32, name: &[u8], ino: u32, now: Time) -> Result<Inode, Error> {
        self.state()?;
        self.stamp(now)?;
        Self::check_name(name)?;
        let mut parent = self.directory(dir)?;
        let mut inode = self.load(ino)?;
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
        let kind = self.dirent_type(inode.file_type());
        self.dir_add(&mut parent, name, ino, kind)?;
        parent.mtime = now;
        parent.ctime = now;
        self.write_inode(&parent)?;
        if inode.links == 0 {
            self.unorphan(&inode)?;
            inode.dtime = 0;
        }
        inode.links += 1;
        inode.ctime = now;
        self.write_inode(&inode)?;
        Ok(inode)
    }

    /// Removes entry `name`, not a directory, from `dir` and returns the
    /// inode it named with one link fewer. At no links the caller frees it
    /// with [`Filesystem::release`] once nothing uses it, after putting it
    /// on the orphan list with [`Filesystem::orphan`] if that may take a
    /// commit.
    pub fn unlink(&mut self, dir: u32, name: &[u8], now: Time) -> Result<Inode, Error> {
        self.state()?;
        self.stamp(now)?;
        let mut parent = self.directory(dir)?;
        let entry = self.lookup(&parent, name)?.ok_or(Error::NotFound)?;
        let mut inode = self.read_inode(entry.ino, false)?;
        if inode.file_type() == FileType::Directory {
            return Err(Error::IsDir);
        }
        self.dir_remove(&mut parent, name)?;
        parent.mtime = now;
        parent.ctime = now;
        self.write_inode(&parent)?;
        inode.links -= 1;
        inode.ctime = now;
        self.write_inode(&inode)?;
        Ok(inode)
    }

    /// Removes the empty directory `name` from `dir` and returns it, with
    /// no links left; the caller frees it as after `unlink`.
    pub fn rmdir(&mut self, dir: u32, name: &[u8], now: Time) -> Result<Inode, Error> {
        self.state()?;
        self.stamp(now)?;
        let mut parent = self.directory(dir)?;
        let entry = self.lookup(&parent, name)?.ok_or(Error::NotFound)?;
        let mut child = self.read_inode(entry.ino, false)?;
        if child.file_type() != FileType::Directory {
            return Err(Error::NotDir);
        }
        if !self.dir_is_empty(&child)? {
            return Err(Error::NotEmpty);
        }
        self.dir_remove(&mut parent, name)?;
        Self::drop_dir_link(&mut parent);
        parent.mtime = now;
        parent.ctime = now;
        self.write_inode(&parent)?;
        child.links = 0;
        child.ctime = now;
        self.write_inode(&child)?;
        Ok(child)
    }

    /// Renames entry `old_name` of `old_dir` to `new_name` of `new_dir`.
    /// Returns the inode a replace took the name from, with its links
    /// lowered, for the caller to free as after `unlink` when it has none.
    /// The caller has ruled out moving a directory into itself.
    pub fn rename(
        &mut self,
        old_dir: u32,
        old_name: &[u8],
        new_dir: u32,
        new_name: &[u8],
        mode: Rename,
        now: Time,
    ) -> Result<Option<Inode>, Error> {
        self.state()?;
        self.stamp(now)?;
        Self::check_name(new_name)?;
        let same = old_dir == new_dir;
        let mut from = self.directory(old_dir)?;
        let mut to = if same {
            from.clone()
        } else {
            self.directory(new_dir)?
        };
        let source = self.lookup(&from, old_name)?.ok_or(Error::NotFound)?;
        let target = self.lookup(&to, new_name)?;
        let mut moved = self.read_inode(source.ino, false)?;
        let moved_dir = moved.file_type() == FileType::Directory;
        if let Some(target) = target {
            if target.ino == source.ino {
                return match mode.spares_target() {
                    true => Err(Error::Exists),
                    false => Ok(None),
                };
            }
        }
        match (mode, target) {
            (mode, Some(_)) if mode.spares_target() => return Err(Error::Exists),
            (Rename::Exchange, None) => return Err(Error::NotFound),
            _ => {}
        }
        let moved_kind = self.dirent_type(moved.file_type());

        if mode == Rename::Exchange {
            let target = target.expect("checked");
            let mut other = self.read_inode(target.ino, false)?;
            let other_dir = other.file_type() == FileType::Directory;
            let other_kind = self.dirent_type(other.file_type());
            if same {
                self.dir_retarget(&mut from, old_name, other.ino, other_kind)?;
                self.dir_retarget(&mut from, new_name, moved.ino, moved_kind)?;
            } else {
                self.dir_retarget(&mut from, old_name, other.ino, other_kind)?;
                self.dir_retarget(&mut to, new_name, moved.ino, moved_kind)?;
                if moved_dir {
                    self.dir_set_parent(&mut moved, new_dir)?;
                }
                if other_dir {
                    self.dir_set_parent(&mut other, old_dir)?;
                }
                match (moved_dir, other_dir) {
                    (true, false) => {
                        Self::drop_dir_link(&mut from);
                        self.add_dir_link(&mut to)?;
                    }
                    (false, true) => {
                        Self::drop_dir_link(&mut to);
                        self.add_dir_link(&mut from)?;
                    }
                    _ => {}
                }
            }
            other.ctime = now;
            self.write_inode(&other)?;
            moved.ctime = now;
            self.write_inode(&moved)?;
            from.mtime = now;
            from.ctime = now;
            self.write_inode(&from)?;
            if !same {
                to.mtime = now;
                to.ctime = now;
                self.write_inode(&to)?;
            }
            return Ok(None);
        }

        let victim = target.map(|target| self.read_inode(target.ino, false));
        let victim = victim.transpose()?;
        if let Some(victim) = &victim {
            match (moved_dir, victim.file_type() == FileType::Directory) {
                (true, false) => return Err(Error::NotDir),
                (false, true) => return Err(Error::IsDir),
                (true, true) if !self.dir_is_empty(victim)? => return Err(Error::NotEmpty),
                _ => {}
            }
        }
        // Made before any entry changes, as there may be no inode left.
        let whiteout = match mode {
            Rename::Whiteout { uid, gid, .. } => {
                let ino = self.alloc_inode(old_dir, false)?;
                let mut inode = self.fresh_inode(ino, FileType::CharDevice, 0, uid, gid, now)?;
                inode.links = 1;
                encode_dev(&mut inode.block, 0, 0);
                self.write_inode(&inode)?;
                Some(ino)
            }
            _ => None,
        };
        let mut replaced = None;
        if let Some(mut victim) = victim {
            let victim_dir = victim.file_type() == FileType::Directory;
            if same {
                self.dir_retarget(&mut from, new_name, moved.ino, moved_kind)?;
            } else {
                self.dir_retarget(&mut to, new_name, moved.ino, moved_kind)?;
            }
            if victim_dir {
                victim.links = 0;
                // The victim's `..` no longer counts toward its parent.
                if same {
                    Self::drop_dir_link(&mut from);
                } else {
                    Self::drop_dir_link(&mut to);
                }
            } else {
                victim.links -= 1;
            }
            victim.ctime = now;
            self.write_inode(&victim)?;
            replaced = Some(victim);
        } else if same {
            self.dir_add(&mut from, new_name, moved.ino, moved_kind)?;
        } else {
            self.dir_add(&mut to, new_name, moved.ino, moved_kind)?;
        }
        match whiteout {
            Some(ino) => {
                let kind = self.dirent_type(FileType::CharDevice);
                self.dir_retarget(&mut from, old_name, ino, kind)?;
            }
            None => {
                self.dir_remove(&mut from, old_name)?;
            }
        }
        if moved_dir && !same {
            self.dir_set_parent(&mut moved, new_dir)?;
            Self::drop_dir_link(&mut from);
            self.add_dir_link(&mut to)?;
        }
        moved.ctime = now;
        self.write_inode(&moved)?;
        from.mtime = now;
        from.ctime = now;
        self.write_inode(&from)?;
        if !same {
            to.mtime = now;
            to.ctime = now;
            self.write_inode(&to)?;
        }
        Ok(replaced)
    }

    /// Gives inode `ino` those of `flags` that are [`CHANGEABLE_FLAGS`].
    pub fn set_flags(&mut self, ino: u32, flags: u32, now: Time) -> Result<Inode, Error> {
        self.state()?;
        self.stamp(now)?;
        let mut inode = self.load(ino)?;
        inode.flags = inode.flags & !CHANGEABLE_FLAGS | flags & CHANGEABLE_FLAGS;
        inode.ctime = now;
        self.write_inode(&inode)?;
        Ok(inode)
    }

    /// Records that inode `ino` was read, which changes only its access time.
    pub fn accessed(&mut self, ino: u32, now: Time) -> Result<Inode, Error> {
        self.state()?;
        self.stamp(now)?;
        let mut inode = self.load(ino)?;
        inode.atime = now;
        self.write_inode(&inode)?;
        Ok(inode)
    }

    /// Changes `ino`'s permissions, owner or times, and sets its `ctime`.
    pub fn set_attr(&mut self, ino: u32, attr: Attr, now: Time) -> Result<Inode, Error> {
        self.state()?;
        self.stamp(now)?;
        let mut inode = self.load(ino)?;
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
            inode.atime = atime;
        }
        if let Some(mtime) = attr.mtime {
            inode.mtime = mtime;
        }
        inode.ctime = now;
        self.write_inode(&inode)?;
        Ok(inode)
    }

    /// Sets `ino`'s size to `size`, as on disk: a shrink frees the blocks
    /// past the new end, a growth leaves a hole. Sets `mtime` and `ctime`.
    /// The caller zeroes the rest of the last block in the file's data.
    pub fn truncate(&mut self, ino: u32, size: u64, now: Time) -> Result<Inode, Error> {
        self.state()?;
        self.stamp(now)?;
        let mut inode = self.load(ino)?;
        self.truncate_inode(&mut inode, size)?;
        inode.mtime = now;
        inode.ctime = now;
        self.write_inode(&inode)?;
        Ok(inode)
    }

    fn truncate_inode(&mut self, inode: &mut Inode, size: u64) -> Result<(), Error> {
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
        if size <= inode.size && self.has_data_blocks(inode) {
            let first = size.div_ceil(bs);
            if inode.has_extents() {
                self.remove_extents(inode, first, LOGICAL_LIMIT)?;
            } else if first == 0 {
                self.free_block_map(inode)?;
            } else {
                return Err(Error::Unsupported("block map truncate"));
            }
        }
        inode.size = size;
        Ok(())
    }

    /// Whether `inode` maps data blocks: not a fast symlink, a device or
    /// inline data.
    fn has_data_blocks(&self, inode: &Inode) -> bool {
        matches!(
            inode.file_type(),
            FileType::Regular | FileType::Directory | FileType::Symlink
        ) && !inode.is_inline()
            && (inode.has_extents() || inode.file_type() != FileType::Symlink || inode.blocks > 0)
            && !(inode.file_type() == FileType::Symlink
                && !inode.has_extents()
                && inode.size < BLOCK_LEN as u64)
    }

    /// Frees every block of a file mapped by a block map, the indirect
    /// blocks included.
    fn free_block_map(&mut self, inode: &mut Inode) -> Result<(), Error> {
        let mut blocks = Vec::new();
        for i in 0..15 {
            let pointer = le32(&inode.block, 4 * i) as u64;
            if pointer != 0 {
                let depth = i.saturating_sub(11);
                self.collect_map(pointer, depth, &mut blocks)?;
            }
        }
        for block in blocks {
            self.free_blocks(block, 1)?;
        }
        inode.block = [0; BLOCK_LEN];
        inode.blocks = 0;
        Ok(())
    }

    fn collect_map(&self, pointer: u64, depth: usize, out: &mut Vec<u64>) -> Result<(), Error> {
        if pointer <= self.sb.first_data_block as u64 || pointer >= self.sb.blocks_count {
            return Err(Error::Corrupt("block location"));
        }
        if out.len() as u64 > self.sb.blocks_count {
            return Err(Error::Corrupt("block map loop"));
        }
        out.push(pointer);
        if depth == 0 {
            return Ok(());
        }
        let node = self.read_block(pointer)?.to_vec();
        for i in 0..node.len() / 4 {
            let child = le32(&node, 4 * i) as u64;
            if child != 0 {
                self.collect_map(child, depth - 1, out)?;
            }
        }
        Ok(())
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

    /// Moves the inline data of regular file `ino` out of the inode, into
    /// a block of its own, and returns that block and the bytes the caller
    /// must write there before the next commit. `None` if the file has no
    /// inline data.
    pub fn uninline(&mut self, ino: u32, now: Time) -> Result<Option<(u64, Vec<u8>)>, Error> {
        self.state()?;
        self.stamp(now)?;
        let mut inode = self.load(ino)?;
        if !inode.is_inline() {
            return Ok(None);
        }
        let mut data = alloc::vec![0u8; inode.size as usize];
        self.read_inline(&inode, 0, &mut data)?;
        self.drop_inline_data(&mut inode)?;
        inode.flags = (inode.flags & !INLINE_DATA_FL) | EXTENTS_FL;
        inode.block = super::inode::empty_extent_root();
        if data.is_empty() {
            self.write_inode(&inode)?;
            return Ok(None);
        }
        let goal = self.inode_goal(ino);
        let (physical, _) = self.alloc_blocks(goal, 1)?;
        inode.blocks += self.sectors_per_block();
        self.insert_extent(
            &mut inode,
            Extent {
                logical: 0,
                len: 1,
                physical,
                unwritten: false,
            },
        )?;
        self.write_inode(&inode)?;
        data.resize(self.sb.block_size as usize, 0);
        Ok(Some((physical, data)))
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
        let mut inode = self.writable_file(ino)?;
        self.map_holes(&mut inode, first, count)
    }

    /// [`Filesystem::map_range`] and the inode it changed, written even
    /// when it failed partway: the tree on disk holds what it mapped.
    fn map_holes(&mut self, inode: &mut Inode, first: u64, count: u64) -> Result<Vec<Run>, Error> {
        let before = (inode.blocks, inode.block);
        let mapped = self.map_range(inode, first, count);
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
        let mut inode = self.writable_file(ino)?;
        let end = first.checked_add(count).ok_or(Error::FileTooBig)?;
        if count > 0 {
            self.mark_written(&mut inode, first, end)?;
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

    /// Regular file `ino`, which keeps its data in extents, to change.
    fn writable_file(&mut self, ino: u32) -> Result<Inode, Error> {
        self.state()?;
        let inode = self.read_inode(ino, true)?;
        if inode.file_type() != FileType::Regular || inode.is_inline() {
            return Err(Error::Invalid);
        }
        if !inode.has_extents() {
            return Err(Error::Unsupported("block map writes"));
        }
        Ok(inode)
    }

    /// Where logical blocks `first..first + count` of `inode` live, the
    /// holes among them given new, unwritten blocks. The caller writes
    /// `inode`, whose tree and block count agree whether it failed or not.
    fn map_range(&mut self, inode: &mut Inode, first: u64, count: u64) -> Result<Vec<Run>, Error> {
        let end = first
            .checked_add(count)
            .filter(|&end| end <= LOGICAL_LIMIT)
            .ok_or(Error::FileTooBig)?;
        let (extents, _) = self.load_extents(inode)?;
        let mut runs = Vec::new();
        let mut block = first;
        while block < end {
            let at = extents.partition_point(|e| e.end() <= block);
            match extents.get(at) {
                Some(e) if e.logical <= block => {
                    let len = e.end().min(end) - block;
                    runs.push(Run {
                        logical: block,
                        physical: e.physical + (block - e.logical),
                        len,
                        unwritten: e.unwritten,
                        fresh: false,
                    });
                    block += len;
                }
                next => {
                    let hole_end = next.map_or(end, |e| e.logical.min(end));
                    let mut goal = match at.checked_sub(1).and_then(|i| extents.get(i)) {
                        Some(before) => before.physical + before.len + (block - before.end()),
                        None => runs
                            .last()
                            .map_or(self.inode_goal(inode.ino), |r: &Run| r.physical + r.len),
                    }
                    .min(self.sb.blocks_count - 1);
                    while block < hole_end {
                        let (physical, len) = self.alloc_blocks(goal, hole_end - block)?;
                        let extent = Extent {
                            logical: block,
                            len,
                            physical,
                            unwritten: true,
                        };
                        if let Err(err) = self.insert_extent(inode, extent) {
                            self.free_blocks(physical, len)?;
                            return Err(err);
                        }
                        inode.blocks += len * self.sectors_per_block();
                        runs.push(Run {
                            logical: block,
                            physical,
                            len,
                            unwritten: true,
                            fresh: true,
                        });
                        block += len;
                        goal = physical + len;
                    }
                }
            }
        }
        Ok(runs)
    }

    /// Allocates unwritten blocks for the holes of regular file `ino` in
    /// bytes `offset..offset + len`, which read as zeros until written.
    /// Without `keep_size` the size grows to cover the range.
    pub fn fallocate(
        &mut self,
        ino: u32,
        offset: u64,
        len: u64,
        keep_size: bool,
        now: Time,
    ) -> Result<Inode, Error> {
        self.state()?;
        self.stamp(now)?;
        let mut inode = self.load(ino)?;
        if inode.file_type() != FileType::Regular {
            return Err(Error::Invalid);
        }
        if inode.is_inline() {
            return Err(Error::Invalid);
        }
        let end_byte = offset.checked_add(len).ok_or(Error::FileTooBig)?;
        let bs = self.sb.block_size as u64;
        let first = offset / bs;
        let end = end_byte.div_ceil(bs);
        if end > LOGICAL_LIMIT {
            return Err(Error::FileTooBig);
        }
        let (extents, _) = self.load_extents(&inode)?;
        let mapped: u64 = extents
            .iter()
            .map(|e| e.end().min(end).saturating_sub(e.logical.max(first)))
            .sum();
        let stats = self.stats();
        if end - first - mapped > stats.free_blocks - stats.uncommitted_blocks {
            return Err(Error::NoSpace);
        }
        self.map_holes(&mut inode, first, end - first)?;
        if !keep_size && end_byte > inode.size {
            inode.size = end_byte;
        }
        inode.ctime = now;
        self.write_inode(&inode)?;
        Ok(inode)
    }

    /// Frees the blocks wholly inside bytes `offset..offset + len` of
    /// regular file `ino`, leaving a hole; the size stays. The caller
    /// zeroes the partial blocks at the edges in the file's data.
    pub fn punch(&mut self, ino: u32, offset: u64, len: u64, now: Time) -> Result<Inode, Error> {
        self.state()?;
        self.stamp(now)?;
        let mut inode = self.load(ino)?;
        if inode.file_type() != FileType::Regular || inode.is_inline() {
            return Err(Error::Invalid);
        }
        let bs = self.sb.block_size as u64;
        let first = offset.div_ceil(bs);
        let end = (offset.saturating_add(len) / bs).min(LOGICAL_LIMIT);
        if first < end && inode.has_extents() {
            self.remove_extents(&mut inode, first, end)?;
        }
        inode.mtime = now;
        inode.ctime = now;
        self.write_inode(&inode)?;
        Ok(inode)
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
        let mut inode = self.load(ino)?;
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

    /// Takes a freshly loaded inode off the orphan list if it is on it.
    fn unorphan(&mut self, inode: &Inode) -> Result<(), Error> {
        let orphans = &self.state()?.orphans;
        let Some(&previous) = orphans.previous.get(&inode.ino) else {
            return Ok(());
        };
        let next = inode.dtime;
        if next != 0 && orphans.previous.get(&next) != Some(&inode.ino) {
            return Err(Error::Corrupt("orphan list"));
        }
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
    /// block and the inode itself, and takes it off the orphan list.
    pub fn release(&mut self, ino: u32, now: Time) -> Result<(), Error> {
        self.state()?;
        self.stamp(now)?;
        let mut inode = self.load(ino)?;
        if inode.links != 0 {
            return Err(Error::Invalid);
        }
        self.unorphan(&inode)?;
        self.erase_inode(&mut inode, now)
    }

    fn free_contents(&mut self, inode: &mut Inode) -> Result<(), Error> {
        if self.has_data_blocks(inode) {
            if inode.has_extents() {
                self.remove_extents(inode, 0, LOGICAL_LIMIT)?;
            } else {
                self.free_block_map(inode)?;
            }
        }
        self.release_xattr_block(inode)?;
        Ok(())
    }

    /// Indexes the list on disk, rejecting cycles.
    pub(super) fn orphan_chain(&self) -> Result<Orphans, Error> {
        let mut chain = Orphans {
            head: self.sb.last_orphan,
            ..Orphans::default()
        };
        let mut previous = 0;
        let mut ino = chain.head;
        while ino != 0 {
            if ino > self.sb.inodes_count || chain.previous.insert(ino, previous).is_some() {
                return Err(Error::Corrupt("orphan list"));
            }
            previous = ino;
            ino = self.load(ino)?.dtime;
        }
        Ok(chain)
    }

    /// Frees the inodes a crash left on the orphan list, or cuts those
    /// that still have links to their size, as Linux does at mount.
    pub(crate) fn release_orphans(&mut self) -> Result<(), Error> {
        let now = self.state()?.now;
        loop {
            let ino = self.state()?.orphans.head;
            if ino == 0 {
                break;
            }
            let inode = self.load(ino)?;
            if inode.links == 0 {
                self.release(ino, now)?;
            } else {
                let mut inode = inode;
                let size = inode.size;
                self.unorphan(&inode)?;
                inode = self.load(ino)?;
                self.truncate_inode(&mut inode, size)?;
                inode.dtime = 0;
                self.write_inode(&inode)?;
            }
        }
        Ok(())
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

impl<S: BlockSource> Filesystem<S> {
    /// Frees the inodes Linux left in the orphan file when it crashed, or
    /// cuts those that still have links to their size, empties the file
    /// and clears `orphan_present`, as Linux does at mount. This writer
    /// keeps its own orphans on the superblock's list.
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
        let mut orphans = Vec::new();
        for logical in 0..blocks {
            let physical = self
                .map(&file, logical)?
                .physical
                .ok_or(Error::Corrupt("orphan file hole"))?;
            let found: Vec<u32> = {
                let block = self.read_block(physical)?;
                if le32(&block, block_size - ORPHAN_TAIL_LEN) != ORPHAN_BLOCK_MAGIC {
                    return Err(Error::Corrupt("orphan file block magic"));
                }
                (0..slots)
                    .map(|slot| le32(&block, slot * 4))
                    .filter(|&orphan| orphan != 0)
                    .collect()
            };
            if found.is_empty() {
                continue;
            }
            orphans.extend(found);
            let block = self.block_mut(physical)?;
            block[..slots * 4].fill(0);
            if self.sb.csum_seed.is_some() {
                let mut sum = crate::crc::crc32c(file.csum_seed, &physical.to_le_bytes());
                let block = self.block_mut(physical)?;
                sum = crate::crc::crc32c(sum, &block[..slots * 4]);
                set32(block, block_size - 4, sum);
            }
        }
        let now = self.state()?.now;
        for orphan in orphans {
            if orphan > self.sb.inodes_count || orphan == ino {
                return Err(Error::Corrupt("orphan file entry"));
            }
            let mut inode = self.load(orphan)?;
            if inode.links == 0 {
                self.release(orphan, now)?;
            } else {
                let size = inode.size;
                self.truncate_inode(&mut inode, size)?;
                self.write_inode(&inode)?;
            }
        }
        let sb = self.sb_mut()?;
        let ro_compat = le32(sb, 0x64) & !RO_COMPAT_ORPHAN_PRESENT;
        set32(sb, 0x64, ro_compat);
        Ok(())
    }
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
