//! Copying files of the lower layers to the upper one, before they change.
//!
//! A copy gets its name in the upper layer once it is complete, with one
//! change of one directory: a regular file is made without a name and then
//! linked, anything else made in the work directory and then moved. Whatever
//! stops the machine before that leaves the old file, and the next mount
//! empties the work directory.

use alloc::vec::Vec;

use vfs::{
    AclKind, Acls, Errno, FileType, FileUsage, Inode, Metadata, NewNode, NodeKind, RenameMode,
    Result, SetAttr, TimeSet, WriteAt,
};

use crate::{
    layer::Real,
    marks::{Extra, Mark, Seen},
    node::{Came, Node, Place},
    options::{Durable, Verity},
    shared::Shared,
};

/// The attribute with the capabilities of a program, which a write takes
/// away.
const FILE_CAPS: &[u8] = b"security.capability";

/// The most data copied in one step.
const STEP: u64 = 1 << 20;

/// What of a file must be in the upper layer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Want {
    /// The file, whether with its data or not.
    Attributes,
    Data,
    /// The file without its data, which goes away next.
    Nothing,
}

impl Node {
    /// The file in the upper layer, if what is wanted of it is there.
    fn raised(&self, want: Want) -> Option<Real> {
        let body = self.body();
        let enough = body.whole || want == Want::Attributes;
        body.upper.clone().filter(|_| enough)
    }

    /// Copies the file up, after the directories it is in, unless it is
    /// there, and returns the copy.
    pub fn raise(&self, want: Want) -> Result<Real> {
        if let Some(upper) = self.raised(want) {
            return Ok(upper);
        }
        self.shared.writable()?;
        if self.file_type == FileType::Regular {
            self.find_data()?;
        }
        loop {
            if let Some(upper) = self.raised(want) {
                return Ok(upper);
            }
            let mut above = Vec::new();
            let mut place = self.place();
            while let Some(Place { dir, .. }) = place {
                if dir.body().upper.is_some() {
                    break;
                }
                place = dir.place();
                above.push(dir);
            }
            for dir in above.iter().rev() {
                dir.raise_one(Want::Attributes)?;
            }
            self.raise_one(want)?;
        }
    }

    /// Copies the file itself up. Does nothing if the directory it is in is
    /// not up, because the file was moved meanwhile.
    fn raise_one(&self, want: Want) -> Result<()> {
        let _raising = self.raising.lock();
        if self.raised(want).is_some() {
            return Ok(());
        }
        // No lease may remain on the old data when existing descriptions
        // switch to the upper inode. A normal writing open has already
        // waited for conflicting leases before reaching this lock.
        if self.file_type == FileType::Regular {
            return FileUsage::while_copying(&self.body().data()?.inode, || self.copy(want));
        }
        self.copy(want)
    }

    fn copy(&self, want: Want) -> Result<()> {
        let shared = &self.shared;
        let body = self.body();
        if let Some(upper) = &body.upper {
            return FileUsage::while_copying(&upper.inode, || self.fill(upper, want));
        }
        let below = &body.lower[0];
        let meta = below.metadata();
        if !shared.ns.names(meta.uid, meta.gid) {
            return Err(Errno::EOVERFLOW);
        }
        let regular = meta.file_type == FileType::Regular;
        let hollow = regular
            && want == Want::Attributes
            && shared.config.metacopy
            && shared.config.verity != Verity::Require;
        let to_index = shared.index.is_some() && !meta.is_dir() && meta.nlink > 1;
        // Of a file with more names than this one the others stay what they
        // are: it is another file from here on.
        let stays = meta.is_dir() || meta.nlink == 1 || to_index;
        let origin = shared.origin_of(below).filter(|_| stays);

        let target;
        let node = NewNode {
            kind: match meta.file_type {
                FileType::Regular => NodeKind::Regular,
                FileType::Directory => NodeKind::Directory,
                FileType::Symlink => {
                    target = below.inode.readlink()?;
                    NodeKind::Symlink { target: &target }
                }
                FileType::CharDevice => NodeKind::CharDevice(meta.rdev),
                FileType::BlockDevice => NodeKind::BlockDevice(meta.rdev),
                FileType::Fifo => NodeKind::Fifo,
                FileType::Socket => NodeKind::Socket,
            },
            perm: meta.perm,
            uid: meta.uid,
            gid: meta.gid,
            acls: Acls::default(),
        };
        let node = shared.writable()?.owned(node)?;
        let (temporary, copy) = match regular {
            true => {
                let work = shared.writable()?;
                // One that lost its name gets none back.
                let linkable = self.place().is_some() || to_index;
                (None, work.at(work.inode.unnamed(node, linkable)?))
            }
            false => {
                let (name, copy) = shared.make(node)?;
                (Some(name), copy)
            }
        };
        let install = || {
            let size = match want {
                Want::Nothing => 0,
                _ => meta.size,
            };
            if regular && !hollow && size > 0 {
                copy_data(&*body.data()?.inode, &*copy.inode, size)?;
                if shared.config.durable == Durable::Auto {
                    copy.inode.fsync(false)?;
                }
            }
            copy_attributes(shared, below, &copy)?;
            if stays {
                shared.set_origin(&copy, origin.as_ref())?;
            }
            if hollow {
                shared.set_mark(&copy, Mark::Metacopy, b"", Err(Errno::EOPNOTSUPP))?;
            }
            copy.inode.setattr(&SetAttr {
                size: regular.then_some(size),
                atime: Some(TimeSet::At(meta.atime)),
                mtime: Some(TimeSet::At(meta.mtime)),
                ..SetAttr::default()
            })?;
            if shared.config.durable == Durable::Strict && (regular || meta.is_dir()) {
                copy.inode.fsync(false)?;
            }
            let index_name = origin.as_ref().filter(|_| to_index);
            let index_name = index_name.map(|origin| origin.index_name());
            self.install(
                &copy,
                temporary.as_deref(),
                index_name.as_deref(),
                &meta,
                || {
                    self.update(|body| {
                        body.upper = Some(copy.clone());
                        body.whole = !hollow;
                        body.came = stays.then(|| Came::from(below));
                        body.indexed = index_name.as_ref().map(|_| meta.nlink);
                    });
                },
            )
        };
        // Once linked the upper file can be opened directly, before
        // update() has moved all the overlay's open counts to it.
        let raised = if regular {
            FileUsage::while_copying(&copy.inode, install)
        } else {
            install()
        };
        if let (Some(name), true) = (&temporary, self.body().upper.is_none()) {
            shared.clean(name);
        }
        if self.body().upper.is_some() {
            shared.found_by(&self.this()?);
        }
        raised
    }

    /// Gives the finished `copy`, entry `temporary` of the work directory or
    /// a file without a name, its name in the upper layer, and calls `done`.
    fn install(
        &self,
        copy: &Real,
        temporary: Option<&[u8]>,
        index_name: Option<&[u8]>,
        below: &Metadata,
        done: impl FnOnce(),
    ) -> Result<()> {
        let shared = &self.shared;
        let _changes = shared.changes.lock();
        let work = shared.writable()?;
        let name_in = |dir: &Real, name: &[u8]| match temporary {
            None => dir.inode.link(name, &copy.inode),
            Some(temporary) => {
                let mode = RenameMode::NoReplace;
                work.inode.rename(temporary, &dir.inode, name, mode)
            }
        };
        let place = self.place();
        if let (Some(index_name), Some(index)) = (index_name, &shared.index) {
            name_in(index, index_name)?;
            done();
            shared.note_links(copy, below.nlink)?;
            return match place {
                Some(place) => self.link_up(&place.dir, &place.name),
                None => Ok(()),
            };
        }
        let Some(Place { dir, name }) = place else {
            // Whoever has it open changes a file that is in no directory.
            if let Some(temporary) = temporary {
                match below.is_dir() {
                    true => work.inode.rmdir(temporary)?,
                    false => work.inode.unlink(temporary)?,
                }
            }
            done();
            return Ok(());
        };
        let Some(above) = dir.body().upper.clone() else {
            return Ok(());
        };
        dir.mark_impure(&above)?;
        let times = above.metadata();
        name_in(&above, &name)?;
        restore_times(&above, &times);
        done();
        dir.relist(&name, Some(self.file_type));
        Ok(())
    }

    /// Makes `name` in the upper directory of `dir` a name of this file of
    /// the index, which it is in the overlay, if it is none there. The
    /// caller holds [`Shared::changes`].
    pub fn link_up(&self, dir: &Node, name: &[u8]) -> Result<()> {
        let shared = &self.shared;
        let (body, above) = (self.body(), dir.body().upper.clone());
        let (Some(links), Some(upper), Some(above)) = (body.indexed, &body.upper, above) else {
            return Ok(());
        };
        if above.child(name, None)?.is_some() {
            return Ok(());
        }
        dir.mark_impure(&above)?;
        if let Some(below) = body.lower.first() {
            let more = links.wrapping_sub(below.metadata().nlink) as i32;
            let mark = Extra::OfLower(more).encode();
            shared.set_mark(upper, Mark::Nlink, &mark, Ok(()))?;
        }
        let times = above.metadata();
        above.inode.link(name, &upper.inode)?;
        restore_times(&above, &times);
        shared.note_links(upper, links)
    }

    /// Copies the data of a file up whose attributes are up.
    fn fill(&self, upper: &Real, want: Want) -> Result<()> {
        let size = upper.metadata().size;
        if want == Want::Data && size > 0 {
            let caps = upper.inode.getxattr(FILE_CAPS).ok();
            let meta = upper.metadata();
            copy_data(&*self.body().data()?.inode, &*upper.inode, size)?;
            upper.inode.setattr(&SetAttr {
                mtime: Some(TimeSet::At(meta.mtime)),
                ..SetAttr::default()
            })?;
            if let Some(caps) = caps {
                upper.inode.setxattr(FILE_CAPS, &caps, 0)?;
            }
            if self.shared.syncs() {
                upper.inode.fsync(false)?;
            }
        }
        self.shared.drop_mark(upper, Mark::Metacopy)?;
        self.update(|body| body.whole = true);
        Ok(())
    }

    /// Notes that the directory, whose file in the upper layer is `upper`,
    /// may have entries that came from below.
    pub fn mark_impure(&self, upper: &Real) -> Result<()> {
        if self.body().impure {
            return Ok(());
        }
        self.shared.set_mark(upper, Mark::Impure, b"y", Ok(()))?;
        self.update(|body| body.impure = true);
        Ok(())
    }
}

impl Shared {
    /// Writes down that `real`, a file of the index, has `links` names in
    /// the overlay.
    pub fn note_links(&self, real: &Real, links: u32) -> Result<()> {
        let more = links.wrapping_sub(real.metadata().nlink) as i32;
        self.set_mark(real, Mark::Nlink, &Extra::OfUpper(more).encode(), Ok(()))
    }
}

/// Sets the times of a directory back to those in `meta`, after a change
/// that nobody made who uses the overlay.
pub fn restore_times(dir: &Real, meta: &Metadata) {
    let _ = dir.inode.setattr(&SetAttr {
        atime: Some(TimeSet::At(meta.atime)),
        mtime: Some(TimeSet::At(meta.mtime)),
        ..SetAttr::default()
    });
}

/// Copies the first `size` bytes of a file, but for its holes.
fn copy_data(from: &dyn Inode, to: &dyn Inode, size: u64) -> Result<()> {
    let mut at = 0;
    while at < size {
        let Some(data) = from.next_data(at)? else {
            break;
        };
        at = data.start.max(at);
        let end = data.end.min(size);
        while at < end {
            let len = (end - at).min(STEP) as usize;
            let mut to_at = at;
            let copied = from.read_to(at, len, &mut |bytes| {
                let (written, next) = to.write_at(WriteAt::Offset(to_at), bytes)?;
                to_at = next;
                Ok(written)
            })?;
            if copied == 0 {
                // It is shorter than it was.
                return Ok(());
            }
            at += copied as u64;
        }
    }
    Ok(())
}

/// Copies the extended attributes of `from`, but for those of the overlay,
/// and its access control lists.
fn copy_attributes(shared: &Shared, from: &Real, to: &Real) -> Result<()> {
    let names = match from.inode.listxattr() {
        Err(Errno::EOPNOTSUPP) => return Ok(()),
        names => names?,
    };
    for name in names
        .split(|&byte| byte == 0)
        .filter(|name| !name.is_empty())
    {
        let hidden = name.starts_with(b"trusted.") && !shared.trusted;
        if hidden || shared.prefix.seen(name) == Seen::Hidden {
            continue;
        }
        if let Some(kind) = AclKind::of_xattr(name) {
            to.set_acl(kind, from.acl(kind)?, true)?;
            continue;
        }
        let value = from.inode.getxattr(name)?;
        match to.inode.setxattr(name, &value, 0) {
            Err(Errno::EOPNOTSUPP) if !decides_access(name) => {}
            set => set?,
        }
    }
    Ok(())
}

/// Whether attribute `name` says what a file or its user may do, so that a
/// copy without it is another file.
fn decides_access(name: &[u8]) -> bool {
    name.starts_with(b"security.")
}
