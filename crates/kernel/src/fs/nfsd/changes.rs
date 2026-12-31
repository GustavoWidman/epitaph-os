//! What requests change: the names of files, their attributes and their data.
//!
//! Unless an export is `async`, a change of names or attributes is on the disk
//! before its answer. One change of a filesystem takes all those before it
//! along, so what several clients do at once goes to the disk together.

use alloc::sync::Arc;

use abi::{AtFlags, Errno, OpenFlags, Timespec, WatchMask, AT_FDCWD};
use cred::Cred;
use nfs::{
    attr::{Bitmap, Changes, NewTime},
    ops::{share, New, Stable, Verifier},
    xdr::View,
};
use nfsd::{error::status, export::flag, serve::Host, serve::Written, Outcome, Status};
use vfs::{Dev, FdTable, FsContext, NodeKind, OpenFile, TimeSet};

use super::files::{fsid_of, File, Files};
use crate::fs::vfs;

/// The flags of an open for what [`share`] says. Nobody waits here for a program
/// to give up a lease.
pub fn flags_for(access: u32) -> OpenFlags {
    let mode = match access & share::BOTH {
        share::READ => OpenFlags::O_RDONLY,
        share::WRITE => OpenFlags::O_WRONLY,
        _ => OpenFlags::O_RDWR,
    };
    mode | OpenFlags::O_NONBLOCK
}

fn time_set(time: NewTime) -> TimeSet {
    match time {
        NewTime::Now => TimeSet::Now,
        NewTime::At(time) => TimeSet::At(Timespec {
            tv_sec: time.seconds,
            tv_nsec: time.nanoseconds.into(),
        }),
    }
}

/// Takes away what a file would run with, before and after somebody writes to
/// it.
fn shed(open: &OpenFile, cred: &Cred) -> Outcome<()> {
    match open.path() {
        Some(path) if open.writes_privileged() => path.shed_privileges(cred).map_err(status),
        _ => Ok(()),
    }
}

impl Files<'_> {
    /// Whether the caller may change anything in the export of a file.
    pub fn check_change(&self, file: &File) -> Outcome<()> {
        let is_fixed = file.export.has(flag::ROOT)
            || self.flags(&file.export) & flag::READ_ONLY != 0
            || file.path.read_only();
        match is_fixed {
            true => Err(Status::ROFS),
            false => Ok(()),
        }
    }

    /// Whether something can go from one file to another as within a filesystem,
    /// for clients and for the caller, who has the same rights in both.
    fn check_same(&self, one: &File, other: &File) -> Outcome<()> {
        let creds = [self.cred(&one.export)?, self.cred(&other.export)?];
        let is_same = Arc::ptr_eq(&creds[0], &creds[1]) && fsid_of(one) == fsid_of(other);
        match is_same {
            true => Ok(()),
            false => Err(Status::XDEV),
        }
    }

    /// Does something as the caller, who stands in `directory`.
    fn within<T>(
        &self,
        directory: &File,
        umask: u32,
        work: impl FnOnce(&vfs::Caller<'_>) -> vfs::Result<T>,
    ) -> Outcome<T> {
        let context = FsContext::new(directory.path.clone());
        context.set_umask(umask);
        let caller = vfs::Caller {
            fs: &context,
            files: &FdTable::new(1),
            cred: &self.cred(&directory.export)?,
        };
        work(&caller).map_err(status)
    }

    /// Has what was changed of names and attributes be on the disk, if the
    /// export is not `async`.
    fn settle(&self, file: &File) -> Outcome<()> {
        if file.export.has(flag::ASYNC) {
            return Ok(());
        }
        // A filesystem here that has a disk commits the changes of all its files
        // with an fsync of any directory, which has no data to write besides.
        let root = file.path.filesystem_root();
        root.inode().fsync(false).map_err(status)
    }

    /// Opens a file that the caller may open.
    pub fn open_any(&self, file: &File, access: u32) -> Outcome<Arc<OpenFile>> {
        let cred = self.cred(&file.export)?;
        let open = vfs().open_unheard(&cred, file.path.clone(), flags_for(access));
        open.map_err(status)
    }

    /// Gives a file all of `changes` but a size.
    fn give(&self, file: &File, changes: &Changes) -> Outcome<()> {
        let (path, cred) = (&file.path, self.cred(&file.export)?);
        // A new owner takes bits of the mode away.
        if changes.owner.or(changes.group).is_some() {
            path.chown(&cred, changes.owner, changes.group)
                .map_err(status)?;
        }
        if let Some(mode) = changes.mode {
            if path.file_type() == vfs::FileType::Symlink {
                return Err(Status::INVAL);
            }
            path.chmod(&cred, mode).map_err(status)?;
        }
        let times = [changes.accessed, changes.modified].map(|time| time.map(time_set));
        if let [None, None] = times {
            return Ok(());
        }
        let [accessed, modified] = times;
        path.set_times(&cred, accessed, modified).map_err(status)
    }

    fn cut(&self, file: &File, open: &OpenFile, size: u64) -> Outcome<()> {
        let size = i64::try_from(size).map_err(|_| Status::FBIG)?;
        shed(open, &*self.cred(&file.export)?)?;
        open.truncate(size).map_err(status)
    }

    /// Makes something with a new name.
    fn make_any(
        &self,
        directory: &File,
        name: &[u8],
        kind: NodeKind<'_>,
        changes: &Changes,
    ) -> Outcome<File> {
        if let Err(status) = self.check_change(directory) {
            // Whoever asks for what is there already hears that.
            return Err(match self.look_up(directory, name) {
                Ok(_) => Status::EXIST,
                Err(_) => status,
            });
        }
        let mode = changes.mode.map(|mode| (mode, 0));
        let (mode, umask) = changes.mode_and_umask.or(mode).unwrap_or_default();
        let path = self.within(directory, umask, |caller| {
            vfs().make_at(caller, AT_FDCWD, name, kind, mode)
        })?;
        self.file(path, directory.export.clone())
    }

    /// Does what is left to do for a file that was just made. If that fails
    /// there is no such file.
    fn finish<T>(
        &self,
        directory: &File,
        name: &[u8],
        file: &File,
        changes: &Changes,
        work: impl FnOnce() -> Outcome<T>,
    ) -> Outcome<T> {
        let has_owner = changes.owner.or(changes.group).is_some();
        let is_link = file.path.file_type() == vfs::FileType::Symlink;
        let rest = Changes {
            // It was made with this one.
            mode: changes.mode.filter(|_| has_owner && !is_link),
            ..*changes
        };
        let done = self
            .give(file, &rest)
            .and_then(|()| work())
            .and_then(|done| self.settle(file).map(|()| done));
        if done.is_err() {
            // The first error is what the client hears of.
            let _ = self.take_away(directory, name);
        }
        done
    }

    fn take_away(&self, directory: &File, name: &[u8]) -> Outcome<()> {
        let is_directory = directory.path.entry(name).is_ok_and(|path| path.is_dir());
        let flags = match is_directory {
            true => AtFlags::AT_REMOVEDIR,
            false => AtFlags::empty(),
        };
        self.within(directory, 0, |caller| {
            vfs().unlinkat(caller, AT_FDCWD, name, flags)
        })
    }

    pub fn make_file(
        &self,
        directory: &File,
        name: &[u8],
        changes: &Changes,
        access: u32,
    ) -> Outcome<(File, Arc<OpenFile>, Bitmap)> {
        let file = self.make_any(directory, name, NodeKind::Regular, changes)?;
        let open = self.finish(directory, name, &file, changes, || {
            if let Some(size) = changes.size.filter(|&size| size > 0) {
                self.cut(&file, &*self.open_any(&file, share::WRITE)?, size)?;
            }
            self.open_any(&file, access)
        })?;
        Ok((file, open, changes.bitmap()))
    }

    pub fn make_other(
        &self,
        directory: &File,
        name: &[u8],
        new: New<'_>,
        changes: &Changes,
    ) -> Outcome<(File, Bitmap)> {
        let kind = match new {
            New::Directory => NodeKind::Directory,
            New::Link(target) => NodeKind::Symlink { target },
            New::BlockDevice(major, minor) => NodeKind::BlockDevice(Dev::new(major, minor)),
            New::CharacterDevice(major, minor) => NodeKind::CharDevice(Dev::new(major, minor)),
            New::Socket => NodeKind::Socket,
            New::Fifo => NodeKind::Fifo,
        };
        let file = self.make_any(directory, name, kind, changes)?;
        self.finish(directory, name, &file, changes, || Ok(()))?;
        Ok((file, changes.bitmap()))
    }

    pub fn link_file(&self, file: &File, directory: &File, name: &[u8]) -> Outcome<()> {
        self.check_change(directory)?;
        self.check_same(file, directory)?;
        self.within(directory, 0, |caller| {
            vfs().link_at(caller, &file.path, AT_FDCWD, name)
        })?;
        self.settle(directory)
    }

    pub fn remove_name(&self, directory: &File, name: &[u8]) -> Outcome<()> {
        self.check_change(directory)?;
        self.take_away(directory, name)?;
        self.settle(directory)
    }

    pub fn move_name(&self, from: (&File, &[u8]), to: (&File, &[u8])) -> Outcome<()> {
        let ((source, name), (target, new_name)) = (from, to);
        self.check_change(source)?;
        self.check_change(target)?;
        self.check_same(source, target)?;
        self.within(target, 0, |caller| {
            let place = OpenFile::naming(source.path.clone(), None);
            let place = caller.files.insert(place, false)?;
            vfs().renameat2(caller, place, name, AT_FDCWD, new_name, 0)
        })?;
        self.settle(target)
    }

    pub fn set_attributes(
        &self,
        file: &File,
        open: Option<&Arc<OpenFile>>,
        changes: &Changes,
    ) -> Outcome<()> {
        self.check_change(file)?;
        if let Some(size) = changes.size {
            let open = match open {
                Some(open) => open.clone(),
                None => self.open(file, share::WRITE, true)?,
            };
            self.cut(file, &open, size)?;
        }
        self.give(file, changes)?;
        self.settle(file)
    }

    pub fn write_data(
        &self,
        file: &File,
        open: &OpenFile,
        offset: u64,
        data: View<'_>,
        stable: Stable,
    ) -> Outcome<Written> {
        self.check_change(file)?;
        let cred = self.cred(&file.export)?;
        let verifier = self.server.losses.verifier(file.path.filesystem())?;
        let sync = match stable {
            _ if file.export.has(flag::ASYNC) => OpenFlags::empty(),
            Stable::No => OpenFlags::empty(),
            Stable::Data => OpenFlags::O_DSYNC,
            Stable::File => OpenFlags::O_SYNC,
        };
        shed(open, &cred)?;
        let count = write_all(open, open.flags() | sync, offset, data)?;
        shed(open, &cred)?;
        self.server.nfsd.counts.written.add(count);
        if count > 0 {
            file.path.tell(WatchMask::IN_MODIFY);
        }
        Ok(Written {
            count: u32::try_from(count).map_err(|_| Status::SERVERFAULT)?,
            stable,
            verifier,
        })
    }

    /// Has all data of a file be safe, whichever part of it the client asks for:
    /// it seldom is less.
    pub fn commit_data(&self, file: &File) -> Outcome<Verifier> {
        self.check_change(file)?;
        let filesystem = file.path.filesystem();
        if !file.export.has(flag::ASYNC) {
            let inode = file.path.inode();
            inode.fsync_told(true, &inode.told()).map_err(status)?;
        }
        // If something was lost before that, this says so.
        self.server.losses.verifier(filesystem)
    }
}

/// Writes all of `data`, or up to where that fails.
fn write_all(open: &OpenFile, flags: OpenFlags, offset: u64, data: View<'_>) -> Outcome<usize> {
    let mut done = 0;
    while done < data.len() {
        let mut rest = data;
        rest.split_front(done);
        let at = offset.saturating_add(done as u64);
        let at = i64::try_from(at).map_err(|_| Status::FBIG)?;
        let mut fill = |from: usize, room: &mut [u8]| {
            let mut rest = rest;
            rest.split_front(from);
            rest.split_front(room.len()).copy_to(room);
            Ok(room.len())
        };
        let written = match open.pwrite_from(flags, rest.len(), at, &mut fill) {
            Some(written) => written,
            None => {
                let bytes = rest.to_vec().map_err(|_| Status::DELAY)?;
                open.pwrite_as(flags, &bytes, at)
            }
        };
        match written {
            Ok(0) => return Err(status(Errno::EIO)),
            Ok(count) => done += count,
            Err(_) if done > 0 => break,
            Err(error) => return Err(status(error)),
        }
    }
    Ok(done)
}
