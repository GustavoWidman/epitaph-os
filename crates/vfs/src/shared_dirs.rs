//! What somebody else's entry in a directory that many may write, such as
//! `/tmp`, cannot be used for: it may have been put there for a program that
//! expects one of its own. `/proc/sys/fs/protected_*` turn the rules on.

use core::sync::atomic::{AtomicU32, Ordering};

use cred::Cred;

use crate::idmap::NOBODY;
use crate::{Access, Errno, FileType, Metadata, Path, Result, S_ISGID, S_ISUID, S_ISVTX};

const OTHERS_WRITE: u32 = 0o002;
const GROUP_WRITES: u32 = 0o020;
const GROUP_RUNS: u32 = 0o010;

/// 1: a symlink at the end of a path is followed in a sticky directory that
/// everybody may write only for its owner, or if it is the directory's owner's.
pub static PROTECTED_SYMLINKS: AtomicU32 = AtomicU32::new(0);
/// 1: somebody else's file gets another name only from those who may read and
/// write it, and only if it is a regular one that gives nobody rights.
pub static PROTECTED_HARDLINKS: AtomicU32 = AtomicU32::new(0);
/// 1: `O_CREAT` does not open a FIFO in a sticky directory that everybody may
/// write unless it is the caller's or the directory's owner's. 2: nor in one
/// that only the group may.
pub static PROTECTED_FIFOS: AtomicU32 = AtomicU32::new(0);
/// What [`PROTECTED_FIFOS`] is for FIFOs, for regular files.
pub static PROTECTED_REGULAR: AtomicU32 = AtomicU32::new(0);

/// Whether `file` belongs to neither the caller nor the owner of `dir`, which
/// holds it.
fn is_strange(cred: &Cred, dir: &Metadata, file: &Metadata) -> bool {
    file.uid != cred.fsuid && (file.uid != dir.uid || file.uid == NOBODY)
}

/// `EACCES` if the symlink `link` in `dir`, which the path ends with, is not to
/// be followed.
pub(crate) fn may_follow(cred: &Cred, dir: &Path, link: &Path) -> Result<()> {
    if PROTECTED_SYMLINKS.load(Ordering::Relaxed) == 0 {
        return Ok(());
    }
    if !dir.inode().heeds_sticky() {
        return Ok(());
    }
    let dir = dir.metadata();
    let is_shared = dir.perm & (S_ISVTX | OTHERS_WRITE) == S_ISVTX | OTHERS_WRITE;
    match is_shared && is_strange(cred, &dir, &link.metadata()) {
        true => Err(Errno::EACCES),
        false => Ok(()),
    }
}

/// `EACCES` if `file`, which was in `dir` already, is not to be opened by a
/// caller that would have created it.
pub(crate) fn may_open_instead(cred: &Cred, dir: &Path, file: &Path) -> Result<()> {
    let level = match file.file_type() {
        FileType::Directory => return Ok(()),
        FileType::Regular => PROTECTED_REGULAR.load(Ordering::Relaxed),
        FileType::Fifo => PROTECTED_FIFOS.load(Ordering::Relaxed),
        _ => 1,
    };
    if level == 0 || !dir.inode().heeds_sticky() {
        return Ok(());
    }
    let dir = dir.metadata();
    let is_shared = dir.perm & S_ISVTX != 0
        && (dir.perm & OTHERS_WRITE != 0 || dir.perm & GROUP_WRITES != 0 && level >= 2);
    match is_shared && is_strange(cred, &dir, &file.metadata()) {
        true => Err(Errno::EACCES),
        false => Ok(()),
    }
}

/// `EPERM` if `file` is not to get another name from `cred`.
pub(crate) fn may_link(cred: &Cred, file: &Path) -> Result<()> {
    let meta = file.metadata();
    if meta.lacks_owner() {
        return Err(Errno::EOVERFLOW);
    }
    if PROTECTED_HARDLINKS.load(Ordering::Relaxed) == 0 || meta.owned_by(cred) {
        return Ok(());
    }
    let gives_rights =
        meta.perm & S_ISUID != 0 || meta.perm & (S_ISGID | GROUP_RUNS) == S_ISGID | GROUP_RUNS;
    let is_safe = meta.file_type == FileType::Regular
        && !gives_rights
        && file.access(cred, Access::READ | Access::WRITE).is_ok();
    match is_safe {
        true => Ok(()),
        false => Err(Errno::EPERM),
    }
}
