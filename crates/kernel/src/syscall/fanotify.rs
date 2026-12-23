//! `fanotify_init` and `fanotify_mark`, for events of files. Those that wait
//! for a program's answer do not exist, as in a Linux built without them.

use abi::{AtFlags, Errno, FanFlags, FanMarkFlags, FanMask, OpenFlags, Personality};
use cred::Capability;
use vfs::{notify::Extent, Access, OpenFile, Path};

use super::{attr, read_path, with_caller, Result};
use crate::{fanotify::Fanotify, fs::vfs, process};

/// Every flag that says how events name files.
const BY_HANDLE: FanFlags = FanFlags(
    FanFlags::FAN_REPORT_FID.0
        | FanFlags::FAN_REPORT_DIR_FID.0
        | FanFlags::FAN_REPORT_NAME.0
        | FanFlags::FAN_REPORT_TARGET_FID.0,
);

const CLASS: FanFlags = FanFlags(FanFlags::FAN_CLASS_CONTENT.0 | FanFlags::FAN_CLASS_PRE_CONTENT.0);

/// What only an administrator of the whole system may ask for.
const PRIVILEGED: FanFlags = FanFlags(
    CLASS.0
        | FanFlags::FAN_REPORT_TID.0
        | FanFlags::FAN_REPORT_PIDFD.0
        | FanFlags::FAN_REPORT_FD_ERROR.0
        | FanFlags::FAN_UNLIMITED_QUEUE.0
        | FanFlags::FAN_UNLIMITED_MARKS.0,
);

const KNOWN: FanFlags =
    FanFlags(PRIVILEGED.0 | BY_HANDLE.0 | FanFlags::FAN_CLOEXEC.0 | FanFlags::FAN_NONBLOCK.0);

/// How the files may be opened that events come with.
const FILE_FLAGS: OpenFlags = OpenFlags(
    OpenFlags::O_ACCMODE.0
        | OpenFlags::O_APPEND.0
        | OpenFlags::O_NONBLOCK.0
        | OpenFlags::O_SYNC.0
        | OpenFlags::O_DSYNC.0
        | OpenFlags::O_CLOEXEC.0
        | OpenFlags::O_LARGEFILE.0
        | OpenFlags::O_NOATIME.0,
);

/// What happens to a file that is open, or opened: a descriptor tells of it.
const OF_OPEN: FanMask = FanMask(
    FanMask::FAN_ACCESS.0
        | FanMask::FAN_MODIFY.0
        | FanMask::FAN_CLOSE_WRITE.0
        | FanMask::FAN_CLOSE_NOWRITE.0
        | FanMask::FAN_OPEN.0
        | FanMask::FAN_OPEN_EXEC.0,
);

/// What happens to the entries of a directory.
const OF_ENTRIES: FanMask = FanMask(
    FanMask::FAN_CREATE.0
        | FanMask::FAN_DELETE.0
        | FanMask::FAN_MOVED_FROM.0
        | FanMask::FAN_MOVED_TO.0
        | FanMask::FAN_RENAME.0,
);

/// Which files an event is wanted for.
const MODIFIERS: FanMask = FanMask(FanMask::FAN_ONDIR.0 | FanMask::FAN_EVENT_ON_CHILD.0);

const EVENTS: FanMask = FanMask(
    OF_OPEN.0
        | OF_ENTRIES.0
        | MODIFIERS.0
        | FanMask::FAN_ATTRIB.0
        | FanMask::FAN_DELETE_SELF.0
        | FanMask::FAN_MOVE_SELF.0
        | FanMask::FAN_FS_ERROR.0,
);

const COMMAND: FanMarkFlags = FanMarkFlags(
    FanMarkFlags::FAN_MARK_ADD.0 | FanMarkFlags::FAN_MARK_REMOVE.0 | FanMarkFlags::FAN_MARK_FLUSH.0,
);

const KIND: FanMarkFlags =
    FanMarkFlags(FanMarkFlags::FAN_MARK_MOUNT.0 | FanMarkFlags::FAN_MARK_FILESYSTEM.0);

const IGNORING: FanMarkFlags =
    FanMarkFlags(FanMarkFlags::FAN_MARK_IGNORED_MASK.0 | FanMarkFlags::FAN_MARK_IGNORE.0);

const MARK_FLAGS: FanMarkFlags = FanMarkFlags(
    COMMAND.0
        | KIND.0
        | IGNORING.0
        | FanMarkFlags::FAN_MARK_DONT_FOLLOW.0
        | FanMarkFlags::FAN_MARK_ONLYDIR.0
        | FanMarkFlags::FAN_MARK_IGNORED_SURV_MODIFY.0
        | FanMarkFlags::FAN_MARK_EVICTABLE.0,
);

/// `fanotify_init`: counts for the caller's effective user. Whoever is no
/// administrator of the whole system gets a group that reports by handle, and
/// that says of no other process what it did.
pub fn fanotify_init(personality: Personality, flags: u32, file_flags: u32) -> Result {
    let flags = FanFlags(flags);
    let cred = process::cred();
    let is_unprivileged = !cred.capable(Capability::SysAdmin);
    if is_unprivileged && (flags.intersects(PRIVILEGED) || !flags.intersects(BY_HANDLE)) {
        return Err(Errno::EPERM);
    }
    let has = |flag| flags.contains(flag);
    let file_flags = OpenFlags::decode(personality, file_flags);
    if flags.intersects(!KNOWN)
        || has(FanFlags::FAN_REPORT_PIDFD | FanFlags::FAN_REPORT_TID)
        || file_flags.intersects(!FILE_FLAGS)
        || file_flags & OpenFlags::O_ACCMODE == OpenFlags::O_ACCMODE
        || flags.intersects(BY_HANDLE) && flags.intersects(CLASS)
        || has(CLASS)
        || has(FanFlags::FAN_REPORT_NAME) && !has(FanFlags::FAN_REPORT_DIR_FID)
        || has(FanFlags::FAN_REPORT_TARGET_FID)
            && !has(FanFlags::FAN_REPORT_NAME | FanFlags::FAN_REPORT_FID)
    {
        return Err(Errno::EINVAL);
    }
    let owner = cred.user_ns.clone();
    let group = Fanotify::new(cred.euid, owner, flags, file_flags, is_unprivileged)?;
    let mut status = OpenFlags::O_RDWR;
    if has(FanFlags::FAN_NONBLOCK) {
        status |= OpenFlags::O_NONBLOCK;
    }
    let file = OpenFile::anonymous(group, status)?;
    Ok(process::install(file, has(FanFlags::FAN_CLOEXEC))? as u64)
}

/// `fanotify_mark`: whoever may read a file may mark it, and a mount or a
/// filesystem who administers it.
pub fn fanotify_mark(fd: i32, flags: u32, mask: u64, dirfd: i32, path: u64) -> Result {
    let (flags, mut mask) = (FanMarkFlags(flags), FanMask(mask));
    let has = |flag| flags.contains(flag);
    if flags.intersects(!MARK_FLAGS) {
        return Err(Errno::EINVAL);
    }
    let extent = match flags & KIND {
        FanMarkFlags::FAN_MARK_MOUNT => Extent::Mount,
        FanMarkFlags::FAN_MARK_FILESYSTEM => Extent::Filesystem,
        KIND => return Err(Errno::EINVAL),
        _ => Extent::File,
    };
    let adds = flags & COMMAND == FanMarkFlags::FAN_MARK_ADD;
    let flushes = flags & COMMAND == FanMarkFlags::FAN_MARK_FLUSH;
    let is_valid = match flags & COMMAND {
        FanMarkFlags::FAN_MARK_ADD | FanMarkFlags::FAN_MARK_REMOVE => mask != FanMask::empty(),
        FanMarkFlags::FAN_MARK_FLUSH => !flags.intersects(!(KIND | FanMarkFlags::FAN_MARK_FLUSH)),
        _ => false,
    };
    if !is_valid || mask.intersects(!EVENTS) || has(IGNORING) {
        return Err(Errno::EINVAL);
    }
    // What a mark keeps whoever asks for that to go.
    let mut kept = FanMask::empty();
    if has(FanMarkFlags::FAN_MARK_IGNORED_MASK) {
        mask = mask & !MODIFIERS;
        kept = MODIFIERS;
    }

    let file = process::file(fd)?;
    let fanotify = file.ops_as::<Fanotify>().ok_or(Errno::EINVAL)?;
    let group = fanotify.group();
    let cred = process::cred();
    if extent != Extent::File {
        cred.require_in(&fanotify.owner, Capability::SysAdmin)?;
    }
    let by_handle = group.flags() & BY_HANDLE;
    let needs_handles = mask.intersects(!(OF_OPEN | MODIFIERS));
    if mask.intersects(FanMask::FAN_FS_ERROR) && extent != Extent::Filesystem
        || has(FanMarkFlags::FAN_MARK_EVICTABLE) && extent != Extent::File
        || needs_handles && (by_handle == FanFlags::empty() || extent == Extent::Mount)
        || mask.contains(FanMask::FAN_RENAME) && !by_handle.contains(FanFlags::FAN_REPORT_NAME)
    {
        return Err(Errno::EINVAL);
    }
    if flushes {
        group.flush(extent);
        return Ok(0);
    }

    let location = find(flags, dirfd, path)?;
    let is_dir = location.is_dir();
    if adds {
        // No filesystem tells of its errors.
        if mask.intersects(FanMask::FAN_FS_ERROR) {
            return Err(Errno::EOPNOTSUPP);
        }
        let is_strict = by_handle.contains(FanFlags::FAN_REPORT_TARGET_FID)
            || mask.contains(FanMask::FAN_RENAME)
            || has(FanMarkFlags::FAN_MARK_IGNORE);
        if is_strict && extent == Extent::File && !is_dir && mask.intersects(OF_ENTRIES | MODIFIERS)
        {
            return Err(Errno::ENOTDIR);
        }
    }
    let fsid = match by_handle == FanFlags::empty() {
        true => None,
        false => Some(fsid_of(&location, extent)?),
    };
    if extent != Extent::File {
        cred.require_in(location.filesystem_owner(), Capability::SysAdmin)?;
    }
    if adds && flags.intersects(IGNORING) && !has(FanMarkFlags::FAN_MARK_IGNORED_SURV_MODIFY) {
        if has(FanMarkFlags::FAN_MARK_IGNORE) && (extent != Extent::File || is_dir) {
            return Err(match extent {
                Extent::File => Errno::EISDIR,
                _ => Errno::EINVAL,
            });
        }
        // The first write would end it, and somebody is at it.
        if extent == Extent::File && location.is_written() {
            return Ok(0);
        }
    }
    if extent != Extent::File || !is_dir {
        mask = mask & !FanMask::FAN_EVENT_ON_CHILD;
        kept = FanMask::FAN_EVENT_ON_CHILD;
        let names_directories = by_handle.contains(FanFlags::FAN_REPORT_DIR_FID);
        if names_directories && adds && !flags.intersects(IGNORING) {
            mask |= FanMask::FAN_EVENT_ON_CHILD;
        }
    }
    match adds {
        true => group.mark(&location, extent, mask, flags, fsid)?,
        false => group.unmark(&location, extent, mask, flags, kept)?,
    }
    Ok(0)
}

/// The file that `path` names, or `dirfd` without one, if the caller may read
/// it.
fn find(flags: FanMarkFlags, dirfd: i32, path: u64) -> Result<Path> {
    let location = if path == 0 {
        let file = process::file(dirfd)?;
        // Files that are nowhere have no filesystem to mark.
        file.path().cloned().ok_or(Errno::EINVAL)?
    } else {
        let path = read_path(path)?;
        let follow = match flags.contains(FanMarkFlags::FAN_MARK_DONT_FOLLOW) {
            true => AtFlags::AT_SYMLINK_NOFOLLOW,
            false => AtFlags::empty(),
        };
        with_caller(|caller| vfs().lookup(caller, dirfd, &path, follow))?
    };
    if flags.contains(FanMarkFlags::FAN_MARK_ONLYDIR) && !location.is_dir() {
        return Err(Errno::ENOTDIR);
    }
    location.access(&process::cred(), Access::READ)?;
    Ok(location)
}

/// The number that events show for the filesystem of `location`, and whether
/// another may have it too: a mark on more than a file needs one that tells
/// it from all others, and files that are found by their handles.
fn fsid_of(location: &Path, extent: Extent) -> Result<([i32; 2], bool)> {
    let fsid = attr::statfs_of(location)?.f_fsid;
    let root = attr::statfs_of(&location.filesystem_root())?.f_fsid;
    let err = match fsid {
        [0, 0] => Some(Errno::ENODEV),
        _ if fsid != root => Some(Errno::EXDEV),
        _ => None,
    };
    if extent != Extent::File {
        if let Some(err) = err {
            return Err(err);
        }
        if !location.filesystem().finds_by_handle(false) {
            return Err(Errno::EOPNOTSUPP);
        }
    }
    Ok((fsid, err.is_some()))
}
