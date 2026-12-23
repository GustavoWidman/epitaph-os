//! `quotactl` and `quotactl_fd`, for filesystems without quotas. Programs
//! tell by the error whether a filesystem could have some: `ESRCH` on one
//! that has none turned on, `ENOSYS` on one that knows of none.

use abi::{AtFlags, Errno, AT_FDCWD};
use cred::Capability;
use vfs::{FileSystem, FileType, Path};

use super::{read_path, with_caller, Result};
use crate::{
    fs::vfs,
    process::{self, current, file},
    uaccess,
};

const USER: u32 = 0;
const GROUP: u32 = 1;
/// User, group and project quotas.
const TYPES: u32 = 3;

const Q_SYNC: u32 = 0x80_0001;
const Q_QUOTAON: u32 = 0x80_0002;
const Q_QUOTAOFF: u32 = 0x80_0003;
const Q_GETFMT: u32 = 0x80_0004;
const Q_GETINFO: u32 = 0x80_0005;
const Q_SETINFO: u32 = 0x80_0006;
const Q_GETQUOTA: u32 = 0x80_0007;
const Q_SETQUOTA: u32 = 0x80_0008;
const Q_GETNEXTQUOTA: u32 = 0x80_0009;
const Q_XQUOTAON: u32 = 0x5801;
const Q_XQUOTAOFF: u32 = 0x5802;
const Q_XGETQUOTA: u32 = 0x5803;
const Q_XSETQLIM: u32 = 0x5804;
const Q_XGETQSTAT: u32 = 0x5805;
const Q_XQUOTARM: u32 = 0x5806;
const Q_XQUOTASYNC: u32 = 0x5807;
const Q_XGETQSTATV: u32 = 0x5808;
const Q_XGETNEXTQUOTA: u32 = 0x5809;

const FS_QSTATV_VERSION1: u8 = 1;

/// `quotactl`: `special` is the device that the filesystem is on. Without
/// one, `Q_SYNC` is for every filesystem that has quotas.
pub fn quotactl(command: u32, special: u64, id: u32, addr: u64) -> Result {
    let (command, kind) = split(command)?;
    if special == 0 {
        return match command {
            Q_SYNC => Ok(0),
            _ => Err(Errno::ENODEV),
        };
    }
    let device = lookup(special)?.metadata();
    if device.file_type != FileType::BlockDevice {
        return Err(Errno::ENOTBLK);
    }
    let mut found = None;
    let namespace = current().thread().namespaces().mounts.clone();
    namespace.visit_roots(|root| {
        if root.filesystem().dev() == device.rdev {
            found = Some(root.mount_id());
        }
    });
    let mounted = found.and_then(|id| namespace.held_root(id));
    let mounted = mounted.ok_or(Errno::ENODEV)?;
    control(&**mounted.filesystem(), command, kind, id, addr, || {
        lookup(addr).map(drop)
    })
}

/// `quotactl_fd`: for the filesystem that `fd` is on.
pub fn quotactl_fd(fd: i32, command: u32, id: u32, addr: u64) -> Result {
    let file = file(fd)?;
    let (command, kind) = split(command)?;
    let path = file.path().ok_or(Errno::ENOSYS)?;
    if changes(command) && path.read_only() {
        return Err(Errno::EROFS);
    }
    control(&**path.filesystem(), command, kind, id, addr, || {
        Err(Errno::EINVAL)
    })
}

fn split(command: u32) -> Result<(u32, u32)> {
    match command & 0xff {
        kind if kind < TYPES => Ok((command >> 8, kind)),
        _ => Err(Errno::EINVAL),
    }
}

fn lookup(path: u64) -> Result<Path> {
    let path = read_path(path)?;
    with_caller(|caller| vfs().lookup(caller, AT_FDCWD, &path, AtFlags::empty()))
}

/// Whether Linux has `command` wait for a frozen filesystem.
fn changes(command: u32) -> bool {
    !matches!(
        command,
        Q_GETFMT
            | Q_GETINFO
            | Q_SYNC
            | Q_XGETQSTAT
            | Q_XGETQSTATV
            | Q_XGETQUOTA
            | Q_XGETNEXTQUOTA
            | Q_XQUOTASYNC
    )
}

fn control(
    filesystem: &dyn FileSystem,
    command: u32,
    kind: u32,
    id: u32,
    addr: u64,
    find_quota_file: impl FnOnce() -> Result<()>,
) -> Result {
    if !filesystem.may_have_quotas() {
        return Err(Errno::ENOSYS);
    }
    let own = match command {
        Q_GETFMT | Q_SYNC | Q_GETINFO | Q_XGETQSTAT | Q_XGETQSTATV | Q_XQUOTASYNC => true,
        Q_GETQUOTA | Q_XGETQUOTA => {
            let cred = process::cred();
            kind == USER && cred.euid == id || kind == GROUP && cred.in_group(id)
        }
        _ => false,
    };
    if !own {
        process::require(Capability::SysAdmin)?;
    }
    match command {
        Q_SYNC | Q_QUOTAOFF => Ok(0),
        Q_XQUOTASYNC if filesystem.read_only() => Err(Errno::EROFS),
        Q_XQUOTASYNC => Ok(0),
        // There is no format of quota files that the kernel knows.
        Q_QUOTAON => find_quota_file().and(Err(Errno::ESRCH)),
        Q_SETINFO => uaccess::read::<[u64; 3]>(addr).and(Err(Errno::ESRCH)),
        Q_SETQUOTA => uaccess::read::<[u64; 9]>(addr).and(Err(Errno::ESRCH)),
        Q_XSETQLIM => uaccess::read::<[u64; 14]>(addr).and(Err(Errno::ESRCH)),
        Q_GETFMT | Q_GETINFO | Q_GETQUOTA | Q_GETNEXTQUOTA | Q_XGETQUOTA | Q_XGETNEXTQUOTA => {
            Err(Errno::ESRCH)
        }
        Q_XGETQSTAT => Err(Errno::ENOSYS),
        Q_XGETQSTATV => match uaccess::read::<u8>(addr)? {
            FS_QSTATV_VERSION1 => Err(Errno::ENOSYS),
            _ => Err(Errno::EINVAL),
        },
        Q_XQUOTAON | Q_XQUOTAOFF | Q_XQUOTARM => uaccess::read::<u32>(addr).and(Err(Errno::ENOSYS)),
        _ => Err(Errno::EINVAL),
    }
}
