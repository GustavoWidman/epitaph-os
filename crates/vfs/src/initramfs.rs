//! Unpacks a `newc` cpio archive into a directory, as Linux unpacks its
//! initramfs into rootfs.

use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt;

use abi::Timespec;
use cpio::{Entry, FileType as CpioType, Reader};

use crate::{
    Acls, Dev, Errno, FileType, Inode, NewNode, NodeKind, Result, SetAttr, TimeSet, WriteAt,
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UnpackError {
    Archive(cpio::Error),
    /// Creating or filling the entry `name` failed.
    Entry {
        name: Vec<u8>,
        errno: Errno,
    },
}

impl fmt::Display for UnpackError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            UnpackError::Archive(err) => write!(f, "initramfs: {err}"),
            UnpackError::Entry { name, errno } => write!(
                f,
                "initramfs: {}: {errno:?}",
                core::str::from_utf8(name).unwrap_or("<non-UTF-8 name>")
            ),
        }
    }
}

/// Where an archive in front has the microcode of the CPUs, which is for the
/// kernel. It need not have the directories.
const MICROCODE: &[u8] = b"kernel/x86/microcode/";

/// Unpacks every entry of `archive` under the directory `root`: directories,
/// regular files, symlinks, hard links (entries that share an inode number),
/// device nodes, FIFOs, and sockets, with their permissions, owners, and
/// mtimes. An entry replaces an existing one of another type; an existing
/// directory keeps its contents and takes the entry's attributes. There may be
/// several archives, one behind the other.
pub fn unpack_initramfs(
    root: &Arc<dyn Inode>,
    archive: &[u8],
) -> core::result::Result<(), UnpackError> {
    let mut links: BTreeMap<(u32, u32, u32), Arc<dyn Inode>> = BTreeMap::new();
    // Directory mtimes go last, since filling a directory changes its mtime.
    let mut dir_times: Vec<(Arc<dyn Inode>, u32)> = Vec::new();
    let mut reader = Reader::new(archive);
    loop {
        for entry in &mut reader {
            let entry = entry.map_err(UnpackError::Archive)?;
            if entry.name.starts_with(MICROCODE) {
                continue;
            }
            unpack_entry(root, &entry, &mut links, &mut dir_times).map_err(|errno| {
                UnpackError::Entry {
                    name: entry.name.to_vec(),
                    errno,
                }
            })?;
        }
        if !reader.go_on() {
            break;
        }
        // Another archive counts its inodes anew.
        links.clear();
    }
    for (dir, mtime) in dir_times {
        set_mtime(&dir, mtime).map_err(|errno| UnpackError::Entry {
            name: Vec::new(),
            errno,
        })?;
    }
    Ok(())
}

fn unpack_entry(
    root: &Arc<dyn Inode>,
    entry: &Entry,
    links: &mut BTreeMap<(u32, u32, u32), Arc<dyn Inode>>,
    dir_times: &mut Vec<(Arc<dyn Inode>, u32)>,
) -> Result<()> {
    let mut components = entry
        .name
        .split(|&byte| byte == b'/')
        .filter(|component| !component.is_empty() && *component != b".");
    if components.clone().any(|component| component == b"..") {
        return Err(Errno::EINVAL);
    }
    let Some(mut name) = components.next() else {
        if entry.file_type != CpioType::Directory {
            return Err(Errno::EEXIST);
        }
        set_owner_and_mode(root, entry)?;
        dir_times.push((root.clone(), entry.mtime));
        return Ok(());
    };
    let mut dir = root.clone();
    for next in components {
        dir = dir.lookup(name)?;
        name = next;
    }

    let existing = dir.lookup(name).ok();
    if let Some(existing) = &existing {
        let existing_type = existing.metadata().file_type;
        if entry.file_type == CpioType::Directory && existing_type == FileType::Directory {
            set_owner_and_mode(existing, entry)?;
            dir_times.push((existing.clone(), entry.mtime));
            return Ok(());
        }
        if existing_type == FileType::Directory {
            dir.rmdir(name)?;
        } else {
            dir.unlink(name)?;
        }
    }

    let link_key = (entry.ino, entry.dev.major, entry.dev.minor);
    let hard_link = entry.file_type != CpioType::Directory && entry.nlink >= 2;
    let inode = match links.get(&link_key).filter(|_| hard_link) {
        Some(inode) => {
            dir.link(name, inode)?;
            inode.clone()
        }
        None => {
            let rdev = Dev::new(entry.rdev.major, entry.rdev.minor);
            let kind = match entry.file_type {
                CpioType::Regular => NodeKind::Regular,
                CpioType::Directory => NodeKind::Directory,
                CpioType::Symlink => NodeKind::Symlink { target: entry.data },
                CpioType::CharDevice => NodeKind::CharDevice(rdev),
                CpioType::BlockDevice => NodeKind::BlockDevice(rdev),
                CpioType::Fifo => NodeKind::Fifo,
                CpioType::Socket => NodeKind::Socket,
            };
            let inode = dir.create(
                name,
                NewNode {
                    kind,
                    perm: entry.permissions,
                    uid: entry.uid,
                    gid: entry.gid,
                    acls: Acls::default(),
                },
            )?;
            if hard_link {
                links.insert(link_key, inode.clone());
            }
            inode
        }
    };
    match entry.file_type {
        CpioType::Directory => dir_times.push((inode, entry.mtime)),
        CpioType::Regular if !entry.data.is_empty() => {
            let (written, _) = inode.write_at(WriteAt::Offset(0), entry.data)?;
            if written < entry.data.len() {
                return Err(Errno::ENOSPC);
            }
            set_mtime(&inode, entry.mtime)?;
        }
        _ => set_mtime(&inode, entry.mtime)?,
    }
    Ok(())
}

fn set_owner_and_mode(inode: &Arc<dyn Inode>, entry: &Entry) -> Result<()> {
    inode.setattr(&SetAttr {
        perm: Some(entry.permissions),
        uid: Some(entry.uid),
        gid: Some(entry.gid),
        ..SetAttr::default()
    })
}

fn set_mtime(inode: &Arc<dyn Inode>, mtime: u32) -> Result<()> {
    let time = TimeSet::At(Timespec {
        tv_sec: mtime.into(),
        tv_nsec: 0,
    });
    inode.setattr(&SetAttr {
        atime: Some(time),
        mtime: Some(time),
        ..SetAttr::default()
    })
}
