//! Files for a new volume, out of a `newc` archive.

use cairn::{Kind, New, Volume, ROOT};
use cairn_device::{Device, Error};
use cpio::{Entry, FileType, Reader};
use std::collections::HashMap;

/// The most that waits in memory for a checkpoint.
const HELD: usize = 64 << 20;
/// Directories that an archive does not name.
const PERM: u16 = 0o755;

/// Puts the files of `archive` on `volume`, with their owners, modes, times
/// and links. Names start at the root of the volume, with `/`, `./` or
/// without. Directories that the archive does not name are the superuser's.
pub fn fill(volume: &mut Volume<impl Device>, archive: &[u8]) -> Result<(), String> {
    let mut linked: HashMap<(u32, u32, u32), u64> = HashMap::new();
    for entry in Reader::new(archive) {
        let entry = entry.map_err(|err| format!("the archive is damaged: {err}"))?;
        let path = String::from_utf8_lossy(entry.name).into_owned();
        put(volume, &entry, &mut linked)
            .map_err(|err| format!("{path}: {}", super::explain(err)))?;
        if volume.held() > HELD {
            volume
                .checkpoint()
                .map_err(|err| format!("{path}: {}", super::explain(err)))?;
        }
    }
    Ok(())
}

fn put(
    volume: &mut Volume<impl Device>,
    entry: &Entry<'_>,
    linked: &mut HashMap<(u32, u32, u32), u64>,
) -> cairn::Result<()> {
    volume.now = i64::from(entry.mtime) * 1_000_000_000;
    let mut parts: Vec<&[u8]> = entry
        .name
        .split(|&byte| byte == b'/')
        .filter(|part| !part.is_empty() && *part != b".")
        .collect();
    if parts.contains(&&b".."[..]) {
        return Err(Error::Invalid);
    }
    let Some(name) = parts.pop() else {
        // The root is there, and only takes what the archive has of it.
        return own(volume, ROOT, entry);
    };
    let mut parent = ROOT;
    for part in parts {
        parent = match volume.lookup(parent, part) {
            Err(Error::Missing) => {
                volume.create(parent, part, &New::of(Kind::Directory, PERM), &[])?
            }
            found => found?,
        };
    }
    let kind = match entry.file_type {
        FileType::Regular => Kind::File,
        FileType::Directory => Kind::Directory,
        FileType::Symlink => Kind::Symlink,
        FileType::CharDevice => Kind::CharDevice,
        FileType::BlockDevice => Kind::BlockDevice,
        FileType::Fifo => Kind::Fifo,
        FileType::Socket => Kind::Socket,
    };
    if kind == Kind::Directory {
        // An entry for a file in it may have come before its own.
        if let Ok(id) = volume.lookup(parent, name) {
            return own(volume, id, entry);
        }
    }
    let key = (entry.dev.major, entry.dev.minor, entry.ino);
    let has_links = kind != Kind::Directory && entry.nlink > 1;
    if let Some(&id) = linked.get(&key).filter(|_| has_links) {
        volume.link(id, parent, name)?;
        // One of the names has the contents.
        if kind == Kind::File && !entry.data.is_empty() && volume.inode(id)?.size == 0 {
            volume.append(id, entry.data)?;
        }
        return own(volume, id, entry);
    }
    let target = match kind {
        Kind::Symlink => entry.data,
        _ => &[],
    };
    let new = New {
        uid: entry.uid,
        gid: entry.gid,
        rdev: device_number(entry.rdev),
        ..New::of(kind, entry.permissions as u16)
    };
    let id = volume.create(parent, name, &new, target)?;
    if kind == Kind::File {
        volume.append(id, entry.data)?;
    }
    if has_links {
        linked.insert(key, id);
    }
    Ok(())
}

/// Gives the object `id` the owner, mode and times of `entry`.
fn own(volume: &mut Volume<impl Device>, id: u64, entry: &Entry<'_>) -> cairn::Result<()> {
    let time = volume.now;
    volume.update(id, |inode| {
        inode.perm = entry.permissions as u16;
        inode.uid = entry.uid;
        inode.gid = entry.gid;
        inode.atime = time;
        inode.mtime = time;
        inode.ctime = time;
    })
}

/// `device` as `mknod` takes it, which is how a volume has it.
fn device_number(device: cpio::Device) -> u32 {
    let (major, minor) = (device.major, device.minor);
    (minor & 0xff) | (major & 0xfff) << 8 | (minor & !0xff) << 12
}
