//! The files of an initramfs or of a test disk, held in memory by path, and
//! the `cpio` archive that the kernels and `mke2fs` read them from.
//!
//! Every entry of the archive has uid and gid 0, mtime 0 and an inode number
//! given by its position in path order, so the archive depends only on its
//! inputs.

use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Write};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use cpio::{Device, Entry, FileType, Writer};

pub(crate) enum Node {
    Directory { permissions: u32 },
    File { permissions: u32, data: Vec<u8> },
    Symlink { target: String },
    CharDevice { permissions: u32, device: Device },
}

/// Archive path, relative to the root, to node. Path order puts every
/// directory before its contents.
pub(crate) type Tree = BTreeMap<String, Node>;

impl Node {
    pub(crate) fn directory(permissions: u32) -> Self {
        Self::Directory { permissions }
    }

    pub(crate) fn file(permissions: u32, data: impl Into<Vec<u8>>) -> Self {
        Self::File {
            permissions,
            data: data.into(),
        }
    }

    pub(crate) fn symlink(target: impl Into<String>) -> Self {
        Self::Symlink {
            target: target.into(),
        }
    }
}

/// Where nix keeps files whose names differ only in case on a host that
/// does not tell them apart: all but one of them have this and a number
/// after their names.
pub(crate) const CASE_HACK: &str = "~nix~case~hack~";

/// Adds the store file or directory `source` at `path`, with its own modes,
/// links and names.
pub(crate) fn add_store_path(tree: &mut Tree, source: &Path, path: &str) -> Result<(), String> {
    let metadata = fs::symlink_metadata(source)
        .map_err(|err| format!("failed to stat {}: {err}", source.display()))?;
    let permissions = permissions(&metadata);
    if metadata.is_symlink() {
        tree.insert(path.to_string(), Node::symlink(link_target(source)?));
    } else if metadata.is_dir() {
        tree.insert(path.to_string(), Node::Directory { permissions });
        for name in read_dir(source)? {
            let own = name.split(CASE_HACK).next().unwrap_or(&name);
            add_store_path(tree, &source.join(&name), &format!("{path}/{own}"))?;
        }
    } else {
        tree.insert(path.to_string(), Node::file(permissions, read(source)?));
    }
    Ok(())
}

/// Writes `tree` to `out` as a `newc` archive.
pub(crate) fn write_archive<W: Write>(tree: &Tree, out: W) -> io::Result<W> {
    let mut writer = Writer::new(out);
    for (ino, (path, node)) in (1..).zip(tree) {
        let (file_type, permissions, nlink, data) = match node {
            Node::Directory { permissions } => (FileType::Directory, *permissions, 2, &[][..]),
            Node::File { permissions, data } => (FileType::Regular, *permissions, 1, &data[..]),
            Node::Symlink { target } => (FileType::Symlink, 0o777, 1, target.as_bytes()),
            Node::CharDevice { permissions, .. } => {
                (FileType::CharDevice, *permissions, 1, &[][..])
            }
        };
        let rdev = match node {
            Node::CharDevice { device, .. } => *device,
            _ => Device::default(),
        };
        writer.append(&Entry {
            name: path.as_bytes(),
            file_type,
            permissions,
            ino,
            uid: 0,
            gid: 0,
            nlink,
            mtime: 0,
            dev: Device::default(),
            rdev,
            data,
        })?;
    }
    writer.finish()
}

pub(crate) fn read(path: &Path) -> Result<Vec<u8>, String> {
    fs::read(path).map_err(|err| format!("failed to read {}: {err}", path.display()))
}

pub(crate) fn read_dir(dir: &Path) -> Result<Vec<String>, String> {
    let entries =
        fs::read_dir(dir).map_err(|err| format!("failed to list {}: {err}", dir.display()))?;
    entries
        .map(|entry| {
            let entry = entry.map_err(|err| format!("failed to list {}: {err}", dir.display()))?;
            entry
                .file_name()
                .into_string()
                .map_err(|name| format!("file name is not UTF-8: {name:?}"))
        })
        .collect()
}

pub(crate) fn link_target(path: &Path) -> Result<String, String> {
    let target = fs::read_link(path)
        .map_err(|err| format!("failed to read link {}: {err}", path.display()))?;
    target
        .into_os_string()
        .into_string()
        .map_err(|target| format!("link target is not UTF-8: {target:?}"))
}

#[cfg(unix)]
fn permissions(metadata: &fs::Metadata) -> u32 {
    metadata.permissions().mode() & 0o7777
}

#[cfg(not(unix))]
fn permissions(metadata: &fs::Metadata) -> u32 {
    if metadata.is_dir() {
        0o555
    } else {
        0o444
    }
}
