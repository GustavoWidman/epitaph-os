//! Persistent names in devtmpfs, available before the first udev event.

use alloc::{format, string::String, sync::Arc, vec::Vec};
use core::fmt::Write;

use abi::{Errno, WatchMask};
use vfs::{
    notify::{self, Happened},
    tmpfs::Tmpfs,
    FileSystem, Inode, NodeKind, Result,
};

use super::{make, root::Volume, DEVFS, NODES};
use crate::block::BlockDevice;

/// libblkid's blkid_encode_string, used by udev for both kinds of label.
pub(crate) fn encode(bytes: &[u8]) -> String {
    let mut name = String::new();
    let escape = |byte: u8, name: &mut String| {
        let _ = write!(name, "\\x{byte:02x}");
    };
    for chunk in bytes.utf8_chunks() {
        for c in chunk.valid().chars() {
            if c.is_ascii_alphanumeric()
                || "#+-.:=@_".contains(c)
                || (!c.is_ascii()
                    && !matches!(c, '\u{fdd0}'..='\u{fdef}')
                    && c as u32 & 0xffff != 0xffff)
            {
                name.push(c);
            } else {
                for &byte in c.encode_utf8(&mut [0; 4]).as_bytes() {
                    escape(byte, &mut name);
                }
            }
        }
        for &byte in chunk.invalid() {
            escape(byte, &mut name);
        }
    }
    name
}

/// The directory `name` of `parent`, which it makes if there is none: udev may
/// have pruned the last empty one since the previous disk.
pub(super) fn directory(parent: &Arc<dyn Inode>, name: &str) -> Result<Arc<dyn Inode>> {
    match parent.lookup(name.as_bytes()) {
        Err(Errno::ENOENT) => match make(parent, name, NodeKind::Directory, 0o755) {
            Err(Errno::EEXIST) => parent.lookup(name.as_bytes()),
            result => result,
        },
        result => result,
    }
}

pub(super) fn directories(root: &Arc<dyn Inode>) -> Result<()> {
    let disk = directory(root, "disk")?;
    for kind in ["by-label", "by-uuid", "by-partlabel", "by-partuuid"] {
        directory(&disk, kind)?;
    }
    Ok(())
}

/// Save only names we created. The medium may be gone or reformatted
/// when the device is withdrawn.
#[derive(Default)]
pub(crate) struct Links(Vec<(&'static str, String)>);

impl Links {
    pub(crate) fn create(device: &BlockDevice) -> Self {
        DEVFS
            .get()
            .map(|fs| Self::create_in(fs, device))
            .unwrap_or_default()
    }

    pub(crate) fn create_in(fs: &Tmpfs, device: &BlockDevice) -> Self {
        let mut links = Self::default();
        let Ok(disk) = directory(&fs.root(), "disk") else {
            return links;
        };
        let path = format!("../../{}", device.name);
        let mut add = |kind: &'static str, name: String| {
            if matches!(name.as_str(), "" | "." | "..") {
                return;
            }
            let Ok(dir) = directory(&disk, kind) else {
                return;
            };
            let link = NodeKind::Symlink {
                target: path.as_bytes(),
            };
            if make(&dir, &name, link, 0o777).is_ok() {
                links.0.push((kind, name));
            }
        };
        if let Some(part) = &device.partition {
            add("by-partuuid", part.uuid.clone());
            add(
                "by-partlabel",
                encode(part.label.as_bytes().trim_ascii_end()),
            );
        }
        let volume = Volume::read(device);
        let label = volume.label.split(|&b| b == 0).next().unwrap_or_default();
        add("by-uuid", volume.uuid);
        add("by-label", encode(label.trim_ascii_end()));
        links
    }

    pub(crate) fn remove(self, device: &BlockDevice) {
        if let Some(fs) = DEVFS.get() {
            self.remove_in(fs, device);
        }
    }

    pub(crate) fn remove_in(self, fs: &Tmpfs, device: &BlockDevice) {
        let Ok(disk) = fs.root().lookup(b"disk") else {
            return;
        };
        let path = format!("../../{}", device.name);
        for (kind, name) in self.0 {
            let Ok(dir) = disk.lookup(kind.as_bytes()) else {
                continue;
            };
            // Another device may have the link by now.
            let is_own = |link: &Arc<dyn Inode>| match link.readlink()? == path.as_bytes() {
                true => Ok(()),
                false => Err(Errno::ENOENT),
            };
            let unlink = || {
                let _nodes = NODES.lock();
                vfs::directories::unlink(fs, &dir, name.as_bytes(), is_own)
            };
            if unlink().is_ok() {
                notify::tell(WatchMask::IN_DELETE, || {
                    Happened::in_directory(&*dir, name.as_bytes())
                });
            }
        }
    }
}
