//! Synchronous writes to a file whose disk loses some of them.

use crate::common;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use abi::OpenFlags;
use common::*;
use vfs::{
    Dev, Errno, FileSystem, FileType, Inode, Metadata, MountFlags, NameLock, OpenFile, Result,
    SetAttr, Told, WriteAt,
};

/// The only file of its filesystem.
#[derive(Default)]
struct File {
    data: Mutex<Vec<u8>>,
    fails: AtomicBool,
}

struct Root(Arc<File>);

struct Disk {
    file: Arc<File>,
    names: NameLock,
}

impl Inode for File {
    fn metadata(&self) -> Metadata {
        Metadata {
            size: self.data.lock().unwrap().len() as u64,
            ..Metadata::kept_by_kernel(2, FileType::Regular, 0o666)
        }
    }

    fn setattr(&self, _: &SetAttr) -> Result<()> {
        Err(Errno::EPERM)
    }

    fn write_at(&self, at: WriteAt, buf: &[u8]) -> Result<(usize, u64)> {
        let mut data = self.data.lock().unwrap();
        let start = match at {
            WriteAt::Offset(offset) => offset as usize,
            WriteAt::End => data.len(),
        };
        let end = start + buf.len();
        let len = data.len().max(end);
        data.resize(len, 0);
        data[start..end].copy_from_slice(buf);
        Ok((buf.len(), end as u64))
    }

    fn fsync_told(&self, _: bool, _: &Told) -> Result<()> {
        match self.fails.load(Ordering::Relaxed) {
            true => Err(Errno::EIO),
            false => Ok(()),
        }
    }
}

impl Inode for Root {
    fn metadata(&self) -> Metadata {
        Metadata::kept_by_kernel(1, FileType::Directory, 0o777)
    }

    fn setattr(&self, _: &SetAttr) -> Result<()> {
        Err(Errno::EPERM)
    }

    fn lookup(&self, name: &[u8]) -> Result<Arc<dyn Inode>> {
        match name {
            b"file" => Ok(self.0.clone()),
            _ => Err(Errno::ENOENT),
        }
    }
}

impl FileSystem for Disk {
    fn root(&self) -> Arc<dyn Inode> {
        Arc::new(Root(self.file.clone()))
    }

    fn name_lock(&self) -> Option<&NameLock> {
        Some(&self.names)
    }

    fn dev(&self) -> Dev {
        Dev::new(0, 90)
    }

    fn name(&self) -> &'static str {
        "lossy"
    }
}

fn open(flags: OpenFlags) -> (Arc<File>, Arc<OpenFile>) {
    let world = World::new();
    world.mkdir("/disk").unwrap();
    let file = Arc::new(File::default());
    let disk = Disk {
        file: file.clone(),
        names: NameLock::new(),
    };
    let at = world.lookup("/disk").unwrap();
    let mounted = world
        .mounts
        .mount(&at, Arc::new(disk), MountFlags::default());
    mounted.unwrap();
    let fd = world.open("/disk/file", flags, 0).unwrap();
    (file, world.file(fd))
}

#[test]
fn a_write_that_is_not_durable_leaves_the_offset() {
    for flags in [RDWR | OpenFlags::O_DSYNC, RDWR | OpenFlags::O_SYNC] {
        let (disk, file) = open(flags);
        let from = |bytes: &'static [u8]| {
            let fill = &mut |at: usize, to: &mut [u8]| {
                to.copy_from_slice(&bytes[at..at + to.len()]);
                Ok(to.len())
            };
            file.write_from(flags, bytes.len(), fill).unwrap()
        };
        assert_eq!(file.write(b"one,"), Ok(4));
        disk.fails.store(true, Ordering::Relaxed);
        assert_eq!(file.write(b"two,"), Err(Errno::EIO));
        assert_eq!(from(b"two,"), Err(Errno::EIO));
        disk.fails.store(false, Ordering::Relaxed);
        assert_eq!(file.write(b"two,"), Ok(4));
        assert_eq!(from(b"end"), Ok(3));
        assert_eq!(*disk.data.lock().unwrap(), b"one,two,end");
    }
}
