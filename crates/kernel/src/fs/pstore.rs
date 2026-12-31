//! `pstore`: the last lines of kernels that failed as files, which are named
//! as on Linux. A file that somebody removes gives its room in the firmware's
//! store back.

use alloc::{
    collections::BTreeMap,
    string::String,
    sync::{Arc, Weak},
    vec::Vec,
};
use core::any::Any;

use abi::{Errno, Timespec};
use vfs::{
    Cred, Dev, DirEntry, FileOps, FileSystem, FileType, FsStats, Inode, Metadata, NameLock,
    NewNode, OpenFile, PollEvents, Result, SetAttr, TimeSet,
};

use super::{attributes::Attributes, next_dev};
use crate::{
    dev::mem::ALWAYS_READY,
    firmware::{crash, crash::Left},
    log,
    sync::{IrqSpinLock, Mutex},
};

pub const NAME: &str = "pstore";
const MAGIC: i64 = 0x6165_676c;
const ROOT_INO: u64 = 1;
const ROOT_PERM: u32 = 0o750;
const FILE_PERM: u32 = 0o444;

/// The one that is mounted. Whoever mounts it again gets the same.
static MOUNTED: Mutex<Weak<Records>> = Mutex::new(Weak::new());

struct Records {
    dev: Dev,
    root: Arc<Root>,
    name_lock: NameLock,
}

/// The one filesystem, which has the files of all records that there are when
/// somebody looks into it next. To ask the firmware here would hold up a boot
/// and a hot restart.
pub fn mount() -> Arc<dyn FileSystem> {
    of(next_dev)
}

/// The one that the last kernel had mounted with the number `dev`.
pub fn arrived(dev: Dev) -> Arc<dyn FileSystem> {
    of(|| dev)
}

fn of(dev: impl FnOnce() -> Dev) -> Arc<dyn FileSystem> {
    let mut mounted = MOUNTED.lock();
    let records = mounted.upgrade().unwrap_or_else(|| {
        let records = Arc::new(Records {
            dev: dev(),
            root: Arc::new(Root {
                attributes: Attributes::new(ROOT_PERM, 0, 0),
                has_looked: Mutex::new(false),
                files: IrqSpinLock::new(BTreeMap::new()),
            }),
            name_lock: NameLock::new(),
        });
        *mounted = Arc::downgrade(&records);
        records
    });
    *records.root.has_looked.lock() = false;
    records
}

/// Why the next kernel cannot make `filesystem` again from the records, if it
/// cannot.
pub fn why_not_left(filesystem: &dyn FileSystem) -> Option<&'static str> {
    let records: &Records = (filesystem as &dyn Any).downcast_ref()?;
    let root = &records.root;
    let is_new = root.attributes.are_new(ROOT_PERM, 0, 0)
        && (root.files.lock().values()).all(|file| file.attributes.are_new(FILE_PERM, 0, 0));
    (!is_new).then_some("a pstore with other owners or permissions")
}

impl FileSystem for Records {
    fn root(&self) -> Arc<dyn Inode> {
        self.root.clone()
    }

    fn name_lock(&self) -> Option<&NameLock> {
        Some(&self.name_lock)
    }

    fn dev(&self) -> Dev {
        self.dev
    }

    fn name(&self) -> &'static str {
        NAME
    }

    fn stats(&self) -> Option<FsStats> {
        Some(FsStats {
            magic: MAGIC,
            block_size: vfs::PAGE_SIZE as u64,
            name_max: vfs::NAME_MAX as u64,
            ..FsStats::default()
        })
    }

    /// Linux has one, for how much of its own log it keeps, and ignores every
    /// other.
    fn reconfigure(&self, _options: &[u8], _cred: &Cred) -> Result<()> {
        Ok(())
    }
}

/// The directory.
struct Root {
    attributes: Attributes,
    /// Whether `files` are those of all records since the last mount.
    has_looked: Mutex<bool>,
    files: IrqSpinLock<BTreeMap<String, Arc<File>>>,
}

impl Root {
    /// Adds the files of the records that have none yet, once for each mount.
    fn find(&self) {
        let mut has_looked = self.has_looked.lock();
        if core::mem::replace(&mut *has_looked, true) {
            return;
        }
        for left in crash::left() {
            let ino = left.record.id();
            if self.files.lock().values().any(|file| file.ino == ino) {
                continue;
            }
            let (text, is_packed) = match left.read() {
                Ok(Ok(text)) => (text, false),
                Ok(Err(data)) => (data, true),
                Err(why) => {
                    log!(Warning, "pstore: record {ino} cannot be read: {why:?}");
                    continue;
                }
            };
            let attributes = Attributes::new(FILE_PERM, 0, 0);
            let time = Timespec {
                tv_sec: left.record.time as i64,
                tv_nsec: 0,
            };
            // Fails only for a size.
            let _ = attributes.set(&SetAttr {
                atime: Some(TimeSet::At(time)),
                mtime: Some(TimeSet::At(time)),
                ..SetAttr::default()
            });
            let name = left.record.file_name(is_packed);
            let file = Arc::new(File {
                ino,
                text: text.into(),
                left,
                attributes,
            });
            self.files.lock().insert(name, file);
            self.attributes.modified();
        }
    }

    fn file(&self, name: &[u8]) -> Result<Arc<File>> {
        self.find();
        let name = str::from_utf8(name).map_err(|_| Errno::ENOENT)?;
        self.files.lock().get(name).cloned().ok_or(Errno::ENOENT)
    }
}

impl Inode for Root {
    fn metadata(&self) -> Metadata {
        self.attributes
            .metadata(ROOT_INO, FileType::Directory, Dev::default())
    }

    fn setattr(&self, attr: &SetAttr) -> Result<()> {
        self.attributes.set(attr)
    }

    fn lookup(&self, name: &[u8]) -> Result<Arc<dyn Inode>> {
        Ok(self.file(name)?)
    }

    fn create(&self, _name: &[u8], _node: NewNode<'_>) -> Result<Arc<dyn Inode>> {
        Err(Errno::EPERM)
    }

    fn unlink(&self, name: &[u8]) -> Result<()> {
        let file = self.file(name)?;
        file.left.remove().map_err(|status| {
            log!(Warning, "pstore: record {} stays: {status:?}", file.ino);
            Errno::EIO
        })?;
        self.files.lock().retain(|_, other| other.ino != file.ino);
        self.attributes.modified();
        Ok(())
    }

    /// A cookie is the inode number after the last entry's.
    fn readdir(&self, cookie: u64, emit: &mut dyn FnMut(DirEntry<'_>) -> bool) -> Result<()> {
        self.find();
        let mut files: Vec<(u64, String)> = {
            let files = self.files.lock();
            let left = files.iter().filter(|(_, file)| file.ino >= cookie);
            left.map(|(name, file)| (file.ino, name.clone())).collect()
        };
        files.sort_unstable();
        for (ino, name) in files {
            let entry = DirEntry {
                ino,
                file_type: Some(FileType::Regular),
                name: name.as_bytes(),
                next: ino + 1,
            };
            if !emit(entry) {
                break;
            }
        }
        Ok(())
    }
}

/// A record. Its number tells it from the others under each kernel.
struct File {
    ino: u64,
    text: Arc<[u8]>,
    left: Left,
    attributes: Attributes,
}

impl Inode for File {
    fn metadata(&self) -> Metadata {
        Metadata {
            size: self.text.len() as u64,
            ..self
                .attributes
                .metadata(self.ino, FileType::Regular, Dev::default())
        }
    }

    fn setattr(&self, attr: &SetAttr) -> Result<()> {
        self.attributes.set(attr)
    }

    fn open(&self, _cred: &Cred) -> Result<Option<Arc<dyn FileOps>>> {
        Ok(Some(Arc::new(Opened(self.text.clone()))))
    }
}

struct Opened(Arc<[u8]>);

impl FileOps for Opened {
    fn size(&self) -> Option<u64> {
        Some(self.0.len() as u64)
    }

    fn read(&self, _file: &OpenFile, buf: &mut [u8]) -> Result<usize> {
        self.read_at(0, buf)
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        let start = usize::try_from(offset).unwrap_or(usize::MAX);
        let rest = self.0.get(start..).unwrap_or_default();
        let len = rest.len().min(buf.len());
        buf[..len].copy_from_slice(&rest[..len]);
        Ok(len)
    }

    fn write(&self, _file: &OpenFile, _buf: &[u8]) -> Result<usize> {
        Err(Errno::EINVAL)
    }

    fn poll(&self, _file: &OpenFile) -> PollEvents {
        ALWAYS_READY
    }
}
