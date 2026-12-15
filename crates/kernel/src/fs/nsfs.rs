//! nsfs: a file for each namespace, which keeps it for as long as the file
//! is open or mounted somewhere.

use alloc::{format, sync::Arc, vec::Vec};

use abi::{Errno, OpenFlags};
use spin::Once;
use vfs::{
    Cred, Dev, FileOps, FileSystem, FileType, Inode, Metadata, OpenFile, Path, PollEvents, Result,
    SetAttr,
};

use super::vfs;
use crate::{
    namespace::Namespace,
    process::{self, current},
    uaccess,
};

const NSFS_DEV: Dev = Dev::new(0, 4);
const NSFS_MAGIC: u64 = 0x6e73_6673;

const NS_GET_USERNS: u32 = 0xb701;
const NS_GET_PARENT: u32 = 0xb702;
const NS_GET_NSTYPE: u32 = 0xb703;
const NS_GET_OWNER_UID: u32 = 0xb704;

struct NsFs;

impl FileSystem for NsFs {
    fn root(&self) -> Arc<dyn Inode> {
        Arc::new(Root)
    }

    fn dev(&self) -> Dev {
        NSFS_DEV
    }

    fn name(&self) -> &'static str {
        "nsfs"
    }

    fn stats(&self) -> Option<vfs::FsStats> {
        Some(vfs::FsStats {
            magic: NSFS_MAGIC as i64,
            block_size: crate::mm::PAGE_SIZE as u64,
            name_max: 255,
            ..vfs::FsStats::default()
        })
    }
}

/// The directory nobody sees, which the files are under.
struct Root;

impl Inode for Root {
    fn metadata(&self) -> Metadata {
        Metadata::kept_by_kernel(1, FileType::Directory, 0o555)
    }

    fn setattr(&self, _attr: &SetAttr) -> Result<()> {
        Err(Errno::EPERM)
    }
}

struct NsInode(Namespace);

impl Inode for NsInode {
    fn metadata(&self) -> Metadata {
        Metadata::kept_by_kernel(self.0.inode().into(), FileType::Regular, 0o444)
    }

    fn setattr(&self, _attr: &SetAttr) -> Result<()> {
        Err(Errno::EPERM)
    }

    fn open(&self, _cred: &Cred) -> Option<Arc<dyn FileOps>> {
        Some(Arc::new(NsFile(self.0.clone())))
    }

    fn check_open(&self) -> Result<()> {
        Ok(())
    }

    fn pins_mounts(&self) -> Option<u64> {
        match &self.0 {
            Namespace::Mount(ns) => Some(ns.serial()),
            _ => None,
        }
    }
}

/// The file of `namespace`.
pub fn file(namespace: Namespace) -> Path {
    static ROOT: Once<Path> = Once::new();
    let root = ROOT.call_once(|| vfs().detached(Arc::new(NsFs)));
    root.standing_alone(&name(&namespace), Arc::new(NsInode(namespace)))
}

/// What the link to the file in `/proc/<pid>/ns` reads.
pub fn name(namespace: &Namespace) -> Vec<u8> {
    format!("{}:[{}]", namespace.kind(), namespace.inode()).into_bytes()
}

/// An opening of a namespace's file.
pub struct NsFile(Namespace);

impl NsFile {
    pub fn namespace(&self) -> &Namespace {
        &self.0
    }
}

/// Opens the file of `namespace`, and returns the descriptor, which
/// `execve` closes.
fn install(namespace: Namespace) -> Result<u64> {
    let file = OpenFile::of_kernel(file(namespace), &process::cred(), OpenFlags::O_RDONLY)?;
    Ok(current().thread().files().insert(file, true)? as u64)
}

impl FileOps for NsFile {
    fn read(&self, _file: &OpenFile, _buf: &mut [u8]) -> Result<usize> {
        Err(Errno::EINVAL)
    }

    fn write(&self, _file: &OpenFile, _buf: &[u8]) -> Result<usize> {
        Err(Errno::EINVAL)
    }

    fn poll(&self, _file: &OpenFile) -> PollEvents {
        PollEvents::IN | PollEvents::OUT | PollEvents::RDNORM | PollEvents::WRNORM
    }

    /// The user namespace that owns this one, and the one above it, are for
    /// who has capabilities over them.
    fn ioctl(&self, _file: &OpenFile, cmd: u32, arg: u64) -> Result<u64> {
        let own = || process::cred().user_ns.clone();
        match cmd {
            NS_GET_NSTYPE => Ok(self.0.flag()),
            NS_GET_USERNS => match self.0.owner() {
                Some(owner) if owner.is_within(&own()) => install(Namespace::User(owner)),
                _ => Err(Errno::EPERM),
            },
            NS_GET_PARENT => match &self.0 {
                Namespace::User(ns) => match ns.parent() {
                    Some(parent) if parent.is_within(&own()) => {
                        install(Namespace::User(parent.clone()))
                    }
                    _ => Err(Errno::EPERM),
                },
                _ => Err(Errno::EINVAL),
            },
            NS_GET_OWNER_UID => match &self.0 {
                Namespace::User(ns) => {
                    uaccess::write(arg, &own().shown_uid(ns.owner())).map(|()| 0)
                }
                _ => Err(Errno::EINVAL),
            },
            _ => Err(Errno::ENOTTY),
        }
    }
}
