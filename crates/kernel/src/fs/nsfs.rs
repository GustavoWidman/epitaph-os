//! nsfs: a file for each namespace, which keeps it for as long as the file
//! is open or mounted somewhere.

use alloc::{format, sync::Arc, vec::Vec};
use core::any::Any;

use abi::{Errno, OpenFlags};
use spin::Once;
use vfs::{
    Cred, Dev, FileOps, FileSystem, FileType, Inode, Metadata, MountNs, NameLock, OpenFile, Path,
    PollEvents, Result, SetAttr, Vfs,
};

use crate::{
    namespace::{Namespace, PidNs},
    process::{self, current},
    uaccess,
};

const NSFS_DEV: Dev = Dev::new(0, 7);
const NSFS_MAGIC: u64 = 0x6e73_6673;

const NS_GET_USERNS: u32 = 0xb701;
const NS_GET_PARENT: u32 = 0xb702;
const NS_GET_NSTYPE: u32 = 0xb703;
const NS_GET_OWNER_UID: u32 = 0xb704;
const NS_GET_ID: u32 = 0x8008_b70d;
const NS_GET_MNTNS_ID: u32 = 0x8008_b705;
const NS_GET_PID_FROM_PIDNS: u32 = 0x8004_b706;
const NS_GET_TGID_FROM_PIDNS: u32 = 0x8004_b707;
const NS_GET_PID_IN_PIDNS: u32 = 0x8004_b708;
const NS_GET_TGID_IN_PIDNS: u32 = 0x8004_b709;

struct NsFs;

impl FileSystem for NsFs {
    fn root(&self) -> Arc<dyn Inode> {
        Arc::new(Root)
    }

    fn name_lock(&self) -> Option<&NameLock> {
        None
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
        Metadata::kept_by_kernel(self.0.inode(), FileType::Regular, 0o444)
    }

    fn setattr(&self, _attr: &SetAttr) -> Result<()> {
        Err(Errno::EPERM)
    }

    fn open(&self, _cred: &Cred) -> Result<Option<Arc<dyn FileOps>>> {
        Ok(Some(Arc::new(NsFile(self.0.clone()))))
    }

    fn pins_mounts(&self) -> Option<&Arc<MountNs>> {
        match &self.0 {
            Namespace::Mount(ns) => Some(ns),
            _ => None,
        }
    }
}

static ROOT: Once<Path> = Once::new();

/// The id of the mount that the files are in, once there was one of them.
pub fn mount_id() -> Option<u64> {
    ROOT.get().map(Path::mount_id)
}

/// The namespace whose file is at `path`, if one is.
pub fn at(path: &Path) -> Option<&Namespace> {
    let inode: &dyn Any = &**path.inode();
    inode.downcast_ref::<NsInode>().map(|inode| &inode.0)
}

/// The filesystem of all these files, for mounts of an earlier kernel.
pub fn filesystem() -> Arc<dyn FileSystem> {
    Arc::new(NsFs)
}

/// What a mount of the file of `namespace` shows.
pub fn inode(namespace: Namespace) -> Arc<dyn Inode> {
    Arc::new(NsInode(namespace))
}

/// Gives that mount the `id` that it had under the last kernel.
pub fn go_on_as(id: u64) {
    ROOT.call_once(|| Vfs::detached_as(id, Arc::new(NsFs)));
}

/// The file of `namespace`.
pub fn file(namespace: Namespace) -> Path {
    let root = ROOT.call_once(|| Vfs::detached(Arc::new(NsFs)));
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
pub fn install(namespace: Namespace) -> Result<u64> {
    let file = OpenFile::of_kernel(file(namespace), &process::cred(), OpenFlags::O_RDONLY)?;
    Ok(process::install(file, true)? as u64)
}

/// The file of `namespace` that `opener` opened with `flags` under the last
/// kernel, at `path` if a mount shows it there.
pub fn arrived(
    namespace: Namespace,
    path: Option<Path>,
    opener: Option<Arc<Cred>>,
    flags: OpenFlags,
) -> Result<Arc<OpenFile>> {
    let ops = Arc::new(NsFile(namespace.clone()));
    let path = path.unwrap_or_else(|| file(namespace));
    OpenFile::arrived(path, ops, opener, flags)
}

/// The thread or process that `from` calls `number`, by the number that
/// `to` calls it or, with `whole`, its process.
fn renumbered(from: &PidNs, to: &PidNs, number: u64, whole: bool) -> Result<u64> {
    let number = i32::try_from(number).map_err(|_| Errno::ESRCH)?;
    let id = from.id(number).ok_or(Errno::ESRCH)?;
    let process = process::find_any(id).ok_or(Errno::ESRCH)?;
    let id = if whole { process.pid() } else { id };
    Ok(to.number(id).ok_or(Errno::ESRCH)? as u64)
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
        let current = current();
        let pid_ns = current.process().pid_ns();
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
                Namespace::Pid(ns) => match ns.parent() {
                    Some(parent) if parent.is_within(pid_ns) => {
                        install(Namespace::Pid(parent.clone()))
                    }
                    _ => Err(Errno::EPERM),
                },
                _ => Err(Errno::EINVAL),
            },
            NS_GET_MNTNS_ID if !matches!(self.0, Namespace::Mount(_)) => Err(Errno::EINVAL),
            NS_GET_MNTNS_ID | NS_GET_ID => {
                uaccess::write(arg, &cred::namespace_id(self.0.inode()))?;
                Ok(0)
            }
            NS_GET_PID_FROM_PIDNS
            | NS_GET_TGID_FROM_PIDNS
            | NS_GET_PID_IN_PIDNS
            | NS_GET_TGID_IN_PIDNS => {
                let Namespace::Pid(ns) = &self.0 else {
                    return Err(Errno::EINVAL);
                };
                let whole = matches!(cmd, NS_GET_TGID_FROM_PIDNS | NS_GET_TGID_IN_PIDNS);
                match cmd {
                    NS_GET_PID_FROM_PIDNS | NS_GET_TGID_FROM_PIDNS => {
                        renumbered(ns, pid_ns, arg, whole)
                    }
                    _ => renumbered(pid_ns, ns, arg, whole),
                }
            }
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
