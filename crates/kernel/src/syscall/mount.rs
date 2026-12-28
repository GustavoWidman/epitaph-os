//! Mounting: `mount`, `umount2`, `pivot_root`, and the calls that work on
//! descriptors of mounts.

use alloc::{format, sync::Arc, vec::Vec};

use abi::{AtFlags, Errno, OpenFlags, AT_FDCWD};
use cred::{Capability, Cred, NsCount, NsKind, UserNs};
use overlay::options::{Asked, Value};
use vfs::{
    flags::{DIRSYNC, SYNC},
    Access, FileOps, FileSystem, FileType, MountFlags, MountNs, NewMount, OpenFile, Path,
    PollEvents, Propagation, SleepyMutex,
};

use super::{read_path, with_caller, Result};
use crate::{
    block::{self, BlockDevice},
    fs::{self, nsfs::NsFile, vfs},
    ipc,
    mm::PAGE_SIZE,
    namespace::{CgroupNs, Namespace, Net},
    process::{self, current},
    procfs, uaccess,
};

const MNT_FORCE: u32 = 1;
const MNT_DETACH: u32 = 2;
const MNT_EXPIRE: u32 = 4;
const UMOUNT_NOFOLLOW: u32 = 8;

const MS_RDONLY: u64 = 1;
const MS_NOSUID: u64 = 2;
const MS_NODEV: u64 = 4;
const MS_NOEXEC: u64 = 8;
const MS_SYNCHRONOUS: u64 = 16;
const MS_REMOUNT: u64 = 32;
const MS_DIRSYNC: u64 = 128;
const MS_NOSYMFOLLOW: u64 = 256;
const MS_NOATIME: u64 = 1024;
const MS_NODIRATIME: u64 = 2048;
const MS_BIND: u64 = 4096;
const MS_MOVE: u64 = 8192;
const MS_REC: u64 = 16384;
const MS_SILENT: u64 = 32768;
const MS_UNBINDABLE: u64 = 1 << 17;
const MS_PRIVATE: u64 = 1 << 18;
const MS_SLAVE: u64 = 1 << 19;
const MS_SHARED: u64 = 1 << 20;
const MS_RELATIME: u64 = 1 << 21;
const MS_STRICTATIME: u64 = 1 << 24;
/// For the kernel's own filesystems, which are no business of a program's.
const MS_NOUSER: u64 = 1 << 31;
const MS_MGC_VAL: u64 = 0xc0ed_0000;
/// When reads count, which a remount that says nothing of it leaves alone.
const MS_ATIME: u64 = MS_NOATIME | MS_NODIRATIME | MS_RELATIME | MS_STRICTATIME;
/// The flags that only qualify a mount, which every mount here takes.
/// `MS_RDONLY` holds for the mount, and for a disk filesystem as a whole, as
/// `MS_SYNCHRONOUS` and `MS_DIRSYNC` do.
const QUALIFIERS: u64 = MS_RDONLY
    | MS_NOSUID
    | MS_NODEV
    | MS_NOEXEC
    | MS_SYNCHRONOUS
    | MS_DIRSYNC
    | MS_NOSYMFOLLOW
    | MS_NOATIME
    | MS_NODIRATIME
    | MS_SILENT
    | MS_RELATIME
    | MS_STRICTATIME;

/// How mounts under a mount reach its copies in other mount namespaces and
/// its bind mounts.
const PROPAGATION: u64 = MS_UNBINDABLE | MS_PRIVATE | MS_SLAVE | MS_SHARED;

/// The caller's mount namespace. `EPERM` without `CAP_SYS_ADMIN` over it.
fn may_mount() -> Result<Arc<MountNs>> {
    let mounts = current().thread().namespaces().mounts.clone();
    process::cred().require_in(mounts.owner(), Capability::SysAdmin)?;
    Ok(mounts)
}

/// `EPERM` within a Landlock domain that limits what is done with files: a
/// mount could show one where a rule allows more of it.
fn may_rearrange() -> Result<()> {
    match &process::cred().domain {
        Some(domain) if domain.handles_fs() => Err(Errno::EPERM),
        _ => Ok(()),
    }
}

pub(crate) fn named(dirfd: i32, path: &[u8], flags: AtFlags) -> Result<Path> {
    with_caller(|caller| vfs().lookup(caller, dirfd, path, flags))
}

/// Like [`named`], and has a mount that waits for a visitor get one.
fn visited(dirfd: i32, path: &[u8], flags: AtFlags) -> Result<Path> {
    with_caller(|caller| vfs().visit(caller, dirfd, path, flags))
}

/// `umount2`: takes the mount at `target` out of the tree; `EBUSY` while
/// it is in use, unless `MNT_DETACH` lets it go once it no longer is.
pub fn umount2(target: u64, flags: u32) -> Result {
    if flags & !(MNT_FORCE | MNT_DETACH | MNT_EXPIRE | UMOUNT_NOFOLLOW) != 0 {
        return Err(Errno::EINVAL);
    }
    let target = read_path(target)?;
    let follow = flags & UMOUNT_NOFOLLOW == 0;
    let at = with_caller(|caller| vfs().unmount_target(caller, &target, follow))?;
    let mounts = may_mount()?;
    mounts.may_unmount(&at)?;
    may_rearrange()?;
    if flags & MNT_FORCE != 0 {
        process::cred().require_in(at.filesystem_owner(), Capability::SysAdmin)?;
        if flags & MNT_EXPIRE == 0 {
            at.filesystem().give_up();
        }
    }
    let root = at.mount_id() == current().thread().fs().root().mount_id();
    if flags & MNT_EXPIRE != 0 {
        if root || flags & (MNT_FORCE | MNT_DETACH) != 0 {
            return Err(Errno::EINVAL);
        }
        mounts.expire(at)?;
    } else if root && flags & MNT_DETACH == 0 {
        // A normal unmount of the process root makes its filesystem read-only.
        reconfigure(&at, &[], Some(true), (0, 0))?;
    } else {
        mounts.unmount(at, flags & MNT_DETACH != 0)?;
    }
    procfs::mounts_changed();
    Ok(0)
}

/// `mount` of a new tmpfs, procfs or overlay, of the devtmpfs, or of the
/// ext4 on the block device `source`; `MS_BIND` of a file or directory to
/// another place; `MS_MOVE` of a mount to another place; a change of how the mount
/// at `target` takes part in the changes of others; and `MS_REMOUNT`, which
/// changes the mount's flags and, without `MS_BIND`, makes an ext4 read-only
/// or read-write. Other filesystems fail.
pub fn mount(source: u64, target: u64, fstype: u64, flags: u64, data: u64) -> Result {
    let flags = if flags & 0xffff_0000 == MS_MGC_VAL {
        flags & 0xffff
    } else {
        flags
    };
    let target = read_path(target)?;
    let options = match data {
        0 => Vec::new(),
        address => uaccess::read_c_string(address, PAGE_SIZE)?,
    };
    let at = named(AT_FDCWD, &target, AtFlags::empty())?;
    if flags & MS_NOUSER != 0 {
        return Err(Errno::EINVAL);
    }
    let mounts = may_mount()?;
    may_rearrange()?;
    let from = |flags| visited(AT_FDCWD, &read_path(source)?, flags);
    if flags & MS_REMOUNT != 0 {
        remount(&mounts, &at, flags, &options)?;
    } else if flags & MS_BIND != 0 {
        mounts.bind(&from(AtFlags::empty())?, &at, flags & MS_REC != 0)?;
    } else if flags & PROPAGATION != 0 {
        if flags & !(PROPAGATION | MS_REC | MS_SILENT) != 0 {
            return Err(Errno::EINVAL);
        }
        let to = propagation(flags & PROPAGATION)?;
        mounts.set_propagation(&at, to, flags & MS_REC != 0)?;
    } else if flags & MS_MOVE != 0 {
        mounts.move_mount(&from(AtFlags::AT_NO_AUTOMOUNT)?, &at)?;
    } else {
        // Runtimes leave `MS_REC` from a propagation they set afterwards.
        if flags & !(QUALIFIERS | MS_REC) != 0 {
            return Err(Errno::EINVAL);
        }
        if fstype == 0 {
            return Err(Errno::EINVAL);
        }
        let fstype = read_path(fstype)?;
        let source = match source {
            0 => None,
            source => Some(read_path(source)?.into()),
        };
        let read_only = flags & MS_RDONLY != 0;
        let new = filesystem(&fstype, source.as_deref(), &options, read_only)?;
        // Linux does not mount a filesystem on top of itself. The kernel has
        // put the devtmpfs on `/dev`, where an init mounts it all the same.
        let there = at.is_mount_root().then(|| at.filesystem().dev());
        if there == Some(new.dev()) && new.name() != "devtmpfs" {
            return Err(Errno::EBUSY);
        }
        if let Some(synchrony) = new.synchrony() {
            synchrony.mounted(synchronous(flags));
        }
        let with = may_show(&mounts, &*new, mount_flags(flags), read_only, source)?;
        mounts.mount(&at, new, with)?;
    }
    procfs::mounts_changed();
    Ok(0)
}

fn remount(mounts: &MountNs, at: &Path, flags: u64, options: &[u8]) -> Result<()> {
    let change = |old: MountFlags| match flags & MS_ATIME {
        0 => mount_flags(flags) & !MountFlags::ATIME | old & MountFlags::ATIME,
        _ => mount_flags(flags),
    };
    if flags & MS_BIND == 0 {
        if !at.is_mount_root() {
            return Err(Errno::EINVAL);
        }
        // Before the filesystem changes, which nothing takes back.
        mounts.may_set_flags(at, change)?;
        // Linux leaves `MS_DIRSYNC` of a remount alone.
        let synchrony = (SYNC, synchronous(flags));
        reconfigure(at, options, Some(flags & MS_RDONLY != 0), synchrony)?;
    }
    mounts.set_flags(at, false, None, change)
}

/// Changes the filesystem at `at` as a whole, which belongs to who may
/// administer the user namespace it was mounted from. Without `read_only`
/// it goes on taking changes or not. `synchrony` is what of
/// [`vfs::flags::SYNCHRONOUS`] changes and to what.
fn reconfigure(
    at: &Path,
    options: &[u8],
    read_only: Option<bool>,
    synchrony: (u32, u32),
) -> Result<()> {
    let cred = process::cred();
    cred.require_in(at.filesystem_owner(), Capability::SysAdmin)?;
    at.filesystem().reconfigure(options, &cred)?;
    if let Some(read_only) = read_only {
        at.remount_filesystem(read_only)?;
    }
    if let Some(whole) = at.filesystem().synchrony() {
        whole.change(synchrony.0, synchrony.1);
    }
    Ok(())
}

/// Those of [`vfs::flags::SYNCHRONOUS`] that `flags` ask for.
fn synchronous(flags: u64) -> u32 {
    let sync = if flags & MS_SYNCHRONOUS != 0 { SYNC } else { 0 };
    let dirsync = if flags & MS_DIRSYNC != 0 { DIRSYNC } else { 0 };
    sync | dirsync
}

/// The one way of taking part that `kind`, a set of `MS_*` flags, names.
fn propagation(kind: u64) -> Result<Propagation> {
    Ok(match kind {
        MS_SHARED => Propagation::Shared,
        MS_SLAVE => Propagation::Slave,
        MS_PRIVATE => Propagation::Private,
        MS_UNBINDABLE => Propagation::Unbindable,
        _ => return Err(Errno::EINVAL),
    })
}

/// What `flags` say a mount does not let its files do.
fn mount_flags(flags: u64) -> MountFlags {
    let held = [
        (MS_RDONLY, MountFlags::RDONLY),
        (MS_NOSUID, MountFlags::NOSUID),
        (MS_NODEV, MountFlags::NODEV),
        (MS_NOEXEC, MountFlags::NOEXEC),
        (MS_NOSYMFOLLOW, MountFlags::NOSYMFOLLOW),
        (MS_NODIRATIME, MountFlags::NODIRATIME),
    ];
    let held = held
        .into_iter()
        .filter(|&(flag, _)| flags & flag != 0)
        .fold(MountFlags::default(), |all, (_, held)| all | held);
    held | match flags {
        flags if flags & MS_STRICTATIME != 0 => MountFlags::default(),
        flags if flags & MS_NOATIME != 0 => MountFlags::NOATIME,
        _ => MountFlags::RELATIME,
    }
}

/// The user namespace over which mounting a filesystem of type `kind` takes
/// privileges, for who has `cred`: that of the namespace it shows, if it
/// shows one. The host's are those that trust what is on a disk and those
/// that show the host.
fn owner_of(kind: &[u8], cred: &Cred) -> UserNs {
    match kind {
        b"tmpfs" | b"ramfs" | b"devpts" | b"overlay" | b"fuse" => cred.user_ns.clone(),
        b"proc" => current().process().pid_ns().owner().clone(),
        b"cgroup2" => CgroupNs::current().origin.owner.clone(),
        b"mqueue" => ipc::Namespace::current().origin.owner.clone(),
        b"sysfs" => Net::current().origin.owner.clone(),
        _ => UserNs::INITIAL,
    }
}

/// A filesystem of type `kind` to mount, for the caller.
fn filesystem(
    kind: &[u8],
    source: Option<&[u8]>,
    options: &[u8],
    read_only: bool,
) -> Result<Arc<dyn FileSystem>> {
    let cred = process::cred();
    let (kind, subtype) = fs::split_type(kind);
    if subtype == Some(b"") {
        return Err(Errno::EINVAL);
    }
    cred.require_in(&owner_of(kind, &cred), Capability::SysAdmin)?;
    match kind {
        b"cairn" => fs::cairn::check_options(options)?,
        b"ext4" | b"vfat" => (),
        b"overlay" => return overlay(Asked::parse(options, &layer)?, &cred),
        b"fuse" => return fs::fuse::mount(options, subtype, None, read_only),
        b"nfs4" | b"nfs" => return fs::nfs::mount(kind, source, options, read_only),
        b"fuseblk" => {
            let (device, _) = disk_at(source, read_only)?;
            return fs::fuse::mount(options, subtype, Some(device), read_only);
        }
        _ => return fs::filesystem(kind, options),
    }
    let fat = (kind == b"vfat")
        .then(|| fs::vfat::Options::parse(options))
        .transpose()?;
    let read_only = read_only || fat.as_ref().is_some_and(|options| options.read_only);
    let ext4 = (kind == b"ext4")
        .then(|| fs::ext4::MountOptions::parse(options))
        .transpose()?;
    let (device, name) = disk_at(source, read_only)?;
    if let Some(options) = fat {
        return fs::vfat::mount(device, name, read_only, options);
    }
    if kind == b"cairn" {
        return Ok(fs::cairn::mount(device, name, read_only)?);
    }
    Ok(fs::ext4::mount_with(
        device,
        name,
        read_only,
        ext4.unwrap_or_default(),
    )?)
}

/// The block device that `source` names, and that name, for a filesystem
/// that is on it.
fn disk_at(source: Option<&[u8]>, read_only: bool) -> Result<(Arc<BlockDevice>, Vec<u8>)> {
    let source = source.ok_or(Errno::EINVAL)?;
    let device = named(AT_FDCWD, source, AtFlags::empty())?;
    let meta = device.metadata();
    if meta.file_type != FileType::BlockDevice {
        return Err(Errno::ENOTBLK);
    }
    let access = match read_only {
        true => Access::READ,
        false => Access::READ | Access::WRITE,
    };
    fs::vfs().permit_device(&meta, access)?;
    let device = block::device(meta.rdev).ok_or(Errno::ENXIO)?;
    Ok((device, source.to_vec()))
}

fn overlay(asked: Asked, cred: &Arc<Cred>) -> Result<Arc<dyn FileSystem>> {
    let mounts = current().thread().namespaces().mounts.clone();
    fs::overlay(asked, cred, &mounts)
}

/// The file a layer of an overlay is named by.
fn layer(path: &[u8]) -> Result<Path> {
    named(AT_FDCWD, path, AtFlags::empty())
}

/// What `new` is mounted with in `mounts`. A namespace that is not the
/// host's takes a procfs or sysfs only if it sees a whole one already:
/// `EPERM` otherwise, as a fresh one would show what is covered in that.
fn may_show(
    mounts: &MountNs,
    new: &dyn FileSystem,
    flags: MountFlags,
    read_only: bool,
    source: Option<Vec<u8>>,
) -> Result<NewMount> {
    let name = new.name();
    let tells = matches!(name, "proc" | "sysfs") && !mounts.owner().is_initial();
    if tells && !mounts.shows_all_of(name, flags)? {
        return Err(Errno::EPERM);
    }
    // There is one of each of these, whoever mounts it.
    let owner = match name {
        "cgroup2" | "sysfs" => UserNs::INITIAL,
        _ => owner_of(name.as_bytes(), &process::cred()),
    };
    Ok(NewMount {
        flags,
        owner,
        source: Some(source.unwrap_or_else(|| b"none".to_vec())),
        read_only,
    })
}

/// `pivot_root`: the mount at `new` becomes the root of every process that
/// has the caller's, which goes to `old` under it.
pub fn pivot_root(new: u64, old: u64) -> Result {
    let mounts = may_mount()?;
    let new = visited(AT_FDCWD, &read_path(new)?, AtFlags::empty())?;
    let old = visited(AT_FDCWD, &read_path(old)?, AtFlags::empty())?;
    may_rearrange()?;
    let root = current().thread().fs().root();
    mounts.pivot_root(&root, &new, &old)?;
    process::for_each_fs(|fs| fs.replace(&root, &new));
    procfs::mounts_changed();
    Ok(0)
}

const OPEN_TREE_CLONE: u32 = 1;
const OPEN_TREE_NAMESPACE: u32 = 2;
const CLOEXEC: u32 = OpenFlags::O_CLOEXEC.0;
const AT_RECURSIVE: u32 = 0x8000;

/// Installs the descriptor of a place in a tree of mounts, which holds the
/// tree, as no namespace does.
fn install(path: Path, tree: Arc<MountNs>, cloexec: bool) -> Result {
    let file = OpenFile::naming(path, Some(tree));
    Ok(process::install(file, cloexec)? as u64)
}

/// `open_tree_attr`: a descriptor of the file `path` names, or with
/// `OPEN_TREE_CLONE` of a copy of the mount that shows it, for `move_mount`
/// to put somewhere, or with `OPEN_TREE_NAMESPACE` of a new mount namespace
/// that shows such a copy. It changes the mounts as `attr` says first, so
/// that nobody sees them as they were. `open_tree` is the same without `attr`.
pub fn open_tree_attr(dirfd: i32, path: u64, flags: u32, attr: u64, size: u64) -> Result {
    if attr == 0 && size != 0 {
        return Err(Errno::EINVAL);
    }
    let open = || open_mounts(dirfd, path, flags, attr, size);
    Ok(process::install_with(flags & CLOEXEC != 0, open)? as u64)
}

fn open_mounts(dirfd: i32, path: u64, flags: u32, attr: u64, size: u64) -> Result<Arc<OpenFile>> {
    let at = flags & !(OPEN_TREE_CLONE | OPEN_TREE_NAMESPACE | CLOEXEC | AT_RECURSIVE);
    let allowed = AtFlags::AT_EMPTY_PATH | AtFlags::AT_NO_AUTOMOUNT | AtFlags::AT_SYMLINK_NOFOLLOW;
    let has = |flag| flags & flag != 0;
    let recursive = has(AT_RECURSIVE);
    let (clone, namespace) = (has(OPEN_TREE_CLONE), has(OPEN_TREE_NAMESPACE));
    if at & !allowed.0 != 0 || recursive && !(clone || namespace) || clone && namespace {
        return Err(Errno::EINVAL);
    }
    let cred = process::cred();
    if namespace {
        cred.require_here(Capability::SysAdmin)?;
    }
    let mounts = if clone { Some(may_mount()?) } else { None };
    let found = visited(dirfd, &read_path(path)?, AtFlags(at))?;
    let change = match attr {
        0 => None,
        _ => mount_change(attr, size, clone)?,
    };
    let (target, tree) = match mounts {
        _ if namespace => {
            let mounts = current().thread().namespaces().mounts.clone();
            let (inode, counted) = counted_mounts(&cred)?;
            let owner = cred.user_ns.clone();
            let tree = mounts.copy_namespace(owner, inode, counted, &found, recursive)?;
            (fs::nsfs::file(Namespace::Mount(tree)), None)
        }
        Some(mounts) => {
            let (copy, tree) = match &change {
                Some(change) if change.reset_mapping => {
                    mounts.copy_unmapped(&found, recursive, &cred)?
                }
                _ => mounts.copy_apart(&found, recursive)?,
            };
            (copy, Some(tree as _))
        }
        None => (found, None),
    };
    if let Some(change) = change {
        change.apply(&target, recursive)?;
    }
    match namespace {
        true => OpenFile::of_kernel(target, &cred, OpenFlags::O_RDONLY),
        false => Ok(OpenFile::naming(target, tree)),
    }
}

/// The inode of a new mount namespace and its place in the count of who has
/// `cred`.
fn counted_mounts(cred: &Cred) -> Result<(u64, NsCount)> {
    let counted = cred.user_ns.count(NsKind::Mount, cred.euid)?;
    let inode = crate::namespace::next_inode();
    Ok((inode, counted.named(inode)))
}

const MOVE_MOUNT_F_SYMLINKS: u32 = 0x01;
const MOVE_MOUNT_F_AUTOMOUNTS: u32 = 0x02;
const MOVE_MOUNT_F_EMPTY_PATH: u32 = 0x04;
const MOVE_MOUNT_T_SYMLINKS: u32 = 0x10;
const MOVE_MOUNT_T_AUTOMOUNTS: u32 = 0x20;
const MOVE_MOUNT_T_EMPTY_PATH: u32 = 0x40;
/// `MOVE_MOUNT_SET_GROUP` fails.
const MOVE_MOUNT_BENEATH: u32 = 0x200;
const MOVE_MOUNT_MASK: u32 = 0x77 | MOVE_MOUNT_BENEATH;

/// `move_mount`: attaches the mount at one place, or the tree a descriptor
/// holds, at another, on top of what is mounted there or just below it.
pub fn move_mount(from_dirfd: i32, from: u64, to_dirfd: i32, to: u64, flags: u32) -> Result {
    let mounts = may_mount()?;
    if flags & !MOVE_MOUNT_MASK != 0 {
        return Err(Errno::EINVAL);
    }
    let find = |dirfd, path, links, automounts, empty| {
        let mut at = AtFlags::empty();
        if flags & links == 0 {
            at |= AtFlags::AT_SYMLINK_NOFOLLOW;
        }
        if flags & automounts == 0 {
            at |= AtFlags::AT_NO_AUTOMOUNT;
        }
        if flags & empty != 0 {
            at |= AtFlags::AT_EMPTY_PATH;
        }
        visited(dirfd, &read_path(path)?, at)
    };
    let from = find(
        from_dirfd,
        from,
        MOVE_MOUNT_F_SYMLINKS,
        MOVE_MOUNT_F_AUTOMOUNTS,
        MOVE_MOUNT_F_EMPTY_PATH,
    )?;
    let to = find(
        to_dirfd,
        to,
        MOVE_MOUNT_T_SYMLINKS,
        MOVE_MOUNT_T_AUTOMOUNTS,
        MOVE_MOUNT_T_EMPTY_PATH,
    )?;
    may_rearrange()?;
    match flags & MOVE_MOUNT_BENEATH {
        0 => mounts.move_mount(&from, &to)?,
        _ => mounts.move_beneath(&from, &to, &current().thread().fs().root())?,
    }
    procfs::mounts_changed();
    Ok(0)
}

/// A filesystem being made or changed: what `fsopen` and `fspick` open.
/// Finding the layers of an overlay and making a filesystem may sleep.
struct Setup(SleepyMutex<SetupState>);

struct SetupState {
    phase: Phase,
    taken: Taken,
}

/// The options so far.
#[derive(Default)]
struct Taken {
    source: Option<Vec<u8>>,
    /// What `ro` or `rw` said, the last of them.
    read_only: Option<bool>,
    /// Those of [`vfs::flags::SYNCHRONOUS`] that `sync`, `async` and
    /// `dirsync` spoke of, and to what the last of them set them.
    synchrony: (u32, u32),
    /// Those of the filesystem, each with a comma before it: no more than a
    /// page, which is what `mount` takes.
    options: Vec<u8>,
    /// Those of an overlay.
    overlay: Asked,
}

enum Phase {
    /// Takes options for a filesystem of this type to make.
    Make(Vec<u8>),
    /// Waits for `fsmount`.
    Made(Arc<dyn FileSystem>),
    /// Takes options to change the filesystem at this place with, which is
    /// in a mount of its own: the one it is seen through may go.
    Change(Path),
    /// Could not be made or changed.
    Failed,
}

impl FileOps for Setup {
    /// The messages about what went wrong, of which there are none.
    fn read(&self, _file: &OpenFile, _buf: &mut [u8]) -> Result<usize> {
        Err(Errno::ENODATA)
    }

    fn write(&self, _file: &OpenFile, _buf: &[u8]) -> Result<usize> {
        Err(Errno::EINVAL)
    }

    fn poll(&self, _file: &OpenFile) -> PollEvents {
        PollEvents::IN | PollEvents::OUT
    }

    fn name(&self) -> Vec<u8> {
        b"anon_inode:[fscontext]".to_vec()
    }
}

fn install_setup(phase: Phase, cloexec: bool) -> Result {
    let setup = Arc::new(Setup(SleepyMutex::new(SetupState::new(phase))));
    let file = OpenFile::anonymous(setup, OpenFlags::O_RDWR)?;
    Ok(process::install(file, cloexec)? as u64)
}

/// `fsopen`: a descriptor to set up a filesystem of the type `kind` with.
pub fn fsopen(kind: u64, flags: u32) -> Result {
    may_mount()?;
    if flags & !1 != 0 {
        return Err(Errno::EINVAL);
    }
    let kind = uaccess::read_c_string(kind, PAGE_SIZE)?;
    if !fs::has_type(&kind) {
        return Err(Errno::ENODEV);
    }
    // What the type says after a dot only `mount` takes.
    let (kind, _) = fs::split_type(&kind);
    install_setup(Phase::Make(kind.to_vec()), flags & 1 != 0)
}

const FSPICK_CLOEXEC: u32 = 1;
const FSPICK_SYMLINK_NOFOLLOW: u32 = 2;
const FSPICK_NO_AUTOMOUNT: u32 = 4;
const FSPICK_EMPTY_PATH: u32 = 8;

/// `fspick`: a descriptor to change the filesystem mounted at `path` with.
pub fn fspick(dirfd: i32, path: u64, flags: u32) -> Result {
    may_mount()?;
    let known = FSPICK_CLOEXEC | FSPICK_SYMLINK_NOFOLLOW | FSPICK_NO_AUTOMOUNT | FSPICK_EMPTY_PATH;
    if flags & !known != 0 {
        return Err(Errno::EINVAL);
    }
    let mut at = AtFlags::empty();
    if flags & FSPICK_SYMLINK_NOFOLLOW != 0 {
        at |= AtFlags::AT_SYMLINK_NOFOLLOW;
    }
    if flags & FSPICK_EMPTY_PATH != 0 {
        at |= AtFlags::AT_EMPTY_PATH;
    }
    if flags & FSPICK_NO_AUTOMOUNT != 0 {
        at |= AtFlags::AT_NO_AUTOMOUNT;
    }
    let found = visited(dirfd, &read_path(path)?, at)?;
    if !found.is_mount_root() {
        return Err(Errno::EINVAL);
    }
    let phase = Phase::Change(found.apart());
    install_setup(phase, flags & FSPICK_CLOEXEC != 0)
}

const FSCONFIG_SET_FLAG: u32 = 0;
const FSCONFIG_SET_STRING: u32 = 1;
const FSCONFIG_SET_FD: u32 = 5;
const FSCONFIG_CMD_CREATE: u32 = 6;
const FSCONFIG_CMD_RECONFIGURE: u32 = 7;
const FSCONFIG_CMD_CREATE_EXCL: u32 = 8;

fn setup_of(file: &OpenFile) -> Result<Arc<Setup>> {
    file.ops_as::<Setup>().ok_or(Errno::EINVAL)
}

/// `fsconfig`: takes an option for the filesystem `fd` sets up, or makes or
/// changes it with those it took, which is when a wrong one fails. Those of
/// an overlay fail at once; its layers may be descriptors. No other
/// filesystem has an option that is a blob, a path or a descriptor.
pub fn fsconfig(fd: i32, command: u32, key: u64, value: u64, aux: i32) -> Result {
    let absent = |argument: u64| argument == 0;
    let well_formed = fd >= 0
        && match command {
            FSCONFIG_SET_FLAG => !absent(key) && absent(value) && aux == 0,
            FSCONFIG_SET_STRING => !absent(key) && !absent(value) && aux == 0,
            FSCONFIG_SET_FD => !absent(key) && absent(value) && aux >= 0,
            2..FSCONFIG_SET_FD => !absent(key),
            FSCONFIG_CMD_CREATE | FSCONFIG_CMD_CREATE_EXCL | FSCONFIG_CMD_RECONFIGURE => {
                absent(key) && absent(value) && aux == 0
            }
            _ => return Err(Errno::EOPNOTSUPP),
        };
    if !well_formed {
        return Err(Errno::EINVAL);
    }
    let file = process::file(fd)?;
    let setup = setup_of(&file)?;
    let read = |address| uaccess::read_c_string(address, 256);
    match command {
        FSCONFIG_SET_FLAG => setup.take(&read(key)?, Value::None)?,
        FSCONFIG_SET_STRING => setup.take(&read(key)?, Value::Text(&read(value)?))?,
        FSCONFIG_SET_FD => {
            let key = read(key)?;
            let file = process::file(aux)?;
            if file.ops_as::<fs::fuse::Device>().is_some() {
                // The one descriptor that is no place, which the options of
                // `mount` have as a number.
                setup.take(&key, Value::Text(format!("{aux}").as_bytes()))?;
                return Ok(0);
            }
            let path = file.path().cloned().ok_or(Errno::EINVAL)?;
            let name = path.name_from(&current().thread().fs().root());
            setup.take(&key, Value::File(path, name))?;
        }
        FSCONFIG_CMD_CREATE | FSCONFIG_CMD_CREATE_EXCL => setup.create()?,
        FSCONFIG_CMD_RECONFIGURE => {
            may_rearrange()?;
            setup.reconfigure()?;
        }
        _ => return Err(Errno::EINVAL),
    }
    Ok(0)
}

impl SetupState {
    fn new(phase: Phase) -> SetupState {
        SetupState {
            phase,
            taken: Taken::default(),
        }
    }
}

impl Setup {
    fn take(&self, key: &[u8], value: Value) -> Result<()> {
        let mut state = self.0.lock();
        let SetupState { phase, taken } = &mut *state;
        let is_change = matches!(phase, Phase::Change(_));
        let kind = match phase {
            Phase::Make(kind) => kind.as_slice(),
            Phase::Change(at) => at.filesystem_name().as_bytes(),
            Phase::Made(_) | Phase::Failed => return Err(Errno::EBUSY),
        };
        match (key, value) {
            // Generic superblock flags are recognized by key alone.
            (b"ro", _) => taken.read_only = Some(true),
            (b"rw", _) => taken.read_only = Some(false),
            (b"sync", _) => {
                taken.synchrony.0 |= SYNC;
                taken.synchrony.1 |= SYNC;
            }
            (b"async", _) => {
                taken.synchrony.0 |= SYNC;
                taken.synchrony.1 &= !SYNC;
            }
            (b"dirsync", _) => {
                taken.synchrony.0 |= DIRSYNC;
                taken.synchrony.1 |= DIRSYNC;
            }
            (b"lazytime" | b"nolazytime" | b"mand" | b"nomand", _) => {}
            // Its options stay as the server got them.
            _ if is_change && matches!(kind, b"fuse" | b"fuseblk") => {
                return Err(Errno::EINVAL);
            }
            (b"source", Value::Text(source)) if taken.source.is_none() => {
                taken.source = Some(source.to_vec());
            }
            (b"source", _) => return Err(Errno::EINVAL),
            // Ignore unknown ramfs parameters before encoding options as a
            // comma-separated list. Their values may contain commas.
            (key, _) if kind == b"ramfs" && key != b"mode" => {}
            (key, value) if kind == b"overlay" => match phase {
                Phase::Make(_) => taken.overlay.take(key, value, &layer)?,
                // One that is mounted keeps its options.
                _ => return Err(Errno::EINVAL),
            },
            (_, Value::File(..)) => return Err(Errno::EINVAL),
            (key, value) => {
                if key.is_empty() || key.contains(&b'=') || key.contains(&b',') {
                    return Err(Errno::EINVAL);
                }
                let mut option = key.to_vec();
                if let Value::Text(value) = value {
                    if value.contains(&b',') {
                        return Err(Errno::EINVAL);
                    }
                    option.push(b'=');
                    option.extend_from_slice(value);
                }
                fs::check_option(kind, &option, &process::cred())?;
                if taken.options.len() + 1 + option.len() > PAGE_SIZE {
                    return Err(Errno::EINVAL);
                }
                taken.options.push(b',');
                taken.options.extend_from_slice(&option);
            }
        }
        Ok(())
    }

    fn create(&self) -> Result<()> {
        let mut state = self.0.lock();
        let SetupState { phase, taken } = &mut *state;
        let Phase::Make(kind) = phase else {
            return Err(Errno::EBUSY);
        };
        let kind = core::mem::take(kind);
        *phase = Phase::Failed;
        let made = if kind == b"overlay" {
            let cred = process::cred();
            cred.require_here(Capability::SysAdmin)?;
            overlay(core::mem::take(&mut taken.overlay), &cred)?
        } else {
            filesystem(
                &kind,
                taken.source.as_deref(),
                taken.options(),
                taken.read_only.unwrap_or_default(),
            )?
        };
        if let Some(synchrony) = made.synchrony() {
            synchrony.mounted(taken.synchrony.1);
        }
        *phase = Phase::Made(made);
        Ok(())
    }

    fn reconfigure(&self) -> Result<()> {
        let mut state = self.0.lock();
        let Phase::Change(at) = &state.phase else {
            return Err(Errno::EBUSY);
        };
        let at = at.clone();
        state.phase = Phase::Failed;
        let taken = &state.taken;
        // Linux keeps to what the first mount said of `dirsync`.
        if taken.synchrony.0 & DIRSYNC != 0 {
            return Err(Errno::EINVAL);
        }
        reconfigure(&at, taken.options(), taken.read_only, taken.synchrony)?;
        *state = SetupState::new(Phase::Change(at));
        Ok(())
    }
}

impl Taken {
    /// Those of the filesystem, with a comma between them.
    fn options(&self) -> &[u8] {
        self.options.get(1..).unwrap_or_default()
    }
}

const MOUNT_ATTR_ATIME: u64 = 0x70;
const MOUNT_ATTR_NOATIME: u64 = 0x10;
const MOUNT_ATTR_STRICTATIME: u64 = 0x20;

/// The `MOUNT_ATTR_*` bits, but for those of access times.
const ATTRIBUTES: [(u64, MountFlags); 6] = [
    (0x1, MountFlags::RDONLY),
    (0x2, MountFlags::NOSUID),
    (0x4, MountFlags::NODEV),
    (0x8, MountFlags::NOEXEC),
    (0x80, MountFlags::NODIRATIME),
    (0x20_0000, MountFlags::NOSYMFOLLOW),
];

/// Files with the owners of a user namespace, which only `mount_setattr`
/// gives a mount.
const MOUNT_ATTR_IDMAP: u64 = 0x10_0000;

/// The `MOUNT_ATTR_*` bits of the mount at `mount`.
pub(super) fn shown_attributes(mount: &Path) -> u64 {
    let flags = mount.mount_flags();
    let set = ATTRIBUTES.iter().filter(|(_, flag)| flags.contains(*flag));
    let mut bits: u64 = set.map(|(bit, _)| bit).sum();
    if mount.owners().is_some() {
        bits |= MOUNT_ATTR_IDMAP;
    }
    bits | match () {
        () if flags.contains(MountFlags::NOATIME) => MOUNT_ATTR_NOATIME,
        () if flags.contains(MountFlags::RELATIME) => 0,
        () => MOUNT_ATTR_STRICTATIME,
    }
}

/// The flags the `MOUNT_ATTR_*` bits other than those of access times say.
/// `EINVAL` for one the kernel does not have.
fn attributes(bits: u64) -> Result<MountFlags> {
    let mut left = bits & !MOUNT_ATTR_ATIME;
    let mut flags = MountFlags::default();
    for (bit, flag) in ATTRIBUTES {
        if left & bit != 0 {
            flags = flags | flag;
            left &= !bit;
        }
    }
    match left {
        0 => Ok(flags),
        _ => Err(Errno::EINVAL),
    }
}

/// What the part of `MOUNT_ATTR_*` about access times says.
fn atime(bits: u64) -> Result<MountFlags> {
    Ok(match bits & MOUNT_ATTR_ATIME {
        0 => MountFlags::RELATIME,
        MOUNT_ATTR_NOATIME => MountFlags::NOATIME,
        MOUNT_ATTR_STRICTATIME => MountFlags::default(),
        _ => return Err(Errno::EINVAL),
    })
}

/// `fsmount`: a descriptor of a mount of the filesystem `fd` made, for
/// `move_mount` to put somewhere. From then on `fd` changes the filesystem,
/// as if `fspick` had opened it.
pub fn fsmount(fd: i32, flags: u32, attrs: u64) -> Result {
    const FSMOUNT_NAMESPACE: u32 = 2;
    if flags & !(1 | FSMOUNT_NAMESPACE) != 0 {
        return Err(Errno::EINVAL);
    }
    let namespace = flags & FSMOUNT_NAMESPACE != 0;
    let mounts = if namespace {
        process::cred().require_here(Capability::SysAdmin)?;
        current().thread().namespaces().mounts.clone()
    } else {
        may_mount()?
    };
    let flag = attributes(attrs)? | atime(attrs)?;
    let file = process::file(fd)?;
    let setup = setup_of(&file)?;
    let mut state = setup.0.lock();
    let made = match &state.phase {
        Phase::Made(made) => made.clone(),
        Phase::Make(_) | Phase::Failed => return Err(Errno::EINVAL),
        Phase::Change(_) => return Err(Errno::EBUSY),
    };
    let read_only = state.taken.read_only.unwrap_or_default();
    let source = state.taken.source.clone();
    let with = may_show(&mounts, &*made, flag, read_only, source)?;
    if namespace {
        let cred = process::cred();
        let (inode, counted) = counted_mounts(&cred)?;
        let tree = mounts.mount_namespace(cred.user_ns.clone(), inode, counted, made, with);
        *state = SetupState::new(Phase::Change(tree.root().apart()));
        drop(state);
        let path = fs::nsfs::file(Namespace::Mount(tree));
        let file = OpenFile::of_kernel(path, &cred, OpenFlags::O_RDONLY)?;
        return Ok(process::install(file, flags & 1 != 0)? as u64);
    }
    let (root, tree) = mounts.mount_apart(made, with);
    *state = SetupState::new(Phase::Change(root.apart()));
    drop(state);
    install(root, tree, flags & 1 != 0)
}

/// `struct mount_attr` as it first was.
const MOUNT_ATTR_SIZE: u64 = 32;

/// `mount_setattr`: changes what a mount, and with `AT_RECURSIVE` those on
/// it, do not let their files do, who owns these and how they hear of
/// changes.
pub fn mount_setattr(dirfd: i32, path: u64, flags: u32, attr: u64, size: u64) -> Result {
    let allowed = AtFlags::AT_EMPTY_PATH | AtFlags::AT_NO_AUTOMOUNT | AtFlags::AT_SYMLINK_NOFOLLOW;
    if flags & !(allowed.0 | AT_RECURSIVE) != 0 {
        return Err(Errno::EINVAL);
    }
    if let Some(change) = mount_change(attr, size, false)? {
        let found = visited(dirfd, &read_path(path)?, AtFlags(flags & allowed.0))?;
        change.apply(&found, flags & AT_RECURSIVE != 0)?;
    }
    Ok(0)
}

struct MountChange {
    mounts: Arc<MountNs>,
    on: MountFlags,
    off: MountFlags,
    to: Option<Propagation>,
    owners: Option<UserNs>,
    reset_mapping: bool,
}

fn mount_change(attr: u64, size: u64, clone: bool) -> Result<Option<MountChange>> {
    if size > PAGE_SIZE as u64 {
        return Err(Errno::E2BIG);
    }
    if size < MOUNT_ATTR_SIZE {
        return Err(Errno::EINVAL);
    }
    let mounts = may_mount()?;
    let given = uaccess::read_vec(attr, size as usize)?;
    if given[MOUNT_ATTR_SIZE as usize..]
        .iter()
        .any(|&byte| byte != 0)
    {
        return Err(Errno::E2BIG);
    }
    let word = |index: usize| {
        let bytes = given[index * 8..index * 8 + 8].try_into();
        u64::from_le_bytes(bytes.expect("eight bytes"))
    };
    let (set, clear, kind) = (word(0), word(1), word(2));
    if (set, clear, kind) == (0, 0, 0) {
        return Ok(None);
    }
    let to = match kind {
        0 => None,
        kind => Some(propagation(kind)?),
    };
    let cred = process::cred();
    let owners = match set & MOUNT_ATTR_IDMAP {
        0 => None,
        _ => Some(owners(word(3), &cred)?),
    };
    let reset_mapping = clone && (set | clear) & MOUNT_ATTR_IDMAP != 0;
    let clear = if clone {
        clear & !MOUNT_ATTR_IDMAP
    } else {
        clear
    };
    let (mut on, mut off) = (attributes(set & !MOUNT_ATTR_IDMAP)?, attributes(clear)?);
    match clear & MOUNT_ATTR_ATIME {
        0 if set & MOUNT_ATTR_ATIME != 0 => return Err(Errno::EINVAL),
        0 => {}
        MOUNT_ATTR_ATIME => {
            on = on | atime(set)?;
            off = off | MountFlags::NOATIME | MountFlags::RELATIME;
        }
        _ => return Err(Errno::EINVAL),
    }
    Ok(Some(MountChange {
        mounts,
        on,
        off,
        to,
        owners,
        reset_mapping,
    }))
}

impl MountChange {
    fn apply(self, found: &Path, recursive: bool) -> Result<()> {
        let cred = process::cred();
        let owners = self.owners.as_ref().map(|owners| (owners, &*cred));
        self.mounts
            .set_flags(found, recursive, owners, |old| old & !self.off | self.on)?;
        if let Some(to) = self.to {
            self.mounts.set_propagation(found, to, recursive)?;
        }
        procfs::mounts_changed();
        Ok(())
    }
}

/// The user namespace open as `fd`, for an ID-mapped mount. `EPERM` for the
/// first one, whose ids are those the files have already, and for one that
/// is not the caller's to rule.
fn owners(fd: u64, cred: &Cred) -> Result<UserNs> {
    let fd = i32::try_from(fd).map_err(|_| Errno::EINVAL)?;
    let file = process::file(fd)?;
    let file = file.ops_as::<NsFile>().ok_or(Errno::EINVAL)?;
    let Namespace::User(owners) = file.namespace() else {
        return Err(Errno::EINVAL);
    };
    if owners.is_initial() {
        return Err(Errno::EPERM);
    }
    cred.require_in(owners, Capability::SysAdmin)?;
    Ok(owners.clone())
}

/// Whether `cred` may have the privileges that programs of the mount at
/// `path` give: only in the namespace that shows them, and only from a
/// filesystem that was mounted in a user namespace around the caller's.
pub(crate) fn may_give_privileges(path: &Path, cred: &Cred, mounts: &MountNs) -> bool {
    !path.mount_flags().contains(MountFlags::NOSUID)
        && path.is_seen_in(mounts)
        && cred.user_ns.is_within(path.filesystem_owner())
}

/// `swapon`: gives the partition or file at `path`, which `mkswap` made,
/// to swap: see `mm::swap::swapon`.
pub fn swapon(path: u64, flags: u32) -> Result {
    process::require(Capability::SysAdmin)?;
    let path = read_path(path)?;
    let at = named(AT_FDCWD, &path, AtFlags::empty())?;
    crate::mm::swap::swapon(at, flags)?;
    procfs::swaps_changed();
    Ok(0)
}

/// `swapoff`: brings the pages in the area at `path` back and takes the
/// area away.
pub fn swapoff(path: u64) -> Result {
    process::require(Capability::SysAdmin)?;
    let path = read_path(path)?;
    let at = named(AT_FDCWD, &path, AtFlags::empty())?;
    crate::mm::swap::swapoff(at)?;
    procfs::swaps_changed();
    Ok(0)
}
