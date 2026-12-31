//! The kernel's VFS starts on an initramfs or a disk, with devtmpfs
//! on `/dev` and a tmpfs mounted nowhere for `memfd_create`.

pub mod attributes;
pub mod autofs;
pub mod caches;
pub mod cairn;
pub(crate) mod clock;
pub mod devpts;
pub(crate) mod disk;
mod efivars;
pub mod ext4;
pub mod fuse;
pub mod memory;
mod mounts;
pub mod nameless;
pub mod nfs;
pub mod nfsd;
pub mod nsfs;
pub mod overlays;
pub mod places;
pub(crate) mod pseudo;
mod pstore;
pub mod rest;
pub mod resume;
pub(crate) mod root;
pub(crate) mod served;
pub mod text;
pub mod vfat;
pub mod written;

use alloc::sync::Arc;
use core::{
    ops::Range,
    sync::atomic::{AtomicU32, Ordering},
    time::Duration,
};

use ::cgroup::memory::Kind;
use abi::{AtFlags, Errno, Seals, Timespec, WatchMask, AT_FDCWD};
use handover::Record;
use overlay::{options::Asked, Overlay};
use spin::Once;
use vfs::{
    directories,
    notify::{self, Happened},
    tmpfs::Tmpfs,
    unpack_initramfs, Acls, Caller, Cred, Dev, FdTable, FileSystem, FileType, FsContext, Host,
    Inode, MountFlags, MountNs, NewNode, NodeKind, Page, Path, Vfs,
};

use crate::{
    block, cgroup, cmdline, dev, fail, initrd,
    ipc::mqueue,
    locks, log,
    mm::{self, PhysAddr, PAGE_SIZE},
    namespace::{CgroupNs, Net},
    percpu, process, procfs,
    sync::{check_unlocked, Mutex},
    sysfs, time,
};

static VFS: Once<(Vfs, Option<&'static str>)> = Once::new();
/// The one devtmpfs, which every `mount` of `devtmpfs` attaches again.
static DEVFS: Once<Arc<Tmpfs>> = Once::new();
/// Whoever adds or takes away a node or a link of a device has it for that.
/// Drivers do so while all programs rest, too.
static NODES: Mutex<()> = Mutex::new(());
/// The tmpfs that holds every memfd and shared memory segment, and its root.
static MEMFD: Once<(Arc<Tmpfs>, Path)> = Once::new();
/// The device numbers of mounts after the root and devtmpfs.
static NEXT_MINOR: AtomicU32 = AtomicU32::new(16);

const ROOT_DEV: Dev = Dev::new(0, 1);
const DEVFS_DEV: Dev = Dev::new(0, 2);
const MEMFD_DEV: Dev = Dev::new(0, 4);

/// The VFS; `init` must have run.
pub fn vfs() -> &'static Vfs {
    &VFS.get().expect("the VFS is not mounted yet").0
}

/// The table of names takes one part in this many of memory, and no more
/// than 64 MiB, which is room for 460000 names. With 4 GiB that is room for a
/// source tree as large as Linux's.
const NAMES_SHARE: usize = 256;
const MOST_NAMES: usize = 64 << 20;

struct Kernel;

fn timespec(time: Duration) -> Timespec {
    Timespec {
        tv_sec: time.as_secs() as i64,
        tv_nsec: i64::from(time.subsec_nanos()),
    }
}

impl Host for Kernel {
    fn now(&self) -> Timespec {
        timespec(time::timestamp())
    }

    fn later(&self) -> Timespec {
        timespec(time::later_timestamp())
    }

    fn seconds(&self) -> i64 {
        time::seconds()
    }

    fn uuid(&self) -> [u8; 16] {
        let mut uuid = [0; 16];
        crate::random::fill(&mut uuid);
        uuid
    }

    fn page(&self) -> vfs::Result<Page> {
        if !cgroup::memory::may_grow() {
            return Err(Errno::ENOMEM);
        }
        cgroup::memory::patiently(Page::uninit)
    }

    fn page_added(&self, page: &Page) {
        let frame = PhysAddr::from_direct(page.as_ptr() as u64);
        cgroup::memory::charge(frame, Kind::Shared);
    }

    fn page_written(&self, page: &Page, range: Range<usize>) {
        mm::code::written(page, range);
    }

    fn is_mapped(&self, page: &Page) -> bool {
        crate::block::pages::is_mapped(page)
    }

    fn free_pages(&self) -> u64 {
        mm::stats().free_bytes / PAGE_SIZE as u64
    }

    fn total_pages(&self) -> u64 {
        mm::stats().total_bytes / PAGE_SIZE as u64
    }

    fn settle(&self) -> vfs::Result<()> {
        cgroup::memory::settle_holding()?;
        match self.is_killed() {
            true => Err(Errno::EINTR),
            false => Ok(()),
        }
    }

    fn is_killed(&self) -> bool {
        let task = crate::sched::current();
        task.user().is_some_and(crate::process::signal::is_killed)
    }
}

/// What a filesystem in memory gets its pages from.
#[cfg(feature = "ktest")]
pub(crate) fn host() -> Arc<dyn Host> {
    Arc::new(Kernel)
}

/// Returns the initial VFS and the executable from the archive, if any. The
/// mounts in the `record` of an earlier kernel go on in place of this one's,
/// and without those what that one unpacked its archive into goes on as the
/// root. Both are among the filesystems that have `arrived`. A root without a
/// first program, which whoever moves on to a disk leaves empty, is of no use
/// to anyone unless it has its mount.
pub fn init(
    arrived: &mut places::Arrived,
    record: Option<&mut Record>,
) -> (&'static Vfs, Option<&'static str>) {
    let (vfs, rdinit) = VFS.call_once(|| {
        let host: Arc<dyn Host> = Arc::new(Kernel);
        let archive = initrd::archive();
        let unpacked = || {
            let root = Tmpfs::new(ROOT_DEV, host.clone(), 0o755);
            if let Err(err) = unpack_initramfs(&root.root(), archive) {
                log!(Error, "Epitaph initramfs unpack failed: {err}");
            }
            root
        };
        vfs::set_pause(|| {
            check_unlocked();
            crate::sched::reschedule_if_needed();
        });
        vfs::set_ending(check_unlocked);
        vfs::set_room(mm::asked::has_room);
        vfs::init_cpus(
            || percpu::online().iter().max().map_or(1, |last| last + 1),
            || percpu::this().id,
        );
        let names = mm::stats().total_bytes as usize / NAMES_SHARE;
        vfs::init_names(names.min(MOST_NAMES));
        crate::mm::frame::set_reclaim(caches::reclaim_at_once);
        let goes_on = record
            .as_ref()
            .is_some_and(|record| !record.mounts.is_empty());
        let root = arrived.in_memory.root();
        let used = |root: Arc<Tmpfs>| {
            let this = Arc::downgrade(&root);
            let used = archive_root(root)?;
            memory::ROOT.call_once(|| this);
            Some(used)
        };
        let used = if goes_on {
            if let Some(root) = root {
                memory::ROOT.call_once(|| Arc::downgrade(&root));
            }
            None
        } else {
            root.and_then(used)
                .or_else(|| (!archive.is_empty()).then(unpacked).and_then(used))
        };
        // SAFETY: the archive was only read by the unpacking above.
        unsafe { initrd::release() };
        if let Some(record) = record {
            if let Err(error) = arrived.mount(record) {
                fail(format_args!("cannot go on with the mounts: {error}"));
            }
        }
        let devices = arrived.in_memory.devices();
        let (vfs, rdinit) = match (arrived.namespace(), devices) {
            (Some(mounts), Some(devices)) => {
                if let Err(err) = add_nodes(devices) {
                    fail(format_args!("cannot go on with /dev: {err:?}"));
                }
                (Vfs::arrived(mounts.clone(), Arc::new(dev::Devices)), None)
            }
            (Some(_), None) => {
                fail(format_args!(
                    "cannot go on with /dev: none of the filesystems has its device number"
                ));
            }
            (None, _) => {
                let (vfs, rdinit) = used.unwrap_or_else(|| (root::mount(), None));
                if let Err(err) = mount_devfs(&vfs, host) {
                    fail(format_args!("cannot mount devtmpfs on /dev: {err:?}"));
                }
                (vfs, rdinit)
            }
        };
        if let Some(nameless) = arrived.in_memory.nameless() {
            MEMFD.call_once(|| {
                let root = match arrived.internal_mount() {
                    Some(id) => Vfs::detached_as(id, nameless.clone()),
                    None => Vfs::detached(nameless.clone()),
                };
                (nameless, root)
            });
        }
        (vfs, rdinit)
    });
    (vfs, *rdinit)
}

/// Use the same lookup and execute permission checks as execve, including
/// when the archive supplies a symlink to the init program.
fn archive_root(root: Arc<Tmpfs>) -> Option<(Vfs, Option<&'static str>)> {
    let vfs = Vfs::new(root, Arc::new(dev::Devices));
    let caller = Caller {
        fs: &FsContext::new(vfs.root()),
        files: &FdTable::new(0),
        cred: &Arc::new(Cred::root()),
    };
    let init = cmdline::value("rdinit")
        .into_iter()
        .chain(["/init"])
        .find(|path| {
            vfs.open_program(&caller, AT_FDCWD, path.as_bytes(), AtFlags::empty())
                .is_ok()
        })?;
    Some((vfs, Some(init)))
}

fn mount_devfs(vfs: &Vfs, host: Arc<dyn Host>) -> vfs::Result<()> {
    let devfs = add_nodes(Tmpfs::named("devtmpfs", DEVFS_DEV, host, 0o755))?;
    let cred = Arc::new(Cred::root());
    let files = FdTable::new(0);
    let fs = FsContext::new(vfs.root());
    let caller = Caller {
        fs: &fs,
        files: &files,
        cred: &cred,
    };
    let at = vfs.lookup(&caller, AT_FDCWD, b"/dev", AtFlags::empty())?;
    vfs.mounts().mount(&at, devfs, MountFlags::RELATIME)
}

/// Has `devfs`, which may have some from an earlier kernel, be the filesystem
/// with the nodes of all devices. A node that is there stays as it is.
fn add_nodes(devfs: Arc<Tmpfs>) -> vfs::Result<Arc<Tmpfs>> {
    let root = devfs.root();
    for node in dev::nodes() {
        let parts = node.name.iter().position(|&byte| byte == b'/');
        let (dir, name) = match parts.map(|at| node.name.split_at(at)) {
            Some((dir, name)) => {
                let dir = str::from_utf8(dir).map_err(|_| Errno::EINVAL)?;
                (disk::directory(&root, dir)?, &name[1..])
            }
            None => (root.clone(), node.name),
        };
        let name = str::from_utf8(name).map_err(|_| Errno::EINVAL)?;
        add_node(&dir, name, NodeKind::CharDevice(node.dev), node.perm);
    }
    disk::directories(&root)?;
    // From here on a driver makes the nodes of what it finds, and whatever it
    // found before is listed. A device may be both.
    let devfs = DEVFS.call_once(|| devfs).clone();
    add_listed(&root, crate::device::all().iter(), &block::devices());
    Ok(devfs)
}

/// Creates the nodes of devices that were found before. A driver may have
/// made some of them since they were listed.
pub(crate) fn add_listed<'a>(
    root: &Arc<dyn Inode>,
    devices: impl Iterator<Item = &'a Arc<crate::device::Device>>,
    disks: &[Arc<block::BlockDevice>],
) {
    devices.for_each(|device| add_char_in(root, device));
    disks.iter().for_each(|disk| add_block_in(root, disk));
}

/// Walks the parent directories of a dynamic character node from `root`.
/// Removal must leave missing directories alone.
fn char_location(
    root: Arc<dyn Inode>,
    device: &crate::device::Device,
    create: bool,
) -> Option<(Arc<dyn Inode>, &str)> {
    use crate::device::What;
    let is_dynamic = match device.what {
        What::Input(_) | What::Clock | What::Usb(_) | What::Virtual(_) | What::Vcs(_) => true,
        What::Node(node) => dev::nodes().all(|fixed| fixed.dev != node.dev),
        _ => false,
    };
    if !is_dynamic {
        return None;
    }
    let mut dir = root;
    let (_, path, _) = device.node()?;
    let mut parts = path.rsplitn(2, '/');
    let name = parts.next()?;
    if let Some(parent) = parts.next() {
        for part in parent.split('/') {
            dir = match create {
                true => disk::directory(&dir, part).ok()?,
                false => dir.lookup(part.as_bytes()).ok()?,
            };
        }
    }
    Some((dir, name))
}

/// Creates the node of a character device once devtmpfs is available.
pub fn add_char(device: &crate::device::Device) {
    if let Some(fs) = DEVFS.get() {
        add_char_in(&fs.root(), device);
    }
}

pub(crate) fn add_char_in(root: &Arc<dyn Inode>, device: &crate::device::Device) {
    let place = char_location(root.clone(), device, true);
    if let (Some((dir, name)), Some((dev, _, mode))) = (place, device.node()) {
        add_node(&dir, name, NodeKind::CharDevice(dev), mode.unwrap_or(0o600));
    }
}

pub fn remove_char(device: &crate::device::Device) {
    let Some(fs) = DEVFS.get() else { return };
    let place = char_location(fs.root(), device, false);
    if let (Some((dir, name)), Some((dev, _, _))) = (place, device.node()) {
        remove(&dir, name, dev);
    }
}

/// Creates the node of a block device once devtmpfs is available.
pub fn add_block(device: &block::BlockDevice) {
    if let Some(fs) = DEVFS.get() {
        add_block_in(&fs.root(), device);
    }
}

pub(crate) fn add_block_in(root: &Arc<dyn Inode>, device: &block::BlockDevice) {
    match add_node(root, &device.name, NodeKind::BlockDevice(device.dev), 0o600) {
        true => block::refresh_links(device),
        // The links are there with the node.
        false => block::find_links(device),
    }
}

/// Makes the node `name` of a device and returns whether it did. Both the
/// driver that finds a device and [`mount_devfs`], which goes through all of
/// them meanwhile, may come here for it, so one that is there is right if it
/// is that of the same device. It keeps its owner in any case.
fn add_node(dir: &Arc<dyn Inode>, name: &str, kind: NodeKind<'_>, perm: u32) -> bool {
    let what = match kind {
        NodeKind::BlockDevice(dev) => (FileType::BlockDevice, dev),
        NodeKind::CharDevice(dev) => (FileType::CharDevice, dev),
        _ => return false,
    };
    let is_there = || {
        let node = dir.lookup(name.as_bytes()).map(|node| node.metadata());
        node.is_ok_and(|node| (node.file_type, node.rdev) == what)
    };
    match make(dir, name, kind, perm) {
        Ok(_) => return true,
        Err(Errno::EEXIST) if is_there() => {}
        Err(Errno::EEXIST) => log!(Error, "Epitaph /dev/{name} is no node of the new device"),
        Err(err) => log!(Error, "Epitaph cannot create /dev/{name}: {err:?}"),
    }
    false
}

/// Removes a device node if it still names this device.
pub fn remove_block(device: &block::BlockDevice) {
    if let Some(fs) = DEVFS.get() {
        remove(&fs.root(), &device.name, device.dev);
    }
}

/// Removes the node `name` of `dir` if it is still that of the device `dev`.
fn remove(dir: &Arc<dyn Inode>, name: &str, dev: Dev) {
    let Some(fs) = DEVFS.get() else { return };
    let is_own = |node: &Arc<dyn Inode>| match node.metadata().rdev == dev {
        true => Ok(()),
        false => Err(Errno::ENOENT),
    };
    check_unlocked();
    let _nodes = NODES.lock();
    let _ = directories::unlink(&**fs, dir, name.as_bytes(), is_own);
}

fn make(
    dir: &Arc<dyn Inode>,
    name: &str,
    kind: NodeKind<'_>,
    perm: u32,
) -> vfs::Result<Arc<dyn Inode>> {
    let node = NewNode {
        kind,
        perm,
        uid: 0,
        gid: 0,
        acls: Acls::default(),
    };
    // Seldom does it wait for the directory, and a driver may have called it.
    check_unlocked();
    let inode = {
        let _nodes = NODES.lock();
        directories::create(dir, name.as_bytes(), node)?
    };
    notify::tell(WatchMask::IN_CREATE, || {
        Happened::in_directory(&**dir, name.as_bytes())
            .of_directory(matches!(kind, NodeKind::Directory))
            .of(&*inode)
    });
    Ok(inode)
}

/// The device number of a filesystem without a disk.
pub fn next_dev() -> Dev {
    Dev::new(0, NEXT_MINOR.fetch_add(1, Ordering::Relaxed))
}

/// A filesystem of type `name` for `mount`: a new tmpfs, devpts or procfs,
/// an autofs, or the one devtmpfs, sysfs, cgroup2, mqueue, efivarfs or pstore. A
/// ramfs is a tmpfs, as nothing swaps. `ENODEV` for a type the kernel does
/// not have.
pub fn filesystem(name: &[u8], options: &[u8]) -> vfs::Result<Arc<dyn FileSystem>> {
    Ok(match name {
        b"debugfs" | b"configfs" | b"tracefs" | b"hugetlbfs" | b"rpc_pipefs" => {
            pseudo::mount(name, options, &process::cred())?
        }
        b"tmpfs" => Tmpfs::mounted(next_dev(), Arc::new(Kernel), options, &process::cred())?,
        b"ramfs" => {
            let mode = vfs::tmpfs::ramfs_mode(options)?;
            Tmpfs::ramfs_with_mode(next_dev(), Arc::new(Kernel), mode, &process::cred())
        }
        b"sysfs" => sysfs::SysFs::new(&Net::current()),
        b"devpts" => devpts::DevPts::new(next_dev(), options)?,
        b"proc" => {
            let namespace = process::current().process().pid_ns().clone();
            procfs::ProcFs::new(namespace, options)?
        }
        b"cgroup2" => cgroup::files::filesystem(next_dev, options, &CgroupNs::current())?,
        b"mqueue" => crate::ipc::Namespace::current().mqueue.clone(),
        b"efivarfs" => efivars::mount(options, &process::cred())?,
        b"pstore" => pstore::mount(),
        b"autofs" => autofs::Autofs::mount(next_dev(), options)?,
        b"devtmpfs" => DEVFS.get().ok_or(Errno::ENODEV)?.clone(),
        b"fusectl" => fuse::control(next_dev),
        b"nfsd" => nfsd::control::filesystem(next_dev),
        _ => return Err(Errno::ENODEV),
    })
}

/// Checks a single option as fsconfig receives it from `cred`.
pub fn check_option(kind: &[u8], text: &[u8], cred: &Cred) -> vfs::Result<()> {
    match kind {
        b"debugfs" | b"configfs" | b"tracefs" | b"hugetlbfs" | b"rpc_pipefs" => {
            pseudo::check(kind, text, cred)
        }
        b"autofs" => ::autofs::options::check(text),
        b"cairn" => cairn::check_options(text),
        b"ext4" => ext4::MountOptions::parse(text).map(drop),
        b"vfat" => vfat::Options::parse(text).map(drop),
        b"tmpfs" | b"devtmpfs" => Tmpfs::check_options(text, cred, &Kernel),
        b"efivarfs" => efivars::check_options(text, cred),
        b"pstore" => Ok(()),
        b"proc" => procfs::check_options(text, cred),
        b"devpts" => devpts::DevPts::check_options(text, cred),
        b"cgroup2" => cgroup::files::parse(text).map(drop),
        b"ramfs" => vfs::tmpfs::ramfs_mode(text).map(drop),
        b"fuse" | b"fuseblk" => fuse::check_options(text, kind == b"fuseblk"),
        b"nfs4" | b"nfs" => nfs::check_options(text),
        _ => Err(abi::Errno::EINVAL),
    }
}

/// A new overlay to mount in `mounts`, with the layers and options of
/// `asked`.
pub fn overlay(
    asked: Asked,
    cred: &Arc<Cred>,
    mounts: &MountNs,
) -> vfs::Result<Arc<dyn FileSystem>> {
    Ok(Overlay::new(
        asked,
        cred,
        mounts,
        Arc::new(Kernel),
        &mut next_dev,
    )?)
}

/// Has what a process asked of a file through a descriptor in `files` end
/// when it closes one of that file: its record locks, and to be told of
/// messages.
pub fn watch_closes(files: &FdTable) {
    files.on_close(|files, file| {
        locks::descriptor_closed(files, file);
        mqueue::descriptor_closed(file);
    });
}

/// The types of filesystems without a disk.
pub const TYPES: [&str; 22] = [
    "autofs",
    "configfs",
    "debugfs",
    "tracefs",
    "hugetlbfs",
    "tmpfs",
    "ramfs",
    "sysfs",
    "devpts",
    "proc",
    "cgroup2",
    "mqueue",
    "efivarfs",
    "pstore",
    "devtmpfs",
    "overlay",
    "fuse",
    "fusectl",
    "nfs",
    "nfs4",
    "nfsd",
    "rpc_pipefs",
];

/// What `name`, the type of a filesystem, names after a dot, for the types
/// that say with it whose files they are.
pub fn split_type(name: &[u8]) -> (&[u8], Option<&[u8]>) {
    let dot = name.iter().position(|&byte| byte == b'.');
    match dot.map(|dot| (&name[..dot], &name[dot + 1..])) {
        Some((base @ (b"fuse" | b"fuseblk"), subtype)) => (base, Some(subtype)),
        _ => (name, None),
    }
}

/// Whether there are filesystems of the type `name`, on a disk or without.
pub fn has_type(name: &[u8]) -> bool {
    let (name, _) = split_type(name);
    matches!(name, b"cairn" | b"ext4" | b"vfat" | b"fuseblk")
        || TYPES.iter().any(|known| known.as_bytes() == name)
}

/// Lets go of what walks keep of the names they looked up, which holds the
/// inodes of files nobody uses.
pub fn forget_names() {
    // Tests of the kernel have none.
    if let Some((vfs, _)) = VFS.get() {
        vfs.forget_dentries();
    }
    overlay::forget_names();
    fuse::forget_names();
    nfs::forget_names();
}

/// Drops the cached pages no one maps or reads, of every mounted
/// filesystem and every block device, as `/proc/sys/vm/drop_caches` asks.
pub fn drop_caches() {
    forget_names();
    vfs().visit_every_mount(|root| {
        root.filesystem().drop_caches();
    });
    for device in block::devices() {
        device.cache.drop_unused();
    }
}

/// A new memfd: a regular file in a tmpfs mounted nowhere, which prints
/// as `/memfd:<name>`. With `sealable` it takes seals, starting with
/// `seals`; otherwise it is sealed against them.
pub fn memfd(
    name: &[u8],
    perm: u32,
    cred: &Cred,
    sealable: bool,
    seals: Seals,
) -> vfs::Result<Path> {
    let (fs, root) = memory_files();
    let inode = fs.unnamed_file(perm, cred.fsuid, cred.fsgid, sealable, seals)?;
    let mut full = b"memfd:".to_vec();
    full.extend_from_slice(name);
    Ok(root.unnamed(&full, inode))
}

/// A new file in memory, which prints as `/<name>` and takes no seals: a
/// shared memory segment.
pub fn unnamed(name: &[u8], perm: u32, cred: &Cred) -> vfs::Result<Path> {
    let (fs, root) = memory_files();
    let inode = fs.unnamed_file(perm, cred.fsuid, cred.fsgid, false, Seals::empty())?;
    Ok(root.unnamed(name, inode))
}

/// The tmpfs of the files without a name, and its root.
fn memory_files() -> &'static (Arc<Tmpfs>, Path) {
    MEMFD.call_once(|| {
        let fs = Tmpfs::unlimited(MEMFD_DEV, Arc::new(Kernel), 0o1777);
        let root = Vfs::detached(fs.clone());
        (fs, root)
    })
}
