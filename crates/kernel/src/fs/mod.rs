//! The kernel's VFS starts on an initramfs or an ext4 disk, with devtmpfs
//! on `/dev` and a tmpfs mounted nowhere for `memfd_create`.

pub mod attributes;
pub mod devpts;
pub mod ext4;
pub mod nameless;
pub mod nsfs;
mod pseudo;
pub(crate) mod root;
pub mod text;
pub mod vfat;

use alloc::{format, sync::Arc};
use core::{
    ops::Range,
    sync::atomic::{AtomicU32, Ordering},
};

use ::cgroup::memory::Kind;
use abi::{AtFlags, Errno, Seals, Timespec, AT_FDCWD};
use overlay::{options::Asked, Overlay};
use spin::Once;
use vfs::{
    tmpfs::Tmpfs, unpack_initramfs, Acls, Caller, Cred, Dev, FdTable, FileSystem, FsContext, Host,
    Inode, MountFlags, NewNode, NodeKind, Page, Path, Vfs,
};

use crate::{
    block, cgroup, cmdline, dev, fail, initrd,
    ipc::mqueue,
    locks, log,
    mm::{self, PhysAddr, PAGE_SIZE},
    namespace::{CgroupNs, Net},
    percpu, process, procfs, sysfs, time,
};

static VFS: Once<(Vfs, Option<&'static str>)> = Once::new();
/// The one devtmpfs, which every `mount` of `devtmpfs` attaches again.
static DEVFS: Once<Arc<Tmpfs>> = Once::new();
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

/// What a task does while it waits for a VFS lock a filesystem call may
/// hold across disk I/O: lets the holder run, unless interrupts are off,
/// where it cannot switch.
fn relax() {
    use crate::arch::{Arch, Cpu, CurrentArch};
    let enabled = CurrentArch::cpu().disable_interrupts();
    CurrentArch::cpu().restore_interrupts(enabled);
    if enabled {
        crate::sched::relax();
    } else {
        core::hint::spin_loop();
    }
}

/// The table of names takes one part in this many of memory, and no more
/// than 8 MiB, which is room for 60000 names.
const NAMES_SHARE: usize = 1024;
const MOST_NAMES: usize = 8 << 20;

struct Kernel;

impl Host for Kernel {
    fn now(&self) -> Timespec {
        let now = time::timestamp();
        Timespec {
            tv_sec: now.as_secs() as i64,
            tv_nsec: i64::from(now.subsec_nanos()),
        }
    }

    fn uuid(&self) -> [u8; 16] {
        let mut uuid = [0; 16];
        crate::random::fill(&mut uuid);
        uuid
    }

    fn page(&self) -> vfs::Result<Page> {
        cgroup::memory::patiently(Page::uninit)
    }

    fn page_added(&self, page: &Page) {
        let frame = PhysAddr::from_direct(page.as_ptr() as u64);
        cgroup::memory::charge(frame, Kind::Shared);
    }

    fn page_written(&self, page: &Page, range: Range<usize>) {
        mm::code::written(page, range);
    }

    fn free_pages(&self) -> u64 {
        mm::stats().free_bytes / PAGE_SIZE as u64
    }

    fn total_pages(&self) -> u64 {
        mm::stats().total_bytes / PAGE_SIZE as u64
    }
}

/// Returns the initial VFS and the executable from the archive, if any.
pub fn init() -> (&'static Vfs, Option<&'static str>) {
    let (vfs, rdinit) = VFS.call_once(|| {
        let host: Arc<dyn Host> = Arc::new(Kernel);
        let archive = initrd::archive();
        let root = (!archive.is_empty()).then(|| {
            let root = Tmpfs::new(ROOT_DEV, host.clone(), 0o755);
            if let Err(err) = unpack_initramfs(&root.root(), archive) {
                log!(Error, "Epitaph initramfs unpack failed: {err}");
            }
            root
        });
        // SAFETY: the archive was only read by the unpacking above.
        unsafe { initrd::release() };
        vfs::set_relax(relax);
        vfs::init_cpus(
            || percpu::online().iter().max().map_or(1, |last| last + 1),
            || percpu::this().id,
        );
        let names = mm::stats().total_bytes as usize / NAMES_SHARE;
        vfs::init_names(names.min(MOST_NAMES));
        crate::mm::frame::set_reclaim(ext4::reclaim);
        let (vfs, rdinit) = root
            .and_then(archive_root)
            .unwrap_or_else(|| (root::mount(), None));
        if let Err(err) = mount_devfs(&vfs, host) {
            fail(format_args!("cannot mount devtmpfs on /dev: {err:?}"));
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
    let devfs = DEVFS
        .call_once(|| Tmpfs::named("devtmpfs", DEVFS_DEV, host, 0o755))
        .clone();
    let root = devfs.root();
    for node in &dev::NODES {
        let parts = node.name.iter().position(|&byte| byte == b'/');
        let (dir, name) = match parts.map(|at| node.name.split_at(at)) {
            Some((dir, name)) => {
                let dir = str::from_utf8(dir).map_err(|_| Errno::EINVAL)?;
                (make(&root, dir, NodeKind::Directory, 0o755)?, &name[1..])
            }
            None => (root.clone(), node.name),
        };
        dir.create(
            name,
            NewNode {
                kind: NodeKind::CharDevice(node.dev),
                perm: node.perm,
                uid: 0,
                gid: 0,
                acls: Acls::default(),
            },
        )?;
    }
    let disk = make(&root, "disk", NodeKind::Directory, 0o755)?;
    make(&disk, "by-partuuid", NodeKind::Directory, 0o755)?;
    for d in crate::device::all() {
        add_char(&d);
    }
    for device in block::devices() {
        add_block(&device)?;
    }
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

/// Walks the parent directories of a dynamic character node. Removal
/// must leave missing directories alone, including during early boot.
fn char_location(device: &crate::device::Device, create: bool) -> Option<(Arc<dyn Inode>, &str)> {
    if !matches!(
        device.what,
        crate::device::What::Input(_)
            | crate::device::What::Usb(_)
            | crate::device::What::Virtual(_)
            | crate::device::What::Vcs(_)
    ) {
        return None;
    }
    let mut dir = DEVFS.get()?.root();
    let (_, path, _) = device.node()?;
    let mut parts = path.rsplitn(2, '/');
    let name = parts.next()?;
    if let Some(parent) = parts.next() {
        for part in parent.split('/') {
            dir = match dir.lookup(part.as_bytes()) {
                Ok(next) => next,
                Err(_) if create => make(&dir, part, NodeKind::Directory, 0o755).ok()?,
                Err(_) => return None,
            };
        }
    }
    Some((dir, name))
}

/// An existing node always keeps its owner.
pub fn add_char(device: &crate::device::Device) {
    if let (Some((dir, name)), Some((dev, _, mode))) = (char_location(device, true), device.node())
    {
        let _ = make(&dir, name, NodeKind::CharDevice(dev), mode.unwrap_or(0o600));
    }
}

pub fn remove_char(device: &crate::device::Device) {
    if let (Some((dir, name)), Some((dev, _, _))) = (char_location(device, false), device.node()) {
        if dir
            .lookup(name.as_bytes())
            .is_ok_and(|node| node.metadata().rdev == dev)
        {
            let _ = dir.unlink(name.as_bytes());
        }
    }
}

/// Creates the node of a block device once devtmpfs is available.
pub fn add_block(device: &block::BlockDevice) -> vfs::Result<()> {
    if let Some(fs) = DEVFS.get() {
        make(
            &fs.root(),
            &device.name,
            NodeKind::BlockDevice(device.dev),
            0o600,
        )?;
        if let Some(partition) = device.partition.as_ref().filter(|p| !p.uuid.is_empty()) {
            let dir = partition_links(&fs.root())?;
            let target = format!("../../{}", device.name);
            match make(
                &dir,
                &partition.uuid,
                NodeKind::Symlink {
                    target: target.as_bytes(),
                },
                0o777,
            ) {
                Ok(_) | Err(Errno::EEXIST) => {}
                Err(err) => return Err(err),
            }
        }
    }
    Ok(())
}

/// Removes a device node if it still names this device.
pub fn remove_block(device: &block::BlockDevice) {
    let Some(fs) = DEVFS.get() else { return };
    let root = fs.root();
    let name = device.name.as_bytes();
    if root
        .lookup(name)
        .is_ok_and(|inode| inode.metadata().rdev == device.dev)
    {
        let _ = root.unlink(name);
        if let Some(partition) = device.partition.as_ref().filter(|p| !p.uuid.is_empty()) {
            if let Ok(dir) = partition_links(&root) {
                let id = partition.uuid.as_bytes();
                let target = format!("../../{}", device.name);
                if dir
                    .lookup(id)
                    .and_then(|link| link.readlink())
                    .is_ok_and(|path| path == target.as_bytes())
                {
                    let _ = dir.unlink(id);
                }
            }
        }
    }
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
    dir.create(name.as_bytes(), node)
}

/// The directory of links to live partitions, including hotplugged disks.
fn partition_links(root: &Arc<dyn Inode>) -> vfs::Result<Arc<dyn Inode>> {
    root.lookup(b"disk")?.lookup(b"by-partuuid")
}

/// The device number of a filesystem without a disk.
pub fn next_dev() -> Dev {
    Dev::new(0, NEXT_MINOR.fetch_add(1, Ordering::Relaxed))
}

/// A filesystem of type `name` for `mount`: a new tmpfs, devpts or procfs,
/// or the one devtmpfs, sysfs, cgroup2 or mqueue. A ramfs is a tmpfs, as nothing
/// swaps. `ENODEV` for a type the kernel does not have.
pub fn filesystem(name: &[u8], options: &[u8]) -> vfs::Result<Arc<dyn FileSystem>> {
    Ok(match name {
        b"debugfs" | b"configfs" | b"tracefs" | b"hugetlbfs" => {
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
        b"devtmpfs" => DEVFS.get().ok_or(Errno::ENODEV)?.clone(),
        _ => return Err(Errno::ENODEV),
    })
}

/// Checks a single option as fsconfig receives it.
pub fn check_option(kind: &[u8], text: &[u8]) -> vfs::Result<()> {
    match kind {
        b"debugfs" | b"configfs" | b"tracefs" | b"hugetlbfs" => {
            pseudo::check(kind, text, &process::cred())
        }
        b"ext4" => ext4::check_options(text),
        b"vfat" => vfat::Options::parse(text).map(drop),
        b"tmpfs" | b"devtmpfs" => Tmpfs::check_options(text, &process::cred(), &Kernel),
        b"proc" => procfs::check_options(text),
        b"devpts" => devpts::DevPts::check_options(text),
        b"cgroup2" => cgroup::files::parse(text).map(drop),
        b"ramfs" => vfs::tmpfs::ramfs_mode(text).map(drop),
        _ => Err(abi::Errno::EINVAL),
    }
}

/// A new overlay for `mount`, with the layers and options of `asked`.
pub fn overlay(asked: Asked, cred: &Arc<Cred>) -> vfs::Result<Arc<dyn FileSystem>> {
    Ok(Overlay::new(asked, cred, &Kernel, &mut next_dev)?)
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
pub const TYPES: [&str; 13] = [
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
    "devtmpfs",
    "overlay",
];

/// Whether there are filesystems of the type `name`, on a disk or without.
pub fn has_type(name: &[u8]) -> bool {
    matches!(name, b"ext4" | b"vfat") || TYPES.iter().any(|known| known.as_bytes() == name)
}

/// Lets go of what walks keep of the names they looked up, which holds the
/// inodes of files nobody uses.
pub fn forget_names() {
    vfs().forget_dentries();
    overlay::forget_names();
}

/// Drops the cached pages no one maps or reads, of every mounted
/// filesystem and every block device, as `/proc/sys/vm/drop_caches` asks.
pub fn drop_caches() {
    forget_names();
    for root in vfs().every_mount() {
        root.filesystem().drop_caches();
    }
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
        let root = vfs().detached(fs.clone());
        (fs, root)
    })
}
