//! The kernel's one VFS: a tmpfs root filled from the initramfs, with a
//! devfs on `/dev`, and a tmpfs mounted nowhere for `memfd_create`. Disks
//! mount as [`ext4`].

pub mod devpts;
pub mod ext4;

use alloc::sync::Arc;
use core::sync::atomic::{AtomicU32, Ordering};

use abi::{AtFlags, Errno, Seals, Timespec, AT_FDCWD};
use spin::Once;
use vfs::{
    tmpfs::Tmpfs, unpack_initramfs, Caller, Clock, Cred, Dev, FdTable, FileSystem, FsContext,
    MountFlags, NewNode, NodeKind, Path, Vfs,
};

use crate::{block, dev, initrd, kprintln, procfs, time};

/// The group Linux gives disk device nodes.
const DISK_GID: u32 = 6;

static VFS: Once<Vfs> = Once::new();
/// The one devtmpfs, which every `mount` of `devtmpfs` attaches again.
static DEVFS: Once<Arc<Tmpfs>> = Once::new();
/// The tmpfs that holds every memfd, and its root.
static MEMFD: Once<(Arc<Tmpfs>, Path)> = Once::new();
/// The device numbers of mounts after the root and devtmpfs.
static NEXT_MINOR: AtomicU32 = AtomicU32::new(16);

const ROOT_DEV: Dev = Dev::new(0, 1);
const DEVFS_DEV: Dev = Dev::new(0, 2);
const MEMFD_DEV: Dev = Dev::new(0, 4);

/// The VFS; `init` must have run.
pub fn vfs() -> &'static Vfs {
    VFS.get().expect("the VFS is not mounted yet")
}

/// What a task does while it waits for a VFS lock a filesystem call may
/// hold across disk I/O: lets the holder run, unless interrupts are off,
/// where it cannot switch.
fn relax() {
    use crate::arch::{Arch, Cpu, CurrentArch};
    let enabled = CurrentArch::cpu().disable_interrupts();
    CurrentArch::cpu().restore_interrupts(enabled);
    if enabled {
        crate::sched::yield_now();
    } else {
        core::hint::spin_loop();
    }
}

struct WallClock;

impl Clock for WallClock {
    fn now(&self) -> Timespec {
        let now = time::realtime();
        Timespec {
            tv_sec: now.as_secs() as i64,
            tv_nsec: i64::from(now.subsec_nanos()),
        }
    }
}

/// Builds the root filesystem from the initramfs, hands the initramfs
/// frames back to the allocator, and mounts devfs on `/dev`.
pub fn init() -> &'static Vfs {
    VFS.call_once(|| {
        let clock: Arc<dyn Clock> = Arc::new(WallClock);
        let root = Tmpfs::new(ROOT_DEV, clock.clone(), 0o755);
        if let Err(err) = unpack_initramfs(&root.root(), initrd::archive()) {
            kprintln!("Epitaph initramfs unpack failed: {err}");
        }
        // SAFETY: the archive was only read by the unpacking above.
        unsafe { initrd::release() };
        vfs::set_relax(relax);
        crate::mm::frame::set_reclaim(ext4::reclaim);
        let vfs = Vfs::new(root, Arc::new(dev::Devices));
        if let Err(err) = mount_devfs(&vfs, clock) {
            kprintln!("Epitaph devfs mount failed: {err:?}");
        }
        vfs
    })
}

fn mount_devfs(vfs: &Vfs, clock: Arc<dyn Clock>) -> vfs::Result<()> {
    let devfs = DEVFS
        .call_once(|| Tmpfs::named("devtmpfs", DEVFS_DEV, clock, 0o755))
        .clone();
    let root = devfs.root();
    for node in dev::NODES {
        root.create(
            node.name,
            NewNode {
                kind: NodeKind::CharDevice(node.dev),
                perm: node.perm,
                uid: 0,
                gid: 0,
            },
        )?;
    }
    for device in block::devices() {
        root.create(
            device.name.as_bytes(),
            NewNode {
                kind: NodeKind::BlockDevice(device.dev),
                perm: 0o660,
                uid: 0,
                gid: DISK_GID,
            },
        )?;
    }
    let cred = Cred::root();
    let files = FdTable::new(0);
    let fs = FsContext::new(vfs.root());
    let caller = Caller {
        fs: &fs,
        files: &files,
        cred: &cred,
    };
    let at = vfs.lookup(&caller, AT_FDCWD, b"/dev", AtFlags::empty())?;
    vfs.mount(&at, devfs, MountFlags::default())
}

/// The device number of a filesystem without a disk.
fn next_dev() -> Dev {
    Dev::new(0, NEXT_MINOR.fetch_add(1, Ordering::Relaxed))
}

/// A filesystem of type `name` for `mount`: a new tmpfs, devpts or procfs,
/// or the one devtmpfs. `ENODEV` for a type the kernel does not have.
pub fn filesystem(name: &[u8], options: &[u8]) -> vfs::Result<Arc<dyn FileSystem>> {
    Ok(match name {
        b"tmpfs" => Tmpfs::new(next_dev(), Arc::new(WallClock), 0o1777),
        b"devpts" => devpts::DevPts::new(next_dev(), options)?,
        b"proc" => procfs::ProcFs::new(),
        b"devtmpfs" => DEVFS.get().ok_or(Errno::ENODEV)?.clone(),
        _ => return Err(Errno::ENODEV),
    })
}

/// Drops the cached pages no one maps or reads, of every mounted
/// filesystem and every block device, as `/proc/sys/vm/drop_caches` asks.
pub fn drop_caches() {
    vfs().forget_dentries();
    for root in vfs().mount_roots() {
        root.filesystem().drop_caches();
    }
    for device in block::devices() {
        device.cache.drop_unused();
    }
}

/// A new memfd: a regular file in a tmpfs mounted nowhere, which prints
/// as `/memfd:<name>`. With `sealable` it takes seals, starting with
/// `seals`; otherwise it is sealed against them.
pub fn memfd(name: &[u8], perm: u32, cred: &Cred, sealable: bool, seals: Seals) -> Path {
    let (fs, root) = MEMFD.call_once(|| {
        let fs = Tmpfs::new(MEMFD_DEV, Arc::new(WallClock), 0o1777);
        let root = vfs().detached(fs.clone());
        (fs, root)
    });
    let inode = fs.unnamed_file(perm, cred.fsuid, cred.fsgid, sealable, seals);
    let mut full = b"memfd:".to_vec();
    full.extend_from_slice(name);
    root.unnamed(&full, inode)
}
