//! The kernel's one VFS: a tmpfs root filled from the initramfs, with a
//! devfs on `/dev`.

use alloc::sync::Arc;

use abi::{AtFlags, Timespec, AT_FDCWD};
use spin::Once;
use vfs::{
    tmpfs::Tmpfs, unpack_initramfs, Caller, Clock, Cred, Dev, FdTable, FileSystem, FsContext,
    NewNode, NodeKind, Vfs,
};

use crate::{dev, initrd, kprintln, time};

static VFS: Once<Vfs> = Once::new();

const ROOT_DEV: Dev = Dev::new(0, 1);
const DEVFS_DEV: Dev = Dev::new(0, 2);

/// The VFS; `init` must have run.
pub fn vfs() -> &'static Vfs {
    VFS.get().expect("the VFS is not mounted yet")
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
        let vfs = Vfs::new(root, Arc::new(dev::Devices));
        if let Err(err) = mount_devfs(&vfs, clock) {
            kprintln!("Epitaph devfs mount failed: {err:?}");
        }
        vfs
    })
}

fn mount_devfs(vfs: &Vfs, clock: Arc<dyn Clock>) -> vfs::Result<()> {
    let devfs = Tmpfs::named("devtmpfs", DEVFS_DEV, clock, 0o755);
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
    let cred = Cred::root();
    let files = FdTable::new(0);
    let fs = FsContext::new(vfs.root());
    let caller = Caller {
        fs: &fs,
        files: &files,
        cred: &cred,
    };
    let at = vfs.lookup(&caller, AT_FDCWD, b"/dev", AtFlags::empty())?;
    vfs.mount(&at, devfs)
}
