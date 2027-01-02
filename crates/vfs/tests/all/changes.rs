//! `FileSystem::start_change`: it comes before the locks of the VFS, so that
//! what waits there holds up nobody else, and once for each change.

use crate::common;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Condvar, Mutex};
use std::thread;
use std::time::Duration;

use common::*;
use vfs::tmpfs::Tmpfs;
use vfs::{Dev, FileSystem, Inode, MountFlags, NameLock, Result};

const SOON: Duration = Duration::from_secs(10);

/// A tmpfs that holds changes off while it is closed.
struct Gated {
    files: Arc<Tmpfs>,
    /// Shares its lock of names, so that a change that waits here with the
    /// lock held holds up names there.
    beside: Arc<dyn FileSystem>,
    closed: Mutex<bool>,
    moved: Condvar,
    waiting: AtomicUsize,
    changing: AtomicUsize,
    changes: AtomicUsize,
}

impl Gated {
    fn close(&self, closed: bool) {
        *self.closed.lock().unwrap() = closed;
        self.moved.notify_all();
    }
}

impl FileSystem for Gated {
    fn root(&self) -> Arc<dyn Inode> {
        self.files.root()
    }

    fn name_lock(&self) -> Option<&NameLock> {
        self.beside.name_lock()
    }

    fn dev(&self) -> Dev {
        self.files.dev()
    }

    fn name(&self) -> &'static str {
        "gated"
    }

    fn keeps_acls(&self) -> bool {
        self.files.keeps_acls()
    }

    fn start_change(&self) -> Result<usize> {
        self.waiting.fetch_add(1, Ordering::SeqCst);
        let closed = self.closed.lock().unwrap();
        drop(self.moved.wait_while(closed, |closed| *closed).unwrap());
        self.waiting.fetch_sub(1, Ordering::SeqCst);
        let others = self.changing.fetch_add(1, Ordering::SeqCst);
        assert_eq!(others, 0, "a change within a change");
        Ok(self.changes.fetch_add(1, Ordering::SeqCst))
    }

    fn end_change(&self, started: usize) {
        assert_eq!(started + 1, self.changes.load(Ordering::SeqCst));
        self.changing.fetch_sub(1, Ordering::SeqCst);
    }
}

fn gated() -> (Arc<World>, Arc<Gated>) {
    let world = World::new();
    let filesystem = Arc::new(Gated {
        files: world.tmpfs(2),
        beside: world.lookup("/").unwrap().filesystem().clone(),
        closed: Mutex::new(false),
        moved: Condvar::new(),
        waiting: AtomicUsize::new(0),
        changing: AtomicUsize::new(0),
        changes: AtomicUsize::new(0),
    });
    world.mkdir("/mnt").unwrap();
    let at = world.lookup("/mnt").unwrap();
    let flags = MountFlags::default();
    world.mounts.mount(&at, filesystem.clone(), flags).unwrap();
    world.write_file("/mnt/file", b"in the mount");
    world.write_file("/mnt/other", b"in the mount");
    world.write_file("/top", b"top");
    (Arc::new(world), filesystem)
}

#[test]
fn changes_that_wait_hold_up_nobody_elsewhere() {
    let changes: [fn(&World) -> Result<()>; 6] = [
        |world| world.mkdir("/mnt/dir"),
        |world| world.link("/mnt/file", "/mnt/link"),
        |world| world.rename("/mnt/link", "/mnt/moved", 0),
        |world| world.unlink("/mnt/moved"),
        |world| world.rmdir("/mnt/dir"),
        |world| world.lookup("/mnt/file")?.chmod(&world.cred, 0o600),
    ];
    let (world, filesystem) = gated();
    for (n, change) in changes.into_iter().enumerate() {
        filesystem.close(true);
        let (done, ends) = mpsc::channel();
        let started = filesystem.changes.load(Ordering::SeqCst);
        thread::spawn({
            let (world, done) = (world.clone(), done.clone());
            move || done.send(("the change", change(&world)))
        });
        while filesystem.waiting.load(Ordering::SeqCst) == 0 {
            thread::yield_now();
        }
        thread::spawn({
            let world = world.clone();
            move || {
                let all = || {
                    world.stat("/mnt/other")?;
                    world.rename("/top", "/away", 0)?;
                    world.link("/away", "/top")?;
                    world.unlink("/away")
                };
                done.send(("the others", all()))
            }
        });
        let first = ends.recv_timeout(SOON);
        assert_eq!(first, Ok(("the others", Ok(()))), "beside change {n}");
        filesystem.close(false);
        let second = ends.recv_timeout(SOON);
        assert_eq!(second, Ok(("the change", Ok(()))), "change {n}");
        assert_eq!(filesystem.changes.load(Ordering::SeqCst), started + 1);
        assert_eq!(filesystem.changing.load(Ordering::SeqCst), 0);
    }
}
