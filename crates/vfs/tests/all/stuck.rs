//! A filesystem that does not answer: nobody waits for it but those that use
//! it.

use crate::common;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};
use std::thread;

use common::{
    sleep::{sleep_as_tasks_do, until, Killable, PATIENCE},
    World,
};
use vfs::{
    Dev, Errno, FileSystem, FileType, Inode, Metadata, MountFlags, NameLock, NewNode, Result,
    SetAttr,
};

/// A filesystem of one directory with every name there may be, whose removals
/// take until somebody says so.
struct Stuck {
    root: Arc<Directory>,
    name_lock: NameLock,
}

#[derive(Default)]
struct Directory {
    is_asked: AtomicBool,
    answers: AtomicBool,
}

struct File;

impl FileSystem for Stuck {
    fn root(&self) -> Arc<dyn Inode> {
        self.root.clone()
    }
    fn name_lock(&self) -> Option<&NameLock> {
        Some(&self.name_lock)
    }
    fn dev(&self) -> Dev {
        Dev::new(0, 7)
    }
    fn name(&self) -> &'static str {
        "stuck"
    }
}

impl Inode for Directory {
    fn metadata(&self) -> Metadata {
        Metadata::kept_by_kernel(1, FileType::Directory, 0o777)
    }
    fn setattr(&self, _attr: &SetAttr) -> Result<()> {
        Err(Errno::EPERM)
    }
    fn lookup(&self, name: &[u8]) -> Result<Arc<dyn Inode>> {
        match name.starts_with(b"no") {
            true => Err(Errno::ENOENT),
            false => Ok(Arc::new(File)),
        }
    }
    fn create(&self, _name: &[u8], _node: NewNode<'_>) -> Result<Arc<dyn Inode>> {
        Ok(Arc::new(File))
    }
    fn unlink(&self, _name: &[u8]) -> Result<()> {
        self.is_asked.store(true, Ordering::SeqCst);
        until(|| self.answers.load(Ordering::SeqCst));
        Ok(())
    }
}

impl Inode for File {
    fn metadata(&self) -> Metadata {
        Metadata::kept_by_kernel(2, FileType::Regular, 0o666)
    }
    fn setattr(&self, _attr: &SetAttr) -> Result<()> {
        Err(Errno::EPERM)
    }
}

/// Runs `meanwhile` while a removal in `/stuck` does not end.
fn while_stuck(meanwhile: impl FnOnce(&Arc<World>)) {
    sleep_as_tasks_do();
    let world = Arc::new(World::new());
    world.mkdir("/stuck").unwrap();
    let root = Arc::new(Directory::default());
    let stuck = Stuck {
        root: root.clone(),
        name_lock: NameLock::new(),
    };
    let place = world.lookup("/stuck").unwrap();
    let flags = MountFlags::default();
    world.mounts.mount(&place, Arc::new(stuck), flags).unwrap();
    let remover = {
        let world = world.clone();
        thread::spawn(move || world.unlink("/stuck/file"))
    };
    until(|| root.is_asked.load(Ordering::SeqCst));
    meanwhile(&world);
    assert!(!remover.is_finished());
    root.answers.store(true, Ordering::SeqCst);
    assert_eq!(remover.join().unwrap(), Ok(()));
}

#[test]
fn names_of_another_filesystem_change() {
    while_stuck(|world| {
        let world = world.clone();
        let (done, changed) = mpsc::channel();
        thread::spawn(move || {
            world.write_file("/file", b"");
            world.link("/file", "/link").unwrap();
            world.rename("/file", "/other", 0).unwrap();
            world.unlink("/other").unwrap();
            world.unlink("/link").unwrap();
            world.mkdir("/dir").unwrap();
            world.rmdir("/dir").unwrap();
            done.send(()).unwrap();
        });
        let changed = changed.recv_timeout(PATIENCE);
        changed.expect("the filesystem of `/` waits for no other");
    });
}

/// Who waits for the lock of the names, and who for that of the entries.
#[test]
fn whoever_is_killed_waits_no_longer() {
    let calls: [fn(&World) -> Result<()>; 4] = [
        |world| world.unlink("/stuck/other"),
        |world| world.rename("/stuck/other", "/stuck/third", 0),
        |world| world.stat("/stuck/other").map(drop),
        |world| world.mkdir("/stuck/no"),
    ];
    while_stuck(|world| {
        for call in calls {
            let world = world.clone();
            let waiter = Killable::spawn(move || call(&world));
            until(|| waiter.is_asleep());
            waiter.kill();
            assert_eq!(waiter.join(), Err(Errno::EINTR));
        }
    });
}
