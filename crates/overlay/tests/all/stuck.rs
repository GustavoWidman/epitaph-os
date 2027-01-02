//! A layer that does not answer: whoever waits for the one that asked it can
//! be killed.

use crate::common;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use abi::{AtFlags, Errno, AT_FDCWD};
use common::{
    at, mkdirs, mount,
    world::sleep::{sleep_as_tasks_do, until, Killable},
    World,
};
use vfs::{
    Dev, DirEntry, FileSystem, FileType, Inode, Metadata, MountFlags, NameLock, Result, SetAttr,
};

const LINK: &[u8] = b"link";

/// Whether the layer is asked, and whether it answers.
#[derive(Default)]
struct Question {
    is_asked: AtomicBool,
    is_answered: AtomicBool,
}

impl Question {
    fn wait(&self) {
        self.is_asked.store(true, Ordering::SeqCst);
        until(|| self.is_answered.load(Ordering::SeqCst));
    }
}

/// A layer with one symbolic link. It does not say what is in the directory
/// nor where the link leads.
struct Layer(Arc<Question>);
struct Link(Arc<Question>);

impl FileSystem for Layer {
    fn root(&self) -> Arc<dyn Inode> {
        Arc::new(Layer(self.0.clone()))
    }
    fn name_lock(&self) -> Option<&NameLock> {
        None
    }
    fn dev(&self) -> Dev {
        Dev::new(0, 830)
    }
    fn name(&self) -> &'static str {
        "layer"
    }
}

impl Inode for Layer {
    fn metadata(&self) -> Metadata {
        Metadata::kept_by_kernel(1, FileType::Directory, 0o755)
    }
    fn setattr(&self, _: &SetAttr) -> Result<()> {
        Err(Errno::EROFS)
    }
    fn lookup(&self, name: &[u8]) -> Result<Arc<dyn Inode>> {
        match name == LINK {
            true => Ok(Arc::new(Link(self.0.clone()))),
            false => Err(Errno::ENOENT),
        }
    }
    fn readdir(&self, cookie: u64, emit: &mut dyn FnMut(DirEntry<'_>) -> bool) -> Result<()> {
        self.0.wait();
        if cookie == 0 {
            emit(DirEntry {
                ino: 2,
                file_type: Some(FileType::Symlink),
                name: LINK,
                next: 1,
            });
        }
        Ok(())
    }
}

impl Inode for Link {
    fn metadata(&self) -> Metadata {
        Metadata::kept_by_kernel(2, FileType::Symlink, 0o777)
    }
    fn setattr(&self, _: &SetAttr) -> Result<()> {
        Err(Errno::EROFS)
    }
    fn readlink(&self) -> Result<Vec<u8>> {
        self.0.wait();
        Ok(b"target".to_vec())
    }
}

/// Has one thread do `asks`, which the layer does not answer, and kills
/// another that has to wait for it to do `waits`.
fn kill_who_waits(asks: fn(&World) -> Result<()>, waits: fn(&World) -> Result<()>) {
    sleep_as_tasks_do();
    let world = Arc::new(World::new());
    mkdirs(&world, &["/l", "/u", "/w", "/m"]);
    let question = Arc::new(Question::default());
    let layer = Arc::new(Layer(question.clone()));
    let flags = MountFlags::default();
    world.mounts.mount(&at(&world, "/l"), layer, flags).unwrap();
    mount(&world, "/m", "lowerdir=/l,upperdir=/u,workdir=/w").unwrap();
    let run = |call: fn(&World) -> Result<()>| {
        let world = world.clone();
        Killable::spawn(move || call(&world))
    };
    let first = run(asks);
    until(|| question.is_asked.load(Ordering::SeqCst));
    let second = run(waits);
    until(|| second.is_asleep());
    second.kill();
    assert_eq!(second.join(), Err(Errno::EINTR));
    assert!(!first.is_finished());
    question.is_answered.store(true, Ordering::SeqCst);
    assert_eq!(first.join(), Ok(()));
    assert_eq!(waits(&world), Ok(()));
}

fn copy_up(world: &World) -> Result<()> {
    let nofollow = AtFlags::AT_SYMLINK_NOFOLLOW;
    let link = world
        .vfs
        .lookup(&world.caller(), AT_FDCWD, b"/m/link", nofollow)?;
    link.chown(&world.cred, Some(7), None)
}

#[test]
fn a_copy_that_another_makes() {
    kill_who_waits(copy_up, copy_up);
}

#[test]
fn a_change_beside_a_listing() {
    let list = |world: &World| {
        assert_eq!(world.list("/m"), [".", "..", "link"]);
        Ok(())
    };
    kill_who_waits(list, |world| world.mkdir("/m/new"));
}
