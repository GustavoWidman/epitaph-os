//! The gate before a filesystem that a program serves: a call waits there before
//! it asks the filesystem for anything, and not again once it has changed
//! something.

use crate::common;

use std::sync::{Arc, Mutex};

use common::World;
use vfs::{
    gate, Dev, Errno, FileSystem, FileType, Inode, Metadata, MountFlags, NameLock, NewNode,
    RenameMode, Result, SetAttr,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Step {
    Waits,
    Asks,
    Changes,
}

static STEPS: Mutex<Vec<Step>> = Mutex::new(Vec::new());

fn take(step: Step) {
    STEPS.lock().unwrap().push(step);
}

struct Served {
    root: Arc<Node>,
    name_lock: NameLock,
}

/// A directory with files of every name but those that begin with `no`, and
/// directories of those that begin with `dir`.
struct Node(FileType);

impl FileSystem for Served {
    fn root(&self) -> Arc<dyn Inode> {
        self.root.clone()
    }
    fn name_lock(&self) -> Option<&NameLock> {
        Some(&self.name_lock)
    }
    fn is_served_here(&self) -> bool {
        true
    }
    fn dev(&self) -> Dev {
        Dev::new(0, 7)
    }
    fn name(&self) -> &'static str {
        "served"
    }
}

impl Inode for Node {
    fn metadata(&self) -> Metadata {
        Metadata::kept_by_kernel(1, self.0, 0o777)
    }
    fn setattr(&self, _attr: &SetAttr) -> Result<()> {
        take(Step::Changes);
        Ok(())
    }
    fn lookup(&self, name: &[u8]) -> Result<Arc<dyn Inode>> {
        take(Step::Asks);
        match name {
            name if name.starts_with(b"no") => Err(Errno::ENOENT),
            name if name.starts_with(b"dir") => Ok(Arc::new(Node(FileType::Directory))),
            _ => Ok(Arc::new(Node(FileType::Regular))),
        }
    }
    fn create(&self, _name: &[u8], node: NewNode<'_>) -> Result<Arc<dyn Inode>> {
        take(Step::Changes);
        Ok(Arc::new(Node(node.kind.file_type())))
    }
    fn unlink(&self, _name: &[u8]) -> Result<()> {
        take(Step::Changes);
        Ok(())
    }
    fn rmdir(&self, _name: &[u8]) -> Result<()> {
        take(Step::Changes);
        Ok(())
    }
    fn link(&self, _name: &[u8], _target: &Arc<dyn Inode>) -> Result<()> {
        take(Step::Changes);
        Ok(())
    }
    fn rename(
        &self,
        _name: &[u8],
        _to: &Arc<dyn Inode>,
        _new_name: &[u8],
        _mode: RenameMode,
    ) -> Result<()> {
        take(Step::Changes);
        Ok(())
    }
}

/// What `call` does, step by step, with the gate closed.
fn steps(call: impl FnOnce() -> Result<()>) -> Vec<Step> {
    STEPS.lock().unwrap().clear();
    gate::close(|| take(Step::Waits));
    let done = call();
    gate::open();
    done.unwrap();
    std::mem::take(&mut STEPS.lock().unwrap())
}

#[test]
fn a_call_waits_before_it_does_anything() {
    let world = World::new();
    for dir in ["/served", "/plain"] {
        world.mkdir(dir).unwrap();
    }
    let served = Served {
        root: Arc::new(Node(FileType::Directory)),
        name_lock: NameLock::new(),
    };
    let place = world.lookup("/served").unwrap();
    let flags = MountFlags::default();
    (world.mounts.mount(&place, Arc::new(served), flags)).unwrap();

    type Call = fn(&World) -> Result<()>;
    let calls: [(&str, Call, bool); 7] = [
        ("stat of the root", |it| it.stat("/served").map(drop), false),
        ("stat", |it| it.stat("/served/dir/file").map(drop), false),
        ("mkdir", |it| it.mkdir("/served/dir/no"), true),
        ("unlink", |it| it.unlink("/served/file"), true),
        ("rmdir", |it| it.rmdir("/served/dir"), true),
        (
            "rename",
            |it| it.rename("/served/file", "/served/dir/no", 0),
            true,
        ),
        ("link", |it| it.link("/served/file", "/served/no"), true),
    ];
    for (name, call, changes) in calls {
        let steps = steps(|| call(&world));
        assert_eq!(steps.first(), Some(&Step::Waits), "{name}: {steps:?}");
        let change = steps.iter().position(|step| *step == Step::Changes);
        assert_eq!(change.is_some(), changes, "{name}: {steps:?}");
        let after = change.map_or(&[][..], |at| &steps[at..]);
        assert!(!after.contains(&Step::Waits), "{name}: {steps:?}");
    }

    let elsewhere = steps(|| {
        world.mkdir("/plain/dir")?;
        world.rename("/plain/dir", "/plain/other", 0)?;
        world.rmdir("/plain/other")
    });
    assert_eq!(elsewhere, []);
}
