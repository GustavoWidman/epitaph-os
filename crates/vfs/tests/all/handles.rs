//! Files found by a handle, without a name to start from.

use crate::common;

use std::sync::{Arc, Weak};

use common::World;
use vfs::{
    Dev, Errno, FileSystem, FileType, Handle, Inode, Metadata, MountFlags, NameLock, Result,
    SetAttr,
};

/// Directories that say which one they are in by its number, the first of
/// them the root.
struct Dirs(Vec<Arc<Dir>>);

struct Dir {
    fs: Weak<Dirs>,
    number: usize,
    above: usize,
}

impl Dirs {
    fn new(above: &[usize]) -> Arc<Self> {
        Arc::new_cyclic(|fs| {
            let dir = |(number, &above)| {
                Arc::new(Dir {
                    fs: fs.clone(),
                    number,
                    above,
                })
            };
            Self(above.iter().enumerate().map(dir).collect())
        })
    }
}

impl FileSystem for Dirs {
    fn name_lock(&self) -> Option<&NameLock> {
        None
    }

    fn root(&self) -> Arc<dyn Inode> {
        self.0[0].clone()
    }

    fn dev(&self) -> Dev {
        Dev::new(0, 99)
    }

    fn name(&self) -> &'static str {
        "dirs"
    }

    fn by_handle(&self, handle: &Handle) -> Result<Arc<dyn Inode>> {
        Ok(self.0[usize::from(handle.bytes[0])].clone())
    }
}

impl Inode for Dir {
    fn metadata(&self) -> Metadata {
        Metadata::kept_by_kernel(self.number as u64 + 1, FileType::Directory, 0o755)
    }

    fn setattr(&self, _attr: &SetAttr) -> Result<()> {
        Err(Errno::EROFS)
    }

    fn above(&self) -> Result<Arc<dyn Inode>> {
        Ok(self.fs.upgrade().ok_or(Errno::ESTALE)?.0[self.above].clone())
    }
}

/// A damaged disk may have directories in a circle, which leads to no root.
#[test]
fn directories_in_each_other_are_stale() {
    for circle in 1..9 {
        for tail in 0..6 {
            let world = World::new();
            world.mkdir("/on").unwrap();
            // The root, then the circle, then those that lead into it.
            let mut above = vec![0];
            above.extend((0..circle).map(|i| 1 + (i + 1) % circle));
            above.extend((0..tail).map(|i| circle + i));
            let last = above.len() - 1;
            let dirs = Dirs::new(&above);
            let at = world.lookup("/on").unwrap();
            world
                .mounts
                .mount(&at, dirs, MountFlags::default())
                .unwrap();
            let on = world.lookup("/on").unwrap();
            for start in [1, last] {
                let handle = Handle {
                    kind: 1,
                    bytes: vec![start as u8],
                };
                let found = world.vfs.by_handle(&on, &handle);
                assert_eq!(found.err(), Some(Errno::ESTALE), "{circle} {tail}");
            }
        }
    }
}
