//! A tree may be as deep as a user makes it, and the stack of a system call
//! is small: nothing goes down one by recursion.

use crate::common;

use std::sync::Arc;

use common::*;
use vfs::{Acls, Errno, FileSystem, Inode, NewNode, NodeKind};

const DEEP: usize = 100_000;

fn new_directory() -> NewNode<'static> {
    NewNode {
        kind: NodeKind::Directory,
        perm: 0o755,
        uid: 0,
        gid: 0,
        acls: Acls::default(),
    }
}

#[test]
fn the_last_place_in_a_deep_tree_goes() {
    on_a_small_stack(|| {
        let world = World::new();
        for _ in 0..DEEP {
            world.mkdir("d").unwrap();
            world.chdir("d").unwrap();
        }
        world.chdir("/").unwrap();
        assert_eq!(world.rmdir("/d"), Err(Errno::ENOTEMPTY));
    });
}

#[test]
fn a_deep_tmpfs_goes() {
    on_a_small_stack(|| {
        let fs = World::new().tmpfs(2);
        let mut at: Arc<dyn Inode> = fs.root();
        for _ in 0..DEEP {
            at.create(b"beside", new_directory()).unwrap();
            at = at.create(b"d", new_directory()).unwrap();
        }
        let last = Arc::downgrade(&at);
        drop((at, fs));
        assert!(last.upgrade().is_none());
    });
}
