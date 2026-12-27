//! Cgroup namespaces: the group from which its members name all others, as
//! if it were the root.

use alloc::sync::Arc;

use abi::Errno;
use cred::{Cred, NsKind, UserNs};
use handover::parts;

use super::Origin;
use crate::{
    cgroup::{self, Id, ROOT},
    process::current,
};

/// The number Linux keeps for the initial one.
const INITIAL: u64 = 0xeffffffb;

pub struct CgroupNs {
    pub origin: Origin,
    root: Id,
}

impl CgroupNs {
    pub fn initial() -> Arc<CgroupNs> {
        Arc::new(CgroupNs {
            origin: Origin::initial(INITIAL),
            root: ROOT,
        })
    }

    /// The calling thread's.
    pub fn current() -> Arc<CgroupNs> {
        current().thread().namespaces().cgroup.clone()
    }

    /// A new one for a thread with `cred`, from the group that the calling
    /// process is in.
    pub fn here(cred: &Cred) -> Result<Arc<CgroupNs>, Errno> {
        let origin = Origin::new(NsKind::Cgroup, cred)?;
        let root = cgroup::with_tree(|tree| {
            let root = current().process().membership().group();
            tree.hold(root);
            root
        });
        Ok(Arc::new(CgroupNs { origin, root }))
    }

    /// The one that the last kernel `left`, which starts at `group` and belongs
    /// to `owner`. None if there is no such group.
    pub fn arrived(left: &parts::Namespace, group: Id, owner: UserNs) -> Option<Arc<CgroupNs>> {
        let origin = Origin::arrived(NsKind::Cgroup, left, owner);
        let root = cgroup::with_tree(|tree| {
            tree.has_group(group).then(|| {
                tree.hold(group);
                group
            })
        })?;
        Some(Arc::new(CgroupNs { origin, root }))
    }

    pub fn is_initial(&self) -> bool {
        self.origin.inode == INITIAL
    }

    /// The group it names the others from.
    pub fn root(&self) -> Id {
        self.root
    }
}

impl Drop for CgroupNs {
    fn drop(&mut self) {
        if !self.is_initial() {
            cgroup::with_tree(|tree| tree.let_go(self.root));
        }
    }
}
