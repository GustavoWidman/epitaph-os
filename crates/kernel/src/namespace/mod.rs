//! Namespaces: what of the system a thread sees as its own.
//!
//! A thread has one [`Namespaces`], which it shares with those that see the
//! same; a change makes a new one, so `clone` copies a pointer. Who is whose
//! user is the affair of its credentials, see [`cred::UserNs`], and that
//! namespace owns the others made in it: a capability over one of them is a
//! capability over its owner.

use alloc::{sync::Arc, vec::Vec};
use core::sync::atomic::{AtomicU32, Ordering};

use abi::{CloneFlags, Errno};
use cred::{Capability, Cred, NsKind, UserNs};
use vfs::{FsContext, MountNs, Path};

/// What a thread sees the system through.
#[derive(Clone)]
pub struct Namespaces {
    pub mounts: Arc<MountNs>,
}

/// One namespace of any kind, as its file in `/proc/<pid>/ns` stands for it.
#[derive(Clone)]
pub enum Namespace {
    User(UserNs),
    Mount(Arc<MountNs>),
}

/// The flags that ask `clone` and `unshare` for namespaces this makes.
pub const KINDS: u64 = CloneFlags::CLONE_NEWNS.0 | CloneFlags::CLONE_NEWUSER.0;

/// The number of the next namespace, past those that Linux keeps for the
/// initial ones.
pub fn next_inode() -> u32 {
    static NEXT: AtomicU32 = AtomicU32::new(0xf000_0000 + 200);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

/// The links of `/proc/<pid>/ns`, by name.
pub const LINKS: [&str; 2] = ["mnt", "user"];

impl Namespaces {
    /// What link `index` of [`LINKS`] stands for, for a thread with `cred`.
    pub fn link(&self, index: usize, cred: &Cred) -> Namespace {
        match LINKS[index] {
            "mnt" => Namespace::Mount(self.mounts.clone()),
            "user" => Namespace::User(cred.user_ns.clone()),
            _ => unreachable!("every link has a namespace"),
        }
    }

    /// Those of the kinds `flags` asks for of a thread with `cred`, the
    /// user namespace first, whose capabilities the others may take.
    pub fn of_kinds(&self, flags: u64, cred: &Cred) -> Vec<Namespace> {
        let all = [
            Namespace::User(cred.user_ns.clone()),
            Namespace::Mount(self.mounts.clone()),
        ];
        all.into_iter()
            .filter(|namespace| flags & namespace.flag() != 0)
            .collect()
    }

    /// What the first process sees, with `mounts` for the tree of files.
    pub fn initial(mounts: Arc<MountNs>) -> Arc<Namespaces> {
        Arc::new(Namespaces { mounts })
    }

    /// New namespaces of the kinds `flags` asks for other than user ones,
    /// and these for the rest, for a thread that then has `cred` and `fs`, whose places go
    /// over to a new tree of mounts. `EPERM` without `CAP_SYS_ADMIN` in the
    /// thread's user namespace.
    pub fn with_new(
        self: &Arc<Self>,
        flags: u64,
        cred: &Cred,
        fs: &FsContext,
    ) -> Result<Arc<Namespaces>, Errno> {
        if flags & KINDS & !CloneFlags::CLONE_NEWUSER.0 == 0 {
            return Ok(self.clone());
        }
        let owner = &cred.user_ns;
        cred.require_in(owner, Capability::SysAdmin)?;
        let mut new = (**self).clone();
        let count = |kind| owner.count(kind, cred.euid);
        if flags & CloneFlags::CLONE_NEWNS.0 != 0 {
            let counted = count(NsKind::Mount)?;
            new.mounts = self.mounts.copy(owner.clone(), next_inode(), counted, fs);
        }
        Ok(Arc::new(new))
    }
}

/// The credentials of the calling thread as the first member of a new user
/// namespace. `EPERM` for one under another root than its mounts have, which
/// could leave it with the capabilities it has in there.
pub fn new_user(cred: &Cred, root: &Path, mounts: &MountNs) -> Result<Cred, Errno> {
    if !root.same(&mounts.root()) {
        return Err(Errno::EPERM);
    }
    cred.enter_new_user_ns(next_inode())
}

impl Namespace {
    /// The flag that asks for a namespace of its kind.
    pub fn flag(&self) -> u64 {
        match self {
            Namespace::User(_) => CloneFlags::CLONE_NEWUSER.0,
            Namespace::Mount(_) => CloneFlags::CLONE_NEWNS.0,
        }
    }

    /// The name of its kind, as its file prints.
    pub fn kind(&self) -> &'static str {
        match self {
            Namespace::User(_) => "user",
            Namespace::Mount(_) => "mnt",
        }
    }

    pub fn inode(&self) -> u32 {
        match self {
            Namespace::User(ns) => ns.inode(),
            Namespace::Mount(ns) => ns.inode(),
        }
    }

    /// The user namespace it belongs to, which for one of those is its
    /// parent.
    pub fn owner(&self) -> Option<UserNs> {
        match self {
            Namespace::User(ns) => ns.parent().cloned(),
            Namespace::Mount(ns) => Some(ns.owner().clone()),
        }
    }
}
