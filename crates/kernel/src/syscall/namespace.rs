//! `unshare` and `setns`: what a thread stops sharing with the others, and
//! what it goes into.

use alloc::{sync::Arc, vec::Vec};

use abi::{CloneFlags, Errno};
use cred::{Capability, Cred};

use super::Result;
use crate::{
    fs::nsfs::NsFile,
    namespace::{self, Namespace},
    pidfd::PidFd,
    process::{self, current},
};

/// The parts of a process that only one with a single thread stops sharing.
const ALONE: u64 =
    CloneFlags::CLONE_THREAD.0 | CloneFlags::CLONE_SIGHAND.0 | CloneFlags::CLONE_VM.0;
/// What `unshare` takes.
const KNOWN: u64 = ALONE
    | CloneFlags::CLONE_FS.0
    | CloneFlags::CLONE_FILES.0
    | CloneFlags::CLONE_SYSVSEM.0
    | namespace::KINDS;

/// `unshare`: parts of their own for the calling thread.
pub fn unshare(flags: u64) -> Result {
    let has = |flag: CloneFlags| flags & flag.0 != 0;
    if flags & !KNOWN != 0 {
        return Err(Errno::EINVAL);
    }
    let current = current();
    let thread = current.thread();
    if flags & ALONE != 0 && !process::is_alone() {
        return Err(Errno::EINVAL);
    }
    let cred = thread.cred();
    let fs = match has(CloneFlags::CLONE_FS) || has(CloneFlags::CLONE_NEWNS) {
        true => Arc::new(thread.fs().fork()),
        false => thread.fs(),
    };
    let namespaces = thread.namespaces().with_new(flags, &cred, &fs)?;
    if has(CloneFlags::CLONE_FILES) {
        thread.unshare_files();
    }
    thread.set_places(fs, namespaces);
    Ok(0)
}

/// `setns`: into the namespace whose file `fd` is, of the kind `kinds` asks
/// for or of any; or into those of `kinds` of the process that the pidfd
/// `fd` names.
pub fn setns(fd: i32, kinds: u64) -> Result {
    let file = current().thread().files().get(fd)?;
    let entered: Vec<Namespace> = if let Some(file) = file.ops_as::<NsFile>() {
        let namespace = file.namespace().clone();
        if kinds != 0 && kinds != namespace.flag() {
            return Err(Errno::EINVAL);
        }
        alloc::vec![namespace]
    } else if let Some(pidfd) = file.ops_as::<PidFd>() {
        if kinds == 0 || kinds & !namespace::KINDS != 0 {
            return Err(Errno::EINVAL);
        }
        let target = pidfd.target();
        let process = target.process()?;
        if process.check_inspect().is_err() {
            return Err(Errno::EPERM);
        }
        let task = target.task().ok_or(Errno::ESRCH)?;
        let thread = task.user().ok_or(Errno::ESRCH)?;
        let namespaces = thread.live_namespaces().ok_or(Errno::ESRCH)?;
        namespaces.of_kinds(kinds, &thread.cred())
    } else {
        return Err(Errno::EINVAL);
    };
    let current = current();
    let thread = current.thread();
    let cred = thread.cred();
    let mut new = (*thread.namespaces()).clone();
    let mut root = None;
    for namespace in entered {
        may_enter(&cred, &namespace)?;
        match namespace {
            Namespace::User(_) => return Err(Errno::EINVAL),
            Namespace::Mount(mounts) => {
                cred.require_in(&cred.user_ns, Capability::SysChroot)?;
                if process::shares_fs(thread) {
                    return Err(Errno::EINVAL);
                }
                root = Some(mounts.root());
                new.mounts = mounts;
            }
        }
    }
    let fs = thread.fs();
    if let Some(root) = root {
        fs.enter(root);
    }
    thread.set_places(fs, Arc::new(new));
    Ok(0)
}

/// `EPERM` unless `cred` has `CAP_SYS_ADMIN` over `namespace` and in its own
/// user namespace.
fn may_enter(cred: &Cred, namespace: &Namespace) -> Result<()> {
    if let Some(owner) = namespace.owner() {
        cred.require_in(&owner, Capability::SysAdmin)?;
    }
    cred.require_in(&cred.user_ns, Capability::SysAdmin)
}
