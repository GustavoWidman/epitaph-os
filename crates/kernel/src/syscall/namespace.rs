//! `unshare` and `setns`: what a thread stops sharing with the others, and
//! what it goes into.

use alloc::{sync::Arc, vec::Vec};

use abi::{CloneFlags, Errno};
use cred::{Capability, Cred, UserNs};

use super::Result;
use crate::{
    fs::nsfs::NsFile,
    namespace::{self, Namespace},
    pidfd::PidFd,
    process::{self, current},
    vdso,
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
pub fn unshare(mut flags: u64) -> Result {
    if flags & !KNOWN != 0 {
        return Err(Errno::EINVAL);
    }
    // Who is in a user namespace by itself shares nothing that another's
    // ids and capabilities matter to.
    if flags & CloneFlags::CLONE_NEWUSER.0 != 0 {
        flags |= CloneFlags::CLONE_THREAD.0 | CloneFlags::CLONE_FS.0;
    }
    let has = |flag: CloneFlags| flags & flag.0 != 0;
    let current = current();
    let thread = current.thread();
    if flags & ALONE != 0 && !process::is_alone() {
        return Err(Errno::EINVAL);
    }
    let mut cred = thread.cred();
    let mounts = thread.namespaces().mounts.clone();
    if has(CloneFlags::CLONE_NEWUSER) {
        cred = Arc::new(namespace::new_user(&cred, &thread.fs().root(), &mounts)?);
    }
    let fs = match has(CloneFlags::CLONE_FS) || has(CloneFlags::CLONE_NEWNS) {
        true => Arc::new(thread.fs().fork()),
        false => thread.fs(),
    };
    let namespaces = thread
        .namespaces()
        .with_new(flags, &cred, &fs, current.process().pid_ns())?;
    if has(CloneFlags::CLONE_FILES) {
        thread.unshare_files()?;
    }
    if has(CloneFlags::CLONE_SYSVSEM) || has(CloneFlags::CLONE_NEWIPC) {
        thread.leave_semaphores();
    }
    thread.set_places(fs, namespaces);
    become_member(cred)?;
    Ok(0)
}

/// Gives the calling thread the credentials `new`, which it has in the user
/// namespace it goes into, if it does.
fn become_member(new: Arc<Cred>) -> Result<()> {
    process::change_cred(|cred| {
        *cred = (*new).clone();
        Ok(())
    })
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
        namespaces.of_kinds(kinds, process, &thread.cred())
    } else {
        return Err(Errno::EINVAL);
    };
    let current = current();
    let thread = current.thread();
    let mut cred = thread.cred();
    let mut new = (*thread.namespaces()).clone();
    let mut root = None;
    let mut time = None;
    for namespace in entered {
        match namespace {
            Namespace::User(ns) => {
                if cred.user_ns == ns || !process::is_alone() || process::shares_fs(thread) {
                    return Err(Errno::EINVAL);
                }
                cred = Arc::new(cred.join_user_ns(&ns)?);
            }
            Namespace::Mount(mounts) => {
                may_enter(&cred, mounts.owner())?;
                cred.require_here(Capability::SysChroot)?;
                if process::shares_fs(thread) {
                    return Err(Errno::EINVAL);
                }
                root = Some(mounts.root());
                new.mounts = mounts;
            }
            // For its children: a process stays in the one it was made in.
            Namespace::Pid(ns) => {
                may_enter(&cred, ns.owner())?;
                if !ns.is_within(current.process().pid_ns()) {
                    return Err(Errno::EINVAL);
                }
                new.pids = ns;
            }
            Namespace::Uts(ns) => {
                may_enter(&cred, &ns.origin.owner)?;
                new.uts = ns;
            }
            Namespace::Ipc(ns) => {
                may_enter(&cred, &ns.origin.owner)?;
                new.ipc = ns;
            }
            Namespace::Cgroup(ns) => {
                may_enter(&cred, &ns.origin.owner)?;
                new.cgroup = ns;
            }
            Namespace::Net(ns) => {
                may_enter(&cred, &ns.origin.owner)?;
                new.net = ns;
            }
            Namespace::Time(ns) => {
                // What its other threads read would jump.
                if !process::is_alone() {
                    return Err(Errno::EUSERS);
                }
                may_enter(&cred, &ns.origin.owner)?;
                time = Some(ns);
            }
        }
    }
    if let Some(time) = time {
        thread
            .mm()
            .with(|space| vdso::change(space, !time.is_initial()))?;
        new.enter_time(time);
    }
    let fs = thread.fs();
    if let Some(root) = root {
        fs.enter(root);
    }
    if !Arc::ptr_eq(&new.ipc, &thread.namespaces().ipc) {
        thread.leave_semaphores();
    }
    thread.set_places(fs, Arc::new(new));
    become_member(cred)?;
    Ok(0)
}

/// `EPERM` unless `cred` has `CAP_SYS_ADMIN` over what `owner` owns and in
/// its own user namespace.
fn may_enter(cred: &Cred, owner: &UserNs) -> Result<()> {
    cred.require_in(owner, Capability::SysAdmin)?;
    cred.require_here(Capability::SysAdmin)
}
