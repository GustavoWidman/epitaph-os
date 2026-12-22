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
    // unshare has a 32-bit alias for CLONE_EMPTY_MNTNS.
    const UNSHARE_EMPTY_MNTNS: u64 = 0x10_0000;
    if flags & !(KNOWN | UNSHARE_EMPTY_MNTNS) != 0 {
        return Err(Errno::EINVAL);
    }
    if flags & UNSHARE_EMPTY_MNTNS != 0 {
        flags = flags & !UNSHARE_EMPTY_MNTNS
            | CloneFlags::CLONE_NEWNS.0
            | CloneFlags::CLONE_EMPTY_MNTNS.0;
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
    let file = process::file(fd)?;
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
        process.check_named()?;
        let task = target.task().ok_or(Errno::ESRCH)?;
        let thread = task.user().ok_or(Errno::ESRCH)?;
        let namespaces = thread.live_namespaces().ok_or(Errno::ESRCH)?;
        namespaces.of_kinds(kinds, process, &thread.cred())
    } else {
        return Err(Errno::EINVAL);
    };
    let current = current();
    let thread = current.thread();
    // What the thread may do is up to who it is now, also in a user namespace
    // that it goes into with the same call.
    let own = thread.cred();
    let mut cred = own.clone();
    let mut new = (*thread.namespaces()).clone();
    let mut root = None;
    let mut time = None;
    for namespace in entered {
        match namespace {
            Namespace::User(ns) => {
                if cred.user_ns == ns || !process::is_alone() || process::shares_fs(thread) {
                    return Err(Errno::EINVAL);
                }
                cred = Arc::new(own.join_user_ns(&ns)?);
            }
            Namespace::Mount(mounts) => {
                may_enter(&own, &cred.user_ns, mounts.owner())?;
                own.require_in(&cred.user_ns, Capability::SysChroot)?;
                if process::shares_fs(thread) {
                    return Err(Errno::EINVAL);
                }
                root = Some(mounts.root());
                new.mounts = mounts;
            }
            // For its children: a process stays in the one it was made in.
            Namespace::Pid(ns) => {
                may_enter(&own, &cred.user_ns, ns.owner())?;
                if !ns.is_within(current.process().pid_ns()) {
                    return Err(Errno::EINVAL);
                }
                new.pids = ns;
            }
            Namespace::Uts(ns) => {
                may_enter(&own, &cred.user_ns, &ns.origin.owner)?;
                new.uts = ns;
            }
            Namespace::Ipc(ns) => {
                may_enter(&own, &cred.user_ns, &ns.origin.owner)?;
                new.ipc = ns;
            }
            Namespace::Cgroup(ns) => {
                may_enter(&own, &cred.user_ns, &ns.origin.owner)?;
                new.cgroup = ns;
            }
            Namespace::Net(ns) => {
                may_enter(&own, &cred.user_ns, &ns.origin.owner)?;
                new.net = ns;
            }
            Namespace::Time(ns) => {
                // What its other threads read would jump.
                if !process::is_alone() {
                    return Err(Errno::EUSERS);
                }
                may_enter(&own, &cred.user_ns, &ns.origin.owner)?;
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

/// `EPERM` unless a thread with `cred` that is to be in `joined` has
/// `CAP_SYS_ADMIN` over that and over what `owner` owns.
fn may_enter(cred: &Cred, joined: &UserNs, owner: &UserNs) -> Result<()> {
    cred.require_in(owner, Capability::SysAdmin)?;
    cred.require_in(joined, Capability::SysAdmin)
}

fn type_bit(kind: cred::NsKind) -> u32 {
    use cred::NsKind::*;
    let flag = match kind {
        User => CloneFlags::CLONE_NEWUSER,
        Pid => CloneFlags::CLONE_NEWPID,
        Mount => CloneFlags::CLONE_NEWNS,
        Net => CloneFlags::CLONE_NEWNET,
        Time => CloneFlags::CLONE_NEWTIME,
        Ipc => CloneFlags::CLONE_NEWIPC,
        Cgroup => CloneFlags::CLONE_NEWCGROUP,
        Uts => CloneFlags::CLONE_NEWUTS,
    };
    flag.0 as u32
}

/// A cursor is exclusive. Linux seeks in the owner's index, the index for
/// one type, or the combined index before applying visibility and other filters.
pub fn listns(address: u64, ids: u64, count: u64, flags: u32) -> Result {
    use crate::{
        mm::{PAGE_SIZE, USER_END},
        uaccess,
    };
    use cred::{namespace_id, NsCount, NsKind};
    if flags != 0 {
        return Err(Errno::EINVAL);
    }
    if count > 1_000_000 {
        return Err(Errno::EOVERFLOW);
    }
    if ids > USER_END - count * 8 {
        return Err(Errno::EFAULT);
    }
    let size = uaccess::read::<u32>(address)? as usize;
    if size > PAGE_SIZE {
        return Err(Errno::E2BIG);
    }
    if size < size_of::<abi::NsIdReq>() {
        return Err(Errno::EINVAL);
    }
    let req: abi::NsIdReq = uaccess::read_sized(address, size)?;
    if req.spare != 0 {
        return Err(Errno::EINVAL);
    }
    if req.ns_type & !(namespace::KINDS as u32) != 0 {
        return Err(Errno::EOPNOTSUPP);
    }
    let current = current();
    let process = current.process();
    let cred = current.thread().cred();
    let owner = match req.user_ns_id {
        0 => 0,
        u64::MAX => namespace_id(cred.user_ns.inode()),
        id => match NsCount::next_after(id - 1) {
            Some((found, NsKind::User, _)) if found == id => id,
            _ => return Err(Errno::EINVAL),
        },
    };
    let all = process.pid_ns().is_initial() && cred.capable(Capability::SysAdmin);
    let own = current
        .thread()
        .namespaces()
        .of_kinds(namespace::KINDS, process, &cred);
    let by_type = owner == 0 && req.ns_type.is_power_of_two();
    let mut cursor = req.ns_id;
    let mut found = cursor == 0;
    let mut written = 0;
    while let Some((id, kind, user)) = NsCount::next_after(cursor) {
        cursor = id;
        let matches = req.ns_type == 0 || req.ns_type & type_bit(kind) != 0;
        if owner != 0 && user != owner || by_type && !matches {
            continue;
        }
        found = true;
        if written == count {
            break;
        }
        if matches && (all || own.iter().any(|ns| namespace_id(ns.inode()) == id)) {
            uaccess::write(ids + written * 8, &id)?;
            written += 1;
        }
    }
    if found {
        Ok(written)
    } else {
        Err(Errno::ENOENT)
    }
}
