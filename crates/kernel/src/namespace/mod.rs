//! Namespaces: what of the system a thread sees as its own.
//!
//! A thread has one [`Namespaces`], which it shares with those that see the
//! same; a change makes a new one, so `clone` copies a pointer. Who is whose
//! user is the affair of its credentials, see [`cred::UserNs`], and that
//! namespace owns the others made in it: a capability over one of them is a
//! capability over its owner.

mod cgroup;
pub mod net;
mod origin;
mod pid;
mod time;
mod uts;

use alloc::{sync::Arc, vec::Vec};
use core::sync::atomic::{AtomicU64, Ordering};

use abi::{CloneFlags, Errno};
use cred::{Capability, Cred, NsKind, UserNs};
use vfs::{FsContext, MountNs, Path};

pub use self::{
    cgroup::CgroupNs,
    net::{Net, NetNs, Taken},
    origin::Origin,
    pid::{Identity, PidNs},
    time::{Clock, TimeNs},
    uts::{Name, UtsNs, NAME_MAX},
};
use crate::{ipc, process::Process, sync};

/// What a thread sees the system through.
#[derive(Clone)]
pub struct Namespaces {
    pub mounts: Arc<MountNs>,
    /// The one its children go into. It is in that of its process itself.
    pub pids: PidNs,
    pub uts: Arc<UtsNs>,
    pub ipc: Arc<ipc::Namespace>,
    pub cgroup: Arc<CgroupNs>,
    pub net: NetNs,
    pub time: Arc<TimeNs>,
    /// The one its children go into, and it with the next program it runs.
    pub time_for_children: Arc<TimeNs>,
}

/// One namespace of any kind, as its file in `/proc/<pid>/ns` stands for it.
#[derive(Clone)]
pub enum Namespace {
    User(UserNs),
    Mount(Arc<MountNs>),
    Pid(PidNs),
    Uts(Arc<UtsNs>),
    Ipc(Arc<ipc::Namespace>),
    Cgroup(Arc<CgroupNs>),
    Net(NetNs),
    Time(Arc<TimeNs>),
}

/// The flags that ask `clone` and `unshare` for namespaces this makes.
pub const KINDS: u64 = CloneFlags::CLONE_NEWNS.0
    | CloneFlags::CLONE_NEWUSER.0
    | CloneFlags::CLONE_NEWPID.0
    | CloneFlags::CLONE_NEWUTS.0
    | CloneFlags::CLONE_NEWIPC.0
    | CloneFlags::CLONE_NEWCGROUP.0
    | CloneFlags::CLONE_NEWNET.0
    | CloneFlags::CLONE_NEWTIME.0;

/// The number Linux keeps for the initial one.
const INITIAL_PID: u64 = 0xeffffffc;

/// The number of the next namespace, past those that Linux keeps for the
/// initial ones. Many calls tell a namespace by its number, so none may come
/// a second time, which it does not in the life of a machine.
static NEXT: AtomicU64 = AtomicU64::new(FIRST_NEW);
const FIRST_NEW: u64 = 0xf000_0000 + 200;

pub fn next_inode() -> u64 {
    NEXT.fetch_add(1, Ordering::Relaxed)
}

/// The number that the next one gets.
pub fn next() -> u64 {
    NEXT.load(Ordering::Relaxed)
}

/// Has no number below `next` given out any more.
pub fn go_on_from(next: u64) {
    NEXT.fetch_max(next, Ordering::Relaxed);
}

/// Goes on as if there had been `count` more namespaces.
#[cfg(feature = "ktest")]
pub(crate) fn skip_inodes(count: u64) {
    NEXT.fetch_add(count, Ordering::Relaxed);
}

/// The links of `/proc/<pid>/ns`, by name.
pub const LINKS: [&str; 10] = [
    "cgroup",
    "ipc",
    "mnt",
    "net",
    "pid",
    "pid_for_children",
    "time",
    "time_for_children",
    "user",
    "uts",
];

/// What link `index` of [`LINKS`] stands for, for a `process` without a
/// thread left that had `cred`.
pub fn link_of_ended(index: usize, process: &Process, cred: &Cred) -> Option<Namespace> {
    match LINKS[index] {
        "pid" => Some(Namespace::Pid(process.pid_ns().clone())),
        "user" => Some(Namespace::User(cred.user_ns.clone())),
        _ => None,
    }
}

/// Those that a machine starts with, but for that of its mounts, which it has
/// with its files.
#[derive(Clone)]
pub struct First {
    uts: Arc<UtsNs>,
    ipc: Arc<ipc::Namespace>,
    cgroup: Arc<CgroupNs>,
    time: Arc<TimeNs>,
}

impl Default for First {
    fn default() -> First {
        First {
            uts: UtsNs::initial(),
            ipc: ipc::Namespace::initial(),
            cgroup: CgroupNs::initial(),
            time: TimeNs::initial(),
        }
    }
}

impl First {
    /// What the first process sees, with `mounts` for the tree of files.
    pub fn with(self, mounts: Arc<MountNs>) -> Arc<Namespaces> {
        let First {
            uts,
            ipc,
            cgroup,
            time,
        } = self;
        Arc::new(Namespaces {
            mounts,
            pids: PidNs::INITIAL,
            uts,
            ipc,
            cgroup,
            net: NetNs::INITIAL,
            time_for_children: time.clone(),
            time,
        })
    }

    /// The one with the objects of System V and the message queues.
    pub fn ipc(&self) -> &Arc<ipc::Namespace> {
        &self.ipc
    }

    /// One of each kind but that of mounts.
    pub fn each(&self) -> [Namespace; 7] {
        [
            Namespace::User(UserNs::INITIAL),
            Namespace::Pid(PidNs::INITIAL),
            Namespace::Uts(self.uts.clone()),
            Namespace::Ipc(self.ipc.clone()),
            Namespace::Cgroup(self.cgroup.clone()),
            Namespace::Net(NetNs::INITIAL),
            Namespace::Time(self.time.clone()),
        ]
    }
}

impl Drop for Namespaces {
    fn drop(&mut self) {
        sync::check_unlocked();
    }
}

impl Namespaces {
    /// What link `index` of [`LINKS`] stands for, for a thread of `process`
    /// with `cred`.
    pub fn link(&self, index: usize, process: &Process, cred: &Cred) -> Namespace {
        match LINKS[index] {
            "cgroup" => Namespace::Cgroup(self.cgroup.clone()),
            "ipc" => Namespace::Ipc(self.ipc.clone()),
            "mnt" => Namespace::Mount(self.mounts.clone()),
            "net" => Namespace::Net(self.net.clone()),
            "pid" => Namespace::Pid(process.pid_ns().clone()),
            "pid_for_children" => Namespace::Pid(self.pids.clone()),
            "time" => Namespace::Time(self.time.clone()),
            "time_for_children" => Namespace::Time(self.time_for_children.clone()),
            "user" => Namespace::User(cred.user_ns.clone()),
            "uts" => Namespace::Uts(self.uts.clone()),
            _ => unreachable!("every link has a namespace"),
        }
    }

    /// One of each kind but the user namespace.
    pub fn each(&self) -> [Namespace; 7] {
        [
            Namespace::Mount(self.mounts.clone()),
            Namespace::Pid(self.pids.clone()),
            Namespace::Uts(self.uts.clone()),
            Namespace::Ipc(self.ipc.clone()),
            Namespace::Cgroup(self.cgroup.clone()),
            Namespace::Net(self.net.clone()),
            Namespace::Time(self.time.clone()),
        ]
    }

    /// Those of the kinds `flags` asks for of a thread of `process` with
    /// `cred`, the user namespace first, whose capabilities the others may
    /// take.
    pub fn of_kinds(&self, flags: u64, process: &Process, cred: &Cred) -> Vec<Namespace> {
        let all = [
            Namespace::User(cred.user_ns.clone()),
            Namespace::Mount(self.mounts.clone()),
            Namespace::Pid(process.pid_ns().clone()),
            Namespace::Uts(self.uts.clone()),
            Namespace::Ipc(self.ipc.clone()),
            Namespace::Cgroup(self.cgroup.clone()),
            Namespace::Net(self.net.clone()),
            Namespace::Time(self.time.clone()),
        ];
        all.into_iter()
            .filter(|namespace| flags & namespace.flag() != 0)
            .collect()
    }

    /// What the first process sees, with `mounts` for the tree of files.
    pub fn initial(mounts: Arc<MountNs>) -> Arc<Namespaces> {
        First::default().with(mounts)
    }

    /// New namespaces of the kinds `flags` asks for other than user ones,
    /// and these for the rest, for a thread that then has `cred` and `fs`,
    /// whose places go over to a new tree of mounts. `pid_ns` is the one the
    /// thread is in, below which a new one goes. `EPERM` without
    /// `CAP_SYS_ADMIN` in the thread's user namespace.
    pub fn with_new(
        self: &Arc<Self>,
        flags: u64,
        cred: &Cred,
        fs: &FsContext,
        pid_ns: &PidNs,
    ) -> Result<Arc<Namespaces>, Errno> {
        if flags & KINDS & !CloneFlags::CLONE_NEWUSER.0 == 0 {
            return Ok(self.clone());
        }
        let owner = &cred.user_ns;
        cred.require_in(owner, Capability::SysAdmin)?;
        let mut new = (**self).clone();
        let has = |flag: CloneFlags| flags & flag.0 != 0;
        if has(CloneFlags::CLONE_NEWNS) {
            let counted = owner.count(NsKind::Mount, cred.euid)?;
            let inode = next_inode();
            let counted = counted.named(inode);
            new.mounts = if has(CloneFlags::CLONE_EMPTY_MNTNS) {
                if !fs.root().same(&self.mounts.root()) {
                    cred.require_here(Capability::SysChroot)?;
                }
                let mounts = self.mounts.empty(owner.clone(), inode, counted);
                fs.enter(mounts.root());
                mounts
            } else {
                self.mounts.copy(owner.clone(), inode, counted, fs)?
            };
        }
        if has(CloneFlags::CLONE_NEWUTS) {
            new.uts = self.uts.copy(cred)?;
        }
        if has(CloneFlags::CLONE_NEWIPC) {
            new.ipc = ipc::Namespace::new(cred)?;
        }
        if has(CloneFlags::CLONE_NEWCGROUP) {
            new.cgroup = CgroupNs::here(cred)?;
        }
        if has(CloneFlags::CLONE_NEWNET) {
            new.net = NetNs::new(cred)?;
        }
        if has(CloneFlags::CLONE_NEWTIME) {
            new.time_for_children = self.time_for_children.copy(cred)?;
        }
        if has(CloneFlags::CLONE_NEWPID) {
            // Its children go into another one already.
            if self.pids != *pid_ns {
                return Err(Errno::EINVAL);
            }
            new.pids = pid_ns.nest(cred)?;
        }
        Ok(Arc::new(new))
    }

    /// Whether who starts with a memory of its own goes into another time
    /// namespace.
    pub fn changes_time(&self) -> bool {
        !Arc::ptr_eq(&self.time, &self.time_for_children)
    }

    /// These for who starts with a memory of its own.
    pub fn with_new_time(&self) -> Arc<Namespaces> {
        let mut new = self.clone();
        new.enter_time(self.time_for_children.clone());
        Arc::new(new)
    }

    pub fn enter_time(&mut self, time: Arc<TimeNs>) {
        time.enter();
        self.time = time.clone();
        self.time_for_children = time;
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
            Namespace::Pid(_) => CloneFlags::CLONE_NEWPID.0,
            Namespace::Uts(_) => CloneFlags::CLONE_NEWUTS.0,
            Namespace::Ipc(_) => CloneFlags::CLONE_NEWIPC.0,
            Namespace::Cgroup(_) => CloneFlags::CLONE_NEWCGROUP.0,
            Namespace::Net(_) => CloneFlags::CLONE_NEWNET.0,
            Namespace::Time(_) => CloneFlags::CLONE_NEWTIME.0,
        }
    }

    /// The name of its kind, as its file prints.
    pub fn kind(&self) -> &'static str {
        match self {
            Namespace::User(_) => "user",
            Namespace::Mount(_) => "mnt",
            Namespace::Pid(_) => "pid",
            Namespace::Uts(_) => "uts",
            Namespace::Ipc(_) => "ipc",
            Namespace::Cgroup(_) => "cgroup",
            Namespace::Net(_) => "net",
            Namespace::Time(_) => "time",
        }
    }

    /// Whether it is of those that the kernel starts with.
    pub fn is_initial(&self) -> bool {
        self.inode() < FIRST_NEW
    }

    /// Whether the record of the programs has a place for it.
    pub fn goes_on(&self) -> bool {
        match self {
            Namespace::User(_)
            | Namespace::Uts(_)
            | Namespace::Mount(_)
            | Namespace::Pid(_)
            | Namespace::Cgroup(_)
            | Namespace::Ipc(_) => true,
            Namespace::Net(own) => own.goes_on(),
            Namespace::Time(_) => self.is_initial(),
        }
    }

    pub fn inode(&self) -> u64 {
        match self {
            Namespace::User(ns) => ns.inode(),
            Namespace::Mount(ns) => ns.inode(),
            Namespace::Pid(ns) => ns.inode(),
            Namespace::Uts(ns) => ns.origin.inode,
            Namespace::Ipc(ns) => ns.origin.inode,
            Namespace::Cgroup(ns) => ns.origin.inode,
            Namespace::Net(ns) => ns.origin.inode,
            Namespace::Time(ns) => ns.origin.inode,
        }
    }

    /// The user namespace it belongs to, which for one of those is its
    /// parent.
    pub fn owner(&self) -> Option<UserNs> {
        match self {
            Namespace::User(ns) => ns.parent().cloned(),
            Namespace::Mount(ns) => Some(ns.owner().clone()),
            Namespace::Pid(ns) => Some(ns.owner().clone()),
            Namespace::Uts(ns) => Some(ns.origin.owner.clone()),
            Namespace::Ipc(ns) => Some(ns.origin.owner.clone()),
            Namespace::Cgroup(ns) => Some(ns.origin.owner.clone()),
            Namespace::Net(ns) => Some(ns.origin.owner.clone()),
            Namespace::Time(ns) => Some(ns.origin.owner.clone()),
        }
    }
}
