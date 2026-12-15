//! Credentials: who a thread acts as and what it may do, with Linux's
//! rules for changing either.
//!
//! A [`Cred`] is a value. Each rule is a method that takes what a system
//! call asks for and changes the value, or fails and leaves it as it was,
//! so the kernel computes a new `Cred` and installs it whole, and host
//! tests check the rules without a kernel.
//!
//! The kernel asks [`Cred::capable`] wherever Linux asks for a capability;
//! nothing compares a user id with 0 to find out whether it is privileged.

#![no_std]

extern crate alloc;

mod caps;
mod exec;
mod ids;
mod sets;

use alloc::sync::Arc;

pub use self::caps::{CapSet, Capability, FileCaps, FILE_CAPS_XATTR, LAST_CAP};
pub use self::exec::{ExecFile, Executed};
pub use self::sets::{Ambient, Securebits};

pub type Result<T> = core::result::Result<T, abi::Errno>;

/// The identity and the privileges a thread acts with.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cred {
    /// The real ids: whose process it is.
    pub uid: u32,
    pub gid: u32,
    /// The effective ids: who it acts as.
    pub euid: u32,
    pub egid: u32,
    /// The saved ids, which the effective ones may go back to.
    pub suid: u32,
    pub sgid: u32,
    /// The ids the filesystem checks permissions against. They follow the
    /// effective ones unless `setfsuid` and `setfsgid` move them.
    pub fsuid: u32,
    pub fsgid: u32,
    /// The supplementary groups, sorted.
    pub groups: Arc<[u32]>,
    /// What `execve` of a file with inheritable capabilities may keep.
    pub inheritable: CapSet,
    /// The most that may be effective.
    pub permitted: CapSet,
    /// What checks look at.
    pub effective: CapSet,
    /// What `execve` may ever grant.
    pub bounding: CapSet,
    /// What `execve` of a file without privileges keeps.
    pub ambient: CapSet,
    pub securebits: Securebits,
}

impl Cred {
    /// The first process's: root with every capability.
    pub fn root() -> Cred {
        Cred {
            permitted: CapSet::FULL,
            effective: CapSet::FULL,
            ..Cred::user(0, 0)
        }
    }

    /// Every id `uid` or `gid`, with no supplementary groups and no
    /// capabilities.
    pub fn user(uid: u32, gid: u32) -> Cred {
        Cred {
            uid,
            gid,
            euid: uid,
            egid: gid,
            suid: uid,
            sgid: gid,
            fsuid: uid,
            fsgid: gid,
            groups: Arc::default(),
            inheritable: CapSet::EMPTY,
            permitted: CapSet::EMPTY,
            effective: CapSet::EMPTY,
            bounding: CapSet::FULL,
            ambient: CapSet::EMPTY,
            securebits: Securebits::default(),
        }
    }

    pub fn capable(&self, capability: Capability) -> bool {
        self.effective.has(capability)
    }

    /// `EPERM` unless the thread has `capability` in effect.
    pub fn require(&self, capability: Capability) -> Result<()> {
        if self.capable(capability) {
            Ok(())
        } else {
            Err(abi::Errno::EPERM)
        }
    }

    /// Whether files of group `gid` give their group permissions.
    pub fn in_group(&self, gid: u32) -> bool {
        self.fsgid == gid || self.in_supplementary(gid)
    }

    fn in_supplementary(&self, gid: u32) -> bool {
        self.groups.binary_search(&gid).is_ok()
    }

    /// What `access` and `faccessat` without `AT_EACCESS` check with: the
    /// real ids in place of the filesystem ids, and the capabilities the
    /// real user would have in effect.
    pub fn for_access(&self) -> Cred {
        let mut cred = self.clone();
        cred.fsuid = self.uid;
        cred.fsgid = self.gid;
        if !self.securebits.has(Securebits::NO_SETUID_FIXUP) {
            cred.effective = if self.uid == 0 {
                self.permitted
            } else {
                CapSet::EMPTY
            };
        }
        cred
    }

    /// Whether the caller may look into a process with credentials
    /// `target`, whose memory may be dumped when `dumpable`, as
    /// `ptrace_may_access` says for the reads of `/proc/<pid>`.
    pub fn may_inspect(&self, target: &Cred, dumpable: bool) -> bool {
        if self.capable(Capability::SysPtrace) {
            return true;
        }
        let same_user = [target.uid, target.euid, target.suid] == [self.fsuid; 3];
        let same_group = [target.gid, target.egid, target.sgid] == [self.fsgid; 3];
        same_user && same_group && dumpable && target.permitted.is_subset(self.effective)
    }

    /// Whether the caller may signal a process with credentials `target`.
    pub fn may_signal(&self, target: &Cred) -> bool {
        [target.uid, target.suid]
            .iter()
            .any(|&id| id == self.euid || id == self.uid)
            || self.capable(Capability::Kill)
    }

    /// Whether the caller may read and set the resource limits of a
    /// process with credentials `target`.
    pub fn may_limit(&self, target: &Cred) -> bool {
        let same_user = [target.uid, target.euid, target.suid] == [self.uid; 3];
        let same_group = [target.gid, target.egid, target.sgid] == [self.gid; 3];
        same_user && same_group || self.capable(Capability::SysResource)
    }

    /// Whether the caller may change how a thread with credentials
    /// `target` is scheduled.
    pub fn may_schedule(&self, target: &Cred) -> bool {
        [target.uid, target.euid].contains(&self.euid) || self.capable(Capability::SysNice)
    }

    /// Whether going from `self` to `new` gains or changes who the process
    /// acts as, after which other processes of the user may no longer look
    /// into its memory.
    pub fn changes_identity(&self, new: &Cred) -> bool {
        self.euid != new.euid
            || self.egid != new.egid
            || self.fsuid != new.fsuid
            || self.fsgid != new.fsgid
            || !new.permitted.is_subset(self.permitted)
    }
}
