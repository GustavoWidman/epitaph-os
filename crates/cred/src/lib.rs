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
//! That answer is about the whole system. Over what belongs to one user
//! namespace the question is [`Cred::capable_in`], and
//! [`Cred::capable_over_file`] for a file.
//!
//! Every id is as the initial user namespace has it; see [`UserNs`].

#![no_std]

extern crate alloc;

mod caps;
mod exec;
mod idmap;
mod ids;
mod quota;
pub mod record;
mod sets;
mod user_ns;

use alloc::borrow::Cow;
use alloc::sync::Arc;

use landlock::{Domain, Scope};

pub use self::caps::{CapSet, Capability, FileCaps, FILE_CAPS_XATTR, LAST_CAP};
pub use self::exec::{ExecFile, Executed};
pub use self::idmap::{Extent, IdMap};
pub use self::quota::NsKind;
pub use self::sets::{Ambient, Securebits};
pub use self::user_ns::{namespace_id, IdKind, NsCount, UserNs, WeakUserNs, OVERFLOW_ID};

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
    /// What the ids are named in, and what the capabilities hold over.
    pub user_ns: UserNs,
    /// The limits the thread took on itself with Landlock, which nothing
    /// takes back.
    pub domain: Option<Domain>,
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
            user_ns: UserNs::INITIAL,
            domain: None,
        }
    }

    /// Whether the thread has `capability` over the whole system, which
    /// nobody in a user namespace of its own has.
    #[inline]
    pub fn capable(&self, capability: Capability) -> bool {
        self.effective.has(capability) && self.user_ns.is_initial()
    }

    /// Whether the thread has `capability` in its own user namespace, for
    /// what concerns nobody outside.
    #[inline]
    pub fn capable_here(&self, capability: Capability) -> bool {
        self.effective.has(capability)
    }

    /// `EPERM` unless [`Cred::capable_here`] holds.
    pub fn require_here(&self, capability: Capability) -> Result<()> {
        if self.effective.has(capability) {
            Ok(())
        } else {
            Err(abi::Errno::EPERM)
        }
    }

    /// `EPERM` unless [`Cred::capable`] holds.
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
    pub fn for_access(&self) -> Cow<'_, Cred> {
        let effective = if self.securebits.has(Securebits::NO_SETUID_FIXUP) {
            self.effective
        } else if self.is_root(self.uid) {
            self.permitted
        } else {
            CapSet::EMPTY
        };
        // A check with the same credentials needs no new references to
        // the groups, user namespace or Landlock domain.
        if (self.fsuid, self.fsgid, self.effective) == (self.uid, self.gid, effective) {
            return Cow::Borrowed(self);
        }
        Cow::Owned(Cred {
            fsuid: self.uid,
            fsgid: self.gid,
            effective,
            ..self.clone()
        })
    }

    /// Whether the caller may look into a process with credentials
    /// `target`, as `ptrace_may_access` says for the reads of
    /// `/proc/<pid>`. A process whose memory may not be dumped is `guarded`
    /// by the user namespace its program started in, and takes
    /// `CAP_SYS_PTRACE` over that one whoever it is now.
    ///
    /// Neither lets a caller into a process that lacks one of its Landlock
    /// limits.
    pub fn may_inspect(&self, target: &Cred, guarded: Option<&UserNs>) -> bool {
        let same_user = [target.uid, target.euid, target.suid] == [self.fsuid; 3];
        let same_group = [target.gid, target.egid, target.sgid] == [self.fsgid; 3];
        self.may_hold(target, guarded, same_user && same_group, self.effective)
    }

    /// Whether the caller may take hold of a process with credentials
    /// `target`, as `ptrace` and the calls that reach into another process
    /// ask. It is [`Cred::may_inspect`] by the real ids, and by the
    /// capabilities the caller may have in effect whether or not it has.
    pub fn may_trace(&self, target: &Cred, guarded: Option<&UserNs>) -> bool {
        self.may_hold(target, guarded, self.has_ids_of(target), self.permitted)
    }

    fn may_hold(
        &self,
        target: &Cred,
        guarded: Option<&UserNs>,
        same_ids: bool,
        caps: CapSet,
    ) -> bool {
        let tracer = |ns: &UserNs| self.capable_in(ns, Capability::SysPtrace);
        let no_stronger = target.user_ns == self.user_ns && target.permitted.is_subset(caps);
        let allowed = same_ids && no_stronger || tracer(&target.user_ns);
        allowed && guarded.is_none_or(tracer) && self.confines(target)
    }

    /// Whether a process with credentials `target` has every Landlock limit
    /// of the caller.
    fn confines(&self, target: &Cred) -> bool {
        Domain::may_inspect(self.domain.as_ref(), target.domain.as_ref())
    }

    /// Whether a thread with credentials `target` may offer itself to the
    /// caller, its parent, as `PTRACE_TRACEME` does.
    pub fn may_be_offered(&self, target: &Cred) -> bool {
        let no_stronger =
            target.user_ns == self.user_ns && target.permitted.is_subset(self.permitted);
        let allowed = no_stronger || self.capable_in(&target.user_ns, Capability::SysPtrace);
        allowed && self.confines(target)
    }

    /// Whether the caller's Landlock domain lets it reach what a thread with
    /// credentials `target` has, in the way `scope` says.
    pub fn reaches(&self, target: &Cred, scope: Scope) -> bool {
        match &self.domain {
            Some(domain) => !domain.keeps_from(target.domain.as_ref(), scope),
            None => true,
        }
    }

    /// Whether every id `target` acts or could act with is the caller's real
    /// one.
    fn has_ids_of(&self, target: &Cred) -> bool {
        [target.uid, target.euid, target.suid] == [self.uid; 3]
            && [target.gid, target.egid, target.sgid] == [self.gid; 3]
    }

    /// Whether the caller may signal a thread with credentials `target`.
    pub fn may_signal(&self, target: &Cred) -> bool {
        self.may_signal_within(target) && self.reaches(target, Scope::LANDLOCK_SCOPE_SIGNAL)
    }

    /// [`Cred::may_signal`] for a thread in a process of the caller's, from
    /// which no Landlock domain keeps it.
    pub fn may_signal_within(&self, target: &Cred) -> bool {
        let theirs = [target.uid, target.suid];
        let same_user = theirs.iter().any(|&id| id == self.euid || id == self.uid);
        same_user || self.capable_in(&target.user_ns, Capability::Kill)
    }

    /// Whether the caller may read and set the resource limits of a
    /// process with credentials `target`.
    pub fn may_limit(&self, target: &Cred) -> bool {
        self.has_ids_of(target) || self.capable_in(&target.user_ns, Capability::SysResource)
    }

    /// Whether the caller may change how a thread with credentials
    /// `target` is scheduled.
    pub fn may_schedule(&self, target: &Cred) -> bool {
        [target.uid, target.euid].contains(&self.euid)
            || self.capable_in(&target.user_ns, Capability::SysNice)
    }

    /// Whether a thread with credentials `target` has a capability that the
    /// caller lacks, who then may not hold it up unless it has
    /// `CAP_SYS_NICE` over it.
    pub fn is_outranked_by(&self, target: &Cred) -> bool {
        !target.permitted.is_subset(self.permitted)
            && !self.capable_in(&target.user_ns, Capability::SysNice)
    }

    /// Whether going from `self` to `new` gains or changes who the process
    /// acts as, after which other processes of the user may no longer look
    /// into its memory.
    pub fn changes_identity(&self, new: &Cred) -> bool {
        self.euid != new.euid
            || self.egid != new.egid
            || self.fsuid != new.fsuid
            || self.fsgid != new.fsgid
            || !self.covers(new)
    }

    /// Whether `self` may do all that `new` may: the same or less in the
    /// same namespace, or anything in one that is made by `self`.
    fn covers(&self, new: &Cred) -> bool {
        if self.user_ns == new.user_ns {
            return new.permitted.is_subset(self.permitted);
        }
        let mut at = &new.user_ns;
        while let Some(parent) = at.parent() {
            if *parent == self.user_ns && at.owner() == self.euid {
                return true;
            }
            at = parent;
        }
        false
    }
}
