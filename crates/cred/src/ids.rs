//! The system calls that change ids, and what they do to capabilities.

use alloc::vec::Vec;

use abi::Errno;

use crate::{CapSet, Capability, Cred, Result, Securebits};

/// `NGROUPS_MAX`.
const GROUPS_MAX: usize = 65536;

impl Cred {
    /// `setuid`: with `CAP_SETUID` every id becomes `uid`; without, the
    /// effective one may go to the real or the saved one.
    pub fn setuid(&mut self, uid: u32) -> Result<()> {
        valid(uid)?;
        let old = self.clone();
        if self.effective.has(Capability::Setuid) {
            self.uid = uid;
            self.suid = uid;
        } else if uid != self.uid && uid != self.suid {
            return Err(Errno::EPERM);
        }
        self.euid = uid;
        self.fsuid = uid;
        self.fix_capabilities(&old);
        Ok(())
    }

    /// `setgid`, the same for groups.
    pub fn setgid(&mut self, gid: u32) -> Result<()> {
        valid(gid)?;
        if self.effective.has(Capability::Setgid) {
            self.gid = gid;
            self.sgid = gid;
        } else if gid != self.gid && gid != self.sgid {
            return Err(Errno::EPERM);
        }
        self.egid = gid;
        self.fsgid = gid;
        Ok(())
    }

    /// `setreuid`; `None` leaves an id as it is. The saved id follows the
    /// effective one when the real one is set, or the effective one leaves
    /// the old real one.
    pub fn setreuid(&mut self, real: Option<u32>, effective: Option<u32>) -> Result<()> {
        let old = self.clone();
        let privileged = self.effective.has(Capability::Setuid);
        let allowed =
            |id: Option<u32>, ids: &[u32]| id.is_none_or(|id| privileged || ids.contains(&id));
        if !allowed(real, &[old.uid, old.euid])
            || !allowed(effective, &[old.uid, old.euid, old.suid])
        {
            return Err(Errno::EPERM);
        }
        self.uid = real.unwrap_or(old.uid);
        self.euid = effective.unwrap_or(old.euid);
        if real.is_some() || effective.is_some_and(|id| id != old.uid) {
            self.suid = self.euid;
        }
        self.fsuid = self.euid;
        self.fix_capabilities(&old);
        Ok(())
    }

    /// `setregid`, the same for groups.
    pub fn setregid(&mut self, real: Option<u32>, effective: Option<u32>) -> Result<()> {
        let (gid, egid, sgid) = (self.gid, self.egid, self.sgid);
        let privileged = self.effective.has(Capability::Setgid);
        let allowed =
            |id: Option<u32>, ids: &[u32]| id.is_none_or(|id| privileged || ids.contains(&id));
        if !allowed(real, &[gid, egid]) || !allowed(effective, &[gid, egid, sgid]) {
            return Err(Errno::EPERM);
        }
        self.gid = real.unwrap_or(gid);
        self.egid = effective.unwrap_or(egid);
        if real.is_some() || effective.is_some_and(|id| id != gid) {
            self.sgid = self.egid;
        }
        self.fsgid = self.egid;
        Ok(())
    }

    /// `setresuid`: each id given must be one of the three the process has
    /// now, unless it has `CAP_SETUID`.
    pub fn setresuid(&mut self, ids: [Option<u32>; 3]) -> Result<()> {
        let old = self.clone();
        let now = [old.uid, old.euid, old.suid];
        if !self.effective.has(Capability::Setuid)
            && ids.iter().flatten().any(|id| !now.contains(id))
        {
            return Err(Errno::EPERM);
        }
        let [real, effective, saved] = ids;
        self.uid = real.unwrap_or(old.uid);
        self.euid = effective.unwrap_or(old.euid);
        self.suid = saved.unwrap_or(old.suid);
        self.fsuid = self.euid;
        self.fix_capabilities(&old);
        Ok(())
    }

    /// `setresgid`, the same for groups.
    pub fn setresgid(&mut self, ids: [Option<u32>; 3]) -> Result<()> {
        let now = [self.gid, self.egid, self.sgid];
        if !self.effective.has(Capability::Setgid)
            && ids.iter().flatten().any(|id| !now.contains(id))
        {
            return Err(Errno::EPERM);
        }
        let [real, effective, saved] = ids;
        self.gid = real.unwrap_or(self.gid);
        self.egid = effective.unwrap_or(self.egid);
        self.sgid = saved.unwrap_or(self.sgid);
        self.fsgid = self.egid;
        Ok(())
    }

    /// `setfsuid`: moves the filesystem id when the caller may, and says
    /// nothing when it may not. Returns the old one.
    pub fn setfsuid(&mut self, uid: u32) -> u32 {
        let old = self.fsuid;
        let own = [self.uid, self.euid, self.suid, self.fsuid].contains(&uid);
        if uid == u32::MAX || !(own || self.effective.has(Capability::Setuid)) {
            return old;
        }
        self.fsuid = uid;
        if !self.securebits.has(Securebits::NO_SETUID_FIXUP) {
            if self.is_root(old) && !self.is_root(uid) {
                self.effective = self.effective & !CapSet::FILESYSTEM;
            } else if !self.is_root(old) && self.is_root(uid) {
                self.effective = self.effective | (CapSet::FILESYSTEM & self.permitted);
            }
        }
        old
    }

    /// `setfsgid`, the same for groups.
    pub fn setfsgid(&mut self, gid: u32) -> u32 {
        let old = self.fsgid;
        let own = [self.gid, self.egid, self.sgid, self.fsgid].contains(&gid);
        if gid != u32::MAX && (own || self.effective.has(Capability::Setgid)) {
            self.fsgid = gid;
        }
        old
    }

    /// Whether `setgroups` may take `count` groups, checked before they
    /// are read.
    pub fn may_setgroups(&self, count: usize) -> Result<()> {
        self.require_here(Capability::Setgid)?;
        if !self.user_ns.may_setgroups() {
            return Err(Errno::EPERM);
        }
        if count > GROUPS_MAX {
            return Err(Errno::EINVAL);
        }
        Ok(())
    }

    /// `setgroups`.
    pub fn setgroups(&mut self, mut groups: Vec<u32>) -> Result<()> {
        self.may_setgroups(groups.len())?;
        if groups.contains(&u32::MAX) {
            return Err(Errno::EINVAL);
        }
        groups.sort_unstable();
        self.groups = groups.into();
        Ok(())
    }

    /// What a change of user ids from `old` does to the capability sets:
    /// the last id to leave root takes the permitted and effective sets
    /// with it, unless `PR_SET_KEEPCAPS` keeps the permitted one, and the
    /// ambient set always; the effective id leaving root empties the
    /// effective set, and its return fills it.
    fn fix_capabilities(&mut self, old: &Cred) {
        if self.securebits.has(Securebits::NO_SETUID_FIXUP) {
            return;
        }
        let is_root = |uid: u32| self.user_ns.local_uid(uid) == Some(0);
        let had_root = [old.uid, old.euid, old.suid].into_iter().any(is_root);
        let has_root = [self.uid, self.euid, self.suid].into_iter().any(is_root);
        let (was_root, acts_as_root) = (is_root(old.euid), is_root(self.euid));
        if had_root && !has_root {
            if !self.securebits.has(Securebits::KEEP_CAPS) {
                self.permitted = CapSet::EMPTY;
                self.effective = CapSet::EMPTY;
            }
            self.ambient = CapSet::EMPTY;
        }
        if was_root && !acts_as_root {
            self.effective = CapSet::EMPTY;
        }
        if !was_root && acts_as_root {
            self.effective = self.permitted;
        }
    }
}

/// `EINVAL` for -1, which names no id.
fn valid(id: u32) -> Result<()> {
    if id == u32::MAX {
        return Err(Errno::EINVAL);
    }
    Ok(())
}
