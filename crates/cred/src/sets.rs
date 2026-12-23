//! The system calls that change capability sets and securebits.

use abi::Errno;

use crate::{CapSet, Capability, Cred, Result};

/// The `SECBIT_*` flags: which parts of root's traditional treatment are
/// off, each with a lock that keeps it as it is.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Securebits(u32);

impl Securebits {
    /// `execve` gives user 0 no capabilities.
    pub const NOROOT: Securebits = Securebits(1 << 0);
    /// Changes of user ids leave the capability sets alone.
    pub const NO_SETUID_FIXUP: Securebits = Securebits(1 << 2);
    /// The permitted set outlives the last id that is root, until the next
    /// `execve`. `PR_SET_KEEPCAPS` sets it.
    pub const KEEP_CAPS: Securebits = Securebits(1 << 4);
    const KEEP_CAPS_LOCKED: Securebits = Securebits(1 << 5);
    /// Nothing joins the ambient set.
    pub const NO_CAP_AMBIENT_RAISE: Securebits = Securebits(1 << 6);

    /// Every flag Linux has, `EXEC_RESTRICT_FILE` and
    /// `EXEC_DENY_INTERACTIVE` for interpreters to read included.
    const FLAGS: u32 = 0b0101_0101_0101;
    const LOCKS: u32 = Securebits::FLAGS << 1;
    /// The flags and locks meant for interpreters, which take no privilege
    /// to set.
    const UNPRIVILEGED: u32 = 0b1111 << 8;

    pub const fn bits(self) -> u32 {
        self.0
    }

    /// None if `bits` has any that is no flag and no lock.
    pub const fn from_bits(bits: u32) -> Option<Securebits> {
        match bits & !(Securebits::FLAGS | Securebits::LOCKS) {
            0 => Some(Securebits(bits)),
            _ => None,
        }
    }

    pub const fn has(self, flag: Securebits) -> bool {
        self.0 & flag.0 == flag.0
    }

    fn set(&mut self, flag: Securebits, on: bool) {
        if on {
            self.0 |= flag.0;
        } else {
            self.0 &= !flag.0;
        }
    }
}

/// An operation of `PR_CAP_AMBIENT` on one capability or all of them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ambient {
    Raise(CapSet),
    Lower(CapSet),
    ClearAll,
}

impl Cred {
    /// `capset`.
    pub fn capset(
        &mut self,
        effective: CapSet,
        inheritable: CapSet,
        permitted: CapSet,
    ) -> Result<()> {
        let inheritable_allowed = self.effective.has(Capability::Setpcap)
            || inheritable.is_subset(self.inheritable | self.permitted);
        if !inheritable_allowed
            || !inheritable.is_subset(self.inheritable | self.bounding)
            || !permitted.is_subset(self.permitted)
            || !effective.is_subset(permitted)
        {
            return Err(Errno::EPERM);
        }
        self.effective = effective;
        self.inheritable = inheritable;
        self.permitted = permitted;
        // Nothing is ambient that is not permitted and inheritable.
        self.ambient = self.ambient & permitted & inheritable;
        Ok(())
    }

    /// `PR_CAPBSET_DROP`.
    pub fn drop_bounding(&mut self, capability: u64) -> Result<()> {
        self.require_here(Capability::Setpcap)?;
        let capability = CapSet::single(capability).ok_or(Errno::EINVAL)?;
        self.bounding = self.bounding & !capability;
        Ok(())
    }

    /// `PR_CAP_AMBIENT`'s changes.
    pub fn change_ambient(&mut self, change: Ambient) -> Result<()> {
        match change {
            Ambient::Raise(set) => {
                if !set.is_subset(self.permitted & self.inheritable)
                    || self.securebits.has(Securebits::NO_CAP_AMBIENT_RAISE)
                {
                    return Err(Errno::EPERM);
                }
                self.ambient = self.ambient | set;
            }
            Ambient::Lower(set) => self.ambient = self.ambient & !set,
            Ambient::ClearAll => self.ambient = CapSet::EMPTY,
        }
        Ok(())
    }

    /// `PR_SET_KEEPCAPS`.
    pub fn set_keepcaps(&mut self, keep: bool) -> Result<()> {
        if self.securebits.has(Securebits::KEEP_CAPS_LOCKED) {
            return Err(Errno::EPERM);
        }
        self.securebits.set(Securebits::KEEP_CAPS, keep);
        Ok(())
    }

    /// `PR_SET_SECUREBITS`: a lock once set stays, and so does the flag it
    /// locks.
    pub fn set_securebits(&mut self, bits: u64) -> Result<()> {
        let old = self.securebits.0;
        let new = u32::try_from(bits).map_err(|_| Errno::EPERM)?;
        let locks = old & Securebits::LOCKS;
        if (locks >> 1) & (old ^ new) != 0
            || locks & !new != 0
            || new & !(Securebits::FLAGS | Securebits::LOCKS) != 0
        {
            return Err(Errno::EPERM);
        }
        if (old ^ new) & !Securebits::UNPRIVILEGED != 0 || old == new {
            self.require_here(Capability::Setpcap)?;
        }
        self.securebits.0 = new;
        Ok(())
    }

    pub(crate) fn forget_keepcaps(&mut self) {
        self.securebits.set(Securebits::KEEP_CAPS, false);
    }
}
