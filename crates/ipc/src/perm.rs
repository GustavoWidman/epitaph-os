//! Who may use an object.

use cred::{Capability, Cred, UserNs};

/// The key that names nothing.
pub const IPC_PRIVATE: i32 = 0;
/// The right to read an object, for whichever class of users the caller is
/// in.
pub const READ: u32 = 0o444;
/// The right to change an object, likewise.
pub const WRITE: u32 = 0o222;

/// `struct kern_ipc_perm`: the key, owner, creator and mode of an object.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Perm {
    pub key: i32,
    pub uid: u32,
    pub gid: u32,
    pub cuid: u32,
    pub cgid: u32,
    /// The permission bits, and flags above them that belong to the kind
    /// of object.
    pub mode: u32,
}

impl Perm {
    pub fn new(key: i32, cred: &Cred, mode: u32) -> Perm {
        Perm {
            key,
            uid: cred.euid,
            gid: cred.egid,
            cuid: cred.euid,
            cgid: cred.egid,
            mode: mode & 0o777,
        }
    }

    /// Whether `cred` has the rights `want`, which holds them in the bits
    /// of any class, in an IPC namespace of `owner`.
    pub fn allows(&self, cred: &Cred, want: u32, owner: &UserNs) -> bool {
        let want = (want >> 6 | want >> 3 | want) & 7;
        let granted = if cred.euid == self.cuid || cred.euid == self.uid {
            self.mode >> 6
        } else if cred.in_group(self.cgid) || cred.in_group(self.gid) {
            self.mode >> 3
        } else {
            self.mode
        };
        want & !granted == 0 || cred.capable_in(owner, Capability::IpcOwner)
    }

    /// Whether `cred` may change who owns the object, and remove it, in an
    /// IPC namespace of `owner`.
    pub fn owned_by(&self, cred: &Cred, owner: &UserNs) -> bool {
        cred.euid == self.cuid
            || cred.euid == self.uid
            || cred.capable_in(owner, Capability::SysAdmin)
    }

    /// Gives the object to another user and group, with new permissions.
    pub fn change(&mut self, uid: u32, gid: u32, mode: u32) {
        (self.uid, self.gid) = (uid, gid);
        self.mode = self.mode & !0o777 | mode & 0o777;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOST: UserNs = UserNs::INITIAL;

    #[test]
    fn the_class_of_the_caller_decides() {
        let creator = Cred::user(1000, 100);
        let mut perm = Perm::new(7, &creator, 0o640);
        assert!(perm.allows(&creator, READ | WRITE, &HOST));
        assert!(perm.allows(&Cred::user(1001, 100), READ, &HOST));
        assert!(!perm.allows(&Cred::user(1001, 100), WRITE, &HOST));
        assert!(!perm.allows(&Cred::user(1001, 101), READ, &HOST));
        assert!(perm.allows(&Cred::user(1001, 101), 0, &HOST));
        assert!(perm.allows(&Cred::root(), READ | WRITE, &HOST));
        // The bits of the owner count for it even when others have more.
        perm.mode = 0o066;
        assert!(!perm.allows(&creator, READ, &HOST));
    }

    #[test]
    fn the_creator_keeps_its_rights() {
        let creator = Cred::user(1000, 100);
        let other = Cred::user(1001, 101);
        let mut perm = Perm::new(7, &creator, 0o600);
        perm.mode |= 0o1000;
        assert!(!perm.owned_by(&other, &HOST));
        perm.change(1001, 101, 0o7600);
        assert!(perm.owned_by(&other, &HOST) && perm.owned_by(&creator, &HOST));
        assert!(perm.allows(&creator, WRITE, &HOST) && perm.allows(&other, WRITE, &HOST));
        assert_eq!(perm.mode, 0o1600, "the flags are not the owner's to change");
    }
}
