//! What `execve` does to credentials.

use crate::{CapSet, Capability, Cred, FileCaps, Securebits};

/// What a program's file and the way it is run say about its privileges.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ExecFile {
    /// The owner, when the file is set-user-ID.
    pub setuid: Option<u32>,
    /// The group, when the file is set-group-ID.
    pub setgid: Option<u32>,
    /// The file's capabilities.
    pub caps: Option<FileCaps>,
    /// The thread has `no_new_privs`.
    pub no_new_privs: bool,
    /// Another process shares the thread's root, working directory and
    /// umask, and could change them under the new program.
    pub shared_fs: bool,
    /// A tracer that may not take hold of the new program's privileges
    /// would keep its hold on the thread.
    pub traced: bool,
}

/// The credentials a program starts with.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Executed {
    pub cred: Cred,
    /// The program gained privileges its caller must not steer, which
    /// `AT_SECURE` tells it.
    pub secure: bool,
    /// The file and the user it runs as give the program an id or a
    /// capability that its caller does not have, unless something in the way
    /// it is run keeps that back.
    pub gains: bool,
}

impl Cred {
    /// The credentials the program `file` describes starts with when a
    /// thread with these calls `execve`. `EPERM` when the file asks for
    /// capabilities the bounding set does not let it have and it cannot
    /// run without them.
    pub fn exec(&self, file: &ExecFile) -> crate::Result<Executed> {
        let mut new = self.clone();
        // A file's privileges are nothing to a thread that gets no new ones.
        // Nor are the set-ID bits of a file whose owner has no name here.
        let named = [
            file.setuid
                .is_none_or(|uid| self.user_ns.local_uid(uid).is_some()),
            file.setgid
                .is_none_or(|gid| self.user_ns.local_gid(gid).is_some()),
        ];
        if !file.no_new_privs && named == [true; 2] {
            new.euid = file.setuid.unwrap_or(self.euid);
            new.egid = file.setgid.unwrap_or(self.egid);
        }

        // P'(permitted) = (P(inheritable) & F(inheritable)) |
        //                 (P(bounding) & F(permitted)), the ambient later.
        new.permitted = CapSet::EMPTY;
        let mut effective = false;
        if let Some(caps) = &file.caps {
            effective = caps.effective;
            new.permitted =
                (self.bounding & caps.permitted) | (self.inheritable & caps.inheritable);
            if effective && !caps.permitted.is_subset(new.permitted) {
                return Err(abi::Errno::EPERM);
            }
        }
        // User 0 runs every program as if its file had every capability,
        // but a set-user-ID root file with capabilities of its own gets
        // only those.
        let (is_root, acts_as_root) = (new.is_root(new.uid), new.is_root(new.euid));
        let root_by_file = file.caps.is_some() && !is_root && acts_as_root;
        if !self.securebits.has(Securebits::NOROOT) && !root_by_file {
            if acts_as_root || is_root {
                new.permitted = self.bounding | self.inheritable;
            }
            if acts_as_root {
                effective = true;
            }
        }

        let changed = new.euid != self.euid || !self.in_group(new.egid);
        let gained = !new.permitted.is_subset(self.permitted);
        let gains = changed || gained;
        let steered = file.no_new_privs || file.shared_fs || file.traced;
        if gains && steered {
            if file.no_new_privs || !self.effective.has(Capability::Setuid) {
                new.euid = self.uid;
                new.egid = self.gid;
            }
            new.permitted = new.permitted & self.permitted;
        }
        new.suid = new.euid;
        new.fsuid = new.euid;
        new.sgid = new.egid;
        new.fsgid = new.egid;

        // A file's own privileges replace the ambient ones.
        if file.caps.is_some() || changed {
            new.ambient = CapSet::EMPTY;
        }
        new.permitted = new.permitted | new.ambient;
        new.effective = if effective {
            new.permitted
        } else {
            new.ambient
        };
        new.forget_keepcaps();

        let grew = !new.permitted.is_subset(new.ambient);
        let secure = changed
            || new.euid != self.uid
            || new.egid != self.gid
            || !is_root && (effective || grew);
        Ok(Executed {
            cred: new,
            secure,
            gains,
        })
    }
}
