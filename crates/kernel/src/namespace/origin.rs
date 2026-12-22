use abi::Errno;
use cred::{Cred, NsCount, NsKind, UserNs};

/// What a namespace of any kind has: its number, and the user namespace it
/// belongs to, where it counts for its maker.
pub struct Origin {
    pub inode: u64,
    pub owner: UserNs,
    _counted: Option<NsCount>,
}

impl Origin {
    /// Of an initial namespace, for which Linux keeps the number `inode`.
    pub const fn initial(inode: u64) -> Origin {
        Origin {
            inode,
            owner: UserNs::INITIAL,
            _counted: None,
        }
    }

    /// Of a new one, for a thread with `cred`. `ENOSPC` past the number its
    /// user may have.
    pub fn new(kind: NsKind, cred: &Cred) -> Result<Origin, Errno> {
        let inode = super::next_inode();
        Ok(Origin {
            _counted: Some(cred.user_ns.count(kind, cred.euid)?.named(inode)),
            inode,
            owner: cred.user_ns.clone(),
        })
    }
}
