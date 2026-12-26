use abi::Errno;
use cred::{Cred, NsCount, NsKind, UserNs};
use handover::parts;

/// What a namespace of any kind has: its number, and the user namespace it
/// belongs to, where it counts for its maker.
pub struct Origin {
    pub inode: u64,
    pub owner: UserNs,
    counted: Option<NsCount>,
}

impl Origin {
    /// Of an initial namespace, for which Linux keeps the number `inode`.
    pub const fn initial(inode: u64) -> Origin {
        Origin {
            inode,
            owner: UserNs::INITIAL,
            counted: None,
        }
    }

    pub fn is_initial(&self) -> bool {
        self.counted.is_none()
    }

    /// The user that it counts for.
    pub fn maker(&self) -> u32 {
        self.counted.as_ref().map_or(0, NsCount::uid)
    }

    /// The one that `left` had, which belongs to `owner`. It counts again,
    /// whatever the limits are.
    pub fn arrived(kind: NsKind, left: &parts::Namespace, owner: UserNs) -> Origin {
        let counted = owner.count_on(kind, left.maker);
        Origin {
            inode: left.inode,
            counted: Some(counted.named(left.inode)),
            owner,
        }
    }

    /// Of a new one, for a thread with `cred`. `ENOSPC` past the number its
    /// user may have.
    pub fn new(kind: NsKind, cred: &Cred) -> Result<Origin, Errno> {
        let inode = super::next_inode();
        Ok(Origin {
            counted: Some(cred.user_ns.count(kind, cred.euid)?.named(inode)),
            inode,
            owner: cred.user_ns.clone(),
        })
    }
}
