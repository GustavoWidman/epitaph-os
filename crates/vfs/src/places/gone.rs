//! Files that the kernel makes itself.

use handover::parts::Made;

use crate::dentry::Dentry;

/// What the record says of the one at `dentry`.
pub(super) fn made(dentry: &Dentry) -> Made {
    let inode = dentry.inode();
    let metadata = inode.metadata();
    Made {
        inode: metadata.ino,
        mode: metadata.mode(),
        user: metadata.uid,
        group: metadata.gid,
        is_of_process: inode.is_of_process(),
        is_removed: dentry.is_unlinked(),
    }
}
