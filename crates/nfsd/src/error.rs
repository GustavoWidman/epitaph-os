//! What a client hears of an error of the filesystem.

use abi::Errno;

use crate::Status;

/// As Linux has it. What nobody expected is an error of input and output.
pub fn status(errno: Errno) -> Status {
    match errno {
        Errno::EPERM | Errno::ENOKEY => Status::PERM,
        Errno::ENOENT => Status::NOENT,
        Errno::ENXIO => Status::NXIO,
        Errno::E2BIG | Errno::EFBIG => Status::FBIG,
        Errno::ESTALE | Errno::EBADF => Status::STALE,
        Errno::EACCES => Status::ACCESS,
        Errno::EEXIST => Status::EXIST,
        Errno::EXDEV => Status::XDEV,
        Errno::ENOTDIR => Status::NOTDIR,
        Errno::EISDIR => Status::ISDIR,
        Errno::EINVAL => Status::INVAL,
        Errno::ENOSPC => Status::NOSPC,
        Errno::EROFS => Status::ROFS,
        Errno::EMLINK => Status::MLINK,
        Errno::ENAMETOOLONG => Status::NAMETOOLONG,
        Errno::ENOTEMPTY => Status::NOTEMPTY,
        Errno::EDQUOT => Status::DQUOT,
        Errno::ELOOP => Status::SYMLINK,
        // The client asks again after a while.
        Errno::ETIMEDOUT | Errno::EINTR | Errno::EAGAIN | Errno::ENOMEM => Status::DELAY,
        Errno::EOPNOTSUPP => Status::NOTSUPP,
        // Something is mounted there.
        Errno::EBUSY => Status::FILE_OPEN,
        // Somebody runs the file, so nobody may write to it.
        Errno::ETXTBSY => Status::SHARE_DENIED,
        Errno::ENFILE => Status::SERVERFAULT,
        _ => Status::IO,
    }
}
