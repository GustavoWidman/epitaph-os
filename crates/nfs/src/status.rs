//! What a server says of an operation (`nfsstat4`, RFC 7863).

use abi::Errno;

use crate::{xdr::Reader, Error, Result};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Status(pub u32);

macro_rules! statuses {
    ($($name:ident = $number:literal,)*) => {
        impl Status {
            $(pub const $name: Status = Status($number);)*
        }
    };
}

statuses! {
    OK = 0,
    PERM = 1,
    NOENT = 2,
    IO = 5,
    NXIO = 6,
    ACCESS = 13,
    EXIST = 17,
    XDEV = 18,
    NOTDIR = 20,
    ISDIR = 21,
    INVAL = 22,
    FBIG = 27,
    NOSPC = 28,
    ROFS = 30,
    MLINK = 31,
    NAMETOOLONG = 63,
    NOTEMPTY = 66,
    DQUOT = 69,
    STALE = 70,
    BADHANDLE = 10001,
    BAD_COOKIE = 10003,
    NOTSUPP = 10004,
    TOOSMALL = 10005,
    SERVERFAULT = 10006,
    BADTYPE = 10007,
    DELAY = 10008,
    SAME = 10009,
    DENIED = 10010,
    EXPIRED = 10011,
    LOCKED = 10012,
    GRACE = 10013,
    FHEXPIRED = 10014,
    SHARE_DENIED = 10015,
    WRONGSEC = 10016,
    CLID_INUSE = 10017,
    MOVED = 10019,
    NOFILEHANDLE = 10020,
    MINOR_VERS_MISMATCH = 10021,
    STALE_CLIENTID = 10022,
    STALE_STATEID = 10023,
    OLD_STATEID = 10024,
    BAD_STATEID = 10025,
    NOT_SAME = 10027,
    SYMLINK = 10029,
    LEASE_MOVED = 10031,
    ATTRNOTSUPP = 10032,
    NO_GRACE = 10033,
    RECLAIM_BAD = 10034,
    RECLAIM_CONFLICT = 10035,
    BADXDR = 10036,
    LOCKS_HELD = 10037,
    OPENMODE = 10038,
    BADOWNER = 10039,
    BADCHAR = 10040,
    BADNAME = 10041,
    BAD_RANGE = 10042,
    LOCK_NOTSUPP = 10043,
    OP_ILLEGAL = 10044,
    DEADLOCK = 10045,
    FILE_OPEN = 10046,
    ADMIN_REVOKED = 10047,
    CB_PATH_DOWN = 10048,
    BADSESSION = 10052,
    BADSLOT = 10053,
    COMPLETE_ALREADY = 10054,
    CONN_NOT_BOUND_TO_SESSION = 10055,
    BACK_CHAN_BUSY = 10057,
    RECALLCONFLICT = 10061,
    SEQ_MISORDERED = 10063,
    SEQUENCE_POS = 10064,
    REQ_TOO_BIG = 10065,
    REP_TOO_BIG = 10066,
    REP_TOO_BIG_TO_CACHE = 10067,
    RETRY_UNCACHED_REP = 10068,
    TOO_MANY_OPS = 10070,
    OP_NOT_IN_SESSION = 10071,
    CLIENTID_BUSY = 10074,
    SEQ_FALSE_RETRY = 10076,
    BAD_HIGH_SLOT = 10077,
    DEADSESSION = 10078,
    ENCR_ALG_UNSUPP = 10079,
    NOT_ONLY_OP = 10081,
    WRONG_CRED = 10082,
    WRONG_TYPE = 10083,
    DELEG_REVOKED = 10087,
    PARTNER_NOTSUPP = 10088,
    PARTNER_NO_AUTH = 10089,
    UNION_NOTSUPP = 10090,
    OFFLOAD_DENIED = 10091,
    WRONG_LFS = 10092,
    BADLABEL = 10093,
    OFFLOAD_NO_REQS = 10094,
    // Those of RFC 8276.
    NOXATTR = 10095,
    XATTR2BIG = 10096,
}

impl Status {
    pub fn read(reader: &mut Reader<'_>) -> Result<Status> {
        reader.u32().map(Status)
    }

    /// Whether it says that the server does not have the state that was named.
    pub fn has_lost_state(self) -> bool {
        self.has_revoked_state() || matches!(self, Status::STALE_STATEID | Status::BAD_STATEID)
    }

    /// Whether it says that the server took away the state that was named. It
    /// remembers that until the client frees it.
    pub fn has_revoked_state(self) -> bool {
        matches!(
            self,
            Status::EXPIRED | Status::ADMIN_REVOKED | Status::DELEG_REVOKED
        )
    }

    /// What a program hears of an operation that failed for good. Failures
    /// that the client deals with itself are errors of input and output if they
    /// ever get this far.
    pub fn errno(self) -> Errno {
        match self {
            Status::PERM | Status::WRONGSEC => Errno::EPERM,
            Status::NOENT => Errno::ENOENT,
            Status::IO => Errno::EIO,
            Status::NXIO => Errno::ENXIO,
            Status::ACCESS | Status::SHARE_DENIED => Errno::EACCES,
            Status::EXIST => Errno::EEXIST,
            Status::XDEV => Errno::EXDEV,
            Status::NOTDIR => Errno::ENOTDIR,
            Status::ISDIR => Errno::EISDIR,
            Status::INVAL | Status::BADOWNER | Status::BADCHAR | Status::BADNAME => Errno::EINVAL,
            Status::FBIG => Errno::EFBIG,
            Status::NOSPC => Errno::ENOSPC,
            Status::ROFS => Errno::EROFS,
            Status::MLINK => Errno::EMLINK,
            Status::NAMETOOLONG => Errno::ENAMETOOLONG,
            Status::NOTEMPTY => Errno::ENOTEMPTY,
            Status::DQUOT => Errno::EDQUOT,
            Status::STALE | Status::BADHANDLE | Status::FHEXPIRED => Errno::ESTALE,
            Status::NOTSUPP | Status::ATTRNOTSUPP | Status::UNION_NOTSUPP => Errno::EOPNOTSUPP,
            Status::DENIED | Status::LOCKED => Errno::EAGAIN,
            Status::SYMLINK => Errno::ELOOP,
            Status::DEADLOCK => Errno::EDEADLK,
            Status::FILE_OPEN => Errno::EBUSY,
            Status::NOXATTR => Errno::ENODATA,
            Status::XATTR2BIG => Errno::E2BIG,
            Status::MINOR_VERS_MISMATCH => Errno::EPROTONOSUPPORT,
            Status::SERVERFAULT => Errno::EREMOTEIO,
            _ => Errno::EIO,
        }
    }
}

/// Why an operation has no result.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failure {
    /// The server refused it.
    Status(Status),
    /// What it sent makes no sense, or there is no memory to look at it.
    Error(Error),
}

impl From<Error> for Failure {
    fn from(error: Error) -> Failure {
        Failure::Error(error)
    }
}

impl From<Status> for Failure {
    fn from(status: Status) -> Failure {
        Failure::Status(status)
    }
}
