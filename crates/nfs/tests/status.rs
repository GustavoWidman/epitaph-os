use abi::Errno;
use nfs::status::Status;

#[test]
fn programs_hear_of_an_errno() {
    for (status, errno) in [
        (Status::NOENT, Errno::ENOENT),
        (Status::STALE, Errno::ESTALE),
        (Status::MINOR_VERS_MISMATCH, Errno::EPROTONOSUPPORT),
        (Status::SERVERFAULT, Errno::EREMOTEIO),
        (Status::NOXATTR, Errno::ENODATA),
        (Status::XATTR2BIG, Errno::E2BIG),
        // What the client could not put right, and what nobody knows.
        (Status::EXPIRED, Errno::EIO),
        (Status::BAD_STATEID, Errno::EIO),
        (Status(12345), Errno::EIO),
    ] {
        assert_eq!(status.errno(), errno, "{status:?}");
    }
}
