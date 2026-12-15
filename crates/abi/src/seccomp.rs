//! `seccomp`: its operations and what a supervisor and the kernel tell
//! each other about a system call.

use crate::consts::{bitflags, constants};
use crate::pod::pod;

constants! {
    /// What `seccomp` is asked to do.
    pub struct SeccompOperation(u32);
    SECCOMP_SET_MODE_STRICT = 0;
    SECCOMP_SET_MODE_FILTER = 1;
    SECCOMP_GET_ACTION_AVAIL = 2;
    SECCOMP_GET_NOTIF_SIZES = 3;
}

constants! {
    /// The flags of `SECCOMP_SET_MODE_FILTER`.
    pub struct FilterFlags(u64);
    SECCOMP_FILTER_FLAG_TSYNC = 1;
    SECCOMP_FILTER_FLAG_LOG = 1 << 1;
    SECCOMP_FILTER_FLAG_SPEC_ALLOW = 1 << 2;
    SECCOMP_FILTER_FLAG_NEW_LISTENER = 1 << 3;
    SECCOMP_FILTER_FLAG_TSYNC_ESRCH = 1 << 4;
    SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV = 1 << 5;
}
bitflags!(FilterFlags);

constants! {
    /// The requests of a listener.
    pub struct NotifyIoctl(u32);
    SECCOMP_IOCTL_NOTIF_RECV = 0xc050_2100;
    SECCOMP_IOCTL_NOTIF_SEND = 0xc018_2101;
    SECCOMP_IOCTL_NOTIF_ID_VALID = 0x4008_2102;
    SECCOMP_IOCTL_NOTIF_ADDFD = 0x4018_2103;
    SECCOMP_IOCTL_NOTIF_SET_FLAGS = 0x4008_2104;
}

/// The response lets the call run.
pub const SECCOMP_USER_NOTIF_FLAG_CONTINUE: u32 = 1;
/// A listener's flag: a notification and its response run on one CPU.
pub const SECCOMP_USER_NOTIF_FD_SYNC_WAKE_UP: u64 = 1;
/// The new descriptor replaces `newfd`.
pub const SECCOMP_ADDFD_FLAG_SETFD: u32 = 1;
/// The new descriptor is also the response.
pub const SECCOMP_ADDFD_FLAG_SEND: u32 = 2;

pod! {
    /// `struct seccomp_data`.
    pub struct SeccompCall {
        pub nr: i32,
        pub arch: u32,
        pub instruction_pointer: u64,
        pub args: [u64; 6],
    }
    size = 64;
}

pod! {
    /// `struct seccomp_notif`.
    pub struct SeccompNotif {
        pub id: u64,
        pub pid: u32,
        pub flags: u32,
        pub data: SeccompCall,
    }
    size = 80;
}

pod! {
    /// `struct seccomp_notif_resp`.
    pub struct SeccompNotifResp {
        pub id: u64,
        pub val: i64,
        pub error: i32,
        pub flags: u32,
    }
    size = 24;
}

pod! {
    /// `struct seccomp_notif_addfd`.
    pub struct SeccompNotifAddfd {
        pub id: u64,
        pub flags: u32,
        pub srcfd: u32,
        pub newfd: u32,
        pub newfd_flags: u32,
    }
    size = 24;
}

pod! {
    /// `struct seccomp_notif_sizes`.
    pub struct SeccompNotifSizes {
        pub seccomp_notif: u16,
        pub seccomp_notif_resp: u16,
        pub seccomp_data: u16,
    }
    size = 6;
}
