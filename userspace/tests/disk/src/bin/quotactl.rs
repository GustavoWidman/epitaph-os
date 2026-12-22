//! `quotactl` and `quotactl_fd` on filesystems that have no quotas on: what
//! quota-tools, Docker and systemd tell from the errors.

use std::ffi::CString;
use std::fs::File;
use std::os::fd::AsRawFd;

use cases::identity::{expect, must};
use cases::raw::{call, Sys};
use disk::device;

const EPERM: i32 = 1;
const ENOENT: i32 = 2;
const ESRCH: i32 = 3;
const EBADF: i32 = 9;
const EFAULT: i32 = 14;
const ENOTBLK: i32 = 15;
const ENODEV: i32 = 19;
const EINVAL: i32 = 22;
const ENOSYS: i32 = 38;

const SYNC: u64 = 0x80_0001;
const QUOTAON: u64 = 0x80_0002;
const GETFMT: u64 = 0x80_0004;
const GETINFO: u64 = 0x80_0005;
const SETINFO: u64 = 0x80_0006;
const GETQUOTA: u64 = 0x80_0007;
const SETQUOTA: u64 = 0x80_0008;
const GETNEXTQUOTA: u64 = 0x80_0009;
const XQUOTAON: u64 = 0x5801;
const XGETQUOTA: u64 = 0x5803;
const XSETQLIM: u64 = 0x5804;
const XGETQSTAT: u64 = 0x5805;
const XGETQSTATV: u64 = 0x5808;

const USER: u64 = 0;
const PROJECT: u64 = 2;

extern "C" {
    fn seteuid(user: u32) -> i32;
}

fn main() {
    let node = format!("/dev/{}", device::name(device::of("/")));
    let node = must(CString::new(node), "a path");
    let root = must(File::open("/"), "opening the root");
    let mut buffer = [0u64; 32];
    let addr = buffer.as_mut_ptr() as u64;
    let on = |path: &CString, command: u64, kind: u64, id: u64, addr: u64| {
        let args = [command << 8 | kind, path.as_ptr() as u64, id, addr];
        call(Sys::quotactl, args)
    };
    let of = |fd: i32, command: u64, kind: u64, id: u64| {
        call(Sys::quotactl_fd, [fd as u64, command << 8 | kind, id, addr])
    };

    for kind in [USER, PROJECT] {
        for (command, wanted) in [
            (SYNC, Ok(0)),
            (GETFMT, Err(ESRCH)),
            (GETINFO, Err(ESRCH)),
            (GETQUOTA, Err(ESRCH)),
            (GETNEXTQUOTA, Err(ESRCH)),
            (SETQUOTA, Err(ESRCH)),
            (SETINFO, Err(ESRCH)),
            (XGETQUOTA, Err(ESRCH)),
            (XSETQLIM, Err(ESRCH)),
            (XGETQSTAT, Err(ENOSYS)),
            (XGETQSTATV, Err(EINVAL)),
            (XQUOTAON, Err(ENOSYS)),
            (0x80_0042, Err(EINVAL)),
        ] {
            let what = format!("command {command:#x} for quotas of type {kind}");
            expect(on(&node, command, kind, 0, addr), wanted, &what);
            let root = root.as_raw_fd();
            expect(of(root, command, kind, 0), wanted, &format!("{what} by fd"));
        }
    }
    expect(
        on(&node, SETQUOTA, USER, 0, 8),
        Err(EFAULT),
        "a bad address",
    );
    expect(on(&node, GETFMT, 3, 0, addr), Err(EINVAL), "a fourth type");
    let missing = c"/missing".to_owned();
    expect(
        on(&missing, GETFMT, USER, 0, addr),
        Err(ENOENT),
        "no such device",
    );
    let file = c"/etc/fixtures".to_owned();
    expect(
        on(&file, GETFMT, USER, 0, addr),
        Err(ENOTBLK),
        "not a device",
    );
    let quota_file = missing.as_ptr() as u64;
    let quotaon = on(&node, QUOTAON, USER, 2, quota_file);
    expect(quotaon, Err(ENOENT), "a quota file that is not there");
    let every = |command: u64| call(Sys::quotactl, [command << 8, 0, 0, 0]);
    expect(every(SYNC), Ok(0), "a sync of every quota");
    expect(every(GETFMT), Err(ENODEV), "no device");
    expect(of(-1, GETFMT, USER, 0), Err(EBADF), "a closed descriptor");
    let proc = must(File::open("/proc"), "opening /proc");
    let proc = of(proc.as_raw_fd(), GETFMT, USER, 0);
    expect(proc, Err(ENOSYS), "a filesystem that keeps no quotas");

    // SAFETY: the program has one thread.
    unsafe { seteuid(1000) };
    expect(
        on(&node, GETQUOTA, USER, 1000, addr),
        Err(ESRCH),
        "one's own",
    );
    expect(on(&node, GETQUOTA, USER, 0, addr), Err(EPERM), "root's");
    expect(
        on(&node, SETQUOTA, USER, 1000, addr),
        Err(EPERM),
        "a change",
    );
}
