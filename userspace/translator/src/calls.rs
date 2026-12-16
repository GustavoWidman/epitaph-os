//! Guest system calls. Normalize legacy calls before selecting host numbers.
//! Open flags and file metadata have architecture-specific layouts.

use crate::memory::{self, Arena};
use abi::{Iovec, OpenFlags, Personality, Pod, Stat, Sysno, Timespec};
use std::collections::BTreeSet;
use translate::{State, LIMIT};

#[cfg(target_arch = "x86_64")]
const HOST: Personality = Personality::LinuxX86_64;
#[cfg(target_arch = "aarch64")]
const HOST: Personality = Personality::LinuxAarch64;

const ARCH_SET_FS: u64 = 0x1002;
const ENOSYS: i64 = -38;
const EFAULT: i64 = -14;

fn inside(addr: u64, len: u64) -> bool {
    addr < LIMIT && len <= LIMIT - addr
}

fn host(call: Sysno, args: [u64; 6]) -> i64 {
    HOST.syscall_number(call)
        .map_or(ENOSYS, |nr| memory::forward(nr, args))
}

fn copy_out(addr: u64, bytes: &[u8]) -> i64 {
    // Let the kernel check guest write permission and report EFAULT
    // without constructing a Rust reference to an arbitrary address.
    let len = bytes.len() as u64;
    if !inside(addr, len) {
        return EFAULT;
    }
    let local = Iovec {
        iov_base: bytes.as_ptr() as u64,
        iov_len: len,
    };
    let remote = Iovec {
        iov_base: addr,
        iov_len: len,
    };
    let n = host(
        Sysno::process_vm_writev,
        [
            std::process::id().into(),
            std::ptr::from_ref(&local) as u64,
            1,
            std::ptr::from_ref(&remote) as u64,
            1,
            0,
        ],
    );
    if n == len as i64 {
        0
    } else if n < 0 {
        n
    } else {
        EFAULT
    }
}

fn metadata(abi: Personality, call: Sysno, mut args: [u64; 6]) -> i64 {
    #[cfg(target_arch = "aarch64")]
    let mut raw = abi::aarch64::Stat::zeroed();
    #[cfg(target_arch = "x86_64")]
    let mut raw = abi::x86_64::Stat::zeroed();
    let slot = if call == Sysno::fstat { 1 } else { 2 };
    let dest = std::mem::replace(&mut args[slot], std::ptr::from_mut(&mut raw) as u64);
    let rc = host(call, args);
    if rc != 0 {
        return rc;
    }
    #[cfg(target_arch = "aarch64")]
    let nlink = raw.st_nlink;
    #[cfg(target_arch = "x86_64")]
    let Ok(nlink) = u32::try_from(raw.st_nlink) else {
        return -75;
    };
    let stat = Stat {
        dev: raw.st_dev,
        ino: raw.st_ino,
        nlink,
        mode: raw.st_mode,
        uid: raw.st_uid,
        gid: raw.st_gid,
        rdev: raw.st_rdev,
        size: raw.st_size,
        blksize: raw.st_blksize as u32,
        blocks: raw.st_blocks,
        atime: Timespec {
            tv_sec: i64::from_ne_bytes(raw.st_atime.to_ne_bytes()),
            tv_nsec: raw.st_atime_nsec as i64,
        },
        mtime: Timespec {
            tv_sec: i64::from_ne_bytes(raw.st_mtime.to_ne_bytes()),
            tv_nsec: raw.st_mtime_nsec as i64,
        },
        ctime: Timespec {
            tv_sec: i64::from_ne_bytes(raw.st_ctime.to_ne_bytes()),
            tv_nsec: raw.st_ctime_nsec as i64,
        },
    };
    let mut bytes = [0; std::mem::size_of::<abi::x86_64::Stat>()];
    let n = stat.encode(abi, &mut bytes);
    copy_out(dest, &bytes[..n])
}

pub(crate) fn handle(
    abi: Personality,
    s: &mut State,
    arena: &mut Arena,
    seen: &mut BTreeSet<u32>,
    translations: &mut crate::ordering::Translations,
) {
    let (nr, args) = match abi {
        Personality::LinuxX86_64 => (s.r[0] as u32, [7, 6, 2, 10, 8, 9].map(|n| s.r[n])),
        Personality::LinuxAarch64 => (s.r[8] as u32, [0, 1, 2, 3, 4, 5].map(|n| s.r[n])),
    };
    use Sysno::*;
    let cwd = abi::AT_FDCWD as u64;
    let [a, b, c, ..] = args;
    let (call, mut args) = match abi.sysno(nr) {
        Some(open) => (Some(openat), [cwd, a, b, c, 0, 0]),
        Some(stat | lstat) => (
            Some(newfstatat),
            [
                cwd,
                a,
                b,
                if abi.sysno(nr) == Some(lstat) {
                    0x100
                } else {
                    0
                },
                0,
                0,
            ],
        ),
        Some(pipe) => (Some(pipe2), [a, 0, 0, 0, 0, 0]),
        Some(access) => (Some(faccessat), [cwd, a, b, 0, 0, 0]),
        Some(readlink) => (Some(readlinkat), [cwd, a, b, c, 0, 0]),
        op => (op, args),
    };
    let [a, b, c, d, e, _] = args;
    let flags = |bits| u64::from(OpenFlags::decode(abi, bits as u32).encode(HOST));
    translations.before_call(call, args);
    let result = match call {
        // FS is a guest register. Changing the host FS would lose the
        // runtime's thread pointer.
        Some(arch_prctl) if a == ARCH_SET_FS => {
            s.tls = b;
            0
        }
        Some(op @ (newfstatat | fstat)) => metadata(abi, op, args),
        Some(openat) if inside(b, 1) => {
            args[2] = flags(c);
            host(openat, args)
        }
        Some(poll) if inside(a, b.saturating_mul(8)) => {
            // ppoll accepts a null timespec for an infinite timeout.
            // Keep its mutable timeout separate from guest memory.
            let millis = i64::from(c as i32);
            let mut timeout = Timespec {
                tv_sec: millis / 1000,
                tv_nsec: (millis % 1000) * 1_000_000,
            };
            let ptr = if millis < 0 {
                0
            } else {
                std::ptr::from_mut(&mut timeout) as u64
            };
            host(ppoll, [a, b, ptr, 0, 8, 0])
        }
        Some(pipe2) if inside(a, 8) => {
            args[1] = flags(b);
            host(pipe2, args)
        }
        Some(fcntl) if matches!(b, 0..=4 | 1030) => {
            if b == 4 {
                args[2] = flags(c)
            }
            let result = host(fcntl, args);
            if b == 3 && result >= 0 {
                i64::from(OpenFlags::decode(HOST, result as u32).encode(abi))
            } else {
                result
            }
        }
        Some(op @ (mmap | munmap | brk | mprotect)) => arena.mapping(op, args),
        Some(
            op @ (read | readv | write | writev | pread64 | pwrite64 | lseek | getcwd | readlinkat
            | faccessat | statx | getuid | geteuid | getgid | getegid | getppid | dup | dup3
            | fsync | fdatasync | ftruncate | getdents64 | exit | exit_group | clock_gettime
            | getrandom | futex | ppoll | set_tid_address | getpid | gettid | sched_yield
            | close),
        ) => {
            let valid = match op {
                read | write | pread64 | pwrite64 | getdents64 => inside(b, c),
                getcwd => inside(a, b),
                statx => inside(b, 1) && inside(e, 256),
                readlinkat => inside(b, 1) && inside(c, d),
                faccessat => inside(b, 1),
                readv | writev => inside(b, c.saturating_mul(16)),
                ppoll => inside(a, b.saturating_mul(8)) && inside(c, 16) && inside(args[3], 8),
                getrandom => inside(a, b),
                clock_gettime => inside(b, 16),
                set_tid_address => inside(a, 4),
                futex => inside(a, 4) && inside(e, 4),
                _ => true,
            };
            if valid {
                host(op, args)
            } else {
                EFAULT
            }
        }
        _ => {
            if seen.insert(nr) {
                if let Some(name) = call {
                    eprintln!("translator: {name:?}: ENOSYS")
                } else {
                    eprintln!("translator: syscall {nr}: ENOSYS")
                }
            }
            ENOSYS
        }
    };
    s.r[0] = result as u64;
}
