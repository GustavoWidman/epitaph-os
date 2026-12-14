//! Ids, credentials, limits, and the life of a process.

use alloc::{sync::Arc, vec::Vec};

use abi::{Errno, Rlimit};

use super::{read_path, Result, ARG_MAX};
use crate::{
    arch::{CurrentArch, TrapFrame, User},
    mm::USER_END,
    process::{self, current, ExitStatus, Group, Pid, Process, RLIMIT_COUNT, RLIMIT_NOFILE},
    sched, uaccess,
};

const ARCH_SET_FS: u32 = 0x1002;
const ARCH_GET_FS: u32 = 0x1003;
/// `sizeof(struct robust_list_head)`.
const ROBUST_LIST_HEAD_SIZE: u64 = 24;
/// The most arguments plus environment strings `execve` takes.
const MAX_ARG_STRINGS: usize = 0x7fff_ffff;
/// The highest `RLIMIT_NOFILE` the descriptor table accepts, `nr_open`.
const NR_OPEN: u64 = 1 << 20;

pub fn getpid() -> Result {
    Ok(current().process().pid() as u64)
}

pub fn getppid() -> Result {
    Ok(current().process().ppid() as u64)
}

pub fn gettid() -> Result {
    Ok(current().thread().tid() as u64)
}

pub fn getuid() -> Result {
    Ok(current().process().cred().uid.into())
}

pub fn geteuid() -> Result {
    Ok(current().process().cred().euid.into())
}

pub fn getgid() -> Result {
    Ok(current().process().cred().gid.into())
}

pub fn getegid() -> Result {
    Ok(current().process().cred().egid.into())
}

pub fn getgroups(size: i32, list: u64) -> Result {
    let cred = current().process().cred();
    let count = cred.groups.len();
    if size < 0 {
        return Err(Errno::EINVAL);
    }
    if size == 0 {
        return Ok(count as u64);
    }
    if (size as usize) < count {
        return Err(Errno::EINVAL);
    }
    let bytes: Vec<u8> = cred
        .groups
        .iter()
        .flat_map(|gid| gid.to_le_bytes())
        .collect();
    uaccess::copy_to_user(list, &bytes)?;
    Ok(count as u64)
}

pub fn set_tid_address(address: u64) -> Result {
    let current = current();
    current.thread().set_clear_child_tid(address);
    Ok(current.thread().tid() as u64)
}

pub fn set_robust_list(head: u64, len: u64) -> Result {
    if len != ROBUST_LIST_HEAD_SIZE {
        return Err(Errno::EINVAL);
    }
    current().thread().set_robust_list(head);
    Ok(0)
}

/// The `x86_64` TLS calls. An `aarch64` program sets `TPIDR_EL0` itself.
pub fn arch_prctl(code: u32, address: u64) -> Result {
    match code {
        ARCH_SET_FS if address >= USER_END => Err(Errno::EPERM),
        ARCH_SET_FS => {
            CurrentArch::set_tls(address);
            Ok(0)
        }
        ARCH_GET_FS => {
            uaccess::write(address, &CurrentArch::tls())?;
            Ok(0)
        }
        _ => Err(Errno::EINVAL),
    }
}

pub fn exit(code: i32) -> Result {
    process::exit(ExitStatus::Exited(code as u8))
}

/// Reads a null-terminated array of string pointers.
fn read_strings(array: u64) -> Result<Vec<Vec<u8>>> {
    let mut strings = Vec::new();
    if array == 0 {
        return Ok(strings);
    }
    loop {
        if strings.len() >= MAX_ARG_STRINGS {
            return Err(Errno::E2BIG);
        }
        let pointer: u64 = uaccess::read(array + 8 * strings.len() as u64)?;
        if pointer == 0 {
            return Ok(strings);
        }
        let string = uaccess::read_c_string(pointer, ARG_MAX).map_err(|err| match err {
            Errno::ENAMETOOLONG => Errno::E2BIG,
            err => err,
        })?;
        strings.push(string);
    }
}

pub fn execve(frame: &mut TrapFrame, path: u64, argv: u64, envp: u64) -> Result {
    let path = read_path(path)?;
    let argv = read_strings(argv)?;
    let envp = read_strings(envp)?;
    process::execve(&path, argv, envp, frame)?;
    Ok(0)
}

/// The process `pid` names for the calls where 0 means the caller.
fn process_or_self(pid: Pid) -> Result<Arc<Process>> {
    match pid {
        0 => Ok(current().process().clone()),
        pid if pid < 0 => Err(Errno::ESRCH),
        pid => process::find(pid).ok_or(Errno::ESRCH),
    }
}

/// Only the caller can move itself until there are children to move.
pub fn setpgid(pid: Pid, pgid: Pid) -> Result {
    let caller = current().process().clone();
    let target = process_or_self(pid)?;
    if !Arc::ptr_eq(&target, &caller) {
        return Err(Errno::ESRCH);
    }
    if pgid < 0 {
        return Err(Errno::EINVAL);
    }
    let pgid = if pgid == 0 { target.pid() } else { pgid };
    let group = target.group();
    if group.sid == target.pid() {
        return Err(Errno::EPERM);
    }
    if pgid != target.pid() && !process::group_exists(pgid, Some(group.sid)) {
        return Err(Errno::EPERM);
    }
    target.set_group(Group { pgid, ..group });
    Ok(0)
}

pub fn getpgid(pid: Pid) -> Result {
    Ok(process_or_self(pid)?.group().pgid as u64)
}

pub fn getsid(pid: Pid) -> Result {
    Ok(process_or_self(pid)?.group().sid as u64)
}

pub fn setsid() -> Result {
    let process = current().process().clone();
    let pid = process.pid();
    if process::group_exists(pid, None) {
        return Err(Errno::EPERM);
    }
    process.set_group(Group {
        pgid: pid,
        sid: pid,
    });
    Ok(pid as u64)
}

pub fn prlimit64(pid: Pid, resource: u32, new: u64, old: u64) -> Result {
    let process = process_or_self(pid)?;
    let resource = resource as usize;
    if resource >= RLIMIT_COUNT {
        return Err(Errno::EINVAL);
    }
    let new = match new {
        0 => None,
        address => {
            let limit: Rlimit = uaccess::read(address)?;
            if limit.rlim_cur > limit.rlim_max {
                return Err(Errno::EINVAL);
            }
            if resource == RLIMIT_NOFILE && limit.rlim_max > NR_OPEN {
                return Err(Errno::EPERM);
            }
            Some(limit)
        }
    };
    if old != 0 {
        uaccess::write(old, &process.rlimit(resource))?;
    }
    if let Some(limit) = new {
        process.set_rlimit(resource, limit);
        if resource == RLIMIT_NOFILE && Arc::ptr_eq(&process, current().process()) {
            current().thread().files().set_limit(limit.rlim_cur as u32);
        }
    }
    Ok(0)
}

pub fn sched_yield() -> Result {
    sched::yield_now();
    Ok(0)
}
