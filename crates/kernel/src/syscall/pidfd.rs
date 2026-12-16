//! The calls that open a pidfd and that act on what one names.

use alloc::sync::Arc;

use abi::{Errno, OpenFlags, Siginfo, Signal};
use vfs::OpenFile;

use super::{
    signal::{sent_by_caller, signal_number},
    Result,
};
use crate::{
    pidfd::{self, PidFd, Target},
    process::{
        self, current,
        signal::{self, Message, SI_TKILL, SI_USER},
        trace::access,
        Pid, Process,
    },
    procfs, uaccess,
};

const PIDFD_NONBLOCK: u32 = OpenFlags::O_NONBLOCK.0;
const PIDFD_THREAD: u32 = OpenFlags::O_EXCL.0;
const PIDFD_SIGNAL_THREAD: u32 = 1;
const PIDFD_SIGNAL_THREAD_GROUP: u32 = 2;
const PIDFD_SIGNAL_PROCESS_GROUP: u32 = 4;

fn file(fd: i32) -> Result<Arc<OpenFile>> {
    current().thread().files().get(fd)
}

/// What the descriptor `fd` names; `EBADF` if it is no pidfd.
fn target(fd: i32) -> Result<(Arc<OpenFile>, Target)> {
    let file = file(fd)?;
    let pidfd = file.ops_as::<PidFd>().ok_or(Errno::EBADF)?;
    Ok((file, pidfd.target().clone()))
}

/// `pidfd_open`: `pid` is a process, or any thread with `PIDFD_THREAD`.
pub fn pidfd_open(pid: Pid, flags: u32) -> Result {
    if flags & !(PIDFD_NONBLOCK | PIDFD_THREAD) != 0 || pid <= 0 {
        return Err(Errno::EINVAL);
    }
    let pid = process::named(pid).ok_or(Errno::ESRCH)?;
    let pidfd = match process::find(pid) {
        Some(process) => PidFd::of_process(process),
        None => {
            let (process, end) = process::find_thread_end(pid).ok_or(Errno::ESRCH)?;
            if flags & PIDFD_THREAD == 0 {
                return Err(Errno::ENOENT);
            }
            PidFd::of_thread(process, end)
        }
    };
    Ok(pidfd::install(pidfd, OpenFlags(flags))? as u64)
}

/// `pidfd_send_signal`: to the process, unless the descriptor or `flags`
/// says to a thread or a process group. It takes a `/proc/<pid>` directory
/// too. `EINVAL` for a process outside the caller's pid namespace.
pub fn pidfd_send_signal(fd: i32, number: u32, info: u64, flags: u32) -> Result {
    let scopes = PIDFD_SIGNAL_THREAD | PIDFD_SIGNAL_THREAD_GROUP | PIDFD_SIGNAL_PROCESS_GROUP;
    if flags & !scopes != 0 || flags.count_ones() > 1 {
        return Err(Errno::EINVAL);
    }
    let file = file(fd)?;
    let target = match file.ops_as::<PidFd>() {
        Some(pidfd) => pidfd.target().clone(),
        None => Target::Process(procfs::process_of(&file)?),
    };
    if !target.pid_ns().is_within(current().process().pid_ns()) {
        return Err(Errno::EINVAL);
    }
    let to_thread = match flags {
        0 => file.flags().0 & PIDFD_THREAD != 0,
        flags => flags == PIDFD_SIGNAL_THREAD,
    };
    let to_group = flags == PIDFD_SIGNAL_PROCESS_GROUP;
    let info = match info {
        0 => None,
        address => {
            let info: Siginfo = uaccess::read(address)?;
            if info.si_signo as u32 != number {
                return Err(Errno::EINVAL);
            }
            let own = target.id() == Some(current().thread().tid()) && !to_group;
            if !own && (info.si_code >= 0 || info.si_code == SI_TKILL) {
                return Err(Errno::EPERM);
            }
            Some(Message::claimed(info))
        }
    };
    if to_group {
        let pgid = target.id().ok_or(Errno::ESRCH)?;
        let signal = signal_number(number)?;
        let info =
            signal.map(|signal| info.unwrap_or_else(|| sent_by_caller(signal, SI_USER).into()));
        return signal::send_group(pgid, info, true).map(|()| 0);
    }
    let process = target.process()?;
    let signal = signal_number(number)?;
    // Whom the descriptor names is who is asked about, even when the whole
    // process gets the signal. A first thread that ended before its process
    // stands for it still.
    let task = target.task();
    let check = signal.unwrap_or(Signal(0));
    let allowed = match task.as_ref().and_then(|task| task.user()) {
        Some(thread) => signal::may_signal_thread(thread, check),
        None => signal::may_signal(process, check),
    };
    if !allowed {
        return Err(Errno::EPERM);
    }
    let Some(signal) = signal else {
        return Ok(0);
    };
    if to_thread {
        // It takes no signals then.
        if let Some(task) = task {
            let info = info.unwrap_or_else(|| sent_by_caller(signal, SI_TKILL).into());
            signal::send_thread(&task, info)?;
        }
    } else {
        let info = info.unwrap_or_else(|| sent_by_caller(signal, SI_USER).into());
        signal::send_process(process, info)?;
    }
    Ok(0)
}

/// `pidfd_getfd`: a copy of descriptor `theirs` of the process `fd` names,
/// for a caller that could trace it.
pub fn pidfd_getfd(fd: i32, theirs: i32, flags: u32) -> Result {
    if flags != 0 {
        return Err(Errno::EINVAL);
    }
    let (_, target) = target(fd)?;
    let process = target.process()?;
    let file = access::within_program(process, || {
        if !access::may_attach(process, &process.cred(), access::Ids::Real) {
            return Err(Errno::EPERM);
        }
        let files = target
            .task()
            .and_then(|task| task.user()?.live_files())
            .ok_or(Errno::ESRCH)?;
        files.get(theirs)
    })?;
    Ok(current().thread().files().insert(file, true)? as u64)
}

/// The process that the pidfd `fd` names.
pub(super) fn process_of(fd: i32) -> Result<Arc<Process>> {
    let (_, target) = target(fd)?;
    target.process().cloned()
}

/// The process `waitid` waits for through the pidfd `fd`, and whether the
/// descriptor is nonblocking.
pub(super) fn waited(fd: i32) -> Result<(Arc<Process>, bool)> {
    let (file, target) = target(fd)?;
    match target {
        Target::Process(process) => Ok((process, file.nonblocking())),
        // A thread is nobody's child.
        Target::Thread(..) => Err(Errno::ECHILD),
    }
}
