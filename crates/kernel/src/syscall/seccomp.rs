//! `seccomp`, and what it does to the calls of a thread it limits.

use alloc::sync::Arc;

use ::cred::Capability;
use abi::{
    ptrace::TraceEvent,
    seccomp::{
        FilterFlags, SeccompCall, SeccompNotif, SeccompNotifResp, SeccompNotifSizes,
        SeccompOperation,
    },
    Errno, Personality, Siginfo, Signal, Sysno,
};
use bpf::SeccompData;

use super::{filter::Listing, Result};
use crate::{
    arch::{TrapFrame, UserFrame},
    log,
    process::{
        self, current,
        seccomp::{self, Action, Answer, Call, Filter, Listener, Mode, Notifier, Refusal},
        signal, trace, ExitStatus,
    },
    uaccess,
};

/// `si_code` of the `SIGSYS` a filter asks for.
const SYS_SECCOMP: i32 = 1;

pub fn seccomp(operation: u32, flags: u64, argument: u64) -> Result {
    match SeccompOperation(operation) {
        SeccompOperation::SECCOMP_SET_MODE_STRICT if flags == 0 && argument == 0 => strict(),
        SeccompOperation::SECCOMP_SET_MODE_FILTER => filter(FilterFlags(flags), argument),
        SeccompOperation::SECCOMP_GET_NOTIF_SIZES if flags == 0 => {
            let sizes = SeccompNotifSizes {
                seccomp_notif: size_of::<SeccompNotif>() as u16,
                seccomp_notif_resp: size_of::<SeccompNotifResp>() as u16,
                seccomp_data: size_of::<SeccompCall>() as u16,
            };
            uaccess::write(argument, &sizes)?;
            Ok(0)
        }
        SeccompOperation::SECCOMP_GET_ACTION_AVAIL if flags == 0 => {
            let action: u32 = uaccess::read(argument)?;
            match seccomp::knows_action(action) {
                true => Ok(0),
                false => Err(Errno::EOPNOTSUPP),
            }
        }
        _ => Err(Errno::EINVAL),
    }
}

/// `PR_SET_SECCOMP`.
pub fn set_mode(mode: u64, argument: u64) -> Result {
    match mode {
        1 => strict(),
        2 => filter(FilterFlags(0), argument),
        _ => Err(Errno::EINVAL),
    }
}

fn strict() -> Result {
    seccomp::enter_strict()?;
    Ok(0)
}

fn filter(flags: FilterFlags, argument: u64) -> Result {
    // Nothing here speculates past a filter, and what a filter does to a
    // call is on the console with or without the flag that asks for it.
    const KNOWN: u64 = FilterFlags::SECCOMP_FILTER_FLAG_TSYNC.0
        | FilterFlags::SECCOMP_FILTER_FLAG_LOG.0
        | FilterFlags::SECCOMP_FILTER_FLAG_SPEC_ALLOW.0
        | FilterFlags::SECCOMP_FILTER_FLAG_NEW_LISTENER.0
        | FilterFlags::SECCOMP_FILTER_FLAG_TSYNC_ESRCH.0
        | FilterFlags::SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV.0;
    let everywhere = flags.contains(FilterFlags::SECCOMP_FILTER_FLAG_TSYNC);
    let plain_error = flags.contains(FilterFlags::SECCOMP_FILTER_FLAG_TSYNC_ESRCH);
    let listens = flags.contains(FilterFlags::SECCOMP_FILTER_FLAG_NEW_LISTENER);
    let patient = flags.contains(FilterFlags::SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV);
    // The result is a descriptor or the id of a thread, not either.
    if flags.0 & !KNOWN != 0 || listens && everywhere && !plain_error || patient && !listens {
        return Err(Errno::EINVAL);
    }
    let notifier = listens.then(|| Notifier::new(patient));
    let logs = flags.contains(FilterFlags::SECCOMP_FILTER_FLAG_LOG);
    let filter = read_filter(argument, logs, notifier.clone())?;
    let listener = notifier.map(Listener::install).transpose()?;
    let refusal = match seccomp::add_filter(filter, everywhere) {
        Ok(()) => return Ok(listener.unwrap_or(0) as u64),
        Err(refusal) => refusal,
    };
    if let Some(fd) = listener {
        // Another thread may have closed it.
        let _ = current().thread().files().close(fd);
    }
    match refusal {
        Refusal::Error(err) => Err(err),
        Refusal::Thread(_) if plain_error => Err(Errno::ESRCH),
        Refusal::Thread(tid) => Ok(process::shown(tid) as u64),
    }
}

/// Reads and checks the `struct sock_fprog` at `address`. A filter could trick a program
/// with more privileges than its caller, so the caller must have given
/// those up or hold `CAP_SYS_ADMIN`.
fn read_filter(address: u64, logs: bool, notifier: Option<Arc<Notifier>>) -> Result<Filter> {
    let listing = Listing::read(address)?;
    let current = current();
    let thread = current.thread();
    if !thread.no_new_privs() && !process::cred().capable_here(Capability::SysAdmin) {
        return Err(Errno::EACCES);
    }
    Filter::new(
        listing.instructions()?,
        logs,
        notifier,
        thread.personality(),
    )
}

/// Whether the call in `frame` may run as far as the thread's filters go.
/// When not, `frame` is ready to go back to the thread, if there is still
/// one to go back to.
pub fn check(personality: Personality, frame: &mut TrapFrame) -> bool {
    let mode = {
        let current = current();
        let thread = current.thread();
        match thread.seccomp_mode() {
            Mode::Disabled => return true,
            _ if thread.trace().suspends_seccomp() => return true,
            mode => mode,
        }
    };
    judge(personality, frame, mode, true)
}

/// What [`check`] says of a thread with limits. `asks` says that the tracer
/// has not been asked about the call yet.
fn judge(personality: Personality, frame: &mut TrapFrame, mode: Mode, asks: bool) -> bool {
    let number = frame.syscall_number() as u32;
    let action = match mode {
        Mode::Disabled => Action::Allow,
        Mode::Strict => {
            let call = personality
                .decode_syscall(number.into(), frame.syscall_args())
                .map(|call| call.sysno);
            if let Ok(Sysno::read | Sysno::write | Sysno::exit | Sysno::rt_sigreturn) = call {
                return true;
            }
            process::exit_thread(ExitStatus::Killed {
                signal: Signal::SIGKILL,
                core: false,
            });
        }
        Mode::Filter => {
            let mut call = Call::new(personality, describe(personality, number, frame));
            current().thread().judge(&mut call)
        }
    };
    match action {
        Action::Allow => return true,
        Action::Log => {
            report(personality, number, "is logged");
            return true;
        }
        // The tracer saw the call already.
        Action::Trace(_) if !asks => return true,
        Action::Trace(data) => {
            let event = TraceEvent::PTRACE_EVENT_SECCOMP;
            if !trace::event(frame, event, data.into()) {
                frame.set_syscall_number(u64::MAX);
                frame.set_return(abi::syscall_return(Err(Errno::ENOSYS)));
                return false;
            }
            frame.resume_call();
            let ends = signal::is_killed(current().thread());
            // It may have made another call of it, or none.
            return !ends
                && frame.syscall_number() as i32 >= 0
                && judge(personality, frame, mode, false);
        }
        Action::Ask(notifier, call) => {
            let answer = notifier.ask(&call);
            match answer {
                Ok(Answer::Continue) => return true,
                Ok(Answer::Return(value)) => frame.set_return(value),
                Err(err) => frame.set_return(abi::syscall_return(Err(err))),
            }
        }
        Action::Fail(errno) => frame.set_return(-i64::from(errno) as u64),
        Action::Trap(data) => {
            // The handler finds the registers as they were at the call.
            frame.restore_return();
            signal::force(filtered(personality, number, data, frame));
        }
        Action::KillThread(_) if process_has_others() => {
            report(personality, number, "ends its thread");
            process::exit_thread(ExitStatus::Killed {
                signal: Signal::SIGSYS,
                core: false,
            })
        }
        Action::KillThread(data) | Action::KillProcess(data) => {
            report(personality, number, "ends its process");
            frame.restore_return();
            signal::die(frame, filtered(personality, number, data, frame))
        }
    }
    false
}

/// The signal for call `number`, which a filter refused with `data`. It
/// names the call as the caller made it, whatever ABI the filter saw it in:
/// the handler that gets it is the caller's, and makes sense of it with the
/// caller's registers.
fn filtered(personality: Personality, number: u32, data: u16, frame: &TrapFrame) -> Siginfo {
    let mut info = signal::info_fault(Signal::SIGSYS, SYS_SECCOMP, frame.pc());
    info.si_errno = data.into();
    info._sifields[1] = u64::from(number) | u64::from(personality.audit_arch()) << 32;
    info
}

fn process_has_others() -> bool {
    current()
        .process()
        .with_threads(|threads| threads.len() > 1)
}

fn describe(personality: Personality, number: u32, frame: &TrapFrame) -> SeccompData {
    let halves = |value: u64| [value as u32, (value >> 32) as u32];
    let [pc_low, pc_high] = halves(frame.pc());
    let mut data = [0; 16];
    data[..4].copy_from_slice(&[number, personality.audit_arch(), pc_low, pc_high]);
    let arguments = data[4..].as_chunks_mut().0;
    for (words, argument) in arguments.iter_mut().zip(frame.syscall_args()) {
        *words = halves(argument);
    }
    data
}

/// Says on the console what a filter did, a few times a second at most: a
/// process could ask for a line with every call. The line names the call
/// as the process made it, with its architecture, as Linux's audit records
/// do.
fn report(personality: Personality, number: u32, what: &str) {
    use core::sync::atomic::{AtomicU64, Ordering};

    const PER_SECOND: u64 = 5;
    static SECOND: AtomicU64 = AtomicU64::new(0);
    static LINES: AtomicU64 = AtomicU64::new(0);
    let now = crate::time::now().as_nanos() / 1_000_000_000;
    if SECOND.swap(now, Ordering::Relaxed) != now {
        LINES.store(0, Ordering::Relaxed);
    }
    if LINES.fetch_add(1, Ordering::Relaxed) < PER_SECOND {
        let pid = current().process().pid();
        let arch = personality.audit_arch();
        log!(
            Notice,
            "Epitaph seccomp pid={pid} arch={arch:#x} system call {number} {what}"
        );
    }
}
