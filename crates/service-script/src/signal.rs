//! What signals do to the interpreter and to its children.
//!
//! Bash defers an interrupt while a foreground command has the terminal.
//! A command may handle it and finish normally. A signal sent to the
//! command alone is just status 130, like any other signalled exit.
use super::{sys, Failure, EXEC};
use std::io::{self, Read};
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};

static INTERRUPTED: AtomicBool = AtomicBool::new(false);
static IGNORED: AtomicBool = AtomicBool::new(false);
/// Whether fatal signals wait for the end of the current command, and the
/// last one that does.
static CAUGHT: AtomicBool = AtomicBool::new(false);
static PENDING: AtomicI32 = AtomicI32::new(0);

/// The signals after which Bash still runs an EXIT trap. A handler cannot
/// return from those of a faulting instruction, so they end the process.
const FATAL: [libc::c_int; 13] = [
    libc::SIGHUP,
    libc::SIGINT,
    libc::SIGTRAP,
    libc::SIGABRT,
    libc::SIGSYS,
    libc::SIGPIPE,
    libc::SIGALRM,
    libc::SIGTERM,
    libc::SIGXCPU,
    libc::SIGXFSZ,
    libc::SIGVTALRM,
    libc::SIGUSR1,
    libc::SIGUSR2,
];

extern "C" fn interrupt(_: libc::c_int) {
    INTERRUPTED.store(true, Ordering::Relaxed);
}

extern "C" fn terminate(signal: libc::c_int) {
    PENDING.store(signal, Ordering::Relaxed);
}

pub fn default_sigpipe() -> Result<(), Failure> {
    disposition(libc::SIGPIPE, libc::SIG_DFL).map(drop)
}

/// Leave interrupts alone in a shell that starts with them ignored.
pub(super) fn inherit() -> Result<(), Failure> {
    // SAFETY: all zeros are a valid action, which the kernel overwrites.
    let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
    // SAFETY: without a new action the call only writes the current one.
    sys::check(unsafe { libc::sigaction(libc::SIGINT, std::ptr::null(), &mut action) })
        .map_err(failure)?;
    IGNORED.store(action.sa_sigaction == libc::SIG_IGN, Ordering::Relaxed);
    Ok(())
}

/// Defer interrupts while waiting for a child.
pub(super) fn defer() -> Result<(), Failure> {
    INTERRUPTED.store(false, Ordering::Relaxed);
    on_interrupt(interrupt as *const () as libc::sighandler_t)
}

/// Stop deferring them. The shell takes an interrupt of its own if one of
/// its children died from it.
pub(super) fn resume(child_interrupted: bool) -> Result<(), Failure> {
    if CAUGHT.load(Ordering::Relaxed) && !IGNORED.load(Ordering::Relaxed) {
        catch(libc::SIGINT)?;
    } else {
        on_interrupt(libc::SIG_DFL)?;
    }
    if child_interrupted && INTERRUPTED.load(Ordering::Relaxed) {
        raise(libc::SIGINT)?;
    }
    Ok(())
}

/// Give a new child the dispositions of a shell without traps. It takes a
/// signal which arrived before that.
pub(super) fn reset() -> Result<(), Failure> {
    on_interrupt(libc::SIG_DFL)?;
    release()?;
    match PENDING.swap(0, Ordering::Relaxed) {
        0 => Ok(()),
        signal => raise(signal),
    }
}

/// Keep fatal signals until `pending` is asked for them.
pub(super) fn catch_fatal() -> Result<(), Failure> {
    if !CAUGHT.swap(true, Ordering::Relaxed) {
        for signal in FATAL {
            catch(signal)?;
        }
    }
    Ok(())
}

/// The fatal signal to end the shell with.
pub(super) fn pending() -> Option<libc::c_int> {
    Some(PENDING.load(Ordering::Relaxed)).filter(|signal| *signal != 0)
}

/// Let another fatal signal end the shell at once.
pub(super) fn release() -> Result<(), Failure> {
    if CAUGHT.swap(false, Ordering::Relaxed) {
        for signal in FATAL {
            if disposition(signal, libc::SIG_DFL)? == libc::SIG_IGN {
                disposition(signal, libc::SIG_IGN)?;
            }
        }
    }
    Ok(())
}

/// The processes of a substitution do not see interrupts, and neither do
/// the programs they start.
pub(super) fn ignore_interrupts() -> Result<(), Failure> {
    reset()?;
    disposition(libc::SIGINT, libc::SIG_IGN)?;
    disposition(libc::SIGQUIT, libc::SIG_IGN)?;
    IGNORED.store(true, Ordering::Relaxed);
    Ok(())
}

/// Repeat a call which a handler interrupts, unless a signal waits for it.
pub(super) fn retry<T>(mut call: impl FnMut() -> io::Result<T>) -> io::Result<T> {
    loop {
        match call() {
            Err(error) if error.kind() == io::ErrorKind::Interrupted && pending().is_none() => {}
            result => return result,
        }
    }
}

/// The output of a substitution. Bash waits for its end after an interrupt.
pub(super) fn drain(mut pipe: impl Read) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    let mut chunk = [0; 4096];
    loop {
        match pipe.read(&mut chunk) {
            Ok(0) => return Ok(bytes),
            Ok(count) => bytes.extend_from_slice(&chunk[..count]),
            Err(error) if error.kind() != io::ErrorKind::Interrupted => return Err(error),
            Err(error) if pending().is_some_and(|signal| signal != libc::SIGINT) => {
                return Err(error)
            }
            Err(_) => {}
        }
    }
}

/// Wait for a child, but not beyond a fatal signal.
pub(super) fn wait(pid: unit::manager::Pid) -> io::Result<unit::value::Exit> {
    let mut status = 0;
    // SAFETY: the status word is writable for the duration of waitpid.
    retry(|| sys::check(unsafe { libc::waitpid(pid, &mut status, 0) }))?;
    Ok(sys::exit_of(status))
}

pub(super) fn forget() {
    PENDING.store(0, Ordering::Relaxed);
}

/// End the process as if the signal had never been caught.
pub(super) fn kill(signal: libc::c_int) -> Result<(), Failure> {
    disposition(signal, libc::SIG_DFL)?;
    raise(signal)
}

fn raise(signal: libc::c_int) -> Result<(), Failure> {
    sys::kill(std::process::id() as _, signal).map_err(failure)
}

fn on_interrupt(handler: libc::sighandler_t) -> Result<(), Failure> {
    if IGNORED.load(Ordering::Relaxed) {
        return Ok(());
    }
    disposition(libc::SIGINT, handler).map(drop)
}

/// Unlike `disposition`, let the signal end a blocked read. One that was
/// ignored stays so.
fn catch(signal: libc::c_int) -> Result<(), Failure> {
    // SAFETY: all zeros are a valid action with an empty mask.
    let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
    action.sa_sigaction = terminate as *const () as libc::sighandler_t;
    let mut previous = action;
    // SAFETY: the handler only stores into an atomic, and the kernel
    // reads and writes complete structures.
    sys::check(unsafe { libc::sigaction(signal, &action, &mut previous) }).map_err(failure)?;
    if previous.sa_sigaction == libc::SIG_IGN {
        disposition(signal, libc::SIG_IGN)?;
    }
    Ok(())
}

fn disposition(
    signal: libc::c_int,
    handler: libc::sighandler_t,
) -> Result<libc::sighandler_t, Failure> {
    // SAFETY: the only handlers installed are signal-safe C functions
    // with static lifetime. SIG_DFL restores the inherited default.
    match unsafe { libc::signal(signal, handler) } {
        libc::SIG_ERR => Err(failure(io::Error::last_os_error())),
        previous => Ok(previous),
    }
}

fn failure(error: io::Error) -> Failure {
    Failure {
        status: EXEC,
        problem: format!("set signal disposition: {error}"),
    }
}
