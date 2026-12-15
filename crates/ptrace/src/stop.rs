//! Why a tracee stands still, and how its tracer reads that.

use abi::{ptrace::TraceEvent, CloneFlags, Siginfo, Signal};

/// `PTRACE_O_TRACESYSGOOD`'s mark on a system call stop.
const SYSCALL_MARK: u32 = 0x80;
/// The low byte of the wait status of a process that stopped.
const STOPPED: u32 = 0x7f;

/// Which end of a system call a stop is at.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CallSide {
    Entry,
    Exit,
}

impl CallSide {
    /// The message of the stop, `PTRACE_EVENTMSG_SYSCALL_*`.
    pub fn message(self) -> u64 {
        match self {
            CallSide::Entry => 1,
            CallSide::Exit => 2,
        }
    }
}

/// Why a tracee stands still.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stop {
    /// Before it takes this signal.
    Signal(Signal),
    /// At a system call, which the stop's code says when `marked`.
    Call {
        side: CallSide,
        marked: bool,
    },
    /// At the first instruction of a signal handler that a step led to.
    Handler,
    Event(TraceEvent),
    /// Its process stopped with this signal, and the tracer attached.
    Group(Signal),
    /// `PTRACE_EVENT_STOP`, for a tracer that seized it: its process
    /// stopped with this signal, or else `SIGTRAP`.
    Trap(Signal),
}

impl Stop {
    /// What the wait status has above its low byte.
    pub fn code(self) -> u32 {
        match self {
            Stop::Signal(signal) | Stop::Group(signal) => signal.0,
            Stop::Call { marked, .. } => Signal::SIGTRAP.0 | if marked { SYSCALL_MARK } else { 0 },
            Stop::Handler => Signal::SIGTRAP.0,
            Stop::Event(event) => Signal::SIGTRAP.0 | event.0 << 8,
            Stop::Trap(signal) => signal.0 | TraceEvent::PTRACE_EVENT_STOP.0 << 8,
        }
    }

    /// The status word `wait4` reports.
    pub fn wait_status(self) -> u32 {
        self.code() << 8 | STOPPED
    }

    /// Whether the tracer may leave the tracee here with `PTRACE_LISTEN`.
    pub fn may_listen(self) -> bool {
        matches!(self, Stop::Trap(_))
    }

    /// What `PTRACE_GETSIGINFO` shows: nothing for a plain group stop, and
    /// for a stop that no signal caused a `SIGTRAP` with the stop's code
    /// from the tracee itself, whose thread id and user are `from`.
    pub fn siginfo(self, (tid, uid): (i32, u32)) -> Option<Siginfo> {
        let signal = match self {
            Stop::Signal(_) | Stop::Group(_) => return None,
            Stop::Trap(signal) => signal,
            Stop::Call { .. } | Stop::Handler | Stop::Event(_) => Signal::SIGTRAP,
        };
        let mut info = <Siginfo as abi::Pod>::zeroed();
        info.si_signo = signal.0 as i32;
        info.si_code = self.code() as i32;
        info._sifields[0] = u64::from(tid as u32) | u64::from(uid) << 32;
        Some(info)
    }
}

/// The event a `clone` with `flags`, whose child ends with `exit_signal`,
/// is to a tracer.
pub fn event_of_clone(flags: u64, exit_signal: u64) -> TraceEvent {
    if flags & CloneFlags::CLONE_VFORK.0 != 0 {
        TraceEvent::PTRACE_EVENT_VFORK
    } else if exit_signal != u64::from(Signal::SIGCHLD.0) {
        TraceEvent::PTRACE_EVENT_CLONE
    } else {
        TraceEvent::PTRACE_EVENT_FORK
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn statuses_read_as_the_manual_says() {
        let entry = |marked| Stop::Call {
            side: CallSide::Entry,
            marked,
        };
        for (stop, status) in [
            (Stop::Signal(Signal::SIGUSR1), 0x0a7f),
            (entry(false), 0x057f),
            (entry(true), 0x857f),
            (Stop::Event(TraceEvent::PTRACE_EVENT_FORK), 0x1_057f),
            (Stop::Event(TraceEvent::PTRACE_EVENT_SECCOMP), 0x7_057f),
            (Stop::Group(Signal::SIGSTOP), 0x137f),
            (Stop::Trap(Signal::SIGSTOP), 0x80_137f),
            (Stop::Trap(Signal::SIGTRAP), 0x80_057f),
        ] {
            assert_eq!(stop.wait_status(), status, "{stop:?}");
        }
    }

    #[test]
    fn siginfo_tells_stops_apart() {
        let from = (7, 1000);
        assert_eq!(Stop::Group(Signal::SIGSTOP).siginfo(from), None);
        let fork = Stop::Event(TraceEvent::PTRACE_EVENT_FORK);
        let info = fork.siginfo(from).unwrap();
        assert_eq!((info.si_signo, info.si_code), (5, 0x105));
        assert_eq!(info._sifields[0], 1000 << 32 | 7);
        let stopped = Stop::Trap(Signal::SIGTSTP).siginfo(from).unwrap();
        assert_eq!((stopped.si_signo, stopped.si_code >> 8), (20, 128));
    }

    #[test]
    fn clones_are_told_apart() {
        let chld = 17;
        let vfork = CloneFlags::CLONE_VFORK.0 | CloneFlags::CLONE_VM.0;
        assert_eq!(event_of_clone(0, chld), TraceEvent::PTRACE_EVENT_FORK);
        assert_eq!(event_of_clone(vfork, chld), TraceEvent::PTRACE_EVENT_VFORK);
        assert_eq!(event_of_clone(0, 0), TraceEvent::PTRACE_EVENT_CLONE);
    }
}
