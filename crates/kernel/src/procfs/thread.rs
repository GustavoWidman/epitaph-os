//! What a debugger reads of a thread in `/proc/<pid>`: where it is in the
//! kernel, what it was started with and held to, and its memory.

use alloc::{
    format,
    string::{String, ToString},
    sync::{Arc, Weak},
    vec::Vec,
};
use core::fmt::Write;

use abi::{Errno, Rlimit};
use cred::Capability;
use vfs::{FileOps, OpenFile, PollEvents, Result};

use super::pid::with_thread;
use super::system::hides_addresses;
use crate::{
    arch::UserFrame,
    calls,
    mm::{VirtAddr, PAGE_SIZE, USER_END},
    process::{
        capable,
        trace::{self, access, memory},
        Mm, Pid, Process, Thread, RLIMIT_COUNT, RLIM_INFINITY,
    },
    sched::{self, report, Task},
};

/// `EPERM` unless the caller could trace `thread`.
pub(super) fn check_trace(process: &Arc<Process>, thread: &Thread) -> Result<()> {
    match access::may_attach(process, &thread.own_cred(), access::Ids::Filesystem) {
        true => Ok(()),
        false => Err(Errno::EPERM),
    }
}

/// `/proc/<pid>/syscall`: the call that the thread sleeps in with its
/// arguments, then its stack pointer and program counter.
pub(super) fn syscall(process: &Process, task: &Arc<Task>) -> String {
    let Some(frame) = process.frame_of_sleeping(task) else {
        return String::from("running\n");
    };
    let mut text = match frame.syscall_number() as i32 {
        number if number >= 0 => {
            let mut text = number.to_string();
            for argument in frame.syscall_args() {
                let _ = write!(text, " {argument:#x}");
            }
            text
        }
        _ => String::from("-1"),
    };
    let _ = writeln!(text, " {:#x} {:#x}", frame.sp(), frame.pc());
    text
}

/// `/proc/<pid>/wchan`: what the thread sleeps in, by the name of its system
/// call as the kernel has no names for its functions, or 0.
pub(super) fn wait_channel(process: &Process, task: &Arc<Task>) -> String {
    process
        .frame_of_sleeping(task)
        .and_then(|frame| {
            let personality = task.user()?.personality();
            let call = personality.decode_syscall(frame.syscall_number(), frame.syscall_args());
            Some(call.ok()?.sysno.name().to_string())
        })
        .unwrap_or_else(|| String::from("0"))
}

/// `/proc/<pid>/stack`: the calls on the kernel stack of a thread that
/// sleeps, as addresses in the kernel.
pub(super) fn stack(process: &Process, task: &Arc<Task>) -> String {
    let words: Vec<u64> = process.with_threads(|threads| {
        // Only a thread in the list is sure to keep its stack.
        match threads.iter().any(|thread| Arc::ptr_eq(thread, task)) {
            true => report::stack(task).collect(),
            false => Vec::new(),
        }
    });
    let mut text = String::new();
    let hidden = hides_addresses();
    for call in calls::among(words.into_iter()) {
        let call = if hidden { 0 } else { call };
        let _ = writeln!(text, "[<0>] {call:#x}");
    }
    text
}

/// `/proc/<pid>/limits`.
pub(super) fn limits(process: &Process) -> String {
    const NAMES: [(&str, &str); RLIMIT_COUNT] = [
        ("Max cpu time", "seconds"),
        ("Max file size", "bytes"),
        ("Max data size", "bytes"),
        ("Max stack size", "bytes"),
        ("Max core file size", "bytes"),
        ("Max resident set", "bytes"),
        ("Max processes", "processes"),
        ("Max open files", "files"),
        ("Max locked memory", "bytes"),
        ("Max address space", "bytes"),
        ("Max file locks", "locks"),
        ("Max pending signals", "signals"),
        ("Max msgqueue size", "bytes"),
        ("Max nice priority", ""),
        ("Max realtime priority", ""),
        ("Max realtime timeout", "us"),
    ];
    let shown = |limit| match limit {
        RLIM_INFINITY => String::from("unlimited"),
        limit => format!("{limit}"),
    };
    let mut text = format!(
        "{:<25} {:<20} {:<20} {:<10}\n",
        "Limit", "Soft Limit", "Hard Limit", "Units"
    );
    for (resource, (name, unit)) in NAMES.iter().enumerate() {
        let Rlimit { rlim_cur, rlim_max } = process.rlimit(resource);
        let (soft, hard) = (shown(rlim_cur), shown(rlim_max));
        let _ = write!(text, "{name:<25} {soft:<20} {hard:<20} ");
        let _ = match *unit {
            "" => writeln!(text),
            unit => writeln!(text, "{unit:<10}"),
        };
    }
    text
}

/// The one-letter state that `stat` and `status` show of a thread, or of
/// one that has ended and left only its id. A new one that nobody has woken
/// yet does not wait: who sees it asleep may count on its being in a call.
pub(crate) fn state(process: &Process, task: Option<&Arc<Task>>) -> (char, &'static str) {
    let Some(task) = task else {
        return ('Z', "Z (zombie)");
    };
    if task
        .user()
        .is_some_and(|thread| thread.trace().is_standing())
    {
        return ('t', "t (tracing stop)");
    }
    if let crate::process::Life::Stopped(_) = process.life() {
        return ('T', "T (stopped)");
    }
    match task.state() {
        sched::State::Running | sched::State::Runnable => ('R', "R (running)"),
        sched::State::Blocked if !task.has_begun() => ('R', "R (running)"),
        sched::State::Blocked if task.waits_for_io() => ('D', "D (disk sleep)"),
        sched::State::Blocked => ('S', "S (sleeping)"),
        sched::State::Dead => ('X', "X (dead)"),
    }
}

/// An opening of `/proc/<pid>/mem`: the memory that the process had then.
/// Once nobody uses that any more, it is an empty file. Its protection holds
/// for everyone but who traces the thread.
pub(super) struct Memory {
    pub(super) mm: Weak<Mm>,
    pub(super) pid: Pid,
}

impl Memory {
    /// An opening of `mm`, which is that of process or thread `pid`.
    pub(super) fn of(mm: &Arc<Mm>, pid: Pid) -> Memory {
        let mm = Arc::downgrade(mm);
        Memory { mm, pid }
    }

    fn is_protected(&self, mm: &Arc<Mm>) -> bool {
        let traces = with_thread(self.pid, |_, thread| {
            let has_it = thread.live_mm().is_some_and(|own| Arc::ptr_eq(&own, mm));
            Ok(has_it && trace::is_traced_by_caller(thread))
        });
        !matches!(traces, Ok(true))
    }
}

/// An opening of `/proc/<pid>/pagemap`: a number for each page of the memory
/// that the process had then.
pub(super) struct PageMap {
    pub(super) mm: Weak<Mm>,
    pub(super) pid: Pid,
    /// Who administers the system may know where in memory the pages are.
    pub(super) shows_frames: bool,
}

/// How many bytes say what there is to know of one page.
const PER_PAGE: usize = size_of::<u64>();

impl PageMap {
    /// An opening of `mm`, which is that of process or thread `pid`.
    pub(super) fn of(mm: &Arc<Mm>, pid: Pid) -> PageMap {
        PageMap {
            mm: Arc::downgrade(mm),
            pid,
            shows_frames: capable(Capability::SysAdmin),
        }
    }
}

impl FileOps for PageMap {
    fn read(&self, _file: &OpenFile, buf: &mut [u8]) -> Result<usize> {
        self.read_at(0, buf)
    }

    fn write(&self, _file: &OpenFile, _buf: &[u8]) -> Result<usize> {
        Err(Errno::EINVAL)
    }

    fn size(&self) -> Option<u64> {
        Some(0)
    }

    fn seeks_addresses(&self) -> bool {
        true
    }

    /// Reads whole numbers only.
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        let Some(mm) = self.mm.upgrade() else {
            return Ok(0);
        };
        if !offset.is_multiple_of(PER_PAGE as u64) || !buf.len().is_multiple_of(PER_PAGE) {
            return Err(Errno::EINVAL);
        }
        let first = offset / PER_PAGE as u64;
        let left = (USER_END / PAGE_SIZE as u64).saturating_sub(first);
        let count = left.min((buf.len() / PER_PAGE) as u64) as usize;
        let buf = &mut buf[..count * PER_PAGE];
        // So many at a time that others do not wait for long to use the
        // address space.
        let mut entries = [0; 256];
        let mut start = VirtAddr::new(first * PAGE_SIZE as u64);
        for bytes in buf.chunks_mut(entries.len() * PER_PAGE) {
            let entries = &mut entries[..bytes.len() / PER_PAGE];
            mm.with(|space| space.page_map(start, self.shows_frames, entries));
            for (bytes, entry) in bytes.chunks_mut(PER_PAGE).zip(&*entries) {
                bytes.copy_from_slice(&entry.to_ne_bytes());
            }
            start = VirtAddr::new(start.as_u64() + (entries.len() * PAGE_SIZE) as u64);
        }
        Ok(buf.len())
    }

    fn poll(&self, _file: &OpenFile) -> PollEvents {
        PollEvents::IN | PollEvents::OUT | PollEvents::RDNORM | PollEvents::WRNORM
    }
}

/// What a copy of `copied` bytes of a buffer of `len` from or to `mm` says.
/// It fails only when it got nowhere in memory that a thread still runs in.
/// Once the last thread has left, its mappings go before the memory itself.
fn reached(mm: &Mm, copied: usize, len: usize) -> Result<usize> {
    match copied {
        0 if len != 0 && mm.has_threads() => Err(Errno::EIO),
        copied => Ok(copied),
    }
}

impl FileOps for Memory {
    fn read(&self, _file: &OpenFile, buf: &mut [u8]) -> Result<usize> {
        self.read_at(0, buf)
    }

    fn write(&self, _file: &OpenFile, buf: &[u8]) -> Result<usize> {
        self.write_at(0, buf)
    }

    fn size(&self) -> Option<u64> {
        Some(0)
    }

    fn seeks_addresses(&self) -> bool {
        true
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        match self.mm.upgrade() {
            Some(mm) => {
                let read = memory::peek(&mm, offset, buf, self.is_protected(&mm));
                reached(&mm, read, buf.len())
            }
            None => Ok(0),
        }
    }

    fn write_at(&self, offset: u64, buf: &[u8]) -> Result<usize> {
        match self.mm.upgrade() {
            Some(mm) => {
                let written = memory::poke(&mm, offset, buf, self.is_protected(&mm));
                reached(&mm, written, buf.len())
            }
            None => Ok(0),
        }
    }

    fn poll(&self, _file: &OpenFile) -> PollEvents {
        PollEvents::IN | PollEvents::OUT | PollEvents::RDNORM | PollEvents::WRNORM
    }
}
