//! Signals: generation, the pending sets, delivery on the way back to user
//! mode, the default actions, job-control stops, and the waits a signal
//! interrupts.
//!
//! A signal is generated into the pending set of a thread (`tkill`, faults)
//! or of its process (`kill`). Generation acts on `SIGKILL`, `SIGCONT` and
//! the stop signals at once, the way Linux does, and wakes one thread that
//! does not block the signal. That thread takes it on its way back to user
//! mode, in `deliver`: it ignores it, stops, ends the process, or builds
//! the personality's signal frame for the handler.

use alloc::{collections::VecDeque, sync::Arc, vec::Vec};
use core::{
    num::NonZeroUsize,
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};

use abi::{
    native::translation::INTERRUPTED, Errno, KernelSigaction, Pod, SigactionFlags, SigaltStack,
    Siginfo, Signal, Sysno,
};
use cred::{Cred, OVERFLOW_ID};
use klog::RateLimit;
use landlock::Scope;
use vfs::PollEvents;

use super::{
    coredump, current, exit, group,
    limits::{Counted, SIGNALS},
    rest::{self, GoesOn},
    timers::{next_shot, record::Sent, Shot},
    trace, translation, with_thread, Current, Group, Life, Notice, Pid, Process, Thread,
    ThreadSignals, NSIG, SS_DISABLE,
};
use crate::{
    arch::{CurrentArch, SignalDelivery, TrapFrame, User, UserFrame},
    cgroup::memory,
    exec::HOST_PERSONALITY,
    kexec::memory::list_of,
    kprintln, log,
    mm::VirtAddr,
    sched::{self, Split, Task, WaitQueue},
    sync::{Show, SignedLock, SpinLock},
    syscall,
    time::{
        self,
        wall::{self, End},
        Instant,
    },
};

pub const SIG_DFL: u64 = 0;
pub const SIG_IGN: u64 = 1;

/// `si_code` values.
pub const SI_USER: i32 = 0;
pub const SI_KERNEL: i32 = 0x80;
pub const SI_QUEUE: i32 = -1;
pub const SI_TIMER: i32 = -2;
pub const SI_SIGIO: i32 = -5;
pub const SI_TKILL: i32 = -6;
/// Why a signal that `F_SETSIG` chose came.
pub const POLL_IN: i32 = 1;
pub const POLL_OUT: i32 = 2;
pub const POLL_MSG: i32 = 3;
pub const POLL_ERR: i32 = 4;
pub const POLL_PRI: i32 = 5;
pub const POLL_HUP: i32 = 6;
pub const CLD_EXITED: i32 = 1;
pub const CLD_KILLED: i32 = 2;
pub const CLD_DUMPED: i32 = 3;
pub const CLD_TRAPPED: i32 = 4;
pub const CLD_STOPPED: i32 = 5;
pub const CLD_CONTINUED: i32 = 6;
pub const SEGV_MAPERR: i32 = 1;
pub const SEGV_ACCERR: i32 = 2;
pub const BUS_ADRALN: i32 = 1;
pub const BUS_ADRERR: i32 = 2;
#[cfg(target_arch = "aarch64")]
pub const ILL_ILLOPC: i32 = 1;
#[cfg(target_arch = "x86_64")]
pub const ILL_ILLOPN: i32 = 2;
#[cfg(target_arch = "x86_64")]
pub const FPE_INTDIV: i32 = 1;
pub const FPE_FLTDIV: i32 = 3;
pub const FPE_FLTOVF: i32 = 4;
pub const FPE_FLTUND: i32 = 5;
pub const FPE_FLTRES: i32 = 6;
pub const FPE_FLTINV: i32 = 7;
#[cfg(target_arch = "aarch64")]
pub const FPE_FLTUNK: i32 = 14;
pub const TRAP_BRKPT: i32 = 1;
pub const TRAP_TRACE: i32 = 2;
pub const TRAP_HWBKPT: i32 = 4;

pub const SS_ONSTACK: i32 = 1;
const SS_AUTODISARM: i32 = 1 << 31;

/// Signal `signal`'s bit in a set.
pub const fn bit(signal: Signal) -> u64 {
    1 << (signal.0 - 1)
}

/// `SIGKILL` and `SIGSTOP` can be neither caught nor blocked.
pub const UNBLOCKABLE: u64 = bit(Signal::SIGKILL) | bit(Signal::SIGSTOP);
const STOP_SIGNALS: u64 =
    bit(Signal::SIGSTOP) | bit(Signal::SIGTSTP) | bit(Signal::SIGTTIN) | bit(Signal::SIGTTOU);
/// Signals a fault raises; they go before any other pending signal.
const SYNCHRONOUS: u64 = bit(Signal::SIGSEGV)
    | bit(Signal::SIGBUS)
    | bit(Signal::SIGILL)
    | bit(Signal::SIGTRAP)
    | bit(Signal::SIGFPE)
    | bit(Signal::SIGSYS);
const CORE_DUMPING: u64 = SYNCHRONOUS
    | bit(Signal::SIGQUIT)
    | bit(Signal::SIGABRT)
    | bit(Signal::SIGXCPU)
    | bit(Signal::SIGXFSZ);
const IGNORED_BY_DEFAULT: u64 =
    bit(Signal::SIGCHLD) | bit(Signal::SIGCONT) | bit(Signal::SIGURG) | bit(Signal::SIGWINCH);
/// Real-time signals queue each instance; the others collapse into one.
const FIRST_REALTIME: u32 = 32;

/// Whether `number` is a signal number.
pub fn valid(number: u32) -> bool {
    (1..=NSIG as u32).contains(&number)
}

/// Whether the positive codes of a signal are its own, as those of
/// `SIGSEGV` tell kinds of faults, and not the `POLL_*` of a file.
pub fn has_own_codes(number: u32) -> bool {
    matches!(
        Signal(number),
        Signal::SIGILL
            | Signal::SIGTRAP
            | Signal::SIGBUS
            | Signal::SIGFPE
            | Signal::SIGSEGV
            | Signal::SIGCHLD
            | Signal::SIGSYS
    )
}

/// How to restart a system call that a signal interrupted, as Linux's
/// `-ERESTART*` codes say.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Restart {
    /// Restart unless a handler without `SA_RESTART` runs
    /// (`ERESTARTSYS`): reads, writes, `wait4`, `futex`.
    Sys,
    /// Restart whatever runs (`ERESTARTNOINTR`): attaching to a thread in
    /// `execve`.
    Always,
    /// Restart only when no handler runs (`ERESTARTNOHAND`): `ppoll`,
    /// `rt_sigsuspend`, `pause`.
    NoHandler,
    /// Go on through `restart_syscall` when no handler runs
    /// (`ERESTART_RESTARTBLOCK`): a call with a relative timeout, which would
    /// have all of it again if it were made anew.
    Resume(Resume),
    /// Never restart, even after a stop (`EINTR`): `epoll_wait`.
    Never,
    /// All programs came to rest, and nothing else interrupted the call. The
    /// program is not to see any of that. So the kernel makes the call again
    /// itself, and no filter sees it a second time. A signal that comes before
    /// that finds a call that restarts [`as before`](Rested::before).
    Rested(Rested),
}

/// A call that is made again once programs go on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rested {
    pub like: Like,
    pub left: Left,
}

/// The [`Restart`] of the same name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Like {
    Sys,
    Always,
    NoHandler,
    Resume(Resume),
    Never,
}

/// What is left of a call that goes on, unlike one that a signal interrupts.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Left {
    /// When one that is [`Like::Never`] gives up. Made anew, it would wait all
    /// of its timeout again.
    pub until: Option<Instant>,
    /// How much of what it is to move has moved, which the thread is about to
    /// return: bytes, or whatever else the call counts.
    pub done: u64,
    /// For `sendmmsg` and `recvmmsg`, whose last message in `done` has moved
    /// in part: how many bytes of it. That one goes on.
    pub part: u32,
    /// For `recvmsg` and `recvmmsg`, which write over that in the header.
    pub room: Option<Room>,
    /// When it began, for one that has more than one deadline or looks at the
    /// time only in between.
    pub began: Option<Instant>,
    /// For `io_uring_enter`, which ends with the first timeout of its ring.
    pub timeouts: Option<Timeouts>,
}

/// How many timeouts of a ring had ended when a call began.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Timeouts {
    /// The address of the ring, which may be gone.
    pub ring: NonZeroUsize,
    pub ended: u64,
}

/// How much room a receiver has for the sender's name and for control
/// messages.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Room {
    pub name: u32,
    pub control: u64,
}

impl Rested {
    /// One that has moved nothing.
    pub fn new(like: Like) -> Rested {
        let left = Left::default();
        Rested { like, left }
    }

    /// How a signal finds the call. `None` for one that has moved something,
    /// which returns that.
    fn before(self) -> Option<Restart> {
        if self.left.done > 0 {
            return None;
        }
        Some(match self.like {
            Like::Sys => Restart::Sys,
            Like::Always => Restart::Always,
            Like::NoHandler => Restart::NoHandler,
            Like::Resume(call) => Restart::Resume(call),
            Like::Never => Restart::Never,
        })
    }
}

/// What `restart_syscall` goes on with, until the time the call was to end.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Resume {
    Sleep {
        until: Instant,
        /// Where the time goes that is left once a handler ends the sleep, or 0.
        remaining: u64,
    },
    /// The same on a clock of CPU time, until that reads `until`.
    CpuSleep {
        clock: i32,
        until: Duration,
        remaining: u64,
    },
    Poll {
        fds: u64,
        count: u64,
        until: Instant,
    },
    Futex {
        address: u64,
        is_private: bool,
        expected: u32,
        until: Instant,
    },
}

/// What a thread has of a call that was interrupted.
#[derive(Clone, Copy, Debug)]
pub enum Kept {
    /// For `restart_syscall`.
    Resume(Resume),
    /// While the kernel makes one again after a rest, what is left of that.
    /// Here `done` is in bytes, those of the message that goes on for a call
    /// that counts messages.
    Left(Left),
}

impl Restart {
    /// For a call on a socket that waits until `deadline`, if its timeout
    /// gives it one. Restarted, it would wait the whole timeout again.
    pub fn unless_timed(deadline: Option<Instant>) -> Restart {
        match deadline {
            Some(_) => Restart::Never,
            None => Restart::Sys,
        }
    }

    /// The same for a call that only a rest interrupted, which had `until`
    /// then.
    fn after_rest(self, until: Option<Instant>) -> Restart {
        let like = match self {
            Restart::Sys => Like::Sys,
            Restart::Always => Like::Always,
            Restart::NoHandler => Like::NoHandler,
            Restart::Resume(call) => Like::Resume(call),
            Restart::Never => Like::Never,
            Restart::Rested(_) => return self,
        };
        let left = Left {
            until,
            ..Left::default()
        };
        Restart::Rested(Rested { like, left })
    }

    /// How a signal finds the call, if that has not returned.
    pub fn before_rest(self) -> Option<Restart> {
        match self {
            Restart::Rested(rested) => rested.before(),
            Restart::Sys
            | Restart::Always
            | Restart::NoHandler
            | Restart::Resume(_)
            | Restart::Never => Some(self),
        }
    }
}

/// What became of a signal that was sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fate {
    Queued,
    /// The receiver ignores it, until it says otherwise.
    Ignored,
    /// Nobody will take it, whatever the receiver says: it ends or is spared,
    /// or the signal has ended it.
    Lost,
}

/// The signals sent to a thread or a process that it has not taken yet.
#[derive(Default)]
pub struct Pending {
    set: u64,
    closed: bool,
    /// What they say, but for one that is past the limit of its receiver.
    queue: VecDeque<Queued>,
    /// The threads of the receiver that are making another process.
    makers: Vec<Maker>,
}

/// A thread that is making a process, which a signal to all of a group cannot
/// find yet.
struct Maker {
    tid: Pid,
    /// The signals that came for the processes of the group, or for every
    /// process, since the thread began.
    relayed: u64,
    /// The new process is in the table, and gets the next ones itself.
    published: bool,
}

struct Queued {
    message: Message,
    place: Place,
}

/// What a signal takes of the `RLIMIT_SIGPENDING` of its receiver.
enum Place {
    /// Nothing. A set holds one standard signal of each kind, and that of a
    /// timer is counted with the timer.
    Free,
    Counted {
        _held: Counted,
    },
    /// There is none left.
    Full,
}

impl Queued {
    fn new(message: Message, receiver: &Process) -> Queued {
        let place = if message.signal().0 < FIRST_REALTIME || message.shot.is_some() {
            Place::Free
        } else if let Some(_held) = receiver.count_signal() {
            Place::Counted { _held }
        } else {
            Place::Full
        };
        Queued { message, place }
    }

    /// Whether the signal arrives even when what it says does not.
    fn arrives_bare(&self) -> bool {
        let is_sent_by_kill = self.message.info.si_code == SI_USER;
        let is_standard = self.message.signal().0 < FIRST_REALTIME;
        self.message.shot.is_none() && (is_standard || is_sent_by_kill)
    }
}

impl Show for Pending {
    /// The set.
    type Sign = AtomicU64;

    #[inline(always)]
    fn show(&self, sign: &AtomicU64) {
        sign.store(self.set, Ordering::Release);
    }
}

impl Pending {
    pub fn set(&self) -> u64 {
        self.set
    }

    /// What waits, but for the signals that no timer in `sent` waits for: those
    /// of a timer that is gone are for nobody. One without a message has that of
    /// [`info`].
    fn messages<'a>(&'a self, sent: &'a Sent) -> impl Iterator<Item = Message> + Clone + 'a {
        // Without `..`, as whoever adds a field has to see to it here.
        let Pending {
            set,
            queue,
            // It is the receiver's that ends.
            closed: _,
            // No thread makes a process.
            makers: _,
        } = self;
        let queued = queue.iter().map(|one| one.message);
        let has_message = queued.clone().fold(0, |has, one| has | bit(one.signal()));
        let bare = set & !has_message;
        let bare = (1..=NSIG as u32).filter(move |&number| bare & bit(Signal(number)) != 0);
        let bare = bare.map(|number| info(Signal(number), SI_USER).into());
        queued
            .filter(|one| one.shot.is_none_or(|shot| sent.takes(shot)))
            .chain(bare)
    }

    /// Detaches the queue so its charges can be dropped outside the lock.
    /// A sender that found the receiver before it exited may still arrive.
    pub(super) fn close(&mut self) -> Self {
        core::mem::replace(
            self,
            Self {
                closed: true,
                ..Self::default()
            },
        )
    }

    /// Checks that the queue is still open before charging the receiver.
    fn send(&mut self, message: Message, receiver: &Process) -> Result<Fate, Errno> {
        if self.closed {
            return Ok(Fate::Lost);
        }
        self.add(Queued::new(message, receiver))?;
        self.relay(&message);
        Ok(Fate::Queued)
    }

    /// Keeps a signal to several processes for those that threads of this one
    /// are making.
    fn relay(&mut self, message: &Message) {
        let signal = bit(message.signal());
        let undone = match signal {
            _ if !message.wide => return,
            _ if signal & STOP_SIGNALS != 0 => bit(Signal::SIGCONT),
            _ if signal == bit(Signal::SIGCONT) => STOP_SIGNALS,
            _ => 0,
        };
        for maker in self.makers.iter_mut().filter(|maker| !maker.published) {
            maker.relayed = maker.relayed & !undone | signal;
        }
    }

    /// The process that thread `tid` makes is in the table from here on.
    pub(super) fn published(&mut self, tid: Pid) {
        if let Some(maker) = self.makers.iter_mut().find(|maker| maker.tid == tid) {
            maker.published = true;
        }
    }

    /// Adds a signal; a standard one already pending absorbs it. That of a
    /// timer, which has only one, is queued whatever is there. `EAGAIN` for a
    /// real-time signal there is no place for, unless `kill` sent it: that
    /// arrives without saying who did.
    fn add(&mut self, one: Queued) -> Result<(), Errno> {
        let signal = one.message.signal();
        let absorbs = signal.0 < FIRST_REALTIME && one.message.shot.is_none();
        if absorbs && self.set & bit(signal) != 0 {
            return Ok(());
        }
        let fits = !matches!(one.place, Place::Full) && self.queue.try_reserve(1).is_ok();
        if fits {
            self.queue.push_back(one);
        } else if !one.arrives_bare() {
            return Err(Errno::EAGAIN);
        }
        self.set |= bit(signal);
        Ok(())
    }

    /// Adds the signal of `info` again, which was taken and not acted on.
    pub(super) fn put_back(&mut self, info: Siginfo) {
        let (message, place) = (info.into(), Place::Free);
        let _ = self.add(Queued { message, place });
    }

    /// Takes the lowest pending signal outside `blocked`, a fault first.
    fn take(&mut self, blocked: u64) -> Option<Message> {
        let ready = self.set & !blocked;
        if ready == 0 {
            return None;
        }
        let pick = if ready & SYNCHRONOUS != 0 {
            ready & SYNCHRONOUS
        } else {
            ready
        };
        let signal = Signal(pick.trailing_zeros() + 1);
        let queued = |one: &Queued| one.message.signal() == signal;
        match self.queue.iter().position(queued) {
            Some(index) => Some(self.remove(index)),
            None => {
                self.set &= !bit(signal);
                Some(info(signal, SI_USER).into())
            }
        }
    }

    fn remove(&mut self, index: usize) -> Message {
        let message = self.queue.remove(index).expect("index in range").message;
        let signal = message.signal();
        let same = |other: &Queued| other.message.signal() == signal;
        if !self.queue.iter().any(same) {
            self.set &= !bit(signal);
        }
        message
    }

    /// Drops `signals`, and adds those of timers to `shots`.
    fn discard(&mut self, signals: u64, shots: &mut Vec<Message>) {
        if self.set & signals != 0 {
            self.set &= !signals;
            self.queue.retain(|Queued { message, .. }| {
                let dropped = bit(message.signal()) & signals != 0;
                if dropped && message.shot.is_some() {
                    shots.push(*message);
                }
                !dropped
            });
        }
    }

    /// Drops the one signal `shot`; reports whether it was there.
    fn forget(&mut self, shot: Shot) -> bool {
        let sent = |one: &Queued| one.message.shot == Some(shot);
        let found = self.queue.iter().position(sent);
        found.map(|index| self.remove(index)).is_some()
    }
}

/// The signals that wait in what `of` finds behind `lock`, in the form that
/// the next kernel reads.
pub(super) fn recorded<T: Show>(
    lock: &SignedLock<T>,
    of: impl Fn(&T) -> &Pending,
    sent: &Sent,
) -> Result<Vec<handover::parts::Signal>, Errno> {
    loop {
        let count = of(&lock.lock()).messages(sent).count();
        let mut signals = list_of(count)?;
        let state = lock.lock();
        let messages = of(&state).messages(sent);
        if messages.clone().count() <= signals.capacity() {
            signals.extend(messages.map(|message| message.recorded()));
            return Ok(signals);
        }
    }
}

/// Whether [`arrived`] makes these `signals`, as far as it is up to them.
pub(super) fn are_there(signals: &[handover::parts::Signal]) -> bool {
    signals.iter().all(|signal| info_left(signal).is_some())
}

/// The opposite of [`recorded`], for a receiver of the user `uid`. The limit
/// on signals that wait keeps none of them out, as it let them in before. None
/// for a signal that there is not.
pub(super) fn arrived(signals: &[handover::parts::Signal], uid: u32) -> Option<Pending> {
    let mut pending = Pending::default();
    for signal in signals {
        let message = Message::arrived(signal)?;
        let is_free = message.signal().0 < FIRST_REALTIME || message.shot.is_some();
        let place = match is_free {
            true => Place::Free,
            false => Place::Counted {
                _held: SIGNALS.count(uid, u64::MAX)?,
            },
        };
        pending.add(Queued { message, place }).ok()?;
    }
    Some(pending)
}

/// Tells the timers of `process` which of the signals that wait in `pending` is
/// theirs.
pub(super) fn tell_timers(process: &Process, pending: &Pending) {
    for Queued { message, .. } in &pending.queue {
        if let Some(shot) = message.shot {
            process.wait_for_shot(message.info._sifields[0] as i32, shot);
        }
    }
}

/// The calling thread makes a process. A signal to all processes of its group
/// comes to the thread before it begins, or to the new process as well.
///
/// Whoever sends one goes over the table of processes under its lock, and the
/// new process enters the table under the same lock. So it is there for a
/// sender that comes after, and one that came before has left the signal with
/// this process, along with its own.
pub(super) struct Making<'a> {
    thread: &'a Thread,
}

impl Making<'_> {
    /// Begins, unless the thread has a signal to take first. The call starts
    /// again after that.
    pub fn begin(thread: &Thread) -> Result<Making<'_>, Errno> {
        {
            let mut pending = thread.process().pending.lock();
            (pending.makers.try_reserve(1)).map_err(|_| Errno::ENOMEM)?;
            pending.makers.push(Maker {
                tid: thread.tid(),
                relayed: 0,
                published: false,
            });
        }
        let making = Making { thread };
        match has_arrived() {
            true => Err(interrupted(Restart::Always)),
            false => Ok(making),
        }
    }

    /// Sends the signals that came meanwhile to `process`, which is made. As
    /// on Linux, they do not say who sent them.
    pub fn finish(self, process: &Arc<Process>) {
        let mut left = self.end();
        while left != 0 {
            let signal = Signal(left.trailing_zeros() + 1);
            left &= left - 1;
            // Whoever sent one that cannot be blocked could reach the
            // process, be it the first of its namespace or not.
            let code = match UNBLOCKABLE & bit(signal) {
                0 => SI_USER,
                _ => SI_KERNEL,
            };
            let _ = send_process(process, info(signal, code));
        }
    }

    /// Nothing is kept for the thread any more. Returns what was.
    fn end(&self) -> u64 {
        let makers = &mut self.thread.process().pending.lock().makers;
        let ours = |maker: &Maker| maker.tid == self.thread.tid();
        let place = makers.iter().position(ours);
        place.map_or(0, |place| makers.swap_remove(place).relayed)
    }
}

impl Drop for Making<'_> {
    fn drop(&mut self) {
        self.end();
    }
}

/// The `siginfo_t` of `left`. None if there is no such signal.
fn info_left(left: &handover::parts::Signal) -> Option<Siginfo> {
    let info = Siginfo::read_from(&left.info)?;
    let is_signal = (1..=NSIG as u32).contains(&signal_of(&info).0);
    is_signal.then_some(info)
}

fn signal_of(info: &Siginfo) -> Signal {
    Signal(info.si_signo as u32)
}

/// What a process's signal head announces when a signal is queued.
const QUEUED: PollEvents = PollEvents(PollEvents::IN.0 | PollEvents::RDNORM.0);

/// A `siginfo_t` with the header and nothing else.
pub fn info(signal: Signal, code: i32) -> Siginfo {
    let mut info = Siginfo::zeroed();
    info.si_signo = signal.0 as i32;
    info.si_code = code;
    info
}

/// The `siginfo_t` of a signal a process sent: `kill`, `tgkill`.
pub fn info_from(signal: Signal, code: i32, pid: Pid, uid: u32) -> Siginfo {
    let mut info = info(signal, code);
    info._sifields[0] = pid_uid(pid, uid);
    info
}

/// The `siginfo_t` of a `SIGCHLD`: the child, and its status or signal.
pub fn info_child(signal: Signal, code: i32, pid: Pid, uid: u32, status: i32) -> Siginfo {
    let mut info = info_from(signal, code, pid, uid);
    info._sifields[1] = status as u32 as u64;
    info
}

/// The `siginfo_t` of a fault at `address`.
pub fn info_fault(signal: Signal, code: i32, address: u64) -> Siginfo {
    let mut info = info(signal, code);
    info._sifields[0] = address;
    info
}

/// `si_pid` and `si_uid`, which share the first word of the union.
pub fn pid_uid(pid: Pid, uid: u32) -> u64 {
    u64::from(pid as u32) | (u64::from(uid) << 32)
}

/// Whether `info` says which process sent it, rather than a timer or a
/// fault.
fn names_sender(info: &Siginfo) -> bool {
    match info.si_code {
        SI_KERNEL | SI_TIMER | SI_SIGIO => false,
        code => code <= 0 || info.si_signo == Signal::SIGCHLD.0 as i32,
    }
}

/// A signal on its way: its `siginfo_t`, with ids as the kernel has them.
#[derive(Clone, Copy)]
pub struct Message {
    info: Siginfo,
    /// The caller made the `siginfo_t` up, and the pid in it is whatever it
    /// says to the receiver.
    claimed: bool,
    /// Which one it is of the timer that sent it.
    shot: Option<Shot>,
    /// It goes to a process as one of several.
    wide: bool,
}

impl From<Siginfo> for Message {
    fn from(info: Siginfo) -> Message {
        Message {
            info,
            claimed: false,
            shot: None,
            wide: false,
        }
    }
}

impl Message {
    fn recorded(&self) -> handover::parts::Signal {
        let Message {
            info,
            claimed,
            shot,
            // For processes that are being made, of which there is none.
            wide: _,
        } = self;
        handover::parts::Signal {
            info: info.as_bytes().try_into().expect("the size of siginfo_t"),
            is_claimed: *claimed,
            is_of_timer: shot.is_some(),
        }
    }

    /// The opposite of [`Message::recorded`]. None if there is no such signal.
    fn arrived(left: &handover::parts::Signal) -> Option<Message> {
        // Without `..`, as whoever adds a field has to see to it here.
        let handover::parts::Signal {
            info: _,
            is_claimed,
            is_of_timer,
        } = left;
        Some(Message {
            info: info_left(left)?,
            claimed: *is_claimed,
            shot: is_of_timer.then(next_shot),
            wide: false,
        })
    }

    /// `info`, which the caller made up.
    pub fn claimed(mut info: Siginfo) -> Message {
        let names = super::user_ns();
        if !names.is_initial() && names_sender(&info) {
            let uid = (info._sifields[0] >> 32) as u32;
            let uid = names.global_uid(uid).unwrap_or(OVERFLOW_ID);
            info._sifields[0] = pid_uid(info._sifields[0] as Pid, uid);
        }
        Message {
            info,
            claimed: true,
            shot: None,
            wide: false,
        }
    }

    /// The signal for one of several processes, which is for those that it is
    /// making as well.
    pub fn to_several(self) -> Message {
        Message { wide: true, ..self }
    }

    fn signal(&self) -> Signal {
        signal_of(&self.info)
    }

    /// The signal with the ids in it as `target` knows them, and whether it
    /// comes from the kernel or from outside the target's pid namespace,
    /// whoever it says sent it.
    fn addressed_to(mut self, target: &Process) -> (Message, bool) {
        let info = &mut self.info;
        if !names_sender(info) {
            let forced = info.si_code == SI_KERNEL;
            return (self, forced);
        }
        let (mut pid, mut uid) = (info._sifields[0] as Pid, (info._sifields[0] >> 32) as u32);
        target.with_cred(|cred| {
            if !cred.user_ns.is_initial() {
                uid = cred.user_ns.shown_uid(uid);
            }
        });
        let ns = target.pid_ns();
        let mut from_outside = false;
        if !ns.is_initial() {
            let sender = match self.claimed {
                true => current().process().pid(),
                false => pid,
            };
            match (ns.number(sender), self.claimed) {
                (None, _) => {
                    pid = 0;
                    from_outside = true;
                }
                (Some(_), true) => {}
                (Some(number), false) => pid = number,
            }
        }
        info._sifields[0] = pid_uid(pid, uid);
        (self, from_outside)
    }
}

/// What taking a signal does.
#[derive(Clone, Copy)]
enum Action {
    Ignore,
    Terminate { core: bool },
    Stop,
    Handler(KernelSigaction),
}

fn action(process: &Process, signal: Signal) -> Action {
    let action = process.signal_handlers().action(signal);
    match action.sa_handler {
        SIG_IGN => Action::Ignore,
        // A kill or stop is here only if it goes through all the same.
        SIG_DFL if process.spared() && UNBLOCKABLE & bit(signal) == 0 => Action::Ignore,
        SIG_DFL if IGNORED_BY_DEFAULT & bit(signal) != 0 => Action::Ignore,
        SIG_DFL if STOP_SIGNALS & bit(signal) != 0 => Action::Stop,
        SIG_DFL => Action::Terminate {
            core: CORE_DUMPING & bit(signal) != 0,
        },
        _ => Action::Handler(action),
    }
}

/// Whether the caller may send `signal` to `target`: to itself, to a
/// process of its user, with `CAP_KILL` to any. `SIGCONT` also reaches any
/// process in the caller's session. A Landlock domain may keep any of them
/// from the others.
pub fn may_signal(target: &Process, signal: Signal) -> bool {
    may_signal_one(target, &target.cred(), signal)
}

/// [`may_signal`] for one thread, which may be in another domain than the
/// first of its process, or have another user.
pub fn may_signal_thread(target: &Thread, signal: Signal) -> bool {
    may_signal_one(target.process(), &target.own_cred(), signal)
}

fn may_signal_one(target: &Process, theirs: &Cred, signal: Signal) -> bool {
    let current = current();
    let sender = current.process();
    if core::ptr::eq(&**sender, target) {
        return true;
    }
    let caller = super::cred();
    let in_session = signal == Signal::SIGCONT && sender.group().sid == target.group().sid;
    caller.may_signal(theirs) || in_session && caller.reaches(theirs, Scope::LANDLOCK_SCOPE_SIGNAL)
}

/// Whether a signal sent to `process` does nothing unless it is blocked or
/// a tracer sees it.
pub fn ignores(process: &Process, signal: Signal) -> bool {
    matches!(action(process, signal), Action::Ignore)
}

/// Sends `message` to `process` as a whole: `kill`.
pub fn send_process(process: &Arc<Process>, message: impl Into<Message>) -> Result<(), Errno> {
    generate(process, None, message.into()).map(|_| ())
}

/// Sends the signal `shot` of a timer of `process` to it, or to one thread.
/// An error if there is no memory to queue it.
pub(super) fn send_shot(
    process: &Arc<Process>,
    thread: Option<&Arc<Task>>,
    info: Siginfo,
    shot: Shot,
) -> Result<Fate, Errno> {
    let message = Message {
        shot: Some(shot),
        ..info.into()
    };
    generate(process, thread, message)
}

/// Takes back the signal `shot` of a timer of `process`, if it is pending.
pub(super) fn forget_shot(process: &Process, shot: Shot) {
    if process.pending.lock().forget(shot) {
        return;
    }
    process.with_threads(|threads| {
        let users = threads.iter().filter_map(|task| task.user());
        for thread in users {
            thread.with_signals(|signals| signals.pending.forget(shot));
        }
    });
}

/// Sends `message` to one thread: `tgkill`, and faults.
pub fn send_thread(task: &Arc<Task>, message: impl Into<Message>) -> Result<(), Errno> {
    let thread = task.user().expect("a signal goes to a user thread");
    generate(thread.process(), Some(task), message.into()).map(|_| ())
}

/// Sends `message` to every process in `group`, whoever calls.
pub fn send_to_group(group: Group, message: impl Into<Message>) {
    let message = message.into().to_several();
    group::for_each_in(group.pgid, |process| {
        if process.group() == group {
            let _ = send_process(process, message);
        }
    });
}

/// Sends `message` to every process in group `pgid` that the caller may
/// signal; `ESRCH` if there is none, `EPERM` if it may signal none.
/// No `message` sends nothing and only checks. A process that has ended is
/// there until its parent reaps it, and takes a signal without effect.
pub fn send_group(pgid: Pid, message: Option<Message>) -> Result<(), Errno> {
    let signal = message.map_or(Signal(0), |message| message.signal());
    let message = message.map(Message::to_several);
    let (mut found, mut sent, mut result) = (false, false, Ok(()));
    group::for_each_in(pgid, |process| {
        found = true;
        if !may_signal(process, signal) {
            return;
        }
        sent = true;
        if let Some(Err(err)) = message.map(|message| send_process(process, message)) {
            result = Err(err);
        }
    });
    match (found, sent) {
        (false, _) => Err(Errno::ESRCH),
        (true, false) => Err(Errno::EPERM),
        (true, true) => result,
    }
}

/// `kill(-1, ...)`: every process in the caller's pid namespace, but its
/// first and the caller, that the caller may signal. `ESRCH` when there is
/// no other, not even one to be reaped.
pub fn send_all(message: Option<Message>) -> Result<(), Errno> {
    let current = current();
    let caller = current.process();
    let message = message.map(Message::to_several);
    let mut others = false;
    super::for_each(|process| {
        if process.identity().shown(caller.pid_ns()) > pids::REAPER && process.pid() != caller.pid()
        {
            others = true;
            let allowed = |message: &Message| may_signal(process, message.signal());
            if let Some(message) = message.filter(allowed) {
                let _ = send_process(process, message);
            }
        }
    });
    if others {
        Ok(())
    } else {
        Err(Errno::ESRCH)
    }
}

/// Raises a fault signal in the calling thread. A fault the thread blocks
/// or ignores still ends it, as on Linux: the action goes back to the
/// default and the signal is unblocked.
pub fn force(info: Siginfo) {
    let current = current();
    let signal = signal_of(&info);
    let handlers = current.process().signal_handlers();
    let blocked = current
        .thread()
        .with_signals(|signals| signals.mask & bit(signal) != 0);
    let action = handlers.action(signal).sa_handler;
    // A tracer may see to it that the process goes on.
    let traced = current.thread().trace().is_attached();
    if (blocked || action == SIG_IGN || action == SIG_DFL) && !traced {
        current.process().spared.store(false, Ordering::Relaxed);
    }
    if blocked || action == SIG_IGN {
        handlers.set_action(signal, KernelSigaction::zeroed());
        current
            .thread()
            .with_signals(|signals| signals.mask &= !bit(signal));
    }
    let _ = generate(current.process(), Some(current.task()), info.into());
}

/// Raises the signal in `info` for what the instruction did that `frame` is
/// at. A translator gets to see whose fault it is first, and a fault that it
/// is not ready for ends the process. What is no fault, for want of memory or
/// because a tracer asked for it, it does not hear of.
pub fn fault(frame: &mut TrapFrame, info: Siginfo) {
    let signal = signal_of(&info);
    let told = {
        let current = current();
        let thread = current.thread();
        let is_fault = match signal {
            Signal::SIGKILL => false,
            Signal::SIGTRAP => !thread.trace().is_attached(),
            _ => true,
        };
        match thread.is_translated() && is_fault {
            true => Some(translation::fault(frame, thread, info)),
            false => None,
        }
    };
    match told {
        None => force(info),
        Some(Ok(())) => {}
        Some(Err(_)) => {
            report_fault(frame, current().process(), signal, &info);
            die(frame, info)
        }
    }
}

/// Raises the signal of `info` for a program that is translated, if it is one
/// that comes of what a program does.
pub fn force_for_program(info: Siginfo) -> Result<(), Errno> {
    let signal = signal_of(&info);
    if !valid(signal.0) || SYNCHRONOUS & bit(signal) == 0 {
        return Err(Errno::EINVAL);
    }
    force(info);
    Ok(())
}

/// Acts on a new signal and queues it. `thread` is the target thread of a
/// thread-directed signal.
fn generate(
    process: &Arc<Process>,
    thread: Option<&Arc<Task>>,
    message: Message,
) -> Result<Fate, Errno> {
    let (message, forced) = message.addressed_to(process);
    let signal = message.signal();
    // The system ends with process 1, which a tracer still gets to stop.
    let passes = forced && (process.pid != 1 || signal == Signal::SIGSTOP);
    if UNBLOCKABLE & bit(signal) != 0 && process.spared() && !passes {
        return Ok(Fate::Lost);
    }
    let mut continued = None;
    if signal == Signal::SIGCONT {
        // Before it counts, so that a thread that takes a stop signal after
        // all sees an old count.
        discard(process, STOP_SIGNALS);
    }
    let traced = {
        let mut state = process.state.lock();
        if matches!(state.life, Life::Exiting(_) | Life::Zombie(_)) {
            if signal == Signal::SIGKILL {
                if let Some(dump) = &mut state.dump {
                    dump.kill();
                }
                state.hurried = true;
                drop(state);
                wake_all(process);
            } else {
                drop(state);
            }
            process.pending.lock().relay(&message);
            return Ok(Fate::Lost);
        }
        if signal == Signal::SIGKILL {
            state.life = Life::Exiting(super::ExitStatus::Killed {
                signal,
                core: false,
            });
            drop(state);
            process.resumed.wake_all();
            wake_all(process);
            process.pending.lock().relay(&message);
            return Ok(Fate::Lost);
        }
        if signal == Signal::SIGCONT {
            process.continues.fetch_add(1, Ordering::Release);
            if let Life::Stopped(_) = state.life {
                state.life = Life::Running;
                state.notice = Some(Notice::Continued);
                // Of a stop that did not get to its end the parent hears only
                // now, without the signal, as on Linux.
                continued = match core::mem::take(&mut state.to_stop) {
                    0 => Some((CLD_CONTINUED, Signal::SIGCONT)),
                    _ => Some((CLD_STOPPED, Signal(0))),
                };
            }
        }
        state.tracer.is_some()
    };
    if STOP_SIGNALS & bit(signal) != 0 {
        discard(process, bit(Signal::SIGCONT));
    } else if signal == Signal::SIGCONT {
        if let Some((code, status)) = continued {
            process.resumed.wake_all();
            notify_parent_of_stop(process, code, status);
        }
        process.with_threads(|threads| threads.iter().for_each(trace::expect_trap));
    }

    let thread = thread.cloned();
    let is_in = |set: fn(&ThreadSignals) -> u64, task: &Task| {
        task.user()
            .expect("a process's tasks are user tasks")
            .with_signals(|signals| set(signals) & bit(signal) != 0)
    };
    let blocked = |task: &Task| is_in(|signals| signals.mask, task);
    let awaited = |task: &Task| is_in(|signals| signals.awaited, task);
    match thread {
        Some(task) => {
            let blocking = blocked(&task);
            let user = task.user().expect("a process's tasks are user tasks");
            let traced = user.trace().is_attached();
            let keeps = blocking || awaited(&task);
            if !keeps && !traced && ignores(process, signal) {
                return Ok(Fate::Ignored);
            }
            let sent = user.with_signals(|signals| signals.pending.send(message, process))?;
            if sent != Fate::Queued {
                return Ok(sent);
            }
            process.signal_head().notify(QUEUED);
            // A thread that unblocked the signal meanwhile may have looked
            // for it before it was there.
            if !blocking || !blocked(&task) {
                wake(&task);
            }
        }
        None => {
            // One that stands still for its tracer takes nothing for now.
            let ready = |task: &&Arc<Task>| {
                let stands = task.user().is_some_and(|user| user.trace().is_standing());
                !stands && !blocked(task)
            };
            let unblocked = || process.with_threads(|threads| threads.iter().find(ready).cloned());
            let target = unblocked();
            let keeps = target.as_ref().is_none_or(|task| awaited(task));
            if !keeps && !traced && ignores(process, signal) {
                return Ok(Fate::Ignored);
            }
            let sent = process.pending.lock().send(message, process)?;
            if sent != Fate::Queued {
                return Ok(sent);
            }
            process.signal_head().notify(QUEUED);
            // As above, for any of the threads.
            if let Some(task) = target.or_else(unblocked) {
                wake(&task);
                // It may have come to block the signal before it was told,
                // and then it leaves the signal to the others.
                if blocked(&task) {
                    retarget(process, bit(signal));
                }
            }
        }
    }
    Ok(Fate::Queued)
}

/// Has threads of `process` that let them through look at those of `signals`
/// that wait for it, as a thread that was told of them takes them no more.
pub(super) fn retarget(process: &Process, signals: u64) {
    let mut left = process.pending.lock().set() & signals;
    if left == 0 {
        return;
    }
    process.with_threads(|threads| {
        for task in threads {
            let user = task.user().expect("a process's tasks are user tasks");
            let mask = user.with_signals(|signals| signals.mask);
            if left & !mask != 0 && !user.trace().is_standing() {
                wake(task);
                left &= mask;
            }
            if left == 0 {
                break;
            }
        }
    });
}

/// Makes the thread of `task` look at its signals, whether it waits or runs.
pub(super) fn wake(task: &Arc<Task>) {
    task.user()
        .expect("a process's tasks are user tasks")
        .notify();
    sched::interrupt(task);
}

/// Whether another thread has `thread` end; see [`end_thread`].
pub(super) fn is_to_end(thread: &Thread) -> bool {
    thread.exit_requested.load(Ordering::Acquire)
}

/// Has the thread of `task` end on its way back to user mode.
pub(super) fn end_thread(task: &Arc<Task>) {
    let thread = task.user().expect("a process's tasks are user tasks");
    thread.exit_requested.store(true, Ordering::Release);
    wake(task);
}

pub(super) fn wake_all(process: &Process) {
    process.with_threads(|threads| threads.iter().for_each(wake));
}

/// Wakes every thread of `process` but the caller, which ends them or
/// stops them on their way back to user mode.
pub(super) fn wake_others(process: &Process, caller: &Arc<Task>) {
    process.with_threads(|threads| {
        threads
            .iter()
            .filter(|task| !Arc::ptr_eq(task, caller))
            .for_each(wake);
    });
}

/// Takes the calling thread's lowest pending signal outside `blocked`,
/// its own before its process's.
pub fn dequeue(blocked: u64) -> Option<Siginfo> {
    let current = current();
    take(current.thread(), blocked).map(|taken| taken.info)
}

/// A signal that a thread has taken to act on.
struct Taken {
    info: Siginfo,
    /// It was the process's rather than the thread's.
    for_all: bool,
    /// How often a `SIGCONT` had come by then. One after that undoes a stop
    /// signal.
    continues: u64,
}

/// [`dequeue`] for the caller's `thread`. A signal of a timer goes back to it
/// first, which adds its overruns and starts the timer again.
fn take(thread: &Thread, blocked: u64) -> Option<Taken> {
    let process = thread.process();
    let from = |pending: &mut Pending| {
        let message = pending.take(blocked)?;
        Some((message, process.continues.load(Ordering::Acquire)))
    };
    loop {
        let own = thread.with_signals(|signals| from(&mut signals.pending));
        let for_all = own.is_none();
        let (Message { mut info, shot, .. }, continues) =
            own.or_else(|| from(&mut process.pending.lock()))?;
        if for_all && info.si_signo == Signal::SIGALRM.0 as i32 {
            process.go_on_with_alarm();
        }
        if shot.is_none_or(|shot| process.take_shot(shot, &mut info)) {
            return Some(Taken {
                info,
                for_all,
                continues,
            });
        }
    }
}

/// The signals pending for the calling thread or its process.
pub fn pending_set() -> u64 {
    let current = current();
    let thread = current.thread();
    let set = thread.with_signals(|signals| signals.pending.set())
        | thread.process().pending.lock().set();
    set
}

impl Thread {
    /// The signals that wait for the thread, and for its process.
    pub fn pending_sets(&self) -> (u64, u64) {
        let own = self.with_signals(|signals| signals.pending.set());
        (own, self.process().pending.lock().set())
    }
}

/// Signal number `index` of those that `thread`, or its process if `shared`,
/// has yet to take, in the order they came.
pub fn nth_pending(thread: &Thread, shared: bool, index: usize) -> Option<Siginfo> {
    let nth = |pending: &Pending| pending.queue.get(index).map(|one| one.message.info);
    match shared {
        true => nth(&thread.process().pending.lock()),
        false => thread.with_signals(|signals| nth(&signals.pending)),
    }
}

/// The signals `thread` blocks, or will again once its call returns.
pub fn mask_to_return_to(thread: &Thread) -> u64 {
    thread.with_signals(|signals| signals.saved_mask.unwrap_or(signals.mask))
}

/// Has `thread`, which its tracer holds, block `mask`.
pub fn set_mask_of(thread: &Thread, mask: u64) {
    thread.with_signals(|signals| {
        signals.mask = mask & !UNBLOCKABLE;
        signals.saved_mask = None;
    });
}

/// Drops pending `signals` from the process and each of its threads.
pub fn discard(process: &Process, signals: u64) {
    let mut shots = Vec::new();
    process.pending.lock().discard(signals, &mut shots);
    process.with_threads(|threads| {
        for task in threads {
            if let Some(thread) = task.user() {
                thread.with_signals(|state| state.pending.discard(signals, &mut shots));
            }
        }
    });
    for Message { info, shot, .. } in shots {
        if let Some(shot) = shot {
            process.drop_shot(shot, &info);
        }
    }
}

/// Notes in `info`, of a `SIGCHLD`, the CPU `time` that the child used.
pub(super) fn add_time(info: &mut Siginfo, time: Split) {
    info._sifields[2] = time::user_hz_ticks(time.user);
    info._sifields[3] = time::user_hz_ticks(time.system);
}

/// Tells the parent that `child` stopped or continued: a `SIGCHLD` unless
/// the parent asked for none with `SA_NOCLDSTOP`, and a wakeup for
/// `wait4`.
fn notify_parent_of_stop(child: &Process, code: i32, signal: Signal) {
    let tracer = child.tracer();
    let ids = (child.pid(), child.with_cred(|cred| cred.uid));
    if let Some(parent) = child.parent() {
        // A parent that traces the child hears of the stop from the thread
        // that makes it.
        let traces = (tracer.as_ref()).is_some_and(|tracer| Arc::ptr_eq(tracer, &parent));
        if !traces || code == CLD_CONTINUED {
            tell_of_change(&parent, ids, code, signal.0, || child.cpu_time());
        }
        if traces {
            return;
        }
    }
    if let Some(tracer) = tracer.filter(|_| code == CLD_CONTINUED) {
        tell_of_change(&tracer, ids, code, signal.0, || child.cpu_time());
    }
}

/// Tells `tracer`, the process of the calling `thread`'s tracer, that it
/// stands still.
pub(super) fn tell_of_stop(tracer: &Arc<Process>, thread: &Thread, code: i32, status: u32) {
    let ids = (thread.tid(), thread.cred().uid);
    let time = || sched::with_current(|task| thread.cpu_time(task));
    tell_of_change(tracer, ids, code, status, time);
}

fn tell_of_change(
    watcher: &Arc<Process>,
    (pid, uid): (Pid, u32),
    code: i32,
    status: u32,
    time: impl FnOnce() -> Split,
) {
    let action = watcher.signal_handlers().action(Signal::SIGCHLD);
    if action.sa_flags & SigactionFlags::SA_NOCLDSTOP.0 == 0 && action.sa_handler != SIG_IGN {
        let mut info = info_child(Signal::SIGCHLD, code, pid, uid, status as i32);
        add_time(&mut info, time());
        let _ = send_process(watcher, info);
    }
    watcher.tell_of_child();
}

/// Whether the calling thread has something that must interrupt a wait:
/// what [`has_arrived`] says, or work it was left.
#[inline]
pub fn pending() -> bool {
    with_thread(|thread| thread.work.has_any() || has_come_to(thread))
}

/// Whether a signal that the calling thread does not block is there, or it
/// is to stop, freeze or exit.
///
/// Every wait that a signal interrupts asks, up to three times, so while the
/// answer is no it takes no lock. What there is to look at, and who changes it:
///
/// * The signals of the thread and those that it blocks, on the sign of
///   [`Thread::with_signals`], which is the only way to them: whoever sends,
///   takes, puts back or drops a signal of the thread, the thread itself and
///   its tracer when they change the mask, and the end of the thread.
/// * The signals of the process, on the sign of `Process::pending`, for the
///   same reasons.
/// * Whether the process runs, on the sign of `Process::state`: `SIGKILL`, a
///   stop, `SIGCONT`, `exit_group`, a core dump and the end.
/// * Flags of their own: `exit_requested` of an `execve` in another thread and
///   of a worker's job that is given up, what a tracer has due, the freezer's
///   and that of work left for the thread.
///
/// A waiter cannot miss any of it. It marks itself blocked, passes a full
/// barrier (`sched::prepare_to_block`, or that of a wait queue) and then looks.
/// Whoever changes something has it on the sign, or in the flag, before it
/// calls [`wake`], `sched::interrupt` or `sched::wake`, which pass a full
/// barrier and then look at the mark. Of the two that come after the barriers
/// at least one finds what the other wrote: the waiter the change, and stays
/// awake, or the other the mark, and wakes the waiter, which looks again.
///
/// Who sends a signal wakes only a thread that lets it through. It has the
/// signal on the sign before it takes the lock of the mask, and the thread
/// changes the mask under that lock before it looks. So the sender finds the
/// new mask, or the thread took the lock after it and finds the signal.
pub fn has_arrived() -> bool {
    with_thread(has_come_to)
}

/// [`has_arrived`] for `thread`, which is the caller.
fn has_come_to(thread: &Thread) -> bool {
    if thread.exit_requested.load(Ordering::Acquire) {
        return true;
    }
    let process = thread.process();
    let interrupted = process.detains(thread)
        || process.membership().freezing()
        || thread.trace().is_due()
        || deliverable(thread);
    interrupted && !coredump::goes_on(thread)
}

/// Whether `thread`, which is the caller, is on its way out, which is all
/// that interrupts some waits. One that writes a core dump first is not: it
/// makes a file and may wait for others who change the directory.
pub(crate) fn is_killed(thread: &Thread) -> bool {
    thread.exit_requested.load(Ordering::Acquire)
        || is_ending(thread.process()) && !coredump::goes_on(thread)
}

/// Whether the caller is a thread that [`is_killed`]. One of the kernel is not.
pub(crate) fn caller_is_killed() -> bool {
    sched::with_current(|task| task.user().is_some_and(is_killed))
}

/// Whether `thread`, which is the caller, stops waiting for a program that
/// may never answer: it [`is_killed`], or a signal is pending that ends it once
/// it gets there. A thread that closes its files at the end of a process that
/// ends by itself waits as `close` does, until `SIGKILL` comes.
pub(crate) fn gives_up(thread: &Thread) -> bool {
    if !thread.is_leaving.load(Ordering::Relaxed) {
        return is_killed(thread) || deadly(thread).is_some();
    }
    let process = thread.process();
    let state = process.state.lock();
    let by_signal = matches!(state.life, Life::Exiting(super::ExitStatus::Killed { .. }));
    by_signal || state.hurried
}

/// Whether a signal is pending that `thread`, which is the caller, does not
/// block, and that its translator, if it has one, was not told of.
fn deliverable(thread: &Thread) -> bool {
    let set = unblocked(thread);
    set != 0
        && (!thread.translation.has_announced()
            || set & !thread.process().signal_handlers().caught() != 0)
}

/// The pending signals that `thread`, which is the caller, does not block. The
/// mask stays the same meanwhile: only the thread changes it, and its tracer
/// while the thread stands still.
fn unblocked(thread: &Thread) -> u64 {
    let signs = thread.signals.sign();
    let own = signs.pending.load(Ordering::Acquire);
    let shared = thread.process().pending.sign().load(Ordering::Acquire);
    (own | shared) & !signs.mask.load(Ordering::Acquire)
}

/// Whether the program of the calling `thread`, which a translator runs, has a
/// signal to handle before it makes another call.
pub fn is_due(thread: &Thread) -> bool {
    let translation = &thread.translation;
    if !translation.has_announced() {
        return false;
    }
    let is_due = translation.has_passed() || unblocked(thread) != 0;
    if !is_due {
        // Another thread took it.
        hear(thread);
    }
    is_due
}

/// Has the calling `thread` go by its signals with handlers again after its
/// translator was told of some.
pub fn hear(thread: &Thread) {
    if thread.translation.forget_announced() {
        thread.notify();
    }
}

/// Has `thread`, which is the caller, block what `change` makes of its mask,
/// and returns the mask from before. Signals that it lets through then, it
/// takes on the way back to user mode, and those of the process that it was to
/// take and no longer does, it leaves to the other threads.
pub fn change_mask(thread: &Thread, change: impl FnOnce(&mut ThreadSignals)) -> u64 {
    let (old, new) = thread.with_signals(|signals| {
        let old = signals.mask;
        change(signals);
        signals.mask &= !UNBLOCKABLE;
        (old, signals.mask)
    });
    if new & !old != 0 && (thread.is_notified() || thread.translation.has_announced()) {
        retarget(thread.process(), new & !old);
    }
    if old & !new != 0 && deliverable(thread) {
        thread.notify();
    }
    old
}

/// Blocks `mask` for a call that puts the mask back on its way out, or leaves
/// that to the signal that interrupts it.
pub fn replace_mask(thread: &Thread, mask: u64) {
    change_mask(thread, |signals| {
        signals.saved_mask = Some(signals.mask);
        signals.mask = mask;
    });
}

/// Puts back the mask that a call such as `ppoll` replaced while it waited.
pub fn restore_mask(thread: &Thread) {
    change_mask(thread, |signals| {
        if let Some(saved) = signals.saved_mask.take() {
            signals.mask = saved;
        }
    });
}

/// The error a wait returns when a signal interrupts it, recording how
/// the call restarts.
pub fn interrupted(restart: Restart) -> Errno {
    interrupted_until(restart, None)
}

/// [`interrupted`] for a wait that had until `deadline`.
pub fn interrupted_until(restart: Restart, until: Option<Instant>) -> Errno {
    let current = current();
    let thread = current.thread();
    let restart = match rest::has_been() && !is_disturbed(thread) {
        true => restart.after_rest(until),
        false => restart,
    };
    thread.set_restart(restart);
    Errno::EINTR
}

/// Whether there is something else than a rest of all programs that interrupts
/// `thread`, which is the caller. A rest may be over by the time that the
/// thread asks.
fn is_disturbed(thread: &Thread) -> bool {
    let process = thread.process();
    thread.exit_requested.load(Ordering::Acquire)
        || process.detains(thread)
        || process.membership().is_frozen_by_group()
        || thread.trace().is_due()
        || deliverable(thread)
}

/// [`pending`], but for a rest of all programs: for a wait that goes on through
/// that, as whoever it is for would take the rest for a signal.
pub(crate) fn is_interrupted() -> bool {
    with_thread(|thread| {
        thread.work.has_any() || is_disturbed(thread) && !coredump::goes_on(thread)
    })
}

/// What a wait for files until `deadline` fails with, which ends with
/// `restart`, if the caller is to rest and nothing else interrupts it. It is
/// made again after the rest, and looks then. A look at a file of FUSE before
/// that would ask a server that may rest already, and wait for the answer.
pub(crate) fn interrupted_by_rest(restart: Restart, deadline: Option<Instant>) -> Option<Errno> {
    let is_all = with_thread(|thread| rest::is_due(thread) && !is_disturbed(thread));
    is_all.then(|| interrupted_until(restart, deadline_of(restart, deadline)))
}

/// When a call that ends with `restart` gives up: at `deadline`, unless the
/// kernel makes it again after a rest.
pub fn deadline_of(restart: Restart, deadline: Option<Instant>) -> Option<Instant> {
    if restart != Restart::Never {
        return deadline;
    }
    left().and_then(|left| left.until).or(deadline)
}

/// What is left of the call that the thread makes again after a rest, if that
/// has moved something or waits until some time.
#[inline]
pub fn left() -> Option<Left> {
    with_thread(Thread::left)
}

/// How many bytes the call, or the message that it is at, has moved before a
/// rest. What it moves next comes after them.
#[inline]
pub fn has_moved() -> u64 {
    left().map_or(0, |left| left.done)
}

/// When the call began, however often a rest has interrupted it.
pub fn began() -> Instant {
    let before = left().and_then(|left| left.began);
    before.unwrap_or_else(time::now)
}

/// The call is done with what a rest interrupted: with that message, or that
/// one of its waits. What it does next begins anew.
pub fn forget_left() {
    if left().is_some() {
        with_thread(|thread| thread.set_left(None));
    }
}

/// Has the call `keep` more of what is left of it, if a rest has just
/// interrupted it. Reports whether one has.
pub fn keep(keep: impl FnOnce(&mut Left)) -> bool {
    current().thread().change_left(keep)
}

/// The answer of a call that has moved a part of what it was to, and is about
/// to return as if a signal had come. If it was a rest, it goes on.
pub fn cut_short<T>(moved: T) -> T {
    let _ = interrupted(Restart::Sys);
    moved
}

/// Waits on `queue` until `ready` returns a value or `deadline` passes
/// (`Ok(None)`), or a signal interrupts the wait (`EINTR`, restarting as
/// `restart` says). The caller holds nothing.
pub fn wait<T>(
    queue: &WaitQueue,
    deadline: Option<Instant>,
    restart: Restart,
    ready: impl FnMut() -> Option<T>,
) -> Result<Option<T>, Errno> {
    wait_within(queue, deadline, Duration::ZERO, restart, ready)
}

/// [`wait`] for one that may end up to `slack` after `deadline`.
pub fn wait_within<T>(
    queue: &WaitQueue,
    deadline: Option<Instant>,
    slack: Duration,
    restart: Restart,
    ready: impl FnMut() -> Option<T>,
) -> Result<Option<T>, Errno> {
    memory::settle_before_sleep();
    sleep_on(queue, deadline, slack, restart, ready)
}

/// [`wait`] for a caller that may hold what others need to make room in
/// memory.
pub fn wait_holding<T>(
    queue: &WaitQueue,
    deadline: Option<Instant>,
    restart: Restart,
    ready: impl FnMut() -> Option<T>,
) -> Result<Option<T>, Errno> {
    sleep_on(queue, deadline, Duration::ZERO, restart, ready)
}

fn sleep_on<T>(
    queue: &WaitQueue,
    deadline: Option<Instant>,
    slack: Duration,
    restart: Restart,
    mut ready: impl FnMut() -> Option<T>,
) -> Result<Option<T>, Errno> {
    let deadline = deadline_of(restart, deadline);
    let outcome = queue.wait_within(deadline, slack, || {
        if let Some(value) = ready() {
            return Some(Ok(value));
        }
        pending().then_some(Err(()))
    });
    match outcome {
        None => Ok(None),
        Some(Ok(value)) => Ok(Some(value)),
        Some(Err(())) => Err(interrupted_until(restart, deadline)),
    }
}

/// Sleeps until `end`, or until a signal interrupts the sleep.
pub fn sleep(end: End, restart: Restart) -> Result<(), Errno> {
    memory::settle_before_sleep();
    if wall::sleep_until_woken(end, pending) {
        Err(interrupted(restart))
    } else {
        Ok(())
    }
}

/// Whether `sp` is on the alternate signal stack `stack`, whose top another
/// handler must leave alone then. While one with `SS_AUTODISARM` is set no
/// handler runs on it, wherever `sp` is.
pub fn on_stack(stack: &SigaltStack, sp: u64) -> bool {
    let holds = stack.ss_flags & (SS_DISABLE | SS_AUTODISARM) == 0;
    holds && sp > stack.ss_sp && sp - stack.ss_sp <= stack.ss_size
}

/// The `ss_flags` that `sigaltstack` reports of `stack` at `sp`.
pub fn stack_flags(stack: &SigaltStack, sp: u64) -> i32 {
    let mode = if stack.ss_flags & SS_DISABLE != 0 {
        SS_DISABLE
    } else if on_stack(stack, sp) {
        SS_ONSTACK
    } else {
        0
    };
    mode | stack.ss_flags & SS_AUTODISARM
}

/// The work on the way back to user mode: ends or stops the thread when
/// its process says so, takes pending signals and sets up a handler for
/// the first one that has one, and restarts or fails the interrupted
/// system call `restart` describes. Returns the call if the caller has to make
/// it again.
#[must_use]
pub(crate) fn deliver(frame: &mut TrapFrame, restart: Option<Restart>) -> Option<Rested> {
    // The exits run after `take_signals` has dropped every reference it
    // held, since they do not return.
    match take_signals(frame, restart) {
        Outcome::Continue => None,
        Outcome::Again(call) => Some(call),
        Outcome::ExitThread(status) => exit::exit_thread(status),
        Outcome::ExitGroup(status) => exit::exit_group(status),
    }
}

/// What the thread does after taking its signals.
enum Outcome {
    Continue,
    /// Nothing but a rest interrupted the call.
    Again(Rested),
    ExitThread(super::ExitStatus),
    ExitGroup(super::ExitStatus),
}

fn take_signals(frame: &mut TrapFrame, mut restart: Option<Restart>) -> Outcome {
    let current = current();
    let thread = current.thread();
    if thread.is_translated() {
        // The translator makes the call again.
        restart = restart.and_then(Restart::before_rest);
        if let Err(outcome) = tell_translator(&current, frame, &mut restart) {
            return outcome;
        }
        if thread.translation.is_for_program() && restart.is_some() {
            // It depends on the handler whether the call starts over.
            thread.translation.set_restart(restart);
            frame.set_return(-i64::from(INTERRUPTED) as u64);
        } else {
            finish_restart(frame, restart, None);
        }
        return Outcome::Continue;
    }
    match next_handler(&current, frame, &mut restart, Handlers::Run) {
        Err(outcome) => outcome,
        Ok(None) => {
            restore_mask(thread);
            if let Some(Restart::Rested(call)) = restart {
                if syscall::may_make_again(frame) {
                    return Outcome::Again(call);
                }
            }
            finish_restart(frame, restart, None);
            Outcome::Continue
        }
        Ok(Some((info, action))) => {
            finish_restart(frame, restart, Some(action.sa_flags));
            let Err(error) = run_handler(frame, thread, info, action) else {
                trace::enter_handler(current.task(), frame);
                return Outcome::Continue;
            };
            let fault = self::info(Signal::SIGSEGV, SI_KERNEL);
            // With a handler that the CPU cannot go to, the program would just
            // go on after one for SIGSEGV.
            if signal_of(&info) != Signal::SIGSEGV && error != Errno::EINVAL {
                // That handler may have a stack with room.
                force(fault);
                return Outcome::Continue;
            }
            report_no_handler(frame, thread.process());
            let core = coredump::dump(current.task(), frame, &fault);
            Outcome::ExitGroup(super::ExitStatus::Killed {
                signal: Signal::SIGSEGV,
                core,
            })
        }
    }
}

/// Does what there is to do about the signals of the calling thread that have
/// no handler, and tells its translator if others are left. Only that knows
/// the registers that a handler starts with.
fn tell_translator(
    current: &Current,
    frame: &mut TrapFrame,
    restart: &mut Option<Restart>,
) -> Result<(), Outcome> {
    let thread = current.thread();
    while let Some((info, _)) = next_handler(current, frame, restart, Handlers::Leave)? {
        if !thread.translation.pass(info) {
            thread.with_signals(|signals| signals.pending.put_back(info));
        }
        thread.translation.announce();
    }
    if thread.translation.has_announced() {
        return Ok(());
    }
    match deliverable(thread) {
        true => thread.translation.announce(),
        false => restore_mask(thread),
    }
    Ok(())
}

/// Stands still for as long as the calling thread's process or tracer wants
/// it to.
fn stand_by(
    current: &Current,
    frame: &mut TrapFrame,
    restart: &mut Option<Restart>,
) -> Result<(), Outcome> {
    let thread = current.thread();
    let process = thread.process();
    loop {
        if thread.exit_requested.load(Ordering::Acquire) {
            return Err(Outcome::ExitThread(super::ExitStatus::Exited(0)));
        }
        let life = process.life();
        if let Life::Exiting(status) = life {
            return Err(Outcome::ExitThread(status));
        }
        // Before anything else that has a thread stand still, so that all of
        // them are in one place.
        if process.membership().is_held() {
            rest::stand(thread, GoesOn::ToUser(*restart));
            continue;
        }
        // The operations of `semop` are still in their set. So whatever else
        // there is finds the thread in that call, which may be done by now.
        if let Some(Restart::Rested(call)) = *restart {
            if thread.waits_for_semaphores() {
                return Err(Outcome::Again(call));
            }
        }
        if trace::trap(current.task(), frame, restart) {
            continue;
        }
        if matches!(life, Life::Stopped(_)) && process.detains(thread) {
            end_rest(restart);
            wait_while_stopped(thread, GoesOn::ToUser(*restart));
            continue;
        }
        // Not whether anybody has it rest: the kernel may have begun to since it
        // was asked about that above, and that interrupts no call.
        if process.membership().is_frozen_by_group() {
            // Signals wait for the thaw, but for one that ends the process
            // and takes no time to.
            if let Some(signal) = deadly(thread) {
                return Err(Outcome::ExitGroup(super::ExitStatus::Killed {
                    signal,
                    core: false,
                }));
            }
            end_rest(restart);
            wait_while_frozen(thread, GoesOn::ToUser(*restart));
            continue;
        }
        return Ok(());
    }
}

/// Has something interrupt the call that a rest of all programs did before, as
/// it would have without that. So a call that never restarts is not made again
/// after a stop that came during the rest. Whether it was only the rest is
/// first up to the wait that ends, and from then on to what the thread comes
/// upon on its way to user mode: a stop, a freeze of its group, or a signal
/// that it takes.
fn end_rest(restart: &mut Option<Restart>) {
    let Some(Restart::Rested(call)) = *restart else {
        return;
    };
    *restart = call.before();
    if let Some(Restart::Resume(Resume::Sleep { until, remaining })) = *restart {
        // The sleep went on until here. The place took the time that was left
        // when the rest began.
        let _ = crate::syscall::time::tell_remaining(until, remaining);
    }
}

/// What [`next_handler`] does about signals that have one.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Handlers {
    /// Takes the first, whose handler runs.
    Run,
    /// Leaves them for the thread's translator. But a tracer sees each before
    /// it can have a handler, so the first comes even so if the translator has
    /// not been told of any.
    Leave,
}

/// Takes signals of the calling thread until one has a handler, and does
/// what there is to do about the others. `None` once none is left.
fn next_handler(
    current: &Current,
    frame: &mut TrapFrame,
    restart: &mut Option<Restart>,
    handlers: Handlers,
) -> Result<Option<(Siginfo, KernelSigaction)>, Outcome> {
    let thread = current.thread();
    let process = thread.process();
    loop {
        stand_by(current, frame, restart)?;
        let passed = match handlers {
            Handlers::Run => thread.translation.take_passed(),
            Handlers::Leave => None,
        };
        let has_passed = passed.is_some();
        let left = match handlers {
            Handlers::Leave
                if !thread.trace().is_attached() || thread.translation.has_announced() =>
            {
                process.signal_handlers().caught()
            }
            _ => 0,
        };
        let mask = thread.with_signals(|signals| signals.mask);
        let passed = passed.map(|info| Taken {
            info,
            for_all: false,
            continues: 0,
        });
        let Some(Taken {
            mut info,
            for_all,
            continues,
        }) = passed.or_else(|| take(thread, mask | left))
        else {
            return Ok(None);
        };
        // Whatever becomes of it. A stop may be over before the thread looks
        // for that.
        end_rest(restart);
        // A tracer may have come with the signal.
        let traced = thread.trace().is_attached();
        if traced && !has_passed && !trace::signal_stop(current.task(), frame, restart, &mut info) {
            continue;
        }
        let signal = signal_of(&info);
        let blocks = || thread.with_signals(|signals| signals.mask & bit(signal) != 0);
        if (traced || has_passed) && blocks() {
            // The tracer chose one that the thread blocks, or had the thread
            // block this one. It waits until the thread lets it through.
            if for_all {
                process.pending.lock().put_back(info);
            } else {
                thread.with_signals(|signals| signals.pending.put_back(info));
            }
            continue;
        }
        match action(process, signal) {
            Action::Ignore => {}
            Action::Stop => {
                if signal == Signal::SIGSTOP || !orphaned(process.group().pgid) {
                    stop(thread, current.task(), signal, continues);
                }
            }
            Action::Terminate { core } => {
                if SYNCHRONOUS & bit(signal) != 0 {
                    report_fault(frame, process, signal, &info);
                }
                trace::show_restart(thread, frame, restart.take());
                let core = core && coredump::dump(current.task(), frame, &info);
                let status = super::ExitStatus::Killed { signal, core };
                return Err(Outcome::ExitGroup(status));
            }
            Action::Handler(action) => return Ok(Some((info, action))),
        }
    }
}

/// Ends the process of the calling thread, which came to the kernel with
/// `frame`, for the signal in `info`, whatever it would do about the signal.
pub(crate) fn die(frame: &TrapFrame, info: Siginfo) -> ! {
    let core = coredump::dump(current().task(), frame, &info);
    let signal = signal_of(&info);
    exit::exit_group(super::ExitStatus::Killed { signal, core })
}

/// Whether an interrupted system call is made again, as `restart` says, given
/// the flags of the handler about to run, if any.
fn starts_over(restart: Restart, handler: Option<u64>) -> bool {
    match (restart, handler) {
        (Restart::Never, _) => false,
        (_, None) | (Restart::Always, _) => true,
        (Restart::Sys, Some(flags)) => flags & SigactionFlags::SA_RESTART.0 != 0,
        (Restart::NoHandler | Restart::Resume(_) | Restart::Rested(_), Some(_)) => false,
    }
}

/// Restarts the interrupted system call or has it fail with `EINTR`, given
/// the flags of the handler about to run, if any.
fn finish_restart(frame: &mut TrapFrame, restart: Option<Restart>, handler: Option<u64>) {
    let Some(restart) = restart.and_then(Restart::before_rest) else {
        return;
    };
    if !starts_over(restart, handler) {
        frame.set_return(abi::syscall_return(Err(Errno::EINTR)));
        return;
    }
    match restart {
        Restart::Resume(call) => {
            let number = HOST_PERSONALITY
                .syscall_number(Sysno::restart_syscall)
                .expect("every personality has restart_syscall");
            current().thread().set_resume(Some(call));
            frame.redirect_syscall(u64::from(number));
        }
        Restart::Sys | Restart::Always | Restart::NoHandler => frame.restart_syscall(),
        Restart::Never | Restart::Rested(_) => {
            unreachable!("a call that never restarts kept its EINTR")
        }
    }
}

/// Where the handler of `action` runs in `thread`, whose program has the
/// stack pointer `sp`, and what it returns to. It may start with the mask that
/// a call put aside. `None` if its stack is in no place for one.
fn prepare_handler(
    thread: &Thread,
    sp: u64,
    info: Siginfo,
    action: KernelSigaction,
) -> Option<SignalDelivery> {
    let (mask, altstack) = thread
        .with_signals(|signals| (signals.saved_mask.unwrap_or(signals.mask), signals.altstack));
    let use_altstack = action.sa_flags & SigactionFlags::SA_ONSTACK.0 != 0
        && altstack.ss_flags & SS_DISABLE == 0
        && !on_stack(&altstack, sp);
    let stack_top = match use_altstack {
        // One that ends past the last address has no room for anything.
        true => Some(altstack.ss_sp.checked_add(altstack.ss_size)?),
        false => None,
    };
    Some(SignalDelivery {
        info,
        action,
        mask,
        altstack,
        stack_top,
        sigreturn: thread
            .mm()
            .with(|space| space.sigreturn())
            .map(VirtAddr::as_u64),
    })
}

/// Blocks what `thread` blocks while it runs the handler of `delivery`.
fn begin_handler(thread: &Thread, delivery: &SignalDelivery) {
    let SignalDelivery {
        info,
        action,
        altstack,
        ..
    } = delivery;
    let signal = signal_of(info);
    let flags = action.sa_flags;
    change_mask(thread, |signals| {
        // The mask of a call that let the signal through still holds. The one
        // to go back to is in the frame.
        signals.saved_mask = None;
        signals.mask |= action.sa_mask;
        if flags & SigactionFlags::SA_NODEFER.0 == 0 {
            signals.mask |= bit(signal);
        }
        if altstack.ss_flags & SS_AUTODISARM != 0 {
            signals.altstack = super::NO_ALTSTACK;
        }
    });
    if flags & SigactionFlags::SA_RESETHAND.0 != 0 {
        thread.process().signal_handlers().set_action(
            signal,
            KernelSigaction {
                sa_handler: SIG_DFL,
                ..*action
            },
        );
    }
    // More pending signals stack their frames on this one before the
    // handler runs, as on Linux.
    if deliverable(thread) {
        thread.notify();
    }
}

/// Builds the signal frame for `action` and enters the handler with the
/// handler's mask. Fails if the frame does not fit or, with `EINVAL`, if the
/// CPU cannot go to the handler, and then changes nothing.
fn run_handler(
    frame: &mut TrapFrame,
    thread: &Thread,
    info: Siginfo,
    action: KernelSigaction,
) -> Result<(), Errno> {
    // The handler returns to where the section starts over.
    thread.rseq.leave_section(frame);
    let delivery = prepare_handler(thread, frame.sp(), info, action).ok_or(Errno::EFAULT)?;
    CurrentArch::push_signal_frame(frame, &delivery)?;
    begin_handler(thread, &delivery);
    Ok(())
}

fn report_no_handler(frame: &TrapFrame, process: &Process) {
    if may_report() {
        kprintln!(
            "Epitaph process killed pid={} signal=SIGSEGV ip={:#x}: no way into a signal handler",
            process.pid(),
            frame.pc()
        );
    }
}

/// What becomes of a system call that a signal interrupted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CallFate {
    Fails,
    Repeats,
    /// `restart_syscall` takes its place.
    Resumes,
}

/// Takes the next signal of the calling thread for its translator, which runs
/// the handler for a program with the stack pointer `sp`, if there is one.
/// Says what becomes of the program's call that stopped with `restart` too.
pub fn take_for_translator(
    frame: &mut TrapFrame,
    sp: u64,
    restart: Option<Restart>,
) -> (Option<SignalDelivery>, Option<CallFate>) {
    let mut restart = restart.and_then(Restart::before_rest);
    // As in `deliver`, what ends the thread comes after the last reference.
    let outcome = {
        let current = current();
        let thread = current.thread();
        next_handler(&current, frame, &mut restart, Handlers::Run).and_then(|handler| {
            let flags = handler.map(|(_, action)| action.sa_flags);
            let fate = restart.map(|restart| match (starts_over(restart, flags), restart) {
                (false, _) => CallFate::Fails,
                (true, Restart::Resume(call)) => {
                    thread.set_resume(Some(call));
                    CallFate::Resumes
                }
                (true, _) => CallFate::Repeats,
            });
            let Some((info, action)) = handler else {
                restore_mask(thread);
                return Ok((None, fate));
            };
            let status = super::ExitStatus::Killed {
                signal: Signal::SIGSEGV,
                core: false,
            };
            let delivery =
                prepare_handler(thread, sp, info, action).ok_or(Outcome::ExitGroup(status))?;
            begin_handler(thread, &delivery);
            Ok((Some(delivery), fate))
        })
    };
    match outcome {
        Ok(taken) => taken,
        Err(Outcome::ExitThread(status)) => exit::exit_thread(status),
        Err(Outcome::ExitGroup(status)) => exit::exit_group(status),
        Err(Outcome::Continue | Outcome::Again(_)) => (None, None),
    }
}

/// `rt_sigreturn`: restores the registers, mask and alternate stack the
/// signal frame at the user stack pointer saved, and returns the restored
/// return register. A frame that the CPU would not take raises `SIGSEGV`.
pub fn sigreturn(frame: &mut TrapFrame) -> u64 {
    let is_translated = current().thread().is_translated();
    let Ok(saved) = CurrentArch::pop_signal_frame(frame) else {
        fault(frame, info(Signal::SIGSEGV, SI_KERNEL));
        // The translator looks at the fault with registers of its own.
        return if is_translated {
            frame.return_value()
        } else {
            0
        };
    };
    // A translator comes from a fault of its own, with none of this.
    if !is_translated {
        leave_handler(saved.mask, saved.altstack, frame.sp());
    }
    frame.return_value()
}

/// Puts back the `mask` that a signal frame saved, and the alternate stack
/// unless the calling thread, with the stack pointer `sp` now, is on it.
pub fn leave_handler(mask: u64, altstack: SigaltStack, sp: u64) {
    change_mask(current().thread(), |signals| {
        signals.mask = mask;
        if !on_stack(&signals.altstack, sp) {
            signals.altstack = valid_altstack(altstack).unwrap_or(signals.altstack);
        }
    });
}

/// The setting `sigaltstack` stores for `stack`, or `None` if it would
/// refuse it. The flags stay as the program gave them, for the frames of
/// signals.
pub fn valid_altstack(stack: SigaltStack) -> Option<SigaltStack> {
    match stack.ss_flags & !SS_AUTODISARM {
        SS_DISABLE => Some(SigaltStack {
            ss_flags: stack.ss_flags,
            ..super::NO_ALTSTACK
        }),
        0 | SS_ONSTACK => Some(stack),
        _ => None,
    }
}

/// Stops the process with `signal`, unless a `SIGCONT` came after the first
/// `continues`. The caller then stands still like its other threads, and the
/// last of them to do so tells the parent: see [`stand_still`]. One
/// that runs for its tracer though the process is stopped may stop it again,
/// of which only tracers hear. One that makes way for a new program stops
/// nothing, as its tracer had no time to keep the signal from it.
fn stop(thread: &Thread, caller: &Arc<Task>, signal: Signal, continues: u64) {
    let process = thread.process();
    if thread.exit_requested.load(Ordering::Acquire) {
        return;
    }
    let stops = process.with_threads(|threads| {
        let mut state = process.state.lock();
        if process.continues.load(Ordering::Acquire) != continues {
            return false;
        }
        match state.life {
            Life::Running => {
                state.life = Life::Stopped(signal);
                state.to_stop = threads
                    .iter()
                    .filter_map(|task| task.user())
                    .filter(|thread| {
                        // Every mark is set anew: one may be left of a stop
                        // that a `SIGCONT` cut short.
                        let comes = !thread.is_leaving.load(Ordering::Relaxed);
                        thread.owes_stop.store(comes, Ordering::Relaxed);
                        comes
                    })
                    .count();
            }
            Life::Stopped(_) => {}
            Life::Exiting(_) | Life::Zombie(_) => return false,
        }
        state.last_stop = signal;
        state.stops += 1;
        true
    });
    if stops {
        wake_others(process, caller);
    }
}

/// The calling `thread` runs no more of its program for as long as its process
/// is stopped. If it is the last of whom that was still to come, the parent
/// hears of the stop: whoever waits for that may count on nothing happening in
/// the process any more.
pub(super) fn stand_still(thread: &Thread) {
    // Whoever sets this under the lock wakes the thread after that.
    if !thread.owes_stop.load(Ordering::Relaxed) {
        return;
    }
    let process = thread.process();
    let whole = {
        let mut state = process.state.lock();
        // A stop that is over does not count the thread any more.
        let counts = thread.owes_stop.swap(false, Ordering::Relaxed) && state.to_stop > 0;
        counts.then(|| state.come_to_stop(1)).flatten()
    };
    if let Some(signal) = whole {
        notify_parent_of_stop(process, CLD_STOPPED, signal);
    }
}

/// Every thread of `process` rests, so all that were still to come to a stop
/// stand still.
pub(super) fn finish_stop(process: &Process) {
    let whole = {
        let mut state = process.state.lock();
        match state.to_stop {
            0 => None,
            all => state.come_to_stop(all),
        }
    };
    if let Some(signal) = whole {
        notify_parent_of_stop(process, CLD_STOPPED, signal);
    }
}

/// Waits until the process continues, or the thread's tracer wants to hear
/// that it does not.
fn wait_while_stopped(thread: &Thread, then: GoesOn) {
    let process = thread.process();
    stand_still(thread);
    let resumed = || {
        let stopped = matches!(process.life(), Life::Stopped(_));
        let is_held = process.membership().is_held();
        // It may have gone on and stopped again meanwhile.
        let is_awaited = thread.owes_stop.load(Ordering::Relaxed);
        let goes_on = is_held || is_awaited || is_to_end(thread) || trace::trap_is_due(thread);
        (!stopped || goes_on).then_some(())
    };
    rest::wait_apart(thread, then, || process.resumed.wait_until(resumed));
}

/// Waits for the thaw of the thread's control group, or for the end.
pub(super) fn wait_while_frozen(thread: &Thread, then: GoesOn) {
    let process = thread.process();
    let goes_on = || {
        let membership = process.membership();
        (ends(thread) || !membership.freezing() || membership.is_held()).then_some(())
    };
    rest::wait_apart(thread, then, || process.resumed.wait_until(goes_on));
}

/// Whether `thread`, which is the caller, has no more to do in user mode, at
/// least for now: it or its process ends or stops.
pub(crate) fn ends(thread: &Thread) -> bool {
    thread.exit_requested.load(Ordering::Acquire)
        || thread.process().detains(thread)
        || deadly(thread).is_some()
}

/// Whether `process` is on its way out, whatever its threads are at.
pub(crate) fn is_ending(process: &Process) -> bool {
    matches!(process.life(), Life::Exiting(_))
        || process.pending.lock().set() & bit(Signal::SIGKILL) != 0
}

/// The pending signal that ends the process the moment `thread`, which is
/// the caller, takes it: one without a handler, and without a core dump to
/// write first. A tracer may keep any from doing so.
fn deadly(thread: &Thread) -> Option<Signal> {
    if thread.trace().is_attached() {
        return None;
    }
    let (mask, own) = thread.with_signals(|signals| (signals.mask, signals.pending.set()));
    let set = (own | thread.process().pending.lock().set()) & !mask;
    if set == 0 {
        return None;
    }
    (1..=NSIG as u32).map(Signal).find(|&signal| {
        set & bit(signal) != 0
            && matches!(
                action(thread.process(), signal),
                Action::Terminate { core: false }
            )
    })
}

/// Whether process group `pgid` is orphaned: no member has a parent in
/// another group of the same session, so no shell will continue it. The
/// terminal stop signals do nothing to such a group.
pub fn orphaned(pgid: Pid) -> bool {
    orphaned_but_for(pgid, None)
}

/// [`orphaned`] once `ending`, which is about to end, has.
pub fn orphaned_without(pgid: Pid, ending: &Arc<Process>) -> bool {
    orphaned_but_for(pgid, Some(ending))
}

fn orphaned_but_for(pgid: Pid, ending: Option<&Arc<Process>>) -> bool {
    let ends = |process: &Arc<Process>| ending.is_some_and(|ending| Arc::ptr_eq(process, ending));
    let mut orphaned = true;
    group::for_each_in(pgid, |process| {
        if ends(process) || matches!(process.life(), Life::Zombie(_)) {
            return;
        }
        if let Some(parent) = process.parent().filter(|parent| !ends(parent)) {
            let parent_group = parent.group();
            if parent_group.pgid != pgid && parent_group.sid == process.group().sid {
                orphaned = false;
            }
        }
    });
    orphaned
}

/// Whether there may be one more line about a process that a fault kills.
/// Anyone can make those one after the other, and what else the log has
/// must stay in it.
fn may_report() -> bool {
    static LIMIT: SpinLock<RateLimit> = SpinLock::new(RateLimit::new());
    let now = time::now().as_nanos();
    LIMIT.lock().admits(now, log::PERIOD, log::BURST)
}

/// The console line Linux would log for a fault that kills.
fn report_fault(frame: &TrapFrame, process: &Process, signal: Signal, info: &Siginfo) {
    if !may_report() {
        return;
    }
    let name = Signal::ALL
        .iter()
        .find(|&&(_, value)| value == signal)
        .map_or("?", |&(name, _)| name);
    let pid = process.pid();
    match signal {
        Signal::SIGSEGV | Signal::SIGBUS => kprintln!(
            "Epitaph process killed pid={pid} signal={name} ip={:#x} addr={:#x}",
            frame.pc(),
            info._sifields[0]
        ),
        _ => kprintln!(
            "Epitaph process killed pid={pid} signal={name} ip={:#x}",
            frame.pc()
        ),
    }
}
