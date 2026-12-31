//! Signal-driven I/O: `SIGIO` to the owner of a socket or pipe when it
//! becomes ready, asked for with `FIOASYNC` or `O_ASYNC` and `F_SETOWN`.
//!
//! An open file gets a [`Notice`] with the first of these calls. While the
//! file is asynchronous the notice watches its poll head, until the file
//! goes away.

pub mod record;

use alloc::sync::{Arc, Weak};
use core::{
    pin::Pin,
    sync::atomic::{AtomicI32, AtomicU32, Ordering},
};

use ::cred::Cred;
use abi::{Errno, OpenFlags, Siginfo, Signal};
use vfs::{AccessMode, FileType, OpenFile, PollEvents, PollHead, WatchPlace, Watcher};

use crate::{
    perf::EventFile,
    process::{
        self,
        signal::{
            self, Message, POLL_ERR, POLL_HUP, POLL_IN, POLL_MSG, POLL_OUT, POLL_PRI, SI_KERNEL,
        },
        Pid, Process,
    },
    sched::Task,
    sync::IrqSpinLock,
};

/// The readiness that raises a signal.
const READY: PollEvents = PollEvents(PollEvents::IN.0 | PollEvents::PRI.0 | PollEvents::OUT.0);

/// Whom the signals of a file go to.
#[derive(Clone, Default)]
pub enum Owner {
    #[default]
    Nobody,
    Thread(Pid, Weak<Task>),
    Process(Pid, Weak<Process>),
    Group(Pid),
}

impl Owner {
    /// Whether it still has its number. A process has that until somebody has
    /// waited for it, and a group has it for as long as anybody is in there.
    pub fn is_there(&self) -> bool {
        match self {
            Self::Nobody => false,
            Self::Thread(tid, task) => process::find_thread(*tid)
                .is_some_and(|own| core::ptr::eq(Arc::as_ptr(&own), task.as_ptr())),
            Self::Process(pid, process) => process::find(*pid)
                .is_some_and(|own| core::ptr::eq(Arc::as_ptr(&own), process.as_ptr())),
            Self::Group(pgid) => process::group::exists(*pgid),
        }
    }
}

/// The thread that chose the owner, and its process, whose threads no
/// Landlock domain keeps from each other.
struct By {
    cred: process::work::DropInTask<Arc<Cred>>,
    process: Weak<Process>,
}

impl By {
    fn current() -> Arc<Self> {
        Arc::new(Self {
            cred: process::cred().into(),
            process: Arc::downgrade(process::current().process()),
        })
    }

    fn may_signal(&self, process: &Arc<Process>) -> bool {
        process.with_cred(
            |target| match core::ptr::eq(self.process.as_ptr(), &**process) {
                true => self.cred.may_signal_within(target),
                false => self.cred.may_signal(target),
            },
        )
    }
}

/// What an open file keeps for its signals.
pub(crate) struct Notice {
    /// The signal `F_SETSIG` chose, which says what happened to which
    /// descriptor; 0 for a plain `SIGIO`.
    signal: AtomicU32,
    /// The descriptor that made the file asynchronous.
    fd: AtomicI32,
    /// The owner, and who made it the owner: a signal goes only where they
    /// may send one.
    owner: IrqSpinLock<(Owner, Option<Arc<By>>)>,
    /// The head the notice watches while the file is asynchronous.
    watched: IrqSpinLock<Option<Arc<dyn PollHead>>>,
    /// Among the watchers of that.
    place: WatchPlace,
}

impl Notice {
    /// The signal that `events` raise.
    fn info(&self, events: PollEvents) -> Siginfo {
        const REASONS: [(PollEvents, i32, PollEvents); 4] = [
            (
                PollEvents::IN,
                POLL_IN,
                PollEvents(PollEvents::IN.0 | PollEvents::RDNORM.0),
            ),
            (
                PollEvents::OUT,
                POLL_OUT,
                PollEvents(PollEvents::OUT.0 | PollEvents::WRNORM.0 | PollEvents::WRBAND.0),
            ),
            (
                PollEvents::PRI,
                POLL_PRI,
                PollEvents(PollEvents::PRI.0 | PollEvents::RDBAND.0),
            ),
            (
                PollEvents::HUP,
                POLL_HUP,
                PollEvents(PollEvents::HUP.0 | PollEvents::ERR.0),
            ),
        ];
        let (_, reason, band) = REASONS
            .into_iter()
            .find(|(event, ..)| events.0 & event.0 != 0)
            .unwrap_or((PollEvents::ERR, POLL_ERR, PollEvents::ERR));
        self.reason(reason, band)
    }

    fn reason(&self, reason: i32, band: PollEvents) -> Siginfo {
        let number = self.signal.load(Ordering::Relaxed);
        if number == 0 {
            return signal::info(Signal::SIGIO, SI_KERNEL);
        }
        let code = match signal::has_own_codes(number) {
            true => signal::SI_SIGIO,
            false => reason,
        };
        let mut info = signal::info(Signal(number), code);
        info._sifields[0] = band.0.into();
        info._sifields[1] = self.fd.load(Ordering::Relaxed) as u64;
        info
    }

    /// The notice of `file`, made if it has none.
    pub(crate) fn of(file: &OpenFile) -> Arc<Notice> {
        let notice = file.attachment(|| {
            Arc::new(Notice {
                signal: AtomicU32::new(0),
                fd: AtomicI32::new(-1),
                owner: IrqSpinLock::new((Owner::Nobody, None)),
                watched: IrqSpinLock::new(None),
                place: WatchPlace::new(),
            })
        });
        notice
            .downcast()
            .unwrap_or_else(|_| unreachable!("a file has nothing else attached"))
    }

    fn place(&self) -> Pin<&WatchPlace> {
        // SAFETY: `of` makes each in an `Arc`, which none leaves.
        unsafe { Pin::new_unchecked(&self.place) }
    }

    /// A new urgent pointer goes to the same owner even without O_ASYNC.
    pub(crate) fn urgent(&self) {
        self.deliver(signal::info(Signal::SIGURG, SI_KERNEL));
    }

    /// A lease uses the existing owner, defaulting to the process taking
    /// it. It sends signals independently of O_ASYNC.
    pub(crate) fn lease(file: &OpenFile, fd: i32) -> Arc<Self> {
        let notice = Self::of(file);
        notice.fd.store(fd, Ordering::Relaxed);
        let by = By::current();
        let pid = process::current().process().pid();
        let mut owner = notice.owner.lock();
        if matches!(owner.0, Owner::Nobody) {
            *owner = (Owner::Process(pid, by.process.clone()), Some(by));
        }
        drop(owner);
        notice
    }

    pub(crate) fn end_lease(&self) {
        *self.owner.lock() = (Owner::Nobody, None);
        self.signal.store(0, Ordering::Relaxed);
    }

    /// Snapshot the destination before the lease can be released or
    /// replaced. Delivery may take process locks and runs after unlocking.
    pub(crate) fn lease_break(&self) -> Delivery {
        const MSG: PollEvents = PollEvents(0x400);
        let info = self.reason(POLL_MSG, PollEvents::IN | PollEvents::RDNORM | MSG);
        self.delivery(info)
    }

    fn delivery(&self, info: Siginfo) -> Delivery {
        let (owner, by) = self.owner.lock().clone();
        Delivery { owner, by, info }
    }

    fn deliver(&self, info: Siginfo) {
        self.delivery(info).send();
    }
}

pub(crate) struct Delivery {
    owner: Owner,
    by: Option<Arc<By>>,
    info: Siginfo,
}

impl Delivery {
    pub(crate) fn send(self) {
        let Self {
            owner,
            by: Some(by),
            info,
        } = self
        else {
            return;
        };
        let to_several = matches!(owner, Owner::Group(_));
        let send = |process: &Arc<Process>| {
            let send = |info: Siginfo| {
                let message = Message::from(info);
                let message = match to_several {
                    true => message.to_several(),
                    false => message,
                };
                signal::send_process(process, message)
            };
            if by.may_signal(process) && send(info).is_err() {
                let _ = send(signal::info(Signal::SIGIO, SI_KERNEL));
            }
        };
        match owner {
            Owner::Nobody => {}
            Owner::Thread(_, task) => {
                if let Some(task) = task.upgrade() {
                    if let Some(thread) = task.user() {
                        if by.may_signal(thread.process())
                            && signal::send_thread(&task, info).is_err()
                        {
                            let _ =
                                signal::send_thread(&task, signal::info(Signal::SIGIO, SI_KERNEL));
                        }
                    }
                }
            }
            Owner::Process(_, process) => {
                if let Some(process) = process.upgrade() {
                    send(&process);
                }
            }
            Owner::Group(pgid) => process::group::for_each_in(pgid, send),
        }
    }
}

impl Watcher for Notice {
    fn wake(self: Arc<Self>, events: PollEvents) {
        self.deliver(self.info(events));
    }

    fn released(self: Arc<Self>) {
        let watched = self.watched.lock().take();
        if let Some(head) = watched {
            head.unwatch(self.place());
        }
    }
}

/// The signal of `file` that `F_SETSIG` chose, or 0.
pub fn signal(file: &OpenFile) -> u32 {
    Notice::of(file).signal.load(Ordering::Relaxed)
}

pub fn set_signal(file: &OpenFile, number: u32) -> Result<(), Errno> {
    if number != 0 && !signal::valid(number) {
        return Err(Errno::EINVAL);
    }
    Notice::of(file).signal.store(number, Ordering::Relaxed);
    Ok(())
}

/// The owner of `file`.
pub fn owner(file: &OpenFile) -> Owner {
    Notice::of(file).owner.lock().0.clone()
}

/// `F_SETOWN`: makes `owner` hear of `file`, in the name of the caller.
pub fn set_owner(file: &OpenFile, owner: Owner) {
    let by = By::current();
    let notice = Notice::of(file);
    *notice.owner.lock() = (owner, Some(by));
    if let Some(tcp) = file.ops_as::<crate::inet::tcp::TcpSocket>() {
        tcp.set_notice(Arc::downgrade(&notice));
    }
}

/// Turns the signals of `file`, which the caller has as `fd`, on or off,
/// with the `O_ASYNC` flag that shows it. `ENOTTY` for a file that has none
/// to send.
pub fn set_async(file: &OpenFile, fd: i32, on: bool) -> Result<(), Errno> {
    if on == file.flags().contains(OpenFlags::FASYNC) {
        return Ok(());
    }
    let kind = FileType::from_mode(file.stat().mode);
    let head = match kind {
        Some(FileType::Socket | FileType::Fifo) => file.poll_head(),
        _ => EventFile::signals(file).map(|head| head as _),
    };
    let head = head.ok_or(Errno::ENOTTY)?;
    let notice = Notice::of(file);
    let watcher: Arc<dyn Watcher> = notice.clone();
    let before = {
        let mut watched = notice.watched.lock();
        match on {
            true => watched.replace(head.clone()),
            false => watched.take(),
        }
    };
    match (on, before) {
        (true, None) => {
            notice.fd.store(fd, Ordering::Relaxed);
            file.on_release(watcher.clone());
            // The ends of a pipe share a poll head. Draining it only
            // interests writers and filling it only interests readers.
            let events = match (kind, file.access()) {
                (Some(FileType::Fifo), Some(AccessMode::Read)) => PollEvents::IN,
                (Some(FileType::Fifo), Some(AccessMode::Write)) => PollEvents::OUT,
                _ => READY,
            };
            head.watch(notice.place(), watcher, events);
        }
        (false, Some(head)) => {
            head.unwatch(notice.place());
            file.forget_release(&watcher);
        }
        // Another thread did it meanwhile.
        _ => {}
    }
    let flags = file.flags();
    file.set_status_flags(match on {
        true => flags | OpenFlags::FASYNC,
        false => flags & !OpenFlags::FASYNC,
    });
    Ok(())
}
