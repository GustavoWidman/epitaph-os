//! Signal-driven I/O: `SIGIO` to the owner of a socket or pipe when it
//! becomes ready, asked for with `FIOASYNC` or `O_ASYNC` and `F_SETOWN`.
//!
//! An open file gets a [`Notice`] with the first of these calls. While the
//! file is asynchronous the notice watches its poll head, until the file
//! goes away.

use alloc::sync::{Arc, Weak};

use ::cred::Cred;
use abi::{Errno, OpenFlags, Signal};
use vfs::{FileType, OpenFile, PollEvents, PollHead, Watcher};

use crate::{
    process::{
        self,
        signal::{self, SI_KERNEL},
        Pid, Process,
    },
    sync::IrqSpinLock,
};

/// The readiness that raises a signal.
const READY: PollEvents = PollEvents(PollEvents::IN.0 | PollEvents::PRI.0 | PollEvents::OUT.0);

/// Whom the signals of a file go to.
#[derive(Clone, Default)]
pub enum Owner {
    #[default]
    Nobody,
    Process(Pid, Weak<Process>),
    Group(Pid),
}

/// The thread that chose the owner, and its process, whose threads no
/// Landlock domain keeps from each other.
#[derive(Clone)]
struct By {
    cred: Arc<Cred>,
    process: Weak<Process>,
}

impl By {
    fn may_signal(&self, process: &Arc<Process>) -> bool {
        match core::ptr::eq(self.process.as_ptr(), &**process) {
            true => self.cred.may_signal_within(&process.cred()),
            false => self.cred.may_signal(&process.cred()),
        }
    }
}

/// What an open file keeps for its signals.
struct Notice {
    /// The owner, and who made it the owner: a signal goes only where they
    /// may send one.
    owner: IrqSpinLock<(Owner, Option<By>)>,
    /// The head the notice watches while the file is asynchronous.
    watched: IrqSpinLock<Option<Arc<dyn PollHead>>>,
}

impl Notice {
    /// The notice of `file`, made if it has none.
    fn of(file: &OpenFile) -> Arc<Notice> {
        let notice = file.attachment(|| {
            Arc::new(Notice {
                owner: IrqSpinLock::new((Owner::Nobody, None)),
                watched: IrqSpinLock::new(None),
            })
        });
        notice
            .downcast()
            .unwrap_or_else(|_| unreachable!("a file has nothing else attached"))
    }
}

impl Watcher for Notice {
    fn wake(self: Arc<Self>, _events: PollEvents) {
        let (owner, Some(by)) = self.owner.lock().clone() else {
            return;
        };
        let send = |process: &Arc<Process>| {
            if by.may_signal(process) {
                let _ = signal::send_process(process, signal::info(Signal::SIGIO, SI_KERNEL));
            }
        };
        match owner {
            Owner::Nobody => {}
            Owner::Process(_, process) => {
                if let Some(process) = process.upgrade() {
                    send(&process);
                }
            }
            Owner::Group(pgid) => process::for_each(|process| {
                if process.group().pgid == pgid {
                    send(process);
                }
            }),
        }
    }

    fn released(self: Arc<Self>) {
        let watched = self.watched.lock().take();
        if let Some(head) = watched {
            head.unwatch(&(self as Arc<dyn Watcher>));
        }
    }
}

/// The owner of `file`.
pub fn owner(file: &OpenFile) -> Owner {
    Notice::of(file).owner.lock().0.clone()
}

/// `F_SETOWN`: makes `owner` hear of `file`, in the name of the caller.
pub fn set_owner(file: &OpenFile, owner: Owner) {
    let by = By {
        cred: process::cred(),
        process: Arc::downgrade(process::current().process()),
    };
    *Notice::of(file).owner.lock() = (owner, Some(by));
}

/// Turns the signals of `file` on or off, with the `O_ASYNC` flag that
/// shows it. `ENOTTY` for a file that has none to send.
pub fn set_async(file: &OpenFile, on: bool) -> Result<(), Errno> {
    if on == file.flags().contains(OpenFlags::FASYNC) {
        return Ok(());
    }
    let kind = FileType::from_mode(file.stat().mode);
    let head = match kind {
        Some(FileType::Socket | FileType::Fifo) => file.poll_head(),
        _ => None,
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
            file.on_release(watcher.clone());
            head.watch(watcher, READY);
        }
        (false, Some(head)) => {
            head.unwatch(&watcher);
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
