//! Whom open files signal, on its way to the next kernel.

use alloc::sync::{Arc, Weak};
use core::sync::atomic::Ordering;

use ::cred::Cred;
use abi::OpenFlags;
use handover::parts::{self, Chooser, Hearer};
use vfs::OpenFile;

use super::{set_async, By, Errno, Notice, Owner};
use crate::{
    inet::tcp::TcpSocket,
    process::{self, signal, Pid, Process},
};

/// What `file` keeps for its signals, if anything ever needed that.
fn of(file: &OpenFile) -> Option<Arc<Notice>> {
    file.attached()?.downcast().ok()
}

/// The credentials that decide whom `file` may signal.
pub fn chooser(file: &OpenFile) -> Option<Arc<Cred>> {
    let notice = of(file)?;
    let (_, by) = &*notice.owner.lock();
    by.as_ref().map(|by| by.cred.clone())
}

/// Whom `file` signals, if it is anybody or a program chose a signal. The
/// credentials have the numbers that `number_of` says.
pub fn recorded(
    file: &OpenFile,
    number_of: impl FnOnce(&Arc<Cred>) -> Result<u32, Errno>,
) -> Result<Option<parts::Notice>, Errno> {
    let Some(notice) = of(file) else {
        return Ok(None);
    };
    // Without `..`, as whoever adds a field has to see to it here.
    let Notice {
        signal,
        fd,
        owner,
        // Follows from `O_ASYNC`.
        watched: _,
        place: _,
    } = &*notice;
    let (owner, by) = owner.lock().clone();
    // One that is gone hears nothing, but `F_GETOWN_EX` says what it was.
    let is_there = owner.is_there();
    let number = |number| if is_there { number } else { 0 };
    let to = match owner {
        Owner::Nobody => Hearer::Nobody,
        Owner::Thread(tid, _) => Hearer::Thread(number(tid)),
        Owner::Process(pid, _) => Hearer::Process(number(pid)),
        Owner::Group(pgid) => Hearer::Group(number(pgid)),
    };
    let chooser = match by {
        Some(by) => Some(Chooser {
            credentials: number_of(&by.cred)?,
            process: match by.process.upgrade() {
                Some(process) if is_process(process.pid(), &process) => process.pid(),
                _ => 0,
            },
        }),
        None => None,
    };
    let left = parts::Notice {
        signal: signal.load(Ordering::Relaxed),
        descriptor: fd.load(Ordering::Relaxed),
        to,
        chooser,
    };
    let is_usual = left.signal == 0 && left.descriptor == -1 && left.chooser.is_none();
    Ok((!is_usual).then_some(left))
}

fn is_process(pid: Pid, process: &Arc<Process>) -> bool {
    process::find(pid).is_some_and(|own| Arc::ptr_eq(&own, process))
}

/// Has `file` signal whom it did under the last kernel, which everybody finds by
/// now. `flags` are those that it had: `O_ASYNC` shows also where nothing
/// signals.
pub fn go_on(
    file: &OpenFile,
    flags: OpenFlags,
    left: Option<&parts::Notice>,
    credentials: impl FnOnce(u32) -> Result<Arc<Cred>, handover::Why>,
) -> Result<(), handover::Why> {
    let wrong = handover::Why::Value;
    if let Some(left) = left {
        // Without `..`, as whoever adds a field has to see to it here.
        let parts::Notice {
            signal,
            descriptor,
            to,
            chooser,
        } = left;
        if *signal != 0 && !signal::valid(*signal) {
            return Err(wrong("no such signal"));
        }
        let owner = match *to {
            Hearer::Nobody => Owner::Nobody,
            Hearer::Thread(0) => Owner::Thread(0, Weak::new()),
            Hearer::Process(0) => Owner::Process(0, Weak::new()),
            Hearer::Thread(tid) => {
                let task = process::find_thread(tid).ok_or(wrong("no such thread"))?;
                Owner::Thread(tid, Arc::downgrade(&task))
            }
            Hearer::Process(pid) => {
                let process = process::find(pid).ok_or(wrong("no such process"))?;
                Owner::Process(pid, Arc::downgrade(&process))
            }
            Hearer::Group(pgid) => Owner::Group(pgid),
        };
        let by = match chooser {
            Some(chooser) => Some(Arc::new(By {
                cred: credentials(chooser.credentials)?.into(),
                process: process::find(chooser.process)
                    .as_ref()
                    .map(Arc::downgrade)
                    .unwrap_or_default(),
            })),
            None => None,
        };
        let notice = Notice::of(file);
        notice.signal.store(*signal, Ordering::Relaxed);
        notice.fd.store(*descriptor, Ordering::Relaxed);
        *notice.owner.lock() = (owner, by);
        if let Some(tcp) = file.ops_as::<TcpSocket>() {
            tcp.set_notice(Arc::downgrade(&notice));
        }
    }
    if flags.contains(OpenFlags::FASYNC) {
        let descriptor = left.map_or(-1, |left| left.descriptor);
        match set_async(file, descriptor, true) {
            Ok(()) | Err(Errno::ENOTTY) => file.set_status_flags(flags),
            Err(_) => return Err(wrong("a file that signals nobody")),
        }
    }
    Ok(())
}
