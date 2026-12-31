//! Threads that wait for a file server give way to a rest of all programs, if
//! nothing is lost by that. A server may say nothing for hours, and a call that
//! only asked it for something can ask again later, also under another kernel.
//!
//! The wait ends as for a kill, and leaves a note with the thread that it did,
//! beside how the call goes on. The note goes with that at the end of the call,
//! or as soon as the page fault is over that waited. Whatever the call made of
//! the end of its wait, it did not get its answer, so by the note any error of
//! it stands for `EINTR`.

use alloc::sync::Arc;
use core::{
    sync::atomic::{AtomicU8, Ordering},
    time::Duration,
};

use abi::Errno;

use super::{
    rest,
    signal::{self, Left, Restart},
    FaultFrom, Pid, Thread,
};
use crate::{
    mm::user::Fault,
    sched::{self, Task},
    syscall,
    time::{self, Instant},
};

/// How long after the beginning of a rest a server may still answer. One that
/// is well has nobody ask twice.
const GRACE: Duration = Duration::from_millis(100);

/// What a thread is at in the kernel, which says whether its waits may end.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub(super) enum Work {
    /// The call that its registers are of, if any.
    Call,
    /// A page fault that came from user mode, whose instruction runs again.
    Fault,
    /// Something in between that nobody would do again: a copy from or to the
    /// program within a call, or what is left to do on the way to user mode.
    Other,
}

const CALL: u8 = Work::Call as u8;
const FAULT: u8 = Work::Fault as u8;

/// What a thread is [at](Work).
pub(super) struct At(AtomicU8);

impl At {
    pub const fn new() -> At {
        At(AtomicU8::new(CALL))
    }

    fn work(&self) -> Work {
        match self.0.load(Ordering::Relaxed) {
            CALL => Work::Call,
            FAULT => Work::Fault,
            _ => Work::Other,
        }
    }
}

/// The thread is at something else until this goes.
pub(crate) struct Doing<'a> {
    at: &'a At,
    before: u8,
}

impl Drop for Doing<'_> {
    fn drop(&mut self) {
        self.at.0.store(self.before, Ordering::Relaxed);
    }
}

impl Thread {
    /// Has the thread, which is the caller, be at `work`.
    pub(super) fn is_at(&self, work: Work) -> Doing<'_> {
        Doing {
            at: &self.at,
            before: self.at.0.swap(work as u8, Ordering::Relaxed),
        }
    }

    /// Whether the thread, which is the caller and in nothing else, is in the
    /// call that its registers are of. It is as long as nobody says otherwise.
    pub(crate) fn is_in_call(&self, is: bool) {
        let work = if is { CALL } else { Work::Other as u8 };
        self.at.0.store(work, Ordering::Relaxed);
    }

    /// The number by which others find the thread, which is the caller, to ask
    /// whether it [may give way](may_give_way). 0 for a helper, which has that
    /// of another thread and never does.
    pub fn asks_as(&self) -> Pid {
        match self.is_helper {
            true => 0,
            false => self.tid(),
        }
    }

    /// Has no wait of the thread, which is the caller, give way.
    pub(crate) fn gives_no_way(&self) -> Doing<'_> {
        self.is_at(Work::Other)
    }
}

/// Why a page of a file is not there.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Unread {
    Fault(Fault),
    /// The thread is to rest, and came from user mode.
    GaveWay,
}

/// Runs `read`, which reads a page of a file for the calling thread that found
/// it missing.
pub(crate) fn read_page(
    from: FaultFrom,
    read: impl FnOnce() -> Result<(), Fault>,
) -> Result<(), Unread> {
    let work = match from {
        FaultFrom::User => Work::Fault,
        FaultFrom::Kernel => Work::Other,
    };
    let task = sched::current();
    let Some(thread) = task.user() else {
        return read().map_err(Unread::Fault);
    };
    let result = {
        let _at = thread.is_at(work);
        read()
    };
    // Whatever became of the page, no note stays behind for the next call.
    let gave_way = work == Work::Fault && thread.take_interrupted().is_some_and(|it| it.gave_way);
    result.map_err(|why| match gave_way {
        true => Unread::GaveWay,
        false => Unread::Fault(why),
    })
}

/// Whether nothing is lost if a wait of `task`, which waits or is the caller,
/// ends without an answer. Apart from the waits, as registers take much of a
/// stack.
#[inline(never)]
pub fn may_give_way(task: &Arc<Task>) -> bool {
    let Some(thread) = task.user().filter(|thread| !thread.is_helper) else {
        return false;
    };
    let only_reads = || {
        let frame = thread.process().frame_of_sleeping(task);
        // One that runs does not wait.
        frame.is_none_or(|frame| syscall::only_reads(&frame))
    };
    // A translator makes calls again by itself, and knows none that end so.
    let is_at_call = !thread.is_leaving.load(Ordering::Relaxed) && !thread.is_translated();
    match thread.at.work() {
        Work::Call => is_at_call && only_reads(),
        Work::Fault => true,
        Work::Other => false,
    }
}

/// Has the calling `task` sleep until it `is_woken`, or for a shorter time.
/// `EINTR` once it gives way to a rest, for a wait whose answer `may` be asked
/// for again.
pub fn sleep(task: &Arc<Task>, may: bool, is_woken: impl Fn() -> bool) -> Result<(), Errno> {
    let Some(thread) = task.user().filter(|_| may) else {
        sched::sleep_until_woken(None, is_woken);
        return Ok(());
    };
    sched::sleep_until_woken(None, || is_woken() || rest::is_due(thread));
    if is_woken() || !rest::is_due(thread) {
        return Ok(());
    }
    let until = may_give_way(task).then(|| rest::began() + GRACE);
    if until.is_some_and(|until| time::now() >= until) {
        return Err(give_way(thread));
    }
    sched::sleep_until_woken(until, is_woken);
    Ok(())
}

/// The same for a pause of the calling thread between two questions, which is
/// over at `end`, or for its own end.
pub fn pause(end: Instant, may: bool) -> Result<(), Errno> {
    let task = sched::current();
    let gives_up = || task.user().is_some_and(signal::gives_up);
    let is_due = || may && task.user().is_some_and(rest::is_due);
    sched::sleep_until_woken(Some(end), || gives_up() || is_due());
    if gives_up() {
        return Err(Errno::EINTR);
    }
    if let Some(thread) = task.user().filter(|_| is_due() && time::now() < end) {
        let until = match may_give_way(&task) {
            true => end.min(rest::began() + GRACE),
            false => end,
        };
        sched::sleep_until_woken(Some(until), gives_up);
        if gives_up() {
            return Err(Errno::EINTR);
        }
        if until < end {
            return Err(give_way(thread));
        }
    }
    Ok(())
}

/// Ends a wait of the calling `thread`, which may do so.
fn give_way(thread: &Thread) -> Errno {
    let error = signal::interrupted(Restart::Always);
    thread.note_way();
    error
}

/// Since when the caller waits for what it is about to ask a server for: from
/// before the rest, if it gave way then.
pub fn asked_since() -> Instant {
    let left = sched::with_current(|task| task.user().and_then(Thread::left));
    left.and_then(|left| left.began).unwrap_or_else(time::now)
}

/// Has the call go on to wait from the time `since` on when it is made again,
/// if it has just given way.
pub fn waits_since(since: Instant) {
    let keep = |left: &mut Left| left.began = Some(since);
    sched::with_current(|task| task.user().map(|thread| thread.change_left(keep)));
}

/// The caller has an answer. What it asks for next it waits for from then on.
pub fn is_answered() {
    sched::with_current(|task| {
        let Some(thread) = task.user() else { return };
        if let Some(left) = thread.left().filter(|left| left.began.is_some()) {
            thread.set_left(Some(Left {
                began: None,
                ..left
            }));
        }
    });
}
