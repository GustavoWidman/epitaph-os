//! The thread that sends what changed in files to the servers after a while. It
//! waits for none of them.

use core::{
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};

use abi::Errno;

use super::exports;
use crate::{
    sched::{self, WaitQueue},
    sync::Mutex,
    time,
};

/// How long a change stays in memory at most before it is on its way.
const WRITE_INTERVAL: Duration = Duration::from_secs(5);

/// Whether the thread is there.
static IS_THERE: Mutex<bool> = Mutex::new(false);
static WAITS: WaitQueue = WaitQueue::new();
static HAS_WORK: AtomicBool = AtomicBool::new(false);

/// Has the thread there, which the first export that is mounted needs.
pub fn start() -> Result<(), Errno> {
    let mut is_there = IS_THERE.lock();
    if !*is_there {
        sched::spawn("nfs-write", work).map_err(|_| Errno::ENOMEM)?;
        *is_there = true;
    }
    Ok(())
}

/// Has the thread look at every export.
pub fn wake() {
    HAS_WORK.store(true, Ordering::Release);
    WAITS.wake_all();
}

fn work() {
    let mut write_at = None;
    loop {
        let is_time = write_at.is_some_and(|at| time::now() >= at);
        let mut is_unsaved = false;
        for export in exports() {
            if export.unsaved.takes_urgent() || is_time {
                export.write_back();
            }
            is_unsaved |= !export.unsaved.is_empty();
        }
        if is_time || !is_unsaved {
            write_at = None;
        }
        if is_unsaved && write_at.is_none() {
            write_at = Some(time::now() + WRITE_INTERVAL);
        }
        let has_work = || HAS_WORK.swap(false, Ordering::AcqRel).then_some(());
        WAITS.wait_until_deadline(write_at, has_work);
    }
}
