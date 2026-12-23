//! The thread that looks after every connection now and then. It waits for no
//! server.

use core::{
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};

use abi::Errno;

use super::each_connection;
use crate::{
    sched::{self, WaitQueue},
    sync::Mutex,
    time,
};

/// How often it looks whether a request had its time.
const LOOK_INTERVAL: Duration = Duration::from_secs(15);
/// How long a change stays in memory at most before it is on its way to the
/// server.
const WRITE_INTERVAL: Duration = Duration::from_secs(5);

/// Whether the thread is there.
static IS_THERE: Mutex<bool> = Mutex::new(false);
static WAITS: WaitQueue = WaitQueue::new();
static HAS_WORK: AtomicBool = AtomicBool::new(false);

/// Has the thread there, which the first filesystem that is mounted needs.
pub fn start() -> Result<(), Errno> {
    let mut is_there = IS_THERE.lock();
    if !*is_there {
        sched::spawn("fuse", work).map_err(|_| Errno::ENOMEM)?;
        *is_there = true;
    }
    Ok(())
}

/// Has the thread look at every connection.
pub fn wake() {
    HAS_WORK.store(true, Ordering::Release);
    WAITS.wake_all();
}

fn work() {
    let mut write_at = None;
    loop {
        let is_time = write_at.is_some_and(|at| time::now() >= at);
        let (mut is_timed, mut is_unsaved) = (false, false);
        each_connection(|connection| {
            if connection
                .session_now()
                .is_some_and(|session| session.timeout != 0)
            {
                connection.end_if_late();
                is_timed = true;
            }
            if connection.unsaved.takes_urgent() || is_time {
                connection.write_back();
            }
            connection.finish_if_saved();
            is_unsaved |= !connection.unsaved.is_empty();
        });
        if is_time || !is_unsaved {
            write_at = None;
        }
        if is_unsaved && write_at.is_none() {
            write_at = Some(time::now() + WRITE_INTERVAL);
        }
        let look_at = is_timed.then(|| time::now() + LOOK_INTERVAL);
        let deadline = look_at.into_iter().chain(write_at).min();
        let has_work = || HAS_WORK.swap(false, Ordering::AcqRel).then_some(());
        WAITS.wait_until_deadline(deadline, has_work);
    }
}
