//! Finds the commands a disk's hardware never finished.
//!
//! Time here is a count of [`TICK`]s that one thread keeps, so a driver
//! stamps a command with a load and no clock read. Once a tick the thread
//! has each driver look for commands sent [`LIMIT`] ticks ago or more and
//! recover from them, which may sleep. The log tells of those that are out for
//! [`SLOW`] ticks. The thread sleeps for good once no command is out, until a
//! driver sends one.

use alloc::{sync::Arc, vec::Vec};
use core::{
    fmt::Display,
    sync::atomic::{AtomicBool, AtomicU32, Ordering},
    time::Duration,
};

use crate::{
    log,
    sched::{self, WaitQueue},
    sync::SpinLock,
};

/// How often the thread looks, and the age in ticks of a command that has
/// timed out: 30 to 35 seconds, as Linux gives one 30. The kernel tests,
/// whose disks answer at once, wait for a quarter to half a second.
const TICK: Duration = match cfg!(feature = "ktest") {
    true => Duration::from_millis(250),
    false => Duration::from_secs(5),
};
const LIMIT: u32 = if cfg!(feature = "ktest") { 2 } else { 7 };
/// The age at which the log tells of one that is still out: 5 to 10 seconds,
/// before anybody who gives a disk 10 seconds is done with it.
const SLOW: u32 = if cfg!(feature = "ktest") { 1 } else { 2 };

/// How many of the next commands the drivers are to keep from their
/// device, as if it had lost them.
#[cfg(feature = "ktest")]
pub static LOSE: AtomicU32 = AtomicU32::new(0);

static TICKS: AtomicU32 = AtomicU32::new(0);
/// Whether a command was sent since the thread last looked.
static SENT: AtomicBool = AtomicBool::new(false);
static WAKE: WaitQueue = WaitQueue::new();
static WATCHED: SpinLock<Vec<Arc<dyn Watched>>> = SpinLock::new(Vec::new());

/// Whether something holds of when a command was sent, by its [`stamp`].
pub type When<'a> = &'a dyn Fn(u32) -> bool;

pub trait Watched: Send + Sync {
    /// Recovers from the commands for which `expired` holds of the stamp
    /// [`stamp`] gave them, and says whether any command is out.
    fn check(&self, expired: &dyn Fn(u32) -> bool) -> bool;
}

/// The stamp of a command to be sent now.
pub fn stamp() -> u32 {
    TICKS.load(Ordering::Relaxed)
}

/// Says that commands were sent, after a driver recorded them where
/// [`Watched::check`] finds them.
pub fn sent() {
    if !SENT.load(Ordering::Relaxed) && !SENT.swap(true, Ordering::AcqRel) {
        WAKE.wake_all();
    }
}

/// Whether a command that was sent at `stamp` is one that the log is to tell of
/// now. That holds in one of the calls of [`Watched::check`] only.
pub fn is_slow(stamp: u32) -> bool {
    self::stamp().wrapping_sub(stamp) == SLOW
}

/// Says that the device of `who` has a command it did not answer.
pub fn tell_of_slow(who: &dyn Display) {
    let secs = (TICK * (SLOW - 1)).as_secs();
    log!(
        Warning,
        "Epitaph {who}: a command has been out for over {secs} s, and the device has not answered it"
    );
}

/// Looks at the commands of a queue, for which `has` says whether one was sent
/// at such a time. Has the driver `take` the answers there are if one is out
/// for long, as an interrupt may be lost, and says whether one stays for which
/// `expired` holds.
pub fn finds_expired(
    who: &dyn Display,
    expired: When,
    has: &dyn Fn(When) -> bool,
    take: &dyn Fn(),
) -> bool {
    if !has(&|stamp| is_slow(stamp) || expired(stamp)) {
        return false;
    }
    take();
    if has(expired) {
        return true;
    }
    match has(&is_slow) {
        true => tell_of_slow(who),
        false => log!(
            Warning,
            "Epitaph {who}: a command ended without an interrupt"
        ),
    }
    false
}

/// Whether the driver is to keep the command it just queued from its device.
pub fn loses_command() -> bool {
    #[cfg(feature = "ktest")]
    return LOSE
        .try_update(Ordering::SeqCst, Ordering::SeqCst, |left| {
            left.checked_sub(1)
        })
        .is_ok();
    #[cfg(not(feature = "ktest"))]
    false
}

/// Has the thread look after `driver` from now on.
pub fn watch(driver: Arc<dyn Watched>) {
    let first = {
        let mut watched = WATCHED.lock();
        watched.push(driver);
        watched.len() == 1
    };
    if first && sched::spawn("block-watchdog", run).is_err() {
        log!(
            Error,
            "Epitaph cannot watch for disk timeouts: no memory for a thread"
        );
    }
}

/// Returns once no command is out and the thread sleeps until the next one,
/// so that a test which counts free memory has the allocator to itself.
#[cfg(feature = "ktest")]
pub fn settle() {
    while !WATCHED.lock().is_empty() && !WAKE.any_queued() {
        sched::sleep(Duration::from_millis(10));
    }
}

/// Whether the thread sleeps, as no command is out.
#[cfg(feature = "ktest")]
pub fn rests() -> bool {
    WAKE.any_queued() && !SENT.load(Ordering::Acquire)
}

fn run() {
    loop {
        // A command recorded before `SENT` is cleared here is seen by the
        // check a tick from now; one recorded later sets it again.
        SENT.store(false, Ordering::Release);
        sched::sleep(TICK);
        let now = TICKS.fetch_add(1, Ordering::Relaxed) + 1;
        let expired = |stamp: u32| now.wrapping_sub(stamp) >= LIMIT;
        let watched = WATCHED.lock().clone();
        let mut busy = false;
        for driver in watched {
            busy |= driver.check(&expired);
        }
        if !busy {
            WAKE.wait_until(|| SENT.load(Ordering::Acquire).then_some(()));
        }
    }
}
