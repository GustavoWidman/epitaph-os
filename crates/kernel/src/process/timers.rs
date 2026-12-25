//! POSIX timers: `timer_create` and its relatives.
//!
//! A timer sends its signal when it runs out and then stands still until
//! somebody takes that signal, which starts it again with the periods that
//! passed meanwhile as its overruns. So a timer has at most one signal
//! under way, however short its interval, and that one is queued whatever
//! else is pending.
//!
//! A timer on a clock of time waits in the kernel's timers. One on a clock
//! of CPU time waits with the process whose time it is, whose ticks look
//! at it.
//!
//! Lock order: nothing here is held while a signal is sent or taken, so a
//! signal says which shot of its timer it is, and one that is no longer the
//! timer's is dropped.

pub mod record;

use alloc::{
    collections::BTreeMap,
    sync::{Arc, Weak},
    vec::Vec,
};
use core::{
    fmt::Write,
    num::NonZeroU64,
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};

use abi::{Errno, Siginfo, Signal};
use clock::Timer;

use super::{
    cputime::CpuClock,
    limits::Counted,
    signal::{self, Fate, SI_TIMER},
    Pid, Process,
};
use crate::{
    namespace,
    procfs::Lines,
    sched::{
        timer::{self as alarms, Expiry, Slot, TimerKey},
        Task,
    },
    sync::IrqSpinLock,
    time::{self, nanos, wall, Instant},
};

/// Tells one signal of a timer from every other.
pub type Shot = NonZeroU64;

/// What a timer runs on.
#[derive(Clone)]
pub enum Clock {
    Realtime,
    /// International atomic time, which is a fixed time ahead of that.
    Atomic,
    Monotonic,
    /// The same, as nothing suspends, but for what a time namespace adds.
    Boottime,
    Cpu(CpuClock),
}

impl Clock {
    fn now(&self) -> u64 {
        match self {
            Clock::Realtime => time::realtime().as_nanos() as u64,
            Clock::Atomic => wall::atomic_time().as_nanos() as u64,
            Clock::Monotonic | Clock::Boottime => time::now().as_nanos(),
            Clock::Cpu(clock) => clock.now().as_nanos() as u64,
        }
    }

    /// What it says when it says `time` to the calling thread, whose time
    /// namespace may add to it.
    fn seen_from_here(&self, time: Duration) -> u64 {
        match self {
            Clock::Monotonic => namespace::Clock::Monotonic.instant(time).as_nanos(),
            Clock::Boottime => namespace::Clock::Boottime.instant(time).as_nanos(),
            _ => nanos(time),
        }
    }
}

/// What a timer does when it runs out, as `struct sigevent` says.
pub struct Notify {
    /// None for `SIGEV_NONE`.
    pub signal: Option<Signal>,
    /// The thread that gets it, rather than the process.
    pub thread: Option<(Pid, Weak<Task>)>,
    /// `sigev_value`; the timer's id when there is none.
    pub value: Option<u64>,
    /// The number and name of the kind, for `/proc/<pid>/timers`.
    pub kind: &'static str,
    /// `sigev_signo`, which `SIGEV_NONE` ignores.
    pub number: i32,
}

impl Notify {
    pub const SIGNAL: &str = "signal";
    pub const NOBODY: &str = "none";
    pub const HELPER: &str = "thread";
}

/// The timers of a process.
#[derive(Default)]
pub struct Timers(IrqSpinLock<Table>);

#[derive(Default)]
struct Table {
    next: i32,
    timers: BTreeMap<i32, Arc<PosixTimer>>,
}

/// When a signal that found no memory is sent again.
const RETRY: Duration = Duration::from_millis(10);

pub struct PosixTimer {
    id: i32,
    owner: Weak<Process>,
    clock: Clock,
    /// The number the clock was named by.
    clock_id: i32,
    notify: Notify,
    state: IrqSpinLock<State>,
    /// Where it is armed, which changes under the lock of the `state`.
    slot: Slot,
}

struct State {
    timer: Timer,
    /// The clock the timer's times are on: that of time since boot for a
    /// relative time on the realtime clock, which a change of that one does
    /// not touch.
    base: Clock,
    armed: Armed,
    /// Which signal is under way.
    shot: Option<Shot>,
    /// The signal is to be sent again: it was ignored, and waits until it is
    /// not, or there was no memory for it, and `armed` says when.
    unsent: bool,
    /// Its place among the signals of its user, until it is deleted. A CPU
    /// that it runs out on may hold the timer for longer.
    counted: Option<Counted>,
}

enum Armed {
    No,
    Time(TimerKey),
    /// Until its clock of CPU time reads that.
    Cpu(u64),
}

/// A setting as `timer_settime` takes and `timer_gettime` returns it: the
/// time to the next signal, zero for none, and the time between signals.
#[derive(Clone, Copy, Debug, Default)]
pub struct Setting {
    pub value: Duration,
    pub interval: Duration,
}

impl PosixTimer {
    /// Sets the timer and returns the old setting. An `absolute` value is a
    /// time on its clock.
    fn set(self: &Arc<Self>, new: Setting, absolute: bool) -> Result<Setting, Errno> {
        if absolute && matches!(self.clock, Clock::Realtime | Clock::Atomic) {
            wall::watch(self);
        }
        let (old, stale, due) = {
            let mut state = self.state.lock();
            if state.counted.is_none() {
                return Err(Errno::EINVAL);
            }
            let old = self.setting(&mut state);
            let stale = self.stop(&mut state);
            state.base = match (&self.clock, absolute) {
                (Clock::Realtime | Clock::Atomic, false) => Clock::Monotonic,
                (clock, _) => clock.clone(),
            };
            let due = (new.value != Duration::ZERO).then(|| match absolute {
                true => self.clock.seen_from_here(new.value),
                false => state.base.now().saturating_add(nanos(new.value)),
            });
            state.timer.set(due, nanos(new.interval));
            let due = due.filter(|_| self.arm(&mut state));
            (old, stale, due)
        };
        self.forget(stale);
        if let Some(due) = due {
            self.run_out(due);
        }
        Ok(old)
    }

    fn setting(&self, state: &mut State) -> Setting {
        let now = state.base.now();
        let (value, interval) = match self.notify.signal {
            Some(_) => state.timer.left(now),
            None => state.timer.left_unheard(now),
        };
        Setting {
            value: Duration::from_nanos(value),
            interval: Duration::from_nanos(interval),
        }
    }

    /// Has the timer run out when it is due, if it runs and tells anyone.
    /// Reports whether it already is, on a clock of CPU time; the others
    /// see to that themselves.
    fn arm(self: &Arc<Self>, state: &mut State) -> bool {
        let Some(due) = state.timer.due().filter(|_| self.notify.signal.is_some()) else {
            return false;
        };
        let at = match &state.base {
            Clock::Monotonic | Clock::Boottime => Instant::from_nanos(due),
            Clock::Realtime => time::instant_of(Duration::from_nanos(due)),
            Clock::Atomic => {
                let due = Duration::from_nanos(due);
                time::instant_of(due.saturating_sub(wall::atomic_offset()))
            }
            Clock::Cpu(clock) => {
                if clock.now().as_nanos() >= u128::from(due) {
                    return true;
                }
                clock.watch(due, self.clone());
                state.armed = Armed::Cpu(due);
                return false;
            }
        };
        state.armed = Armed::Time(self.arm_at(at));
        false
    }

    fn arm_at(self: &Arc<Self>, at: Instant) -> TimerKey {
        alarms::arm_in(at, self, |timer| &timer.slot)
    }

    fn disarm(self: &Arc<Self>, state: &mut State) {
        match core::mem::replace(&mut state.armed, Armed::No) {
            Armed::No => {}
            Armed::Time(_) => {
                self.slot.cancel();
            }
            Armed::Cpu(due) => {
                if let Clock::Cpu(clock) = &state.base {
                    clock.unwatch(due, self);
                }
            }
        }
    }

    /// Takes the timer back with the signal it has under way, which the
    /// caller has the process [forget](Self::forget).
    fn stop(self: &Arc<Self>, state: &mut State) -> Option<Shot> {
        self.disarm(state);
        state.unsent = false;
        state.shot.take()
    }

    fn forget(&self, shot: Option<Shot>) {
        if let (Some(shot), Some(owner)) = (shot, self.owner.upgrade()) {
            signal::forget_shot(&owner, shot);
        }
    }

    /// The timer runs out, if it is still due at `due`: sends its signal.
    pub(super) fn run_out(self: &Arc<Self>, due: u64) {
        if let Some(shot) = self.expire_at(due) {
            self.send(shot);
        }
    }

    /// The signal to send as the timer runs out, if it is still due at `due`.
    fn expire_at(&self, due: u64) -> Option<Shot> {
        let mut state = self.state.lock();
        if state.timer.due() != Some(due) {
            return None;
        }
        state.armed = Armed::No;
        state.timer.expire();
        let shot = next_shot();
        state.shot = Some(shot);
        Some(shot)
    }

    /// Sends the signal `shot`, and again for as long as it is ignored when it
    /// is sent and no longer is once the timer stands still.
    fn send(self: &Arc<Self>, shot: Shot) {
        let mut next = Some(shot);
        while let Some(shot) = next {
            next = match self.send_once(shot) {
                true => self.unsent(),
                false => None,
            };
        }
    }

    /// Reports whether the signal was ignored and has got a handler since.
    fn send_once(self: &Arc<Self>, shot: Shot) -> bool {
        let (Some(owner), Some(signal)) = (self.owner.upgrade(), self.notify.signal) else {
            return false;
        };
        let mut info = signal::info(signal, SI_TIMER);
        info._sifields[0] = u64::from(self.id as u32);
        info._sifields[1] = self.value();
        let fate = match &self.notify.thread {
            Some((_, thread)) => match thread.upgrade() {
                Some(task) => signal::send_shot(&owner, Some(&task), info, shot),
                None => return false,
            },
            None => signal::send_shot(&owner, None, info, shot),
        };
        {
            let mut state = self.state.lock();
            if state.shot != Some(shot) {
                // Taken already, or the timer was set or deleted before its
                // signal was there to forget.
                drop(state);
                signal::forget_shot(&owner, shot);
                return false;
            }
            if fate == Ok(Fate::Queued) {
                return false;
            }
            state.shot = None;
            state.unsent = match fate {
                Ok(Fate::Ignored) => state.timer.repeats(),
                Ok(_) => false,
                // The timer still stands where it ran out, so the periods
                // until then count as overruns.
                Err(_) => {
                    let again = self.arm_at(time::now() + RETRY);
                    state.armed = Armed::Time(again);
                    true
                }
            };
        }
        fate == Ok(Fate::Ignored) && !signal::ignores(&owner, signal)
    }

    /// Sends the signal that was ignored or found no memory, if one did.
    fn resume(self: &Arc<Self>) {
        if let Some(shot) = self.unsent() {
            self.send(shot);
        }
    }

    /// The signal to send in place of one that did not arrive.
    fn unsent(&self) -> Option<Shot> {
        let mut state = self.state.lock();
        core::mem::take(&mut state.unsent).then(|| {
            let shot = next_shot();
            state.shot = Some(shot);
            shot
        })
    }

    /// Somebody takes the signal `shot`, whose `info` gets the overruns.
    /// Reports whether it still counts.
    fn take(self: &Arc<Self>, shot: Shot, info: &mut Siginfo) -> bool {
        let due = {
            let mut state = self.state.lock();
            if state.shot != Some(shot) {
                return false;
            }
            state.shot = None;
            let now = state.base.now();
            let Some(overrun) = state.timer.take(now) else {
                return false;
            };
            info._sifields[0] |= u64::from(overrun as u32) << 32;
            let due = state.timer.due();
            due.filter(|_| self.arm(&mut state))
        };
        if let Some(due) = due {
            self.run_out(due);
        }
        true
    }

    /// The signal `shot` was dropped, as one that is ignored is.
    fn dropped(&self, shot: Shot) {
        let mut state = self.state.lock();
        if state.shot == Some(shot) {
            state.shot = None;
            state.unsent = state.timer.repeats();
        }
    }

    /// Goes on from what the last kernel left, once its process can take a
    /// signal.
    fn go_on(self: &Arc<Self>) {
        let due = {
            let mut state = self.state.lock();
            let due = state.timer.due();
            due.filter(|_| self.arm(&mut state))
        };
        match due {
            Some(due) => self.run_out(due),
            None => self.resume(),
        }
    }

    fn delete(self: &Arc<Self>) {
        let (stale, _counted) = {
            let mut state = self.state.lock();
            state.timer.set(None, 0);
            (self.stop(&mut state), state.counted.take())
        };
        self.forget(stale);
    }

    fn value(&self) -> u64 {
        self.notify.value.unwrap_or(u64::from(self.id as u32))
    }
}

pub(super) fn next_shot() -> Shot {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    Shot::new(NEXT.fetch_add(1, Ordering::Relaxed)).expect("the count does not wrap")
}

impl Expiry for PosixTimer {
    fn expire(self: Arc<Self>, key: TimerKey) {
        let due = {
            let state = self.state.lock();
            match state.armed {
                Armed::Time(armed) if armed == key => state.timer.due(),
                _ => return,
            }
        };
        match due {
            Some(due) => self.run_out(due),
            None => self.resume(),
        }
    }
}

impl wall::Watcher for PosixTimer {
    fn clock_set(self: Arc<Self>) {
        let mut state = self.state.lock();
        let walled = matches!(state.base, Clock::Realtime | Clock::Atomic);
        let runs = state.timer.due().is_some();
        if let (true, true, Armed::Time(_)) = (walled, runs, &state.armed) {
            self.disarm(&mut state);
            self.arm(&mut state);
        }
    }
}

impl Drop for PosixTimer {
    fn drop(&mut self) {
        wall::unwatch(self);
    }
}

impl Process {
    /// Makes a timer, which does not run yet, and returns its id. `EAGAIN`
    /// when the user has as many as `RLIMIT_SIGPENDING` allows.
    pub fn create_timer(
        self: &Arc<Self>,
        clock: Clock,
        clock_id: i32,
        notify: Notify,
    ) -> Result<i32, Errno> {
        let counted = self.count_signal().ok_or(Errno::EAGAIN)?;
        let mut table = self.timers.0.lock();
        let mut id = table.next;
        while table.timers.contains_key(&id) {
            id = following(id);
        }
        table.next = following(id);
        let state = State {
            timer: Timer::default(),
            base: clock.clone(),
            armed: Armed::No,
            shot: None,
            unsent: false,
            counted: Some(counted),
        };
        let timer = PosixTimer {
            id,
            owner: Arc::downgrade(self),
            clock,
            clock_id,
            notify,
            state: IrqSpinLock::new(state),
            slot: Slot::new(),
        };
        table.timers.insert(id, Arc::new(timer));
        Ok(id)
    }

    fn timer(&self, id: i32) -> Result<Arc<PosixTimer>, Errno> {
        let table = self.timers.0.lock();
        table.timers.get(&id).cloned().ok_or(Errno::EINVAL)
    }

    pub fn set_timer(&self, id: i32, new: Setting, absolute: bool) -> Result<Setting, Errno> {
        self.timer(id)?.set(new, absolute)
    }

    pub fn timer_setting(&self, id: i32) -> Result<Setting, Errno> {
        let timer = self.timer(id)?;
        let mut state = timer.state.lock();
        Ok(timer.setting(&mut state))
    }

    pub fn timer_overrun(&self, id: i32) -> Result<i32, Errno> {
        Ok(self.timer(id)?.state.lock().timer.overrun())
    }

    pub fn delete_timer(&self, id: i32) -> Result<(), Errno> {
        let timer = self.timers.0.lock().timers.remove(&id);
        timer.ok_or(Errno::EINVAL)?.delete();
        Ok(())
    }

    /// Has the timer `id` run out at once, and does `first` before it sends the
    /// signal.
    #[cfg(feature = "ktest")]
    pub fn run_timer_out(&self, id: i32, first: impl FnOnce()) {
        let Ok(timer) = self.timer(id) else {
            return;
        };
        let due = {
            let mut state = timer.state.lock();
            timer.disarm(&mut state);
            state.timer.due()
        };
        if let Some(shot) = due.and_then(|due| timer.expire_at(due)) {
            first();
            timer.send(shot);
        }
    }

    /// Deletes every timer, as `execve` and the end of the process do.
    pub fn delete_timers(&self) {
        let timers = core::mem::take(&mut self.timers.0.lock().timers);
        timers.values().for_each(PosixTimer::delete);
    }

    /// Somebody takes the signal `shot` with `info` of a timer. Reports
    /// whether the timer still stands by it.
    pub(super) fn take_shot(&self, shot: Shot, info: &mut Siginfo) -> bool {
        let timer = self.timer(info._sifields[0] as i32);
        timer.is_ok_and(|timer| timer.take(shot, info))
    }

    /// The signal `shot` with `info` of a timer was dropped.
    pub(super) fn drop_shot(&self, shot: Shot, info: &Siginfo) {
        if let Ok(timer) = self.timer(info._sifields[0] as i32) {
            timer.dropped(shot);
        }
    }

    /// `signal` is no longer ignored, so timers go on that waited for that.
    pub fn resume_timers(&self, signal: Signal) {
        let resumed: Vec<_> = {
            let table = self.timers.0.lock();
            let sends = |timer: &&Arc<PosixTimer>| timer.notify.signal == Some(signal);
            table.timers.values().filter(sends).cloned().collect()
        };
        resumed.iter().for_each(|timer| timer.resume());
    }

    /// `/proc/<pid>/timers`, the newest first.
    pub fn show_timers(&self, out: &mut Lines) {
        for timer in self.timers.0.lock().timers.values().rev() {
            let notify = &timer.notify;
            let (to, id) = match &notify.thread {
                Some((tid, _)) => ("tid", *tid),
                None => ("pid", self.pid()),
            };
            let _ = write!(
                out,
                "ID: {}\nsignal: {}/{:016x}\nnotify: {}/{to}.{id}\nClockID: {}\n",
                timer.id,
                notify.number,
                timer.value(),
                notify.kind,
                timer.clock_id,
            );
        }
    }
}

/// The id after `id`, which starts over past the largest.
fn following(id: i32) -> i32 {
    id.checked_add(1).unwrap_or(0)
}
