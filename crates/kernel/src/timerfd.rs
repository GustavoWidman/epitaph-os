//! `timerfd`: a timer as a file. Each expiry adds one to a count that a
//! read takes, waiting while it is zero. A periodic timer stands still once
//! it has run out: the next read counts the periods that passed since, so a
//! timer that nobody reads interrupts nobody.

use alloc::{
    sync::{Arc, Weak},
    vec::Vec,
};
use core::{fmt, time::Duration};

use abi::{Errno, EventFlags};
use clock::Timer;
use handover::{parts, Why};
use vfs::{FileOps, OpenFile, PollEvents, PollHead};

use crate::{
    namespace::Clock,
    poll::Head,
    process::signal::Restart,
    sched::timer::{self, Expiry, TimerKey},
    sync::IrqSpinLock,
    time::{self, countdown, nanos, wall, Instant},
    uaccess,
};

pub const CLOCK_REALTIME: i32 = 0;
pub const CLOCK_MONOTONIC: i32 = 1;
const CLOCK_BOOTTIME: i32 = 7;
pub const CLOCK_REALTIME_ALARM: i32 = 8;
pub const CLOCK_BOOTTIME_ALARM: i32 = 9;

/// A timer setting, as `timerfd_settime` takes and `timerfd_gettime`
/// returns it: the time to the next expiry, zero when disarmed, and the
/// period, zero for a one-shot timer.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Setting {
    pub value: Duration,
    pub interval: Duration,
}

pub struct TimerFd {
    me: Weak<TimerFd>,
    /// What its absolute times are on.
    clock: Clock,
    /// The number passed to timerfd_create, including the alarm variants.
    clock_id: i32,
    state: IrqSpinLock<State>,
    /// Readers and pollers wait for `IN`.
    head: Arc<Head>,
}

#[derive(Default)]
struct State {
    /// On the wall clock if `walled`, or else on the monotonic one.
    timer: Timer,
    /// Whether it has an absolute time of the wall clock.
    walled: bool,
    /// Set while the timer runs.
    armed: Option<TimerKey>,
    /// Expiries since the last read or setting, without the periods that
    /// passed while the timer stood still.
    expirations: u64,
    /// The period asked for, also of a timer that is off.
    interval: Duration,
    /// What the last timerfd_settime requested, as fdinfo reports it.
    flags: u32,
    /// To be canceled when the wall clock is set, and whether it was.
    cancels: bool,
    canceled: bool,
}

impl State {
    /// The time on the timer's clock.
    fn now(&self) -> u64 {
        if self.walled {
            nanos(time::realtime())
        } else {
            time::now().as_nanos()
        }
    }

    fn setting(&mut self) -> Setting {
        let (left, _) = self.timer.left(self.now());
        Setting {
            value: Duration::from_nanos(left),
            interval: self.interval,
        }
    }

    /// The armed timer has run out.
    fn expire(&mut self) {
        self.armed = None;
        self.timer.expire();
        self.expirations = self.expirations.wrapping_add(1);
    }
}

const NO_CLOCK: Why = Why::Value("no such clock");

/// What `clock_id` goes by.
fn clock_of(clock_id: i32) -> Option<Clock> {
    match clock_id {
        CLOCK_REALTIME | CLOCK_REALTIME_ALARM => Some(Clock::Realtime),
        CLOCK_MONOTONIC => Some(Clock::Monotonic),
        CLOCK_BOOTTIME | CLOCK_BOOTTIME_ALARM => Some(Clock::Boottime),
        _ => None,
    }
}

/// How often the timer `left` runs out.
fn interval_of(left: &parts::TimerFd) -> Result<Duration, Why> {
    let [secs, nanos] = left.interval;
    let nanos = u32::try_from(nanos).ok();
    let nanos = nanos.filter(|&nanos| nanos < 1_000_000_000);
    let nanos = nanos.ok_or(Why::Value("a period with no such nanoseconds"))?;
    Ok(Duration::new(secs, nanos))
}

impl TimerFd {
    /// One that is off, on the clock `CLOCK_*`. `None` if there are none on
    /// that.
    pub fn new(clock: i32) -> Option<Arc<TimerFd>> {
        Self::with(clock, State::default())
    }

    fn with(clock_id: i32, state: State) -> Option<Arc<TimerFd>> {
        let clock = clock_of(clock_id)?;
        Some(Arc::new_cyclic(|me| TimerFd {
            me: me.clone(),
            clock,
            clock_id,
            state: IrqSpinLock::new(state),
            head: Arc::new(Head::new()),
        }))
    }

    /// What the next kernel makes the same one of. Those who wait make their
    /// calls again.
    pub fn recorded(&self, number: u32) -> parts::TimerFd {
        // Without `..`, as whoever adds a field has to see to it here.
        let Self {
            me: _,
            // What follows from its number.
            clock: _,
            clock_id,
            state,
            head: _,
        } = self;
        let State {
            timer,
            walled,
            // It is if the timer runs.
            armed: _,
            expirations,
            interval,
            flags,
            cancels,
            canceled,
        } = *state.lock();
        parts::TimerFd {
            number,
            clock: *clock_id,
            countdown: countdown::recorded(timer),
            is_walled: walled,
            expirations,
            interval: [interval.as_secs(), interval.subsec_nanos().into()],
            flags,
            cancels,
            is_canceled: canceled,
        }
    }

    /// Whether there is a timer like `left`. This takes no memory.
    pub fn check(left: &parts::TimerFd) -> Result<(), Why> {
        interval_of(left)?;
        clock_of(left.clock).map(drop).ok_or(NO_CLOCK)
    }

    /// The timer `left`, which does not run before [`TimerFd::go_on`].
    pub fn arrived(left: &parts::TimerFd) -> Result<Arc<TimerFd>, Why> {
        let parts::TimerFd {
            number: _,
            clock,
            ref countdown,
            is_walled,
            expirations,
            // It is read below.
            interval: _,
            flags,
            cancels,
            is_canceled,
        } = *left;
        let state = State {
            timer: countdown::arrived(countdown),
            walled: is_walled,
            armed: None,
            expirations,
            interval: interval_of(left)?,
            flags,
            cancels,
            canceled: is_canceled,
        };
        let timer = Self::with(clock, state).ok_or(NO_CLOCK)?;
        if is_walled {
            wall::watch(&timer);
        }
        Ok(timer)
    }

    /// Has a timer that runs do so under this kernel. One that was due while
    /// the last one made way runs out at once.
    pub fn go_on(&self) {
        self.arm(&mut self.state.lock());
    }

    /// The setting. The expiries so far are counted, and the next one is an
    /// event of its own.
    pub fn get(&self) -> Setting {
        let mut state = self.state.lock();
        self.resume(&mut state);
        state.setting()
    }

    /// Sets the timer, or stops it for a zero value, and returns the old
    /// setting.
    pub fn set(&self, new: Setting, flags: EventFlags) -> Setting {
        let absolute = flags.contains(EventFlags::TFD_TIMER_ABSTIME);
        let walled = self.clock == Clock::Realtime && absolute;
        if walled {
            wall::watch(&self.me.upgrade().expect("its file is open"));
        }
        let due = (new.value != Duration::ZERO).then(|| {
            if !absolute {
                (time::now() + new.value).as_nanos()
            } else if walled {
                nanos(new.value)
            } else {
                self.clock.instant(new.value).as_nanos()
            }
        });
        let mut state = self.state.lock();
        let old = state.setting();
        state.timer.set(due, nanos(new.interval));
        state.walled = walled;
        state.expirations = 0;
        state.interval = new.interval;
        state.flags = flags.0;
        state.cancels = walled && flags.contains(EventFlags::TFD_TIMER_CANCEL_ON_SET);
        state.canceled = false;
        self.arm(&mut state);
        old
    }

    /// Arms the timer for when it is due, if it runs.
    fn arm(&self, state: &mut State) {
        if let Some(key) = state.armed.take() {
            timer::cancel(key);
        }
        state.armed = state.timer.due().map(|due| {
            let deadline = if state.walled {
                time::instant_of(Duration::from_nanos(due))
            } else {
                Instant::from_nanos(due)
            };
            let me: Arc<dyn Expiry> = self.me.upgrade().expect("a timer is alive while set");
            timer::arm(deadline, me)
        });
    }

    /// Has a periodic timer that stands still run on, and counts the periods
    /// that passed.
    fn resume(&self, state: &mut State) {
        if let Some(times) = state.timer.resume(state.now()) {
            // Once is counted already.
            state.expirations = state.expirations.wrapping_add(times).wrapping_sub(1);
            self.arm(state);
        }
    }

    /// The expiries since the last call, or `ECANCELED`. There are none if
    /// the wall clock went back to before the first of them.
    fn take(&self) -> Option<vfs::Result<u64>> {
        let mut state = self.state.lock();
        // The interrupt may be yet to come, on a virtual CPU that did not run.
        if let Some(key) = state.armed.filter(|key| key.deadline() <= time::now()) {
            timer::cancel(key);
            state.expire();
        }
        let ready = state.expirations != 0;
        self.resume(&mut state);
        let count = core::mem::take(&mut state.expirations);
        if core::mem::take(&mut state.canceled) {
            return Some(Err(Errno::ECANCELED));
        }
        ready.then_some(Ok(count))
    }
}

impl wall::Watcher for TimerFd {
    fn clock_set(self: Arc<Self>) {
        {
            let mut state = self.state.lock();
            if state.walled {
                self.arm(&mut state);
            }
            if !state.cancels {
                return;
            }
            state.canceled = true;
        }
        self.head.notify(PollEvents::IN);
    }
}

impl Drop for TimerFd {
    fn drop(&mut self) {
        wall::unwatch(self);
    }
}

impl Expiry for TimerFd {
    fn expire(self: Arc<Self>, key: TimerKey) {
        {
            let mut state = self.state.lock();
            if state.armed != Some(key) {
                return;
            }
            state.expire();
        }
        self.head.notify(PollEvents::IN);
    }
}

impl FileOps for TimerFd {
    fn read(&self, file: &OpenFile, buf: &mut [u8]) -> vfs::Result<usize> {
        let out = buf.get_mut(..8).ok_or(Errno::EINVAL)?;
        let count = match self.take() {
            Some(count) => count?,
            None if file.nonblocking() => return Err(Errno::EAGAIN),
            None => self
                .head
                .wait(PollEvents::IN, None, Restart::Sys, || self.take())?
                .expect("an untimed wait ends with a value")?,
        };
        match count {
            0 if file.nonblocking() => Err(Errno::EAGAIN),
            0 => Ok(0),
            _ => {
                out.copy_from_slice(&count.to_ne_bytes());
                Ok(8)
            }
        }
    }

    fn write(&self, _file: &OpenFile, _buf: &[u8]) -> vfs::Result<usize> {
        Err(Errno::EINVAL)
    }

    /// Restores the unread ticks saved at a checkpoint.
    fn ioctl(&self, _file: &OpenFile, cmd: u32, arg: u64) -> vfs::Result<u64> {
        const TFD_IOC_SET_TICKS: u32 = 0x4008_5400;
        if cmd != TFD_IOC_SET_TICKS {
            return Err(Errno::ENOTTY);
        }
        let ticks: u64 = uaccess::read(arg)?;
        if ticks == 0 {
            return Err(Errno::EINVAL);
        }
        {
            let mut state = self.state.lock();
            if core::mem::take(&mut state.canceled) {
                return Err(Errno::ECANCELED);
            }
            state.expirations = ticks;
        }
        self.head.notify(PollEvents::IN);
        Ok(0)
    }

    fn poll(&self, _file: &OpenFile) -> PollEvents {
        let state = self.state.lock();
        if state.expirations > 0 || state.canceled {
            PollEvents::IN
        } else {
            PollEvents(0)
        }
    }

    fn poll_head(&self) -> Option<Arc<dyn PollHead>> {
        Some(self.head.clone())
    }

    /// The armed timer holds the file's object; closing it stops the timer.
    fn release(&self, _file: &OpenFile) {
        if let Some(key) = self.state.lock().armed.take() {
            timer::cancel(key);
        }
    }

    /// Takes one snapshot of the settings and unread count for fdinfo.
    fn fdinfo(&self, out: &mut dyn fmt::Write) -> fmt::Result {
        let (setting, ticks, flags) = {
            let mut state = self.state.lock();
            let mut setting = state.setting();
            if state.armed.is_none() {
                setting.value = Duration::ZERO;
            }
            (setting, state.expirations, state.flags)
        };
        let Setting { value, interval } = setting;
        write!(
            out,
            "clockid: {}\nticks: {ticks}\nsettime flags: 0{flags:o}\nit_value: ({}, {})\nit_interval: ({}, {})\n",
            self.clock_id, value.as_secs(), value.subsec_nanos(), interval.as_secs(), interval.subsec_nanos()
        )
    }

    fn name(&self) -> Vec<u8> {
        b"anon_inode:[timerfd]".to_vec()
    }
}
