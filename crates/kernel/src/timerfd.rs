//! `timerfd`: a timer as a file. Each expiry adds one to a count that a
//! read takes, waiting while it is zero. A periodic timer counts the
//! periods that passed since it last ran, so a late interrupt loses none.

use alloc::{
    format,
    string::String,
    sync::{Arc, Weak},
    vec::Vec,
};
use core::time::Duration;

use abi::{Errno, EventFlags};
use vfs::{FileOps, OpenFile, PollEvents, PollHead};

use crate::{
    namespace::Clock,
    poll::Head,
    process::signal::Restart,
    sched::timer::{self, Expiry, TimerKey},
    sync::IrqSpinLock,
    time::{self, wall, Instant},
    uaccess,
};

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
    /// Expiries since the last read or setting.
    expirations: u64,
    /// What the last timerfd_settime requested, as fdinfo reports it.
    flags: u32,
    interval: Duration,
    armed: Option<TimerKey>,
    /// When the next expiry is, if it is a time on the wall clock.
    wall: Option<Duration>,
    /// To be canceled when that clock is set, and whether it was.
    cancels: bool,
    canceled: bool,
}

impl TimerFd {
    pub fn new(clock: Clock, clock_id: i32) -> Arc<TimerFd> {
        Arc::new_cyclic(|me| TimerFd {
            me: me.clone(),
            clock,
            clock_id,
            state: IrqSpinLock::new(State::default()),
            head: Arc::new(Head::new()),
        })
    }

    fn setting(state: &State) -> Setting {
        let value = state.armed.map_or(Duration::ZERO, |key| {
            key.deadline().saturating_duration_since(time::now())
        });
        Setting {
            value,
            interval: state.interval,
        }
    }

    pub fn get(&self) -> Setting {
        TimerFd::setting(&self.state.lock())
    }

    /// Arms the timer, or disarms it for a zero value, and returns the old
    /// setting.
    pub fn set(&self, new: Setting, flags: EventFlags) -> Setting {
        let absolute = flags.contains(EventFlags::TFD_TIMER_ABSTIME);
        let walled = self.clock == Clock::Realtime && absolute;
        if walled {
            wall::watch(&self.me.upgrade().expect("its file is open"));
        }
        let mut state = self.state.lock();
        let old = TimerFd::setting(&state);
        if let Some(key) = state.armed.take() {
            timer::cancel(key);
        }
        state.expirations = 0;
        state.interval = new.interval;
        state.wall = None;
        state.flags = flags.0;
        state.cancels = walled && flags.contains(EventFlags::TFD_TIMER_CANCEL_ON_SET);
        state.canceled = false;
        if new.value != Duration::ZERO {
            let at = if !absolute {
                time::now() + new.value
            } else if walled {
                state.wall = Some(new.value);
                time::instant_of(new.value)
            } else {
                self.clock.instant(new.value)
            };
            state.armed = Some(self.arm(at));
        }
        old
    }

    fn arm(&self, deadline: Instant) -> TimerKey {
        let me: Arc<dyn Expiry> = self.me.upgrade().expect("a timer is alive while set");
        timer::arm(deadline, me)
    }

    /// Counts what has expired by now, and arms the timer for what is next.
    fn advance(&self, state: &mut State) {
        let Some(key) = state.armed else { return };
        let now = time::now();
        if now < key.deadline() {
            return;
        }
        timer::cancel(key);
        let late = now.saturating_duration_since(key.deadline());
        let interval = state.interval.as_nanos() as u64;
        match (late.as_nanos() as u64).checked_div(interval) {
            None => {
                state.armed = None;
                state.expirations = state.expirations.wrapping_add(1);
            }
            Some(missed) => {
                state.expirations = state.expirations.wrapping_add(1 + missed);
                let passed = Duration::from_nanos((1 + missed) * interval);
                state.wall = state.wall.map(|wall| wall.saturating_add(passed));
                state.armed = Some(self.arm(key.deadline() + passed));
            }
        }
    }

    /// The expiries since the last call, or `ECANCELED`. The interrupt of the
    /// last ones may be yet to come, on a virtual CPU that did not run.
    fn take(&self) -> Option<vfs::Result<u64>> {
        let mut state = self.state.lock();
        self.advance(&mut state);
        let count = core::mem::take(&mut state.expirations);
        if core::mem::take(&mut state.canceled) {
            return Some(Err(Errno::ECANCELED));
        }
        (count != 0).then_some(Ok(count))
    }
}

impl wall::Watcher for TimerFd {
    fn clock_set(self: Arc<Self>) {
        {
            let mut state = self.state.lock();
            if let (Some(wall), Some(key)) = (state.wall, state.armed) {
                timer::cancel(key);
                state.armed = Some(self.arm(time::instant_of(wall)));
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
            self.advance(&mut state);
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
        out.copy_from_slice(&count.to_ne_bytes());
        Ok(8)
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
    fn fdinfo(&self) -> String {
        let (setting, ticks, flags) = {
            let state = self.state.lock();
            (Self::setting(&state), state.expirations, state.flags)
        };
        let Setting { value, interval } = setting;
        format!(
            "clockid: {}\nticks: {ticks}\nsettime flags: 0{flags:o}\nit_value: ({}, {})\nit_interval: ({}, {})\n",
            self.clock_id, value.as_secs(), value.subsec_nanos(), interval.as_secs(), interval.subsec_nanos()
        )
    }

    fn name(&self) -> Vec<u8> {
        b"anon_inode:[timerfd]".to_vec()
    }
}
