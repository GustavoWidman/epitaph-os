//! `timerfd`: a timer as a file. Each expiry adds one to a count that a
//! read takes, waiting while it is zero. A periodic timer counts the
//! periods that passed since it last ran, so a late interrupt loses none.

use alloc::{
    sync::{Arc, Weak},
    vec::Vec,
};
use core::time::Duration;

use abi::Errno;
use vfs::{FileOps, OpenFile, PollEvents, PollHead};

use crate::{
    poll::Head,
    process::signal::Restart,
    sched::timer::{self, Expiry, TimerKey},
    sync::IrqSpinLock,
    time::{self, Instant},
};

const READABLE: PollEvents = PollEvents(PollEvents::IN.0 | PollEvents::RDNORM.0);

/// The clock a timer's absolute times are on. Both run at the same rate,
/// since nothing changes the wall clock once it is read at boot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TimerClock {
    Realtime,
    /// `CLOCK_MONOTONIC` and `CLOCK_BOOTTIME`, which agree because nothing
    /// suspends.
    Monotonic,
}

impl TimerClock {
    fn now(self) -> Duration {
        match self {
            TimerClock::Realtime => time::realtime(),
            TimerClock::Monotonic => Duration::from_nanos(time::now().as_nanos()),
        }
    }
}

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
    clock: TimerClock,
    state: IrqSpinLock<State>,
    /// Readers and pollers wait for `IN`.
    head: Arc<Head>,
}

#[derive(Default)]
struct State {
    /// Expiries since the last read or setting.
    expirations: u64,
    interval: Duration,
    armed: Option<TimerKey>,
}

impl TimerFd {
    pub fn new(clock: TimerClock) -> Arc<TimerFd> {
        Arc::new_cyclic(|me| TimerFd {
            me: me.clone(),
            clock,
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
    /// setting. An `absolute` value is a time on the timer's clock.
    pub fn set(&self, new: Setting, absolute: bool) -> Setting {
        let mut state = self.state.lock();
        let old = TimerFd::setting(&state);
        if let Some(key) = state.armed.take() {
            timer::cancel(key);
        }
        state.expirations = 0;
        state.interval = new.interval;
        if new.value != Duration::ZERO {
            let delay = if absolute {
                new.value.saturating_sub(self.clock.now())
            } else {
                new.value
            };
            state.armed = Some(self.arm(time::now() + delay));
        }
        old
    }

    fn arm(&self, deadline: Instant) -> TimerKey {
        let me: Arc<dyn Expiry> = self.me.upgrade().expect("a timer is alive while set");
        timer::arm(deadline, me)
    }

    fn take(&self) -> Option<u64> {
        let mut state = self.state.lock();
        match state.expirations {
            0 => None,
            count => {
                state.expirations = 0;
                Some(count)
            }
        }
    }
}

impl Expiry for TimerFd {
    fn expire(self: Arc<Self>, key: TimerKey) {
        {
            let mut state = self.state.lock();
            if state.armed != Some(key) {
                return;
            }
            let interval = state.interval.as_nanos() as u64;
            let late = time::now().saturating_duration_since(key.deadline());
            match (late.as_nanos() as u64).checked_div(interval) {
                None => {
                    state.armed = None;
                    state.expirations += 1;
                }
                Some(missed) => {
                    state.expirations += 1 + missed;
                    let next = key.deadline() + Duration::from_nanos((1 + missed) * interval);
                    state.armed = Some(self.arm(next));
                }
            }
        }
        self.head.notify(READABLE);
    }
}

impl FileOps for TimerFd {
    fn read(&self, file: &OpenFile, buf: &mut [u8]) -> vfs::Result<usize> {
        let out = buf.get_mut(..8).ok_or(Errno::EINVAL)?;
        let count = match self.take() {
            Some(count) => count,
            None if file.nonblocking() => return Err(Errno::EAGAIN),
            None => self
                .head
                .wait(READABLE, None, Restart::Sys, || self.take())?
                .expect("an untimed wait ends with a value"),
        };
        out.copy_from_slice(&count.to_ne_bytes());
        Ok(8)
    }

    fn write(&self, _file: &OpenFile, _buf: &[u8]) -> vfs::Result<usize> {
        Err(Errno::EINVAL)
    }

    fn poll(&self, _file: &OpenFile) -> PollEvents {
        if self.state.lock().expirations > 0 {
            READABLE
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

    fn name(&self) -> Vec<u8> {
        b"anon_inode:[timerfd]".to_vec()
    }
}
