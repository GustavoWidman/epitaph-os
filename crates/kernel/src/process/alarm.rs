//! `ITIMER_REAL`, which `alarm` sets too: a timer of the process that
//! sends it `SIGALRM`, once or again and again.

use alloc::sync::Arc;
use core::time::Duration;

use abi::Signal;

use super::{
    signal::{self, SI_KERNEL},
    Process,
};
use crate::{
    sched::timer::{self, Expiry, TimerKey},
    sync::IrqSpinLock,
    time,
};

pub struct Alarm(IrqSpinLock<State>);

struct State {
    interval: Duration,
    armed: Option<TimerKey>,
}

impl Default for Alarm {
    fn default() -> Alarm {
        Alarm(IrqSpinLock::new(State {
            interval: Duration::ZERO,
            armed: None,
        }))
    }
}

/// The time to the next signal, zero when there is none, and the time
/// between signals after it, zero when there is only one.
#[derive(Clone, Copy, Default)]
pub struct Setting {
    pub value: Duration,
    pub interval: Duration,
}

impl State {
    fn setting(&self) -> Setting {
        // A timer about to run is still set.
        let left = |key: TimerKey| {
            key.deadline()
                .saturating_duration_since(time::now())
                .max(Duration::from_micros(1))
        };
        Setting {
            value: self.armed.map_or(Duration::ZERO, left),
            interval: self.interval,
        }
    }
}

impl Process {
    pub fn alarm(&self) -> Setting {
        self.alarm.0.lock().setting()
    }

    /// Sets the alarm, or takes it back for a zero value, and returns the
    /// old setting.
    pub fn set_alarm(self: &Arc<Self>, new: Setting) -> Setting {
        let mut state = self.alarm.0.lock();
        let old = state.setting();
        if let Some(key) = state.armed.take() {
            timer::cancel(key);
        }
        state.interval = new.interval;
        if new.value != Duration::ZERO {
            state.armed = Some(timer::arm(time::now() + new.value, self.clone()));
        }
        old
    }
}

impl Expiry for Process {
    fn expire(self: Arc<Self>, key: TimerKey) {
        {
            let mut state = self.alarm.0.lock();
            if state.armed != Some(key) {
                return;
            }
            let late = time::now().saturating_duration_since(key.deadline());
            let interval = state.interval.as_nanos() as u64;
            state.armed = (late.as_nanos() as u64)
                .checked_div(interval)
                .map(|missed| {
                    let next = key.deadline() + Duration::from_nanos((1 + missed) * interval);
                    timer::arm(next, self.clone())
                });
        }
        let _ = signal::send_process(&self, signal::info(Signal::SIGALRM, SI_KERNEL));
    }
}
