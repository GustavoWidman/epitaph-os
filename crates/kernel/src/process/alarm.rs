//! `ITIMER_REAL`, which `alarm` sets too: a timer of the process that
//! sends it `SIGALRM`, once or again and again. It stands still from the
//! signal until the process takes it, so that one that does not costs
//! nothing, however short the interval.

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
    time::{self, Instant},
};

pub struct Alarm(IrqSpinLock<State>);

struct State {
    interval: Duration,
    /// The timer, until it has sent its signal.
    armed: Option<TimerKey>,
    /// When the timer ran out, while its signal is not taken yet.
    ran_out: Option<Instant>,
}

impl Default for Alarm {
    fn default() -> Alarm {
        Alarm(IrqSpinLock::new(State {
            interval: Duration::ZERO,
            armed: None,
            ran_out: None,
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

    /// It in the form that the next kernel reads.
    pub(super) fn recorded_alarm(&self) -> handover::parts::Timer {
        let State {
            interval,
            armed,
            ran_out,
        } = &*self.alarm.0.lock();
        let next = match (armed, ran_out) {
            (Some(key), _) => key.deadline().as_nanos(),
            // It stands still until its signal is taken. It runs out again at
            // once then, and goes with the signal that already waits.
            (None, Some(ran_out)) if !interval.is_zero() => ran_out.as_nanos(),
            (None, _) => 0,
        };
        handover::parts::Timer {
            next,
            interval: interval.as_nanos() as u64,
        }
    }

    /// The opposite of [`Process::recorded_alarm`], for a process that has
    /// none. One that is due runs out at once.
    pub(super) fn go_on_with_recorded_alarm(self: &Arc<Self>, left: &handover::parts::Timer) {
        let handover::parts::Timer { next, interval } = *left;
        let mut state = self.alarm.0.lock();
        state.interval = Duration::from_nanos(interval);
        state.armed = (next != 0).then(|| timer::arm(Instant::from_nanos(next), self.clone()));
    }

    /// Sets the alarm, or takes it back for a zero value, and returns the
    /// old setting.
    pub fn set_alarm(self: &Arc<Self>, new: Setting) -> Setting {
        let mut state = self.alarm.0.lock();
        let old = state.setting();
        if let Some(key) = state.armed.take() {
            timer::cancel(key);
        }
        state.ran_out = None;
        state.interval = Duration::ZERO;
        if new.value != Duration::ZERO {
            state.interval = new.interval;
            state.armed = Some(timer::arm(time::now() + new.value, self.clone()));
        }
        old
    }

    /// The process takes a `SIGALRM`: a timer with an interval goes on, at
    /// the next of its times that is still to come.
    pub(super) fn go_on_with_alarm(self: &Arc<Self>) {
        let mut state = self.alarm.0.lock();
        let Some(ran_out) = state.ran_out.take() else {
            return;
        };
        let late = time::now().saturating_duration_since(ran_out);
        let interval = state.interval.as_nanos() as u64;
        state.armed = (late.as_nanos() as u64)
            .checked_div(interval)
            .map(|missed| {
                let next = ran_out + Duration::from_nanos((1 + missed) * interval);
                timer::arm(next, self.clone())
            });
    }
}

impl Process {
    /// The timer `key` ran out. Does `first` before it sends the signal.
    fn run_out(self: &Arc<Self>, key: TimerKey, first: impl FnOnce()) {
        {
            let mut state = self.alarm.0.lock();
            if state.armed != Some(key) {
                return;
            }
            state.ran_out = Some(key.deadline());
        }
        first();
        let _ = signal::send_process(self, signal::info(Signal::SIGALRM, SI_KERNEL));
        // Only now, so that whoever sees no timer finds the signal. The
        // process may have taken that and set another one since.
        let mut state = self.alarm.0.lock();
        if state.armed == Some(key) {
            state.armed = None;
        }
    }

    /// Has the alarm run out at once, and does `first` before it sends the
    /// signal.
    #[cfg(feature = "ktest")]
    pub(crate) fn run_out_now(self: &Arc<Self>, first: impl FnOnce()) {
        let armed = self.alarm.0.lock().armed;
        if let Some(key) = armed {
            timer::cancel(key);
            self.run_out(key, first);
        }
    }
}

impl Expiry for Process {
    fn expire(self: Arc<Self>, key: TimerKey) {
        self.run_out(key, || {});
    }
}
