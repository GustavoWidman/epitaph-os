//! An interval timer as POSIX has them: it has at most one signal under
//! way, and counts the times it runs out until that one is taken.

/// Where a timer is. All times are on the timer's own clock.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Phase {
    #[default]
    Off,
    /// It runs out at `due`.
    Running,
    /// It ran out at `due`, and nobody has taken its signal.
    Due,
}

/// Its fields are for who writes it down and makes it anew from that. Anybody
/// else has the functions.
#[derive(Clone, Copy, Debug, Default)]
pub struct Timer {
    pub phase: Phase,
    pub due: u64,
    /// The time between signals, 0 for a timer with only one.
    pub interval: u64,
    /// The periods that passed by while the signal waited.
    pub passed: u64,
    /// What [`Timer::overrun`] says.
    pub overrun: i32,
}

impl Timer {
    /// Has the timer run out at `due`, and then every `interval`; `None`
    /// stops it.
    pub fn set(&mut self, due: Option<u64>, interval: u64) {
        *self = match due {
            Some(due) => Timer {
                phase: Phase::Running,
                due,
                interval,
                ..Timer::default()
            },
            None => Timer::default(),
        };
    }

    /// When the timer runs out, if it runs.
    pub fn due(&self) -> Option<u64> {
        (self.phase == Phase::Running).then_some(self.due)
    }

    /// The timer, which ran, runs out. It stands still until its signal is
    /// [taken](Timer::take).
    pub fn expire(&mut self) {
        debug_assert!(self.phase == Phase::Running);
        self.phase = Phase::Due;
    }

    /// Whether it runs again once its signal is taken.
    pub fn repeats(&self) -> bool {
        self.interval != 0
    }

    /// The signal is taken at `now`: returns how often the timer ran out
    /// since it sent it, and runs on to the next period. `None` when it has
    /// no signal under way.
    pub fn take(&mut self, now: u64) -> Option<i32> {
        // The first time is the signal's own.
        let overrun = self.resume(now)?.saturating_sub(1);
        self.overrun = overrun.min(i32::MAX as u64) as i32;
        Some(self.overrun)
    }

    /// Has a timer that ran out run on to the next period after `now`, and
    /// returns how often it ran out, with the time it stood still from. That
    /// is never, and the same time comes again, if its clock went back.
    /// `None` when it has not run out.
    pub fn resume(&mut self, now: u64) -> Option<u64> {
        if self.phase != Phase::Due {
            return None;
        }
        if self.interval == 0 {
            self.phase = Phase::Off;
            return Some(1);
        }
        self.forward(now);
        self.phase = Phase::Running;
        Some(core::mem::take(&mut self.passed))
    }

    /// How often the timer ran out between the signal last taken and when
    /// it was sent.
    pub fn overrun(&self) -> i32 {
        self.overrun
    }

    /// The time until the timer next runs out, 0 once it has stopped, and
    /// its interval. One that is about to has a nanosecond left.
    pub fn left(&mut self, now: u64) -> (u64, u64) {
        if self.phase == Phase::Off || self.phase == Phase::Due && self.interval == 0 {
            return (0, self.interval);
        }
        if self.phase == Phase::Due {
            self.forward(now);
        }
        (self.due.saturating_sub(now).max(1), self.interval)
    }

    /// [`Timer::left`] for a timer that sends no signals, which nothing
    /// tells when it runs out.
    pub fn left_unheard(&mut self, now: u64) -> (u64, u64) {
        if self.phase == Phase::Running && self.interval != 0 {
            self.forward(now);
        }
        match self.phase {
            Phase::Off => (0, self.interval),
            _ => (self.due.saturating_sub(now), self.interval),
        }
    }

    /// Moves `due` past `now` by whole periods.
    fn forward(&mut self, now: u64) {
        if self.due > now {
            return;
        }
        let periods = (now - self.due) / self.interval + 1;
        self.due = self
            .due
            .saturating_add(periods.saturating_mul(self.interval));
        self.passed = self.passed.saturating_add(periods);
    }
}

#[cfg(test)]
mod tests {
    use super::Timer;

    fn running(due: u64, interval: u64) -> Timer {
        let mut timer = Timer::default();
        timer.set(Some(due), interval);
        timer
    }

    #[test]
    fn a_single_shot_ends_with_its_signal() {
        let mut timer = running(100, 0);
        assert_eq!(timer.due(), Some(100));
        assert_eq!(timer.left(40), (60, 0));
        assert_eq!(timer.left(100), (1, 0), "about to run out");
        assert_eq!(timer.take(100), None, "there is no signal yet");
        timer.expire();
        assert_eq!(timer.due(), None);
        assert_eq!(timer.left(120), (0, 0));
        assert_eq!(timer.take(900), Some(0));
        assert_eq!(timer.take(900), None, "a signal is taken once");
        assert_eq!(timer.left(900), (0, 0));
    }

    #[test]
    fn an_interval_goes_on_from_when_it_was_due() {
        let mut timer = running(100, 50);
        timer.expire();
        assert_eq!(timer.take(104), Some(0));
        assert_eq!(timer.due(), Some(150));
        timer.expire();
        // Due at 150, 200, 250 and 300: one signal and three overruns.
        assert_eq!(timer.take(300), Some(3));
        assert_eq!(timer.overrun(), 3);
        assert_eq!(timer.due(), Some(350));
        timer.expire();
        assert_eq!(timer.take(351), Some(0));
        assert_eq!(timer.overrun(), 0, "counts start again with each signal");
    }

    #[test]
    fn looking_at_a_timer_loses_no_overruns() {
        let mut timer = running(100, 50);
        timer.expire();
        assert_eq!(timer.left(210), (40, 50));
        assert_eq!(timer.left(260), (40, 50));
        assert_eq!(timer.take(270), Some(3));
        assert_eq!(timer.due(), Some(300));
    }

    #[test]
    fn a_clock_that_went_back_brings_the_time_again() {
        let mut timer = running(100, 50);
        timer.expire();
        assert_eq!(timer.resume(40), Some(0));
        assert_eq!(timer.due(), Some(100));
        assert_eq!(timer.resume(40), None, "it runs");
        timer.expire();
        assert_eq!(timer.resume(210), Some(3));
        assert_eq!(timer.due(), Some(250));
    }

    #[test]
    fn setting_forgets_what_was() {
        let mut timer = running(100, 10);
        timer.expire();
        assert_eq!(timer.take(150), Some(5));
        timer.set(Some(500), 0);
        assert_eq!(timer.overrun(), 0);
        assert_eq!(timer.left(400), (100, 0));
        timer.set(None, 10);
        assert_eq!(timer.left(400), (0, 0), "a stopped timer has no interval");
        assert_eq!(timer.due(), None);
    }

    #[test]
    fn overruns_end_at_the_largest_int() {
        let mut timer = running(1, 1);
        timer.expire();
        assert_eq!(timer.take(u64::MAX - 1), Some(i32::MAX));
        timer.expire();
        assert_eq!(timer.take(u64::MAX), Some(0));
        assert_eq!(timer.due(), Some(u64::MAX));
    }

    #[test]
    fn a_timer_without_signals_counts_by_itself() {
        let mut timer = running(100, 0);
        assert_eq!(timer.left_unheard(30), (70, 0));
        assert_eq!(timer.left_unheard(100), (0, 0));
        assert_eq!(timer.left_unheard(400), (0, 0));
        let mut timer = running(100, 30);
        assert_eq!(timer.left_unheard(100), (30, 30));
        assert_eq!(timer.left_unheard(155), (5, 30));
        assert_eq!(timer.overrun(), 0);
        timer.set(None, 0);
        assert_eq!(timer.left_unheard(155), (0, 0));
    }
}
