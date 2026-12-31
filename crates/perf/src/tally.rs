//! What one CPU counted of an event, and for how long.
//!
//! An event has two times. It is enabled while it is on and a thread that it is
//! for runs, or for a whole CPU while it is on. It runs while it also counts,
//! which one that is bound to a CPU does not elsewhere. A program that got only a
//! part of the time works out from the two what it would have counted in all.
//!
//! Each CPU has a tally of its own. So a thread that comes and goes writes to
//! no memory that another CPU writes to, and what all threads of a large family
//! counted is the sum of a few tallies, however many threads there were.

use core::ops::AddAssign;

/// What was counted, and in how many nanoseconds.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Reading {
    pub count: u64,
    pub enabled: u64,
    pub running: u64,
}

impl AddAssign for Reading {
    fn add_assign(&mut self, other: Reading) {
        self.count = self.count.wrapping_add(other.count);
        self.enabled += other.enabled;
        self.running += other.running;
    }
}

/// The tally of one CPU.
#[derive(Debug, Default)]
pub struct Tally {
    sum: Reading,
    /// Whether it is there on this CPU, and if so whether it counts here.
    here: Option<bool>,
    is_on: bool,
    /// Up to when `sum` has the times, while it is here and on.
    since: u64,
}

impl Tally {
    pub const fn new() -> Tally {
        Tally {
            sum: Reading {
                count: 0,
                enabled: 0,
                running: 0,
            },
            here: None,
            is_on: false,
            since: 0,
        }
    }

    /// Adds the time up to `now`.
    fn settle(&mut self, now: u64) {
        if let (Some(counts), true) = (self.here, self.is_on) {
            let time = now.saturating_sub(self.since);
            self.sum.enabled += time;
            if counts {
                self.sum.running += time;
            }
        }
        self.since = self.since.max(now);
    }

    /// A thread that the event is for runs on this CPU from `now` on. `counts`
    /// says whether the event is for this CPU too.
    pub fn arrive(&mut self, now: u64, is_on: bool, counts: bool) {
        self.settle(now);
        self.here = Some(counts);
        self.is_on = is_on;
    }

    /// The thread leaves.
    pub fn leave(&mut self, now: u64) {
        self.settle(now);
        self.here = None;
    }

    /// The event goes on or off.
    pub fn turn(&mut self, now: u64, is_on: bool) {
        self.settle(now);
        self.is_on = is_on;
    }

    /// Whether the event counts here and now.
    pub fn counts(&self) -> bool {
        self.is_on && self.here == Some(true)
    }

    /// Something happened that the event counts, if it does so here and now.
    /// Returns whether it does.
    pub fn add(&mut self, count: u64) -> bool {
        let counts = self.counts();
        if counts {
            self.sum.count = self.sum.count.wrapping_add(count);
        }
        counts
    }

    pub fn read(&mut self, now: u64) -> Reading {
        self.settle(now);
        self.sum
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn times(tally: &mut Tally, now: u64) -> (u64, u64) {
        let Reading {
            enabled, running, ..
        } = tally.read(now);
        (enabled, running)
    }

    #[test]
    fn time_goes_by_while_a_thread_is_there() {
        let mut tally = Tally::new();
        assert_eq!(times(&mut tally, 50), (0, 0));
        tally.arrive(100, true, true);
        assert_eq!(times(&mut tally, 130), (30, 30));
        tally.leave(140);
        assert_eq!(times(&mut tally, 500), (40, 40));
        tally.arrive(600, true, true);
        assert_eq!(times(&mut tally, 601), (41, 41));
    }

    #[test]
    fn an_event_for_another_cpu_is_enabled_and_does_not_run() {
        let mut tally = Tally::new();
        tally.arrive(100, true, false);
        tally.add(1);
        assert_eq!(
            tally.read(150),
            Reading {
                count: 0,
                enabled: 50,
                running: 0
            }
        );
    }

    #[test]
    fn nothing_counts_while_it_is_off() {
        let mut tally = Tally::new();
        tally.arrive(0, false, true);
        tally.add(1);
        assert_eq!(tally.read(100), Reading::default());
        tally.turn(200, true);
        tally.add(2);
        tally.turn(260, false);
        tally.add(4);
        assert_eq!(
            tally.read(900),
            Reading {
                count: 2,
                enabled: 60,
                running: 60
            }
        );
        // It may go on while nobody is there.
        tally.leave(900);
        tally.turn(950, true);
        tally.add(8);
        assert_eq!(times(&mut tally, 1000), (60, 60));
    }

    /// The clocks of two CPUs may be a little apart.
    #[test]
    fn no_time_counts_twice_or_backwards() {
        let mut tally = Tally::new();
        tally.arrive(100, true, true);
        assert_eq!(times(&mut tally, 150), (50, 50));
        assert_eq!(times(&mut tally, 140), (50, 50));
        assert_eq!(times(&mut tally, 160), (60, 60));
    }
}
