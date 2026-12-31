//! When an event takes a sample.

use crate::{Attr, Flags};

const SECOND: u64 = 1_000_000_000;

/// How often an event on one CPU takes a sample: each time that its count grew
/// by a period. A program gives the period, or how many samples it wants in a
/// second. Of what does not happen evenly those are as many only on average: the
/// period follows how fast the count grew lately.
#[derive(Clone, Copy, Debug)]
pub struct Pace {
    period: u64,
    frequency: Option<u64>,
    /// How much the count has yet to grow for the next sample.
    left: u64,
    /// When the last sample was.
    last: u64,
}

impl Pace {
    /// The shortest period of a clock. A CPU does little else than take samples
    /// if they come much faster.
    pub const SHORTEST: u64 = 10_000;

    /// What `attr` asks for, if it does ask for samples. `is_clock` says that the
    /// count is a time.
    pub fn of(attr: &Attr, is_clock: bool) -> Option<Pace> {
        attr.samples()
            .then(|| Pace::new(attr.period, attr.has(Flags::FREQ), is_clock))
    }

    /// `rate` is the samples in a second if `is_frequency`, or else the period.
    /// It is not 0.
    pub fn new(rate: u64, is_frequency: bool, is_clock: bool) -> Pace {
        let frequency = is_frequency.then_some(rate);
        let period = match (frequency, is_clock) {
            (Some(rate), true) => (SECOND / rate).max(Self::SHORTEST),
            (Some(_), false) => 1,
            (None, true) => rate.max(Self::SHORTEST),
            (None, false) => rate,
        };
        Pace {
            period,
            // A clock keeps its period, which is right as it is.
            frequency: frequency.filter(|_| !is_clock),
            left: period,
            last: 0,
        }
    }

    /// How much the count has yet to grow for the next sample.
    pub fn left(&self) -> u64 {
        self.left
    }

    /// Has the count grow by `left` more until the next sample, by 1 at least.
    pub fn rest(&mut self, left: u64) {
        self.left = left.max(1);
    }

    /// The count grew by `count`, until `now`. Returns the period of the sample
    /// that is due, if one is. However much the count grew, that is one.
    pub fn pass(&mut self, count: u64, now: u64) -> Option<u64> {
        if count < self.left {
            self.left -= count;
            return None;
        }
        let period = self.period;
        if let Some(frequency) = self.frequency {
            self.follow(frequency, now);
        }
        self.left = self.period;
        self.last = now;
        Some(period)
    }

    /// Sets the period to what the count would have grown by in the time that a
    /// sample is to take, if it goes on as since the last one. One odd moment
    /// changes it by little.
    fn follow(&mut self, frequency: u64, now: u64) {
        let took = u128::from(now.saturating_sub(self.last).max(1));
        let wanted = u128::from(self.period) * u128::from(SECOND) / (took * u128::from(frequency));
        let wanted = u64::try_from(wanted).unwrap_or(u64::MAX);
        let (least, most) = (self.period / 2, self.period.saturating_mul(4));
        self.period = wanted.clamp(least.max(1), most);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_sample_for_each_period() {
        let mut pace = Pace::new(3, false, false);
        let due: alloc::vec::Vec<_> = (0..7).map(|now| pace.pass(1, now)).collect();
        assert_eq!(due, [None, None, Some(3), None, None, Some(3), None]);
        assert_eq!(pace.pass(100, 7), Some(3));
        assert_eq!(pace.left(), 3);
    }

    #[test]
    fn a_clock_has_the_period_of_its_frequency() {
        let mut pace = Pace::new(4000, true, true);
        assert_eq!(pace.left(), 250_000);
        assert_eq!(pace.pass(100_000, 0), None);
        assert_eq!(pace.left(), 150_000);
        assert_eq!(pace.pass(150_000, 1), Some(250_000));
        assert_eq!(pace.left(), 250_000);
        assert_eq!(Pace::new(u64::MAX, true, true).left(), Pace::SHORTEST);
        assert_eq!(Pace::new(1, false, true).left(), Pace::SHORTEST);
    }

    #[test]
    fn a_frequency_is_met_whatever_the_count_does() {
        // One in 100 ns, then one in 10 us, for a second each.
        for (every, samples) in [(100, 1000), (10_000, 1000), (2_000_000, 500)] {
            let mut pace = Pace::new(1000, true, false);
            let count = 2 * SECOND / every;
            let half = |now: u64| now >= SECOND;
            let taken = (0..count)
                .map(|number| (number + 1) * every)
                .filter(|&now| pace.pass(1, now).is_some() && half(now))
                .count() as u64;
            assert!(taken.abs_diff(samples) <= samples / 10, "{every}: {taken}");
        }
    }

    #[test]
    fn one_odd_moment_changes_little() {
        let mut pace = Pace::new(1000, true, false);
        for now in (0..1000).map(|number| number * 1_000_000) {
            pace.pass(pace.left(), now);
        }
        let before = pace.left();
        pace.pass(before, 3600 * SECOND);
        assert!(pace.left() >= before / 2);
    }
}
