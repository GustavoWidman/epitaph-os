//! How much of the time that a CPU spent the host of a virtual machine took
//! for itself, which no task is charged for.

/// What of a CPU's counter of stolen time, in nanoseconds, was taken off the
/// time that its tasks are charged for.
///
/// The CPU itself reads the counter and the clock so that the time it charges
/// has all in it that the counter has. Another CPU that charges it may find it
/// off its host, and the counter then says so only once it is back. What it
/// charged too much comes off what the CPU charges after that. What the
/// counter has beyond that was not time of the guest, such as a sleep of the
/// host, and is dropped.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stolen {
    seen: u64,
    /// What other CPUs charged since, and may have charged too much.
    doubtful: u64,
}

impl Stolen {
    pub const NONE: Stolen = Stolen {
        seen: 0,
        doubtful: 0,
    };

    /// How much of the `spent` nanoseconds was stolen, by a counter that is at
    /// `counter`.
    pub fn of(&self, counter: u64, spent: u64) -> u64 {
        counter.saturating_sub(self.seen).min(spent)
    }

    /// The CPU charges the last `spent` nanoseconds itself, but for those this
    /// returns.
    pub fn charge(&mut self, counter: u64, spent: u64) -> u64 {
        let stolen = self.of(counter, spent);
        let left = counter.saturating_sub(self.seen) - stolen;
        self.doubtful = self.doubtful.min(left);
        self.seen = self.seen.max(counter - self.doubtful);
        stolen
    }

    /// Another CPU charges the last `spent` nanoseconds, but for those this
    /// returns.
    pub fn charge_from_outside(&mut self, counter: u64, spent: u64) -> u64 {
        let stolen = self.of(counter, spent);
        self.seen += stolen;
        self.doubtful += spent - stolen;
        stolen
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stolen_time_comes_off_once() {
        let mut stolen = Stolen::NONE;
        assert_eq!(stolen.charge(0, 10), 0);
        assert_eq!(stolen.charge(3, 10), 3);
        assert_eq!(stolen.charge(3, 10), 0);
        assert_eq!(stolen.of(5, 10), 2);
        assert_eq!(stolen.charge(5, 10), 2);
    }

    #[test]
    fn more_than_was_spent_is_dropped() {
        let mut stolen = Stolen::NONE;
        assert_eq!(stolen.charge(1000, 10), 10);
        assert_eq!(stolen.charge(1000, 10), 0);
        assert_eq!(stolen.charge(1004, 10), 4);
    }

    #[test]
    fn what_another_cpu_charged_too_much_comes_off_later() {
        let mut stolen = Stolen::NONE;
        // The CPU is off its host for 30, and the counter does not say so yet.
        assert_eq!(stolen.charge_from_outside(0, 20), 0);
        assert_eq!(stolen.charge(30, 12), 12);
        assert_eq!(stolen.charge(30, 0), 0);
        assert_eq!(stolen.charge(30, 5), 5);
        assert_eq!(stolen.charge(30, 50), 13);
        assert_eq!(stolen.charge(30, 50), 0);
    }

    #[test]
    fn no_more_comes_off_later_than_another_cpu_charged() {
        let mut stolen = Stolen::NONE;
        assert_eq!(stolen.charge_from_outside(0, 20), 0);
        assert_eq!(stolen.charge(1000, 10), 10);
        assert_eq!(stolen.charge(1000, 100), 20);
        assert_eq!(stolen.charge(1000, 100), 0);
    }

    #[test]
    fn a_counter_that_was_right_leaves_no_doubt() {
        let mut stolen = Stolen::NONE;
        assert_eq!(stolen.charge_from_outside(5, 20), 5);
        assert_eq!(stolen.charge(5, 10), 0);
        assert_eq!(stolen.charge(1000, 10), 10);
        assert_eq!(stolen.charge(1000, 10), 0);
    }
}
