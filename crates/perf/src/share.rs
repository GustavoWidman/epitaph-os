//! How much of a CPU samples may take.
//!
//! They are written in interrupts and task switches, which no task pays for. A
//! program that asks for many, or for large ones, would otherwise keep a CPU
//! from all others.

/// For each nanosecond that samples take there are this many without any.
const REST: u64 = 3;
/// How many nanoseconds may be owed. Samples may come together for as long.
const MOST: u64 = 10_000_000;

/// What samples took of one CPU, and owe it.
#[derive(Clone, Copy, Debug)]
pub struct Share {
    /// When all that they took is made up for.
    even_at: u64,
    /// They had too much, and nothing more comes before that.
    is_over: bool,
}

impl Share {
    pub const fn new() -> Share {
        Share {
            even_at: 0,
            is_over: false,
        }
    }

    /// When there may be a sample again, if not at `now`.
    pub fn full_until(&mut self, now: u64) -> Option<u64> {
        self.is_over = match self.is_over {
            true => self.even_at > now,
            false => self.even_at > now.saturating_add(MOST),
        };
        self.is_over.then_some(self.even_at)
    }

    /// Samples took the time from `from` to `to`.
    pub fn spend(&mut self, from: u64, to: u64) {
        let took = to.saturating_sub(from);
        self.even_at = self.even_at.max(from) + took.saturating_mul(1 + REST);
    }
}

impl Default for Share {
    fn default() -> Share {
        Share::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn samples_without_end_take_a_quarter() {
        for took in [300, 7_000, 3_000_000] {
            let mut share = Share::new();
            let (mut now, mut spent) = (5 * MOST, 0);
            let end = now + 1000 * MOST;
            while now < end {
                if let Some(until) = share.full_until(now) {
                    assert!(until > now && until <= now + MOST + 4 * took);
                    now = until;
                    continue;
                }
                share.spend(now, now + took);
                now += took;
                spent += took;
            }
            let quarter = 1000 * MOST / 4;
            assert!(spent.abs_diff(quarter) < quarter / 50, "{took}: {spent}");
        }
    }

    #[test]
    fn a_few_samples_are_never_too_many() {
        let mut share = Share::new();
        for now in (0..100_000).map(|number| number * 100_000) {
            assert_eq!(share.full_until(now), None);
            share.spend(now, now + 20_000);
        }
    }

    /// Whatever comes while there are too many counts too.
    #[test]
    fn what_is_too_much_is_made_up_for() {
        let mut share = Share::new();
        share.spend(MOST, 2 * MOST);
        assert_eq!(share.full_until(2 * MOST), Some(5 * MOST));
        share.spend(3 * MOST, 4 * MOST);
        assert_eq!(share.full_until(5 * MOST), Some(9 * MOST));
        assert_eq!(share.full_until(9 * MOST), None);
        // The clocks of two CPUs may be a little apart.
        share.spend(9 * MOST, 9 * MOST - 1);
        assert_eq!(share.full_until(9 * MOST), None);
    }
}
