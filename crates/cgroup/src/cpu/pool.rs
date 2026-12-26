//! The time a `cpu.max` lets a group run in each period.

use super::Limit;

/// How much a CPU takes from the pool at a time, in nanoseconds.
pub const SLICE: u64 = 5_000_000;

/// The time of one group, which its CPUs take and give back in parts.
/// Instants are nanoseconds of any clock. Periods begin when somebody looks
/// at the pool, so one that nobody uses costs nothing.
#[derive(Debug)]
pub struct Pool {
    /// In nanoseconds, as all here.
    quota: u64,
    period: u64,
    left: u64,
    /// When the period ends that the last look was in.
    end: Option<u64>,
    /// The CPUs that had to stop, each with its bit.
    starving: u64,
    /// When `starving` last changed.
    since: u64,
    /// How often the CPUs that had to stop were let go on.
    releases: u64,
    /// Whether a CPU took time since the period began.
    used: bool,
    /// The periods in which the group ran.
    pub periods: u64,
    /// Those in which a CPU had to stop.
    pub throttled_periods: u64,
    /// How long CPUs had to stop, all of them added up.
    pub throttled_time: u64,
}

/// A pool on its way to another kernel, with what CPUs have of it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Kept {
    /// Below zero if a CPU ran on without time, which comes off what it gets
    /// next.
    pub left: i64,
    pub end: Option<u64>,
    pub used: bool,
    pub periods: u64,
    pub throttled_periods: u64,
    pub throttled_time: u64,
}

impl Pool {
    pub const fn new() -> Pool {
        Pool {
            quota: 0,
            period: 1,
            left: 0,
            end: None,
            starving: 0,
            since: 0,
            releases: 0,
            used: false,
            periods: 0,
            throttled_periods: 0,
            throttled_time: 0,
        }
    }

    /// Begins again with the quota of `limit`, if it has one, which the
    /// CPUs that had to stop may take of. Reports whether there were any.
    pub fn set(&mut self, limit: Limit, now: u64) -> bool {
        self.quota = limit.quota.unwrap_or(0) * 1000;
        self.period = limit.period * 1000;
        self.left = self.quota;
        self.end = None;
        self.release(now)
    }

    /// What another kernel goes on with, where the CPUs have `parts` of the
    /// time together. Nobody waits for more from `now` on.
    pub fn kept(&mut self, parts: i64, now: u64) -> Kept {
        self.count_throttled(now);
        Kept {
            left: self.left as i64 + parts,
            end: self.end,
            used: self.used,
            periods: self.periods,
            throttled_periods: self.throttled_periods,
            throttled_time: self.throttled_time,
        }
    }

    /// Goes on with the pool of another kernel under the same `limit`. Returns
    /// what one CPU has of it, which is a debt or nothing.
    pub fn go_on(&mut self, limit: Limit, kept: Kept, now: u64) -> i64 {
        let Kept {
            left,
            end,
            used,
            periods,
            throttled_periods,
            throttled_time,
        } = kept;
        self.set(limit, now);
        self.left = (left.max(0) as u64).min(self.quota);
        self.end = end;
        self.used = used;
        self.periods = periods;
        self.throttled_periods = throttled_periods;
        self.throttled_time = throttled_time;
        left.min(0)
    }

    /// Goes on to the period that `now` is in, which has the whole quota.
    pub fn look(&mut self, now: u64) {
        if self.quota == 0 {
            return;
        }
        let Some(end) = self.end else {
            self.end = Some(now + self.period);
            return;
        };
        if now < end {
            return;
        }
        let passed = (now - end) / self.period + 1;
        self.end = Some(end + passed * self.period);
        self.left = self.quota;
        if self.starving != 0 {
            self.periods += passed;
            self.throttled_periods += passed;
        } else {
            self.periods += u64::from(self.used);
        }
        self.used = false;
    }

    /// Takes `want` nanoseconds, or what is left.
    pub fn take(&mut self, want: u64, now: u64) -> u64 {
        self.look(now);
        self.used = true;
        let got = want.min(self.left);
        self.left -= got;
        got
    }

    /// Gives back what was not used.
    pub fn give(&mut self, unused: u64) {
        self.left = (self.left + unused).min(self.quota);
    }

    /// Marks that `cpu` had to stop.
    pub fn starve(&mut self, cpu: usize, now: u64) {
        self.count_throttled(now);
        self.starving |= 1 << cpu;
    }

    /// When the next period begins, once somebody took time.
    pub fn end(&self) -> u64 {
        self.end.unwrap_or(0)
    }

    /// Forgets the periods so far.
    pub fn reset_counts(&mut self) {
        (self.periods, self.throttled_periods, self.throttled_time) = (0, 0, 0);
    }

    pub fn is_starving(&self) -> bool {
        self.starving != 0
    }

    /// Whether there is time left for the CPUs that had to stop.
    pub fn can_release(&self) -> bool {
        self.is_starving() && self.left > 0
    }

    /// Lets the CPUs that had to stop go on; reports whether there were
    /// any.
    pub fn release(&mut self, now: u64) -> bool {
        self.count_throttled(now);
        self.releases += 1;
        core::mem::take(&mut self.starving) != 0
    }

    pub fn releases(&self) -> u64 {
        self.releases
    }

    fn count_throttled(&mut self, now: u64) {
        let cpus = u64::from(self.starving.count_ones());
        self.throttled_time += cpus * now.saturating_sub(self.since);
        self.since = now;
    }
}

impl Default for Pool {
    fn default() -> Pool {
        Pool::new()
    }
}
