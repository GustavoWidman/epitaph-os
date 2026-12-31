//! The `cpu` controller: the numbers its files take, the queue that shares
//! a CPU by weight, and the pool that a limit is taken from.

mod pool;
mod queue;
mod slots;
#[cfg(test)]
mod tests;
mod timeline;

use alloc::{format, string::String};

use abi::Errno;

pub use self::pool::{Kept, Pool, SLICE};
pub use self::queue::{Group, RunQueue, Share, Task, LOOKS_AT};
pub use self::slots::{Room, Slot, Slots};
pub use self::timeline::Standing;
use super::{number::integer, Result};

/// What a task weighs, and a group whose `cpu.weight` is 100.
pub const TASK_SHARES: u32 = 1024;
const WEIGHT: i64 = 100;

/// What tasks of each nice value weigh, from -20 to 19, each a quarter more
/// than the next.
const NICE_SHARES: [u32; 40] = [
    88761, 71755, 56483, 46273, 36291, 29154, 23254, 18705, 14949, 11916, 9548, 7620, 6100, 4904,
    3906, 3121, 2501, 1991, 1586, 1277, 1024, 820, 655, 526, 423, 335, 272, 215, 172, 137, 110, 87,
    70, 56, 45, 36, 29, 23, 18, 15,
];

/// What a task of a nice value weighs.
pub fn shares(nice: i32) -> u32 {
    NICE_SHARES[(nice.clamp(-20, 19) + 20) as usize]
}

const MILLISECOND: u64 = 1000;
/// The longest quota in microseconds.
const QUOTA_MAX: u64 = (1 << 44) - 1;

/// What `cpu.max` says, in microseconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limit {
    /// The time the group may run in each period, on all CPUs together.
    pub quota: Option<u64>,
    pub period: u64,
}

impl Limit {
    pub const NONE: Limit = Limit {
        quota: None,
        period: 100 * MILLISECOND,
    };

    pub(crate) fn line(self) -> String {
        match self.quota {
            Some(quota) => format!("{quota} {}\n", self.period),
            None => format!("max {}\n", self.period),
        }
    }

    /// A quota and the period, which stays as it was when it is left out.
    /// What follows a number does not matter.
    pub(crate) fn parse(self, text: &str) -> Result<Limit> {
        let mut words = text.split_ascii_whitespace();
        let quota = match words.next() {
            Some("max") => None,
            Some(quota) => Some(leading(quota)?).filter(|&quota| quota != u64::MAX),
            None => return Err(Errno::EINVAL),
        };
        let period = words.next().map_or(Ok(self.period), leading)?;
        let fits = quota.is_none_or(|quota| (MILLISECOND..=QUOTA_MAX).contains(&quota));
        if !fits || !(MILLISECOND..=1000 * MILLISECOND).contains(&period) {
            return Err(Errno::EINVAL);
        }
        Ok(Limit { quota, period })
    }
}

/// The decimal number that `text` begins with.
pub(crate) fn leading(text: &str) -> Result<u64> {
    let end = text.find(|c: char| !c.is_ascii_digit());
    let digits = &text[..end.unwrap_or(text.len())];
    digits.parse().map_err(|_| Errno::EINVAL)
}

/// What a group gets of the CPUs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Settings {
    /// Its weight against [`TASK_SHARES`].
    pub shares: u32,
    pub limit: Limit,
}

impl Settings {
    pub const DEFAULT: Settings = Settings {
        shares: TASK_SHARES,
        limit: Limit::NONE,
    };

    /// What `cpu.weight` says.
    pub(crate) fn weight(self) -> i64 {
        (i64::from(self.shares) * WEIGHT + i64::from(TASK_SHARES) / 2) / i64::from(TASK_SHARES)
    }

    pub(crate) fn set_weight(&mut self, text: &str) -> Result<()> {
        if text.starts_with('-') {
            return Err(Errno::EINVAL);
        }
        let weight = integer(text)?;
        if !(1..=10_000).contains(&weight) {
            return Err(Errno::ERANGE);
        }
        self.shares = ((weight * i64::from(TASK_SHARES) + WEIGHT / 2) / WEIGHT) as u32;
        Ok(())
    }

    /// The nice value whose weight is closest.
    pub(crate) fn nice(self) -> i64 {
        let away = |&(_, &shares): &(usize, &u32)| shares.abs_diff(self.shares);
        let closest = NICE_SHARES.iter().enumerate().min_by_key(away);
        closest.map_or(0, |(at, _)| at as i64 - 20)
    }

    pub(crate) fn set_nice(&mut self, text: &str) -> Result<()> {
        let nice = integer(text)?;
        let shares = usize::try_from(nice + 20)
            .ok()
            .and_then(|at| NICE_SHARES.get(at));
        self.shares = *shares.ok_or(Errno::ERANGE)?;
        Ok(())
    }
}
