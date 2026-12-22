//! Space and time policy, independent of the disk or the event loop.
use crate::config::{Config, Limits, Mode};
use crate::{Storage, Writer};

const MIB: u64 = 1 << 20;
const FOUR_GIB: u64 = 4096 * MIB;
pub(crate) const MIN_FILE: u64 = MIB / 2;

#[derive(Clone, Copy, Debug)]
pub struct Metrics {
    pub max_use: u64,
    pub min_use: u64,
    pub keep_free: u64,
    pub max_files: u64,
    pub max_size: u64,
    pub file_limit: u64,
    pub table_limit: u64,
}

impl Limits {
    /// Resolve defaults once, including the opening usage floor. A zero
    /// size disables the policy cap, never the compact offset limit.
    pub fn resolve(self, total: u64, used: u64, page: u64) -> Metrics {
        assert!(page.is_power_of_two() && page <= MIN_FILE);
        let round = |v: u64| {
            v.checked_next_multiple_of(page)
                .unwrap_or(u64::MAX - (page - 1))
        };
        let compact = round(FOUR_GIB) - page;
        let mut max_use = self
            .max_use
            .map(round)
            .unwrap_or_else(|| round(total / 10).clamp(MIB, FOUR_GIB));
        if max_use > 0 {
            max_use = max_use.max(MIB);
        }
        let mut max_size = self
            .max_size
            .map(round)
            .unwrap_or_else(|| round(max_use / 8).min(128 * MIB))
            .min(compact);
        if max_size > 0 {
            max_size = max_size.max(MIN_FILE);
            if max_use > 0 {
                max_use = max_use.max(2 * max_size);
            }
        }
        let min_use = round(total / 50)
            .clamp(MIB, 16 * MIB)
            .max(used)
            .min(max_use);
        let keep_free = self.keep_free.unwrap_or_else(|| {
            if total == 0 {
                MIB
            } else {
                round(total / 20).min(FOUR_GIB)
            }
        });
        let file_limit = if max_size == 0 { compact } else { max_size };
        let table_limit = if max_size == 0 { 128 * MIB } else { max_size };
        Metrics {
            max_use,
            min_use,
            keep_free,
            max_files: self.max_files.unwrap_or(100),
            max_size,
            file_limit,
            table_limit,
        }
    }
}

impl Config {
    /// The limits of files under `/run`. They stay small enough for a flush
    /// to `/var` if there can be one.
    pub fn resolve_runtime(&self, total: u64, used: u64, page: u64) -> Metrics {
        let mut metrics = self.runtime.resolve(total, used, page);
        if self.storage != Mode::Volatile {
            // /var may not yet be mounted. Use the smallest possible
            // default system segment until its actual size is known.
            metrics.clamp_runtime(&self.system.resolve(0, 0, page));
        }
        metrics
    }
}

impl Metrics {
    /// A closed runtime file must be eligible for a byte-for-byte flush.
    pub fn clamp_runtime(&mut self, system: &Self) {
        self.file_limit = self.file_limit.min(system.file_limit);
        self.table_limit = self.table_limit.min(self.file_limit);
    }

    pub fn limit(&self, used: u64, available: u64) -> u64 {
        used.saturating_add(available.saturating_sub(self.keep_free))
            .clamp(self.min_use, self.max_use)
    }

    /// Reduce speculative growth to fit the reserve. A small journal
    /// may use the minimum allocation even under KeepFree pressure.
    pub fn growth(
        &self,
        old: u64,
        required: u64,
        preferred: u64,
        available: u64,
        page: u64,
    ) -> Option<u64> {
        let room = available
            .saturating_sub(self.keep_free)
            .max(MIN_FILE.saturating_sub(old))
            .min(available);
        let end = old.saturating_add(room).min(preferred).min(self.file_limit);
        let end = end - end % page;
        (end >= required).then_some(end)
    }
}

impl<S: Storage> Writer<S> {
    // Start with a fifth of the capacity left so that a burst can still
    // fit while the replacement is being prepared. No hard limit changes.
    #[cfg(any(target_os = "linux", test))]
    pub(crate) fn near_rotation(&self, now: u64, age: u64, limit: u64) -> bool {
        const HIGH_WATER_PERCENT: u128 = 80;
        let near =
            |used: u64, max: u64| u128::from(used) * 100 >= u128::from(max) * HIGH_WATER_PERCENT;
        let image = self.storage.bytes();
        let w = |i: usize| u64::from_le_bytes(image[i..i + 8].try_into().unwrap());
        let tail = w(136);
        w(152) != 0
            && ((age != 0 && near(now.saturating_sub(w(184)), age))
                || near(w(208), w(112) / 16 * 3 / 4)
                || near(w(216), w(128) / 16 * 3 / 4)
                || near(tail + w(tail as usize + 8), limit)
                || near(w(240), 100)
                || near(w(248), 100))
    }

    pub fn needs_rotation(&self, now: u64, age: u64) -> bool {
        let image = self.storage.bytes();
        let w = |i: usize| u64::from_le_bytes(image[i..i + 8].try_into().unwrap());
        w(152) != 0
            && ((age != 0 && now.saturating_sub(w(184)) > age)
                || w(208) * 4 > w(112) / 16 * 3
                || w(216) * 4 > w(128) / 16 * 3
                || w(240) > 100
                || w(248) > 100)
    }
}

#[derive(Default, Debug)]
pub struct Timer {
    pub sync: Option<u64>,
    pub vacuum: Option<u64>,
}

impl Timer {
    /// Persistent writes arm one monotonic deadline. Retention is
    /// independent and compares the archive age against realtime.
    pub fn dirty(&mut self, monotonic: u64, priority: u8, interval: u64) {
        let deadline = if priority <= 2 {
            monotonic
        } else {
            monotonic.saturating_add(interval)
        };
        self.sync = Some(self.sync.unwrap_or(deadline).min(deadline));
    }

    pub fn wait(&self, clock: unit::manager::Clock) -> Option<u64> {
        self.sync
            .map(|t| t.saturating_sub(clock.monotonic))
            .into_iter()
            .chain(self.vacuum.map(|t| t.saturating_sub(clock.realtime)))
            .min()
    }
}
