//! Memory that is set aside ahead of those who take small parts of it.
//!
//! The requests of a ring come and go on several CPUs, and a counter that all
//! rings share would pass from one to the other for each of them. So a ring
//! takes more at a time, and passes on what is given back only once there is
//! much of it.

use core::sync::atomic::{AtomicU64, Ordering::Relaxed};

/// The bytes of a stock that nobody has.
#[derive(Default)]
pub struct Stock(AtomicU64);

impl Stock {
    /// What is taken at a time. Up to twice that stays in stock.
    pub const STEP: u64 = 8 << 10;

    /// Takes `bytes` out of it. If it has not as many, `more` is asked for
    /// them and for a step, or for them alone if that is too much. Returns
    /// whether there were any.
    pub fn take(&self, bytes: u64, more: impl Fn(u64) -> bool) -> bool {
        let without = |left: u64| left.checked_sub(bytes);
        if self.0.try_update(Relaxed, Relaxed, without).is_ok() {
            return true;
        }
        if more(bytes + Stock::STEP) {
            self.0.fetch_add(Stock::STEP, Relaxed);
            return true;
        }
        more(bytes)
    }

    /// Gives back `bytes` that were taken, and returns how many leave the stock.
    #[must_use]
    pub fn give(&self, bytes: u64) -> u64 {
        let left = self.0.fetch_add(bytes, Relaxed) + bytes;
        if left <= 2 * Stock::STEP {
            return 0;
        }
        // If others are at it as well, the last of them does this.
        let kept = self.0.compare_exchange(left, Stock::STEP, Relaxed, Relaxed);
        kept.map_or(0, |_| left - Stock::STEP)
    }

    /// Takes all that is left, at the end of the stock.
    pub fn empty(&mut self) -> u64 {
        core::mem::take(self.0.get_mut())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A counter with a limit, as those who have a stock share.
    struct Shared(AtomicU64, u64);

    impl Shared {
        fn take(&self, bytes: u64) -> bool {
            let with = |taken: u64| Some(taken + bytes).filter(|&taken| taken <= self.1);
            self.0.try_update(Relaxed, Relaxed, with).is_ok()
        }

        fn give(&self, bytes: u64) {
            let before = self.0.fetch_sub(bytes, Relaxed);
            assert!(before >= bytes, "more came back than was taken");
        }

        fn taken(&self) -> u64 {
            self.0.load(Relaxed)
        }
    }

    #[test]
    fn small_parts_leave_the_counter_alone() {
        let shared = Shared(AtomicU64::new(0), u64::MAX);
        let mut stock = Stock::default();
        assert!(stock.take(100, |bytes| shared.take(bytes)));
        let taken = shared.taken();
        for _ in 0..1000 {
            assert!(stock.take(100, |_| panic!("there is enough")));
            assert_eq!(stock.give(100), 0);
        }
        assert_eq!(stock.give(100), 0);
        assert_eq!((stock.empty(), shared.taken()), (taken, taken));
    }

    #[test]
    fn no_more_than_two_steps_stay() {
        let shared = Shared(AtomicU64::new(0), u64::MAX);
        let mut stock = Stock::default();
        for _ in 0..1000 {
            assert!(stock.take(100, |bytes| shared.take(bytes)));
        }
        for _ in 0..1000 {
            shared.give(stock.give(100));
        }
        assert!(shared.taken() <= 2 * Stock::STEP);
        shared.give(stock.empty());
        assert_eq!(shared.taken(), 0);
    }

    #[test]
    fn the_last_bytes_can_be_taken() {
        let shared = Shared(AtomicU64::new(0), Stock::STEP);
        let mut stock = Stock::default();
        for _ in 0..Stock::STEP / 1024 {
            assert!(stock.take(1024, |bytes| shared.take(bytes)));
        }
        assert!(!stock.take(1024, |bytes| shared.take(bytes)));
        assert_eq!((stock.empty(), shared.taken()), (0, Stock::STEP));
    }

    #[test]
    fn threads_give_back_all_they_took() {
        let shared = Shared(AtomicU64::new(0), 20 * Stock::STEP);
        let mut stock = Stock::default();
        std::thread::scope(|scope| {
            for bytes in [600, 700, 5000, 9000] {
                let (shared, stock) = (&shared, &stock);
                scope.spawn(move || {
                    let mut had = 0;
                    for round in 0..20_000 {
                        had += u64::from(stock.take(bytes, |bytes| shared.take(bytes)));
                        if had > round % 5 {
                            shared.give(stock.give(bytes));
                            had -= 1;
                        }
                    }
                    (0..had).for_each(|_| shared.give(stock.give(bytes)));
                });
            }
        });
        shared.give(stock.empty());
        assert_eq!(shared.taken(), 0);
    }
}
