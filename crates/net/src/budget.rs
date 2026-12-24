//! How many pages the sockets of a protocol keep in their queues, all together
//! and on the whole machine, and the marks of `tcp_mem` that this is held
//! against.
//!
//! Every segment can change the count, so each CPU has one of its own, and
//! moves it to the one that all share when it has grown. That one is off by at
//! most an eighth of the highest mark.

use core::sync::atomic::{AtomicIsize, AtomicUsize, Ordering::Relaxed};

/// The most pages that a CPU has in its own count: 1 MiB, as on Linux.
const MOST: usize = 256;

#[repr(align(64))]
struct Count(AtomicIsize);

pub struct Budget<const CPUS: usize> {
    marks: [AtomicUsize; 3],
    /// The most that a CPU has in its own count.
    spare: AtomicUsize,
    shared: Count,
    own: [Count; CPUS],
}

impl<const CPUS: usize> Budget<CPUS> {
    /// One without room for anything, until it has [marks](Self::set_marks).
    pub const fn new() -> Self {
        Self {
            marks: [const { AtomicUsize::new(0) }; 3],
            spare: AtomicUsize::new(0),
            shared: Count(AtomicIsize::new(0)),
            own: [const { Count(AtomicIsize::new(0)) }; CPUS],
        }
    }

    pub fn marks(&self) -> [usize; 3] {
        self.marks.each_ref().map(|mark| mark.load(Relaxed))
    }

    /// Sets the marks for a machine that has `cpus` CPUs.
    pub fn set_marks(&self, marks: [usize; 3], cpus: usize) {
        for (mark, pages) in self.marks.iter().zip(marks) {
            mark.store(pages, Relaxed);
        }
        let spare = marks[2] / 8 / cpus.max(1);
        self.spare.store(spare.min(MOST), Relaxed);
    }

    /// Counts `pages` more, or fewer. Only `cpu` itself may do so, with nothing
    /// that could interrupt it and do the same.
    pub fn count(&self, cpu: usize, pages: isize) {
        let own = &self.own[cpu].0;
        let sum = own.load(Relaxed) + pages;
        if sum.unsigned_abs() <= self.spare.load(Relaxed) {
            own.store(sum, Relaxed);
            return;
        }
        own.store(0, Relaxed);
        self.shared.0.fetch_add(sum, Relaxed);
    }

    /// Whether the pages are past the highest mark. Only `cpu` itself may ask, as
    /// for [`Self::count`].
    pub fn is_full(&self, cpu: usize) -> bool {
        let most = self.marks[2].load(Relaxed) as isize;
        if self.shared.0.load(Relaxed) + self.spare.load(Relaxed) as isize <= most {
            return false;
        }
        // Near the mark, what this CPU has in its own count must not decide.
        let own = &self.own[cpu].0;
        let sum = own.load(Relaxed);
        if sum != 0 {
            own.store(0, Relaxed);
            self.shared.0.fetch_add(sum, Relaxed);
        }
        self.shared.0.load(Relaxed) > most
    }

    /// Counts `pages` fewer, from anywhere.
    pub fn give_back(&self, pages: usize) {
        self.shared.0.fetch_sub(pages as isize, Relaxed);
    }

    /// All pages, with what each CPU has in its own count.
    pub fn sum(&self) -> usize {
        let own: isize = self.own.iter().map(|own| own.0.load(Relaxed)).sum();
        // What moves from one count to the other meanwhile may be missed.
        (self.shared.0.load(Relaxed) + own).max(0) as usize
    }
}

impl<const CPUS: usize> Default for Budget<CPUS> {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread;

    const CPUS: usize = 8;

    /// How far the shared count is off.
    fn error(budget: &Budget<CPUS>) -> usize {
        budget
            .shared
            .0
            .load(Relaxed)
            .abs_diff(budget.sum() as isize)
    }

    #[test]
    fn the_shared_count_is_off_by_an_eighth_of_the_highest_mark_at_most() {
        for highest in [0, 1, 63, 64, 1000, 10_000, 1_000_000] {
            let budget = Budget::<CPUS>::new();
            budget.set_marks([highest / 2, highest / 3 * 2, highest], CPUS);
            let mut held = [0isize; CPUS];
            let mut random = 1u32;
            let mut worst = 0;
            for _ in 0..100_000 {
                random = random.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                let (cpu, pages) = ((random >> 8) as usize % CPUS, (random >> 16) as isize % 17);
                // What one CPU took another may give back.
                let pages = match random >> 31 {
                    0 => pages,
                    _ => -pages.min(held.iter().sum()),
                };
                held[cpu] += pages;
                budget.count(cpu, pages);
                assert_eq!(budget.sum() as isize, held.iter().sum::<isize>());
                worst = worst.max(error(&budget));
            }
            assert!(worst <= highest / 8, "{worst} of {highest}");
            assert!(worst <= MOST * CPUS);
            assert!(highest < 1000 || worst > 0, "nothing stays with a CPU");
        }
    }

    #[test]
    fn lower_marks_count_from_the_next_change_on() {
        let budget = Budget::<CPUS>::new();
        budget.set_marks([6000, 8000, 12_000], CPUS);
        budget.count(3, 100);
        assert_eq!((budget.sum(), error(&budget)), (100, 100));
        budget.set_marks([1, 2, 3], CPUS);
        assert_eq!(budget.marks(), [1, 2, 3]);
        budget.count(3, 1);
        assert_eq!((budget.sum(), error(&budget)), (101, 0));
        budget.give_back(101);
        assert_eq!(budget.sum(), 0);
    }

    #[test]
    fn it_is_full_past_the_highest_mark_whatever_a_cpu_keeps() {
        let budget = Budget::<CPUS>::new();
        budget.set_marks([600, 800, 1200], CPUS);
        assert!(!budget.is_full(0));
        budget.count(0, 1200);
        assert!(!budget.is_full(0));
        // One page that stays with the CPU.
        budget.count(0, 1);
        assert!(budget.is_full(0) && budget.is_full(5));
        // The same the other way round: it does not stay full.
        budget.count(5, -1);
        assert!(!budget.is_full(5) && !budget.is_full(0));

        // What the others keep is less than an eighth.
        (1..CPUS).for_each(|cpu| budget.count(cpu, -18));
        budget.count(0, 100);
        assert!(budget.is_full(0));
        assert!(budget.sum() >= 1200 - 1200 / 8, "{}", budget.sum());
    }

    #[test]
    fn nothing_is_lost_between_cpus() {
        let budget = Budget::<CPUS>::new();
        budget.set_marks([600, 800, 1200], CPUS);
        thread::scope(|scope| {
            for cpu in 0..CPUS {
                let budget = &budget;
                scope.spawn(move || {
                    for turn in 0..50_000 {
                        budget.count(cpu, turn % 40);
                        budget.count(cpu, -(turn % 40));
                        budget.count(cpu, 1);
                    }
                });
            }
        });
        assert_eq!(budget.sum(), CPUS * 50_000);
    }
}
