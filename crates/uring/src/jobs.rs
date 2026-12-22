//! The jobs that wait for a worker, in the order they came.
//!
//! There may be hundreds of thousands, and each may be taken back. So a job
//! goes by a number, which finds it without a look at the others, and they lie
//! in pieces of memory of a fixed size, however many there are.

use alloc::{collections::BTreeMap, vec::Vec};
use core::ops::Range;

/// Jobs by their numbers, of which a later one has a greater.
pub struct Waiting<T> {
    jobs: BTreeMap<u64, T>,
    next: u64,
}

impl<T> Default for Waiting<T> {
    fn default() -> Waiting<T> {
        Waiting {
            jobs: BTreeMap::new(),
            next: 0,
        }
    }
}

impl<T> Waiting<T> {
    pub fn len(&self) -> usize {
        self.jobs.len()
    }

    pub fn is_empty(&self) -> bool {
        self.jobs.is_empty()
    }

    /// The number that the next job gets.
    pub fn next_number(&self) -> u64 {
        self.next
    }

    /// Adds `job` behind all others.
    pub fn push(&mut self, job: T) {
        self.jobs.insert(self.next, job);
        self.next += 1;
    }

    /// Takes the one that has waited longest.
    pub fn pop(&mut self) -> Option<T> {
        self.jobs.pop_first().map(|(_, job)| job)
    }

    /// Takes back the job `number`, unless it does not wait any more.
    pub fn remove(&mut self, number: u64) -> Option<T> {
        self.jobs.remove(&number)
    }

    /// Looks at up to `most` jobs with these `numbers` and moves those that
    /// `is_meant` to `taken`. Returns the numbers that are left to look at.
    pub fn take_among(
        &mut self,
        numbers: Range<u64>,
        most: usize,
        is_meant: impl Fn(&T) -> bool,
        taken: &mut Vec<T>,
    ) -> Range<u64> {
        let mut meant = Vec::new();
        let mut left = numbers.end..numbers.end;
        for (seen, (&number, job)) in self.jobs.range(numbers).enumerate() {
            if seen == most {
                left.start = number;
                break;
            }
            if is_meant(job) {
                meant.push(number);
            }
        }
        taken.extend(meant.iter().filter_map(|number| self.jobs.remove(number)));
        left
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn some(count: u64) -> Waiting<u64> {
        let mut waiting = Waiting::default();
        for job in 0..count {
            assert_eq!(waiting.next_number(), job);
            waiting.push(job);
        }
        waiting
    }

    #[test]
    fn they_come_in_order() {
        let mut waiting = some(100);
        assert_eq!(waiting.len(), 100);
        assert_eq!(waiting.pop(), Some(0));
        waiting.push(100);
        let rest: Vec<u64> = core::iter::from_fn(|| waiting.pop()).collect();
        assert_eq!(rest, (1..=100).collect::<Vec<_>>());
        assert!(waiting.is_empty());
    }

    #[test]
    fn one_is_taken_back_once() {
        let mut waiting = some(10);
        assert_eq!(waiting.remove(4), Some(4));
        assert_eq!(waiting.remove(4), None);
        assert_eq!(waiting.pop(), Some(0));
        assert_eq!(waiting.remove(0), None);
        assert_eq!(waiting.remove(99), None);
        // A number is never used again.
        waiting.push(10);
        assert_eq!(waiting.remove(10), Some(10));
        assert_eq!(waiting.len(), 8);
    }

    #[test]
    fn those_of_one_owner_go_in_steps() {
        let mut waiting = some(100);
        let mut taken = Vec::new();
        let (mut left, mut steps) = (0..99, 0);
        while !left.is_empty() {
            left = waiting.take_among(left, 16, |job| job % 3 == 0, &mut taken);
            steps += 1;
            // What others take meanwhile is not missed.
            if !left.is_empty() {
                waiting.remove(left.start);
            }
        }
        assert_eq!(steps, 6);
        assert!(taken.iter().all(|job| job % 3 == 0));
        // The last is beyond the numbers that were asked for.
        let rest: Vec<u64> = core::iter::from_fn(|| waiting.pop()).collect();
        assert!(rest.iter().all(|&job| job % 3 != 0 || job == 99));
        assert_eq!(rest.last(), Some(&99));
    }

    #[test]
    fn an_empty_queue_has_nothing_to_take() {
        let mut waiting = some(0);
        let mut taken = Vec::new();
        assert!(waiting
            .take_among(0..9, 16, |_| true, &mut taken)
            .is_empty());
        assert_eq!((waiting.pop(), taken.len()), (None, 0));
    }
}
