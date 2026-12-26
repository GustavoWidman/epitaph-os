//! The real-time tasks of one CPU, and what they leave to the others.

use alloc::sync::Arc;

use super::Rank;
use crate::turn::{Waiting, Waits};

/// The tasks that wait, by rank; those of one rank take turns.
pub struct Queue<T: Waits>(Waiting<T>);

/// The higher a rank, the further behind.
fn position(rank: Rank) -> u64 {
    u64::from(u8::MAX - rank.to_bits())
}

impl<T: Waits> Queue<T> {
    pub const fn new() -> Queue<T> {
        Queue(Waiting::new())
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// The rank of the task that is next.
    pub fn highest(&self) -> Option<Rank> {
        let position = self.0.first()?;
        Some(Rank::from_bits(u8::MAX - position as u8))
    }

    /// Makes `task` wait behind the others of its rank.
    pub fn push_back(&mut self, rank: Rank, task: Arc<T>) {
        self.0.push(task, position(rank));
    }

    /// Makes `task`, whose turn is not over, the next of its rank.
    pub fn push_front(&mut self, rank: Rank, task: Arc<T>) {
        self.0.push_first(task, position(rank));
    }

    /// The task that runs next.
    pub fn pop(&mut self) -> Option<Arc<T>> {
        self.0.pop()
    }

    /// A waiting task that `is`, which stays in the queue.
    pub fn find(&self, is: impl Fn(&T) -> bool) -> Option<&T> {
        self.0.iter().find(|task| is(task))
    }

    /// Takes the task that would run next of those that `fit`.
    pub fn take(&mut self, fits: impl Fn(&T) -> bool) -> Option<Arc<T>> {
        self.0.take_first(fits)
    }
}

impl<T: Waits> Default for Queue<T> {
    fn default() -> Queue<T> {
        Queue::new()
    }
}

const MS: u64 = 1_000_000;
/// How long real-time tasks keep others waiting, and for how long one of
/// those then runs, in nanoseconds. A real-time task that never waits would
/// otherwise stop everything else on its CPU for good, the kernel's own
/// threads included.
pub const RELIEF: (u64, u64) = (950 * MS, 50 * MS);

/// Sees to it that real-time tasks leave the others a little time.
#[derive(Debug, Default)]
pub struct Relief {
    state: State,
}

#[derive(Clone, Copy, Debug, Default)]
enum State {
    /// Nobody waits for the other.
    #[default]
    Off,
    /// The others have waited since then.
    Waits { since: u64 },
    /// The others run until then.
    Serves { until: u64 },
}

impl Relief {
    pub const fn new() -> Relief {
        Relief { state: State::Off }
    }

    /// One of the two has nothing to run any more.
    pub fn clear(&mut self) {
        self.state = State::Off;
    }

    /// The first of the others has to wait for a real-time task at `now`.
    pub fn begin(&mut self, now: u64) {
        self.state = State::Waits { since: now };
    }

    /// Whether one of the others runs next at `now`, while both have
    /// something to run.
    pub fn serves(&mut self, now: u64) -> bool {
        self.state = match self.state {
            State::Off => State::Waits { since: now },
            State::Waits { since } if now >= since + RELIEF.0 => State::Serves {
                until: now + RELIEF.1,
            },
            State::Serves { until } if now >= until => State::Waits { since: now },
            state => state,
        };
        matches!(self.state, State::Serves { .. })
    }

    /// When it is the turn of the other kind.
    pub fn ends(&self) -> Option<u64> {
        match self.state {
            State::Off => None,
            State::Waits { since } => Some(since + RELIEF.0),
            State::Serves { until } => Some(until),
        }
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use std::vec::Vec;

    use super::*;
    use crate::{tree::Place, turn::Turn};

    const LOW: Rank = Rank::from_bits(10);
    const HIGH: Rank = Rank::from_bits(20);

    struct Task(usize, Place<Task, Turn>);

    // SAFETY: each task is its test's own.
    unsafe impl Waits for Task {
        fn place(&self) -> &Place<Task, Turn> {
            &self.1
        }
    }

    fn task(number: usize) -> Arc<Task> {
        Arc::new(Task(number, Place::new()))
    }

    fn all(queue: &mut Queue<Task>) -> Vec<usize> {
        core::iter::from_fn(|| queue.pop().map(|task| task.0)).collect()
    }

    #[test]
    fn the_highest_rank_goes_first_and_equals_take_turns() {
        let mut queue = Queue::new();
        assert_eq!(queue.highest(), None);
        queue.push_back(LOW, task(1));
        queue.push_back(HIGH, task(2));
        queue.push_back(HIGH, task(3));
        assert_eq!((queue.highest(), queue.len()), (Some(HIGH), 3));
        let first = queue.pop().expect("three wait");
        queue.push_back(HIGH, first);
        assert_eq!(all(&mut queue), [3, 2, 1]);
        assert!(queue.is_empty());
    }

    #[test]
    fn a_preempted_task_goes_on_before_its_equals() {
        let mut queue = Queue::new();
        queue.push_back(LOW, task(1));
        queue.push_front(LOW, task(2));
        queue.push_back(HIGH, task(3));
        queue.push_front(LOW, task(4));
        queue.push_back(LOW, task(5));
        assert_eq!(all(&mut queue), [3, 4, 2, 1, 5]);
    }

    #[test]
    fn another_cpu_takes_the_highest_that_fits() {
        let mut queue = Queue::new();
        for number in 0..40 {
            queue.push_back(if number % 4 == 0 { HIGH } else { LOW }, task(number));
        }
        let mut take = |fits: fn(usize) -> bool| queue.take(|task| fits(task.0)).map(|task| task.0);
        assert_eq!(take(|number| number % 4 != 0), Some(1));
        assert_eq!(take(|number| number > 13), Some(16));
        assert_eq!(take(|number| number % 4 == 1), Some(5));
        assert_eq!(take(|number| number >= 40), None);
        assert_eq!((queue.len(), queue.highest()), (37, Some(HIGH)));
        assert_eq!(all(&mut queue)[..3], [0, 4, 8]);
    }

    #[test]
    fn a_task_is_found_where_it_waits() {
        let mut queue = Queue::new();
        queue.push_back(LOW, task(1));
        queue.push_back(HIGH, task(2));
        assert_eq!(queue.find(|task| task.0 == 1).map(|task| task.0), Some(1));
        assert!(queue.find(|task| task.0 > 2).is_none());
        assert_eq!(queue.len(), 2);
    }

    #[test]
    fn the_others_get_a_twentieth() {
        let mut relief = Relief::new();
        let mut served = 0;
        for now in 0..10_000 {
            served += u64::from(relief.serves(now * MS));
        }
        assert_eq!(served, 500);
    }

    #[test]
    fn the_wait_counts_from_the_first_that_waits() {
        let mut relief = Relief::new();
        assert_eq!(relief.ends(), None);
        relief.begin(MS);
        assert_eq!(relief.ends(), Some(MS + RELIEF.0));
        assert!(!relief.serves(RELIEF.0));
        relief.clear();
        assert!(!relief.serves(2 * RELIEF.0));
        assert!(relief.serves(3 * RELIEF.0));
        assert_eq!(relief.ends(), Some(3 * RELIEF.0 + RELIEF.1));
    }
}
