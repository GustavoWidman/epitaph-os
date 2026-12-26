//! The real-time tasks of one CPU, and what they leave to the others.

use alloc::collections::BTreeMap;

use paged::Row;

use super::Rank;

/// The tasks that wait, by rank; those of one rank take turns.
pub struct Queue<T> {
    /// Only ranks with a task.
    lists: BTreeMap<Rank, Row<T>>,
}

impl<T> Queue<T> {
    pub const fn new() -> Queue<T> {
        Queue {
            lists: BTreeMap::new(),
        }
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.lists.is_empty()
    }

    pub fn len(&self) -> usize {
        self.lists.values().map(Row::len).sum()
    }

    /// The rank of the task that is next.
    pub fn highest(&self) -> Option<Rank> {
        self.lists.last_key_value().map(|(&rank, _)| rank)
    }

    /// Makes `task` wait behind the others of its rank.
    pub fn push_back(&mut self, rank: Rank, task: T) {
        self.lists.entry(rank).or_default().push_back(task);
    }

    /// Makes `task`, whose turn is not over, the next of its rank.
    pub fn push_front(&mut self, rank: Rank, task: T) {
        self.lists.entry(rank).or_default().push_front(task);
    }

    /// The task that runs next.
    pub fn pop(&mut self) -> Option<T> {
        self.take(|_| true)
    }

    /// A waiting task that `is`, which stays in the queue.
    pub fn find(&self, is: impl Fn(&T) -> bool) -> Option<&T> {
        let mut tasks = self.lists.values().flat_map(Row::iter);
        tasks.find(|task| is(task))
    }

    /// Takes the task that would run next of those that `fit`.
    pub fn take(&mut self, fits: impl Fn(&T) -> bool) -> Option<T> {
        let found = self.lists.iter().rev().find_map(|(&rank, tasks)| {
            let at = tasks.iter().position(&fits)?;
            Some((rank, at))
        });
        let (rank, at) = found?;
        let tasks = self.lists.get_mut(&rank)?;
        let task = tasks.remove(at);
        if tasks.is_empty() {
            self.lists.remove(&rank);
        }
        task
    }
}

impl<T> Default for Queue<T> {
    fn default() -> Queue<T> {
        Queue::new()
    }
}

const MS: u64 = 1_000_000;
/// How long real-time tasks keep others waiting, and how much of that time the
/// others have at the least, in nanoseconds. A real-time task that never waits would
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
    /// The others have waited since then, but for the time that they `had` in
    /// between, while no real-time task ran.
    Waits { since: u64, had: u64 },
    /// No real-time task has run since `at`.
    Paused { since: u64, had: u64, at: u64 },
    /// The others run until then.
    Serves { until: u64 },
}

impl Relief {
    pub const fn new() -> Relief {
        Relief { state: State::Off }
    }

    /// The others have nothing to run any more.
    pub fn clear(&mut self) {
        self.state = State::Off;
    }

    /// The first of the others has to wait for a real-time task at `now`.
    pub fn begin(&mut self, now: u64) {
        self.state = State::Waits { since: now, had: 0 };
    }

    /// The real-time tasks have nothing to run from `now` on. That ends the
    /// wait of the others only once they had their share.
    pub fn pause(&mut self, now: u64) {
        self.stop_serving(now);
        self.state = match self.state {
            State::Waits { since, had } => State::Paused {
                since,
                had,
                at: now,
            },
            State::Serves { .. } => State::Off,
            state => state,
        };
    }

    /// The task that runs is a real-time one from `now` on, and the others have
    /// to wait.
    pub fn resume(&mut self, now: u64) {
        self.stop_serving(now);
        self.go_on(now);
    }

    /// Ends the time of the others at `now`. They are still to have what is
    /// left of it, before anything else.
    fn stop_serving(&mut self, now: u64) {
        if let State::Serves { until } = self.state {
            if now < until {
                self.state = State::Waits {
                    since: now.saturating_sub(RELIEF.0),
                    had: RELIEF.1.saturating_sub(until - now),
                };
            }
        }
    }

    /// The wait of the others begins or goes on, unless they are served.
    fn go_on(&mut self, now: u64) {
        self.state = match self.state {
            State::Off => State::Waits { since: now, had: 0 },
            State::Paused { since, had, at } => match had + now.saturating_sub(at) {
                had if had < RELIEF.1 => State::Waits { since, had },
                _ => State::Waits { since: now, had: 0 },
            },
            state => state,
        };
    }

    /// Whether one of the others runs next at `now`, while both have
    /// something to run.
    pub fn serves(&mut self, now: u64) -> bool {
        self.go_on(now);
        self.state = match self.state {
            State::Waits { since, had } if now >= since + RELIEF.0 => State::Serves {
                until: now + RELIEF.1 - had,
            },
            State::Serves { until } if now >= until => State::Waits { since: now, had: 0 },
            state => state,
        };
        matches!(self.state, State::Serves { .. })
    }

    /// When it is the turn of the other kind.
    pub fn ends(&self) -> Option<u64> {
        match self.state {
            State::Off | State::Paused { .. } => None,
            State::Waits { since, .. } => Some(since + RELIEF.0),
            State::Serves { until } => Some(until),
        }
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use std::vec::Vec;

    use super::*;

    const LOW: Rank = Rank::from_bits(10);
    const HIGH: Rank = Rank::from_bits(20);

    #[test]
    fn the_highest_rank_goes_first_and_equals_take_turns() {
        let mut queue = Queue::new();
        assert_eq!(queue.highest(), None);
        queue.push_back(LOW, "low");
        queue.push_back(HIGH, "first");
        queue.push_back(HIGH, "second");
        assert_eq!((queue.highest(), queue.len()), (Some(HIGH), 3));
        let first = queue.pop().expect("three wait");
        queue.push_back(HIGH, first);
        let order: Vec<_> = core::iter::from_fn(|| queue.pop()).collect();
        assert_eq!(order, ["second", "first", "low"]);
        assert!(queue.is_empty());
    }

    #[test]
    fn a_preempted_task_goes_on_before_its_equals() {
        let mut queue = Queue::new();
        queue.push_back(LOW, "other");
        queue.push_front(LOW, "preempted");
        assert_eq!(queue.pop(), Some("preempted"));
    }

    #[test]
    fn another_cpu_takes_the_highest_that_fits() {
        let mut queue = Queue::new();
        queue.push_back(LOW, 1);
        queue.push_back(LOW, 2);
        queue.push_back(HIGH, 3);
        assert_eq!(queue.take(|&task| task != 3), Some(1));
        assert_eq!(queue.take(|&task| task > 3), None);
        assert_eq!(
            (queue.pop(), queue.pop(), queue.pop()),
            (Some(3), Some(2), None)
        );
    }

    #[test]
    fn a_task_is_found_where_it_waits() {
        let mut queue = Queue::new();
        queue.push_back(LOW, 1);
        queue.push_back(HIGH, 2);
        assert_eq!(queue.find(|&task| task == 1), Some(&1));
        assert_eq!(queue.find(|&task| task > 2), None);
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

    /// How much time the others have in `rounds`, in each of which a real-time
    /// task has something to run for `runs` and nothing for `rests`: in the
    /// rests, and on top of them.
    fn others_get(rounds: u64, runs: u64, rests: u64) -> (u64, u64) {
        let (mut relief, mut now, mut added) = (Relief::new(), 0, 0);
        for _ in 0..rounds {
            let mut left = runs;
            while left > 0 {
                let step = left.min(MS / 10);
                match relief.serves(now) {
                    true => added += step,
                    false => left -= step,
                }
                now += step;
            }
            relief.pause(now);
            now += rests;
        }
        (rounds * rests, added)
    }

    #[test]
    fn a_moment_for_the_others_does_not_end_their_wait() {
        // Close to 10 s of real-time tasks, which rest for 1 us every 2 ms.
        let (rests, added) = others_get(5000, 2 * MS, 1000);
        assert_eq!(rests, 5 * MS);
        assert!((490 * MS..=530 * MS).contains(&(rests + added)), "{added}");
    }

    #[test]
    fn what_the_others_had_counts() {
        // They have 3 % already, and get the rest of a twentieth.
        let (rests, added) = others_get(1000, 9700 * MS / 1000, 300 * MS / 1000);
        assert!((490 * MS..=530 * MS).contains(&(rests + added)), "{added}");
        // With a tenth of the time they need nothing more.
        assert_eq!(others_get(1000, 9 * MS, MS).1, 0);
    }

    #[test]
    fn one_that_becomes_real_time_leaves_the_others_their_time() {
        let mut relief = Relief::new();
        relief.begin(0);
        assert!(relief.serves(RELIEF.0));
        let now = RELIEF.0 + 20 * MS;
        relief.resume(now);
        assert_eq!(relief.ends(), Some(now));
        assert!(relief.serves(now));
        assert_eq!(relief.ends(), Some(RELIEF.0 + RELIEF.1));
    }

    #[test]
    fn a_rest_leaves_the_others_their_time() {
        let mut relief = Relief::new();
        relief.begin(0);
        assert!(relief.serves(RELIEF.0));
        // They run on for as long as the rest takes.
        relief.pause(RELIEF.0 + 20 * MS);
        assert!(relief.serves(RELIEF.0 + 30 * MS));
        assert_eq!(relief.ends(), Some(RELIEF.0 + RELIEF.1));
        // One that takes until they had it all ends their wait.
        relief.pause(RELIEF.0 + 40 * MS);
        assert!(!relief.serves(RELIEF.0 + RELIEF.1));
        assert_eq!(relief.ends(), Some(2 * RELIEF.0 + RELIEF.1));
    }

    #[test]
    fn a_change_of_the_task_that_runs_goes_on_with_the_wait() {
        let mut relief = Relief::new();
        relief.begin(MS);
        for now in 2..900 {
            relief.pause(now * MS);
            assert_eq!(relief.ends(), None);
            relief.resume(now * MS);
        }
        assert_eq!(relief.ends(), Some(MS + RELIEF.0));
    }
}
