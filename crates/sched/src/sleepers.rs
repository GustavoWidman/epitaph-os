//! Tasks that sleep until a time, each in one place at once. The heap goes
//! through the tasks themselves, so that a sleep takes no memory.

use alloc::sync::Arc;
use core::{
    cell::UnsafeCell,
    mem,
    ptr::{self, NonNull},
    sync::atomic::{AtomicUsize, Ordering},
};

/// What a task has for the heap it is in. Only who has that heap to itself
/// looks at the node or changes it.
// A line of the cache, as a way down a heap goes through many.
#[repr(align(64))]
pub struct Place<T, K> {
    /// The number of the heap and one, or [`NOWHERE`].
    heap: AtomicUsize,
    node: UnsafeCell<Node<T, K>>,
}

// SAFETY: a node is that of whoever has the heap to itself, or, in no heap, of
// whoever changes `heap` from `NOWHERE`.
unsafe impl<T: Send + Sync, K: Send> Send for Place<T, K> {}
// SAFETY: as above.
unsafe impl<T: Send + Sync, K: Send> Sync for Place<T, K> {}

const NOWHERE: usize = 0;

struct Node<T, K> {
    /// `None` until the task first sleeps.
    key: Option<K>,
    above: Option<NonNull<T>>,
    below: [Option<Arc<T>>; 2],
}

impl<T, K> Place<T, K> {
    pub const fn new() -> Place<T, K> {
        Place {
            heap: AtomicUsize::new(NOWHERE),
            node: UnsafeCell::new(Node {
                key: None,
                above: None,
                below: [None, None],
            }),
        }
    }

    /// The number of the heap that the task is in. It may ask without the
    /// heap's lock: once it is out, whoever took it out is done with the place.
    pub fn heap(&self) -> Option<usize> {
        self.heap.load(Ordering::Acquire).checked_sub(1)
    }
}

impl<T, K> Default for Place<T, K> {
    fn default() -> Self {
        Self::new()
    }
}

/// A task that can sleep until a time.
///
/// # Safety
///
/// A task has one place, always the same, and no other task has it.
pub unsafe trait Sleeper: Sized {
    /// When it wakes, and what tells it from others that wake then.
    type Key: Copy + Ord;

    fn place(&self) -> &Place<Self, Self::Key>;
}

/// Tasks by when they wake. No task is above one that wakes earlier.
///
/// Where two heaps become one, each step down goes to a random side, and the
/// first side with nothing below ends it. A heap may be deep, as when each task
/// that comes is the next to wake, but most ways down it are short: whatever
/// its shape, the expected steps are at most the logarithm of how many tasks
/// there are.
pub struct Sleepers<T: Sleeper> {
    number: usize,
    first: Option<(T::Key, Arc<T>)>,
    len: usize,
    random: u32,
    #[cfg(test)]
    steps: usize,
}

impl<T: Sleeper> Sleepers<T> {
    /// The heap `number`, which each task in it knows it by.
    ///
    /// # Safety
    ///
    /// No other heap of such tasks has this number.
    pub const unsafe fn new(number: usize) -> Sleepers<T> {
        Sleepers {
            number,
            first: None,
            len: 0,
            random: 0x9e37_79b9,
            #[cfg(test)]
            steps: 0,
        }
    }

    /// The node of `task`, which is in this heap.
    fn node(&mut self, task: NonNull<T>) -> &mut Node<T, T::Key> {
        // SAFETY: what leads to the task in the heap keeps it. Its node is the
        // heap's, which the caller has to itself, and only one at a time.
        unsafe { &mut *task.as_ref().place().node.get() }
    }

    /// `task`, which is in this heap, with its key.
    fn keyed(&mut self, task: Arc<T>) -> (T::Key, Arc<T>) {
        let key = self.node(NonNull::from(&*task)).key;
        (key.expect("a sleeper has a key"), task)
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// The key of the task that wakes first.
    pub fn first(&self) -> Option<T::Key> {
        self.first.as_ref().map(|(key, _)| *key)
    }

    /// Adds `task`, which is in no heap.
    pub fn push(&mut self, task: Arc<T>, key: T::Key) {
        let heap = &task.place().heap;
        let number = self.number + 1;
        let was = heap.compare_exchange(NOWHERE, number, Ordering::Acquire, Ordering::Relaxed);
        assert!(was.is_ok(), "a task sleeps twice");
        self.node(NonNull::from(&*task)).key = Some(key);
        self.len += 1;
        self.first = Some(match self.first.take() {
            None => (key, task),
            Some(first) => self.join(first, (key, task)),
        });
    }

    /// Takes out the task that wakes first if `is_due` says so of its key.
    pub fn pop_if(&mut self, is_due: impl FnOnce(&T::Key) -> bool) -> Option<Arc<T>> {
        let first = self.first.as_ref().filter(|(key, _)| is_due(key))?;
        let first = first.1.clone();
        self.remove(&first)
    }

    /// Takes out `task`, unless somebody else did. It is in no other heap. The
    /// heap's lock is to be let go before what this returns is dropped, as it
    /// may be the last reference to the task.
    pub fn remove(&mut self, task: &T) -> Option<Arc<T>> {
        if task.place().heap() != Some(self.number) {
            return None;
        }
        let node = self.node(NonNull::from(task));
        let (above, below) = (node.above.take(), mem::take(&mut node.below));
        let rest = match below {
            [Some(one), Some(other)] => {
                let (one, other) = (self.keyed(one), self.keyed(other));
                Some(self.join(one, other))
            }
            [one, other] => one.or(other).map(|task| self.keyed(task)),
        };
        if let Some((_, rest)) = &rest {
            self.node(NonNull::from(&**rest)).above = above;
        }
        let left = match above {
            None => mem::replace(&mut self.first, rest).map(|(_, task)| task),
            Some(above) => {
                let mut below = self.node(above).below.iter_mut();
                let is_it = |side: &&mut Option<Arc<T>>| {
                    (side.as_ref()).is_some_and(|one| ptr::eq(Arc::as_ptr(one), task))
                };
                let side = below.find(is_it);
                let side = side.expect("a sleeper that its heap does not lead to");
                mem::replace(side, rest.map(|(_, task)| task))
            }
        };
        self.len -= 1;
        // The last step, as it may sleep in another heap from here on.
        task.place().heap.store(NOWHERE, Ordering::Release);
        left
    }

    /// Makes one heap of two, each given by its top, with the key of that.
    fn join(&mut self, one: (T::Key, Arc<T>), other: (T::Key, Arc<T>)) -> (T::Key, Arc<T>) {
        let (top, mut rest) = ordered(one, other);
        let mut at = NonNull::from(&*top.1);
        loop {
            let side = self.side();
            let below = self.node(at).below[side].as_deref();
            if let Some(next) = below.map(NonNull::from) {
                if self.node(next).key.is_some_and(|key| key <= rest.0) {
                    at = next;
                    continue;
                }
            }
            let next = NonNull::from(&*rest.1);
            self.node(next).above = Some(at);
            match self.node(at).below[side].replace(rest.1) {
                None => return top,
                Some(left) => rest = self.keyed(left),
            }
            at = next;
        }
    }

    fn side(&mut self) -> usize {
        #[cfg(test)]
        {
            self.steps += 1;
        }
        self.random ^= self.random << 13;
        self.random ^= self.random >> 17;
        self.random ^= self.random << 5;
        (self.random >> 31) as usize
    }
}

/// The one that wakes first before the other.
fn ordered<T, K: Ord>(one: (K, T), other: (K, T)) -> ((K, T), (K, T)) {
    match one.0 <= other.0 {
        true => (one, other),
        false => (other, one),
    }
}

#[cfg(test)]
mod tests {
    use alloc::{collections::BTreeMap, vec::Vec};

    use super::*;

    struct Task {
        number: usize,
        place: Place<Task, (u64, usize)>,
    }

    // SAFETY: the place is the task's own.
    unsafe impl Sleeper for Task {
        type Key = (u64, usize);

        fn place(&self) -> &Place<Task, (u64, usize)> {
            &self.place
        }
    }

    fn tasks(count: usize) -> Vec<Arc<Task>> {
        let task = |number| {
            let place = Place::new();
            Arc::new(Task { number, place })
        };
        (0..count).map(task).collect()
    }

    fn heap(number: usize) -> Sleepers<Task> {
        // SAFETY: no test puts its tasks in two heaps.
        unsafe { Sleepers::new(number) }
    }

    /// Fails unless every task is where the one above it and those below it
    /// say, and none is above one that wakes earlier.
    fn check(sleepers: &mut Sleepers<Task>) {
        let mut found = 0;
        let mut open = Vec::new();
        if let Some((key, task)) = sleepers.first.clone() {
            assert_eq!(key, sleepers.keyed(task.clone()).0);
            assert!(sleepers.node(NonNull::from(&*task)).above.is_none());
            open.push(task);
        }
        while let Some(task) = open.pop() {
            found += 1;
            assert_eq!(task.place.heap(), Some(sleepers.number));
            let at = NonNull::from(&*task);
            for below in sleepers.node(at).below.clone().into_iter().flatten() {
                let (key, below) = sleepers.keyed(below);
                assert!(sleepers.node(at).key.is_some_and(|above| above <= key));
                assert_eq!(sleepers.node(NonNull::from(&*below)).above, Some(at));
                open.push(below);
            }
        }
        assert_eq!(found, sleepers.len());
    }

    #[test]
    fn each_wakes_in_its_turn_or_leaves_on_its_own() {
        const TASKS: usize = 60;
        let tasks = tasks(TASKS);
        let mut sleepers = heap(3);
        let mut model: BTreeMap<(u64, usize), usize> = BTreeMap::new();
        let mut keys = [None; TASKS];
        let mut random = 1u32;
        let mut below = |limit: usize| {
            random = random.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            (random >> 16) as usize % limit
        };
        for _ in 0..50_000 {
            let number = below(TASKS);
            match (below(5), keys[number]) {
                (0, _) => {
                    let limit = (below(100) as u64, usize::MAX);
                    let due = sleepers.pop_if(|key| *key <= limit);
                    let first = model.first_key_value().filter(|(key, _)| **key <= limit);
                    let first = first.map(|(key, _)| *key);
                    let first = first.and_then(|key| model.remove(&key));
                    assert_eq!(due.map(|task| task.number), first);
                    if let Some(first) = first {
                        keys[first] = None;
                    }
                }
                (1, key) => {
                    let left = sleepers.remove(&tasks[number]);
                    assert_eq!(left.map(|task| task.number), key.map(|_| number));
                    if let Some(key) = key {
                        model.remove(&key);
                    }
                    keys[number] = None;
                }
                (_, None) => {
                    let key = (below(100) as u64, number);
                    sleepers.push(tasks[number].clone(), key);
                    model.insert(key, number);
                    keys[number] = Some(key);
                }
                (_, Some(_)) => {}
            }
            check(&mut sleepers);
            assert_eq!(
                sleepers.first(),
                model.first_key_value().map(|(key, _)| *key)
            );
        }
        while sleepers.pop_if(|_| true).is_some() {}
        assert!(sleepers.is_empty() && sleepers.first().is_none());
        for task in &tasks {
            assert_eq!(Arc::strong_count(task), 1, "task {}", task.number);
        }
    }

    /// In whatever order they come and go, few steps put each in or take it
    /// out.
    #[test]
    fn the_way_down_stays_short() {
        const LOG: usize = 14;
        const TASKS: usize = 1 << LOG;
        type Order = fn(usize) -> usize;
        let orders: [Order; 4] = [
            |at| at,
            |at| TASKS - at,
            |at| at % 2 * TASKS + at,
            |at| at * 7919 % TASKS,
        ];
        for order in orders {
            let tasks = tasks(TASKS);
            let mut sleepers = heap(0);
            let mut most = 0;
            let mut count = |sleepers: &mut Sleepers<Task>| {
                most = most.max(sleepers.steps);
                core::mem::take(&mut sleepers.steps)
            };
            let mut all = 0;
            for (at, task) in tasks.iter().enumerate() {
                sleepers.push(task.clone(), (order(at) as u64, at));
                all += count(&mut sleepers);
            }
            check(&mut sleepers);
            for task in tasks.iter().step_by(2) {
                assert!(sleepers.remove(task).is_some());
                all += count(&mut sleepers);
            }
            check(&mut sleepers);
            while sleepers.pop_if(|_| true).is_some() {
                all += count(&mut sleepers);
            }
            // Two heaps are joined for each that comes and for each that goes.
            assert!(all < 2 * TASKS * 2 * LOG, "{all} steps");
            assert!(most < 8 * LOG, "{most} steps at once");
        }
    }

    /// The heap may be all that keeps a task, which then goes with what the
    /// caller drops, not in the heap.
    #[test]
    fn a_task_ends_after_it_left() {
        let mut sleepers = heap(0);
        for (at, task) in tasks(3).into_iter().enumerate() {
            sleepers.push(task, (at as u64, at));
        }
        let left = sleepers.pop_if(|_| true).unwrap();
        assert_eq!((left.number, left.place.heap()), (0, None));
        let task = Arc::downgrade(&left);
        drop(left);
        assert!(task.upgrade().is_none());
        assert_eq!(sleepers.len(), 2);
    }

    #[test]
    #[should_panic]
    fn nobody_sleeps_twice() {
        let task = tasks(1).remove(0);
        let mut sleepers = heap(0);
        sleepers.push(task.clone(), (1, 0));
        sleepers.push(task, (2, 0));
    }
}
