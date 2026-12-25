//! What happens at a time, in the order of that: tasks that sleep, timers that
//! run. The heap goes through a place in each of them, so that it takes no
//! memory.

use alloc::sync::Arc;
use core::{
    cell::UnsafeCell,
    mem,
    ptr::NonNull,
    sync::atomic::{AtomicUsize, Ordering},
};

/// What a `T` has for a heap it can be in. Only who has that heap to itself
/// looks at the node or changes it.
pub struct Place<T: ?Sized, K> {
    /// The number of the heap and one, or [`NOWHERE`].
    heap: AtomicUsize,
    node: UnsafeCell<Node<T, K>>,
}

// SAFETY: a node is that of whoever has the heap to itself, or, in no heap, of
// whoever changes `heap` from `NOWHERE`.
unsafe impl<T: ?Sized + Send + Sync, K: Send> Send for Place<T, K> {}
// SAFETY: as above.
unsafe impl<T: ?Sized + Send + Sync, K: Send> Sync for Place<T, K> {}

const NOWHERE: usize = 0;

/// The number of a heap that is to get one.
const UNNUMBERED: usize = usize::MAX;
/// The number of the next that gets one.
static NEXT: AtomicUsize = AtomicUsize::new(NUMBERS);
/// The first of the numbers that [`Heap::new`] does not take.
const NUMBERS: usize = 1 << 32;

type At<T, K> = NonNull<Place<T, K>>;

struct Node<T: ?Sized, K> {
    /// `None` until it is first in a heap.
    key: Option<K>,
    /// What has the place, for as long as that is in a heap.
    owner: Option<Arc<T>>,
    above: Option<At<T, K>>,
    below: [Option<At<T, K>>; 2],
}

impl<T: ?Sized, K> Place<T, K> {
    pub const fn new() -> Place<T, K> {
        Place {
            heap: AtomicUsize::new(NOWHERE),
            node: UnsafeCell::new(Node {
                key: None,
                owner: None,
                above: None,
                below: [None, None],
            }),
        }
    }

    /// The number of the heap that it is in. One may ask without the heap's
    /// lock: once it is out, whoever took it out is done with the place.
    pub fn heap(&self) -> Option<usize> {
        self.heap.load(Ordering::Acquire).checked_sub(1)
    }
}

impl<T: ?Sized, K> Default for Place<T, K> {
    fn default() -> Self {
        Self::new()
    }
}

/// Some `T`s by their keys. None is above one whose key is lower.
///
/// Where two heaps become one, each step down goes to a random side, and the
/// first side with nothing below ends it. A heap may be deep, as when each that
/// comes is the first from then on, but most ways down it are short: whatever
/// its shape, the expected steps are at most the logarithm of how many are in
/// it.
pub struct Heap<T: ?Sized, K: Copy + Ord> {
    number: usize,
    first: Option<(K, At<T, K>)>,
    len: usize,
    random: u32,
    #[cfg(test)]
    steps: usize,
}

// SAFETY: the heap has a reference to all that is in it.
unsafe impl<T: ?Sized + Send + Sync, K: Copy + Ord + Send> Send for Heap<T, K> {}

impl<T: ?Sized, K: Copy + Ord> Heap<T, K> {
    /// The heap `number`, which each place in it knows it by.
    ///
    /// # Safety
    ///
    /// No other heap of such places has this number, which is below 1 << 32.
    pub const unsafe fn new(number: usize) -> Heap<T, K> {
        Heap {
            number,
            first: None,
            len: 0,
            random: 0x9e37_79b9,
            #[cfg(test)]
            steps: 0,
        }
    }

    /// An empty heap whose places nobody asks for the number of.
    pub const fn anonymous() -> Heap<T, K> {
        // SAFETY: it takes a number of its own before anything is in it.
        unsafe { Heap::new(UNNUMBERED) }
    }

    /// What has the lowest key.
    pub fn first_owner(&self) -> Option<&Arc<T>> {
        self.look(self.first?.1).owner.as_ref()
    }

    /// What is in the heap, in some order that has the first last.
    pub fn iter(&self) -> impl Iterator<Item = &Arc<T>> {
        self.keyed_iter().map(|(_, owner)| owner)
    }

    /// [`Heap::iter`] with the keys.
    pub fn keyed_iter(&self) -> impl Iterator<Item = (K, &Arc<T>)> {
        let mut next = self.first.map(|(_, first)| self.deepest(first));
        core::iter::from_fn(move || {
            let at = next?;
            let node = self.look(at);
            next = node.above.map(|above| match self.look(above).below {
                [Some(one), Some(other)] if one == at => self.deepest(other),
                _ => above,
            });
            Some((node.key?, node.owner.as_ref()?))
        })
    }

    /// The first below `at` that has nothing below it.
    fn deepest(&self, mut at: At<T, K>) -> At<T, K> {
        while let [Some(below), _] | [None, Some(below)] = self.look(at).below {
            at = below;
        }
        at
    }

    /// The node of `place`, which is in this heap.
    fn look(&self, place: At<T, K>) -> &Node<T, K> {
        // SAFETY: as in `node`, and nobody changes a node of a heap that is
        // borrowed.
        unsafe { &*place.as_ref().node.get() }
    }

    /// The node of `place`, which is in this heap.
    fn node(&mut self, place: At<T, K>) -> &mut Node<T, K> {
        // SAFETY: a place in the heap is there, as its node keeps what has it.
        // The node is the heap's, which the caller has to itself, and only one
        // at a time.
        unsafe { &mut *place.as_ref().node.get() }
    }

    /// `place`, which is in this heap, with its key.
    fn keyed(&mut self, place: At<T, K>) -> (K, At<T, K>) {
        let key = self.node(place).key;
        (key.expect("a place in a heap has a key"), place)
    }

    /// What [`Heap::new`] was given.
    pub fn number(&self) -> usize {
        self.number
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// The lowest key.
    pub fn first(&self) -> Option<K> {
        self.first.map(|(key, _)| key)
    }

    /// Adds `owner` by its `place`. Gives it back if the place is in a heap.
    ///
    /// # Safety
    ///
    /// `place` is there for as long as `owner` or a clone of it.
    pub unsafe fn push(&mut self, owner: Arc<T>, place: At<T, K>, key: K) -> Result<(), Arc<T>> {
        if self.number == UNNUMBERED {
            self.number = NEXT.fetch_add(1, Ordering::Relaxed);
        }
        {
            // SAFETY: the caller sees to that.
            let heap = unsafe { &place.as_ref().heap };
            let number = self.number + 1;
            let was = heap.compare_exchange(NOWHERE, number, Ordering::Acquire, Ordering::Relaxed);
            if was.is_err() {
                return Err(owner);
            }
        }
        let node = self.node(place);
        node.key = Some(key);
        node.owner = Some(owner);
        self.len += 1;
        self.first = Some(match self.first.take() {
            None => (key, place),
            Some(first) => self.join(first, (key, place)),
        });
        Ok(())
    }

    /// Adds `owner` by the place it has, which is in no heap.
    pub fn add(&mut self, owner: Arc<T>, place: for<'a> fn(&'a T) -> &'a Place<T, K>, key: K) {
        let place = NonNull::from(place(&owner));
        // SAFETY: the place is borrowed from what the reference keeps.
        let added = unsafe { self.push(owner, place, key) };
        assert!(added.is_ok(), "a place is in two heaps");
    }

    /// Takes out the one with the lowest key if `is_due` says so of that. For
    /// what this returns see [`Heap::remove`].
    pub fn pop_if(&mut self, is_due: impl FnOnce(&K) -> bool) -> Option<(K, Arc<T>)> {
        let (key, first) = self.first.filter(|(key, _)| is_due(key))?;
        Some((key, self.take_out(first)))
    }

    /// The key of what has `place`, if that is in this heap.
    pub fn key(&self, place: &Place<T, K>) -> Option<K> {
        let is_here = place.heap() == Some(self.number);
        is_here.then(|| self.look(NonNull::from(place)).key)?
    }

    /// Takes out what has `place`, unless somebody else did. It is in no other
    /// heap. The lock of the heap is to be let go before what this returns is
    /// dropped, as it may be the last reference.
    pub fn remove(&mut self, place: &Place<T, K>) -> Option<Arc<T>> {
        (place.heap() == Some(self.number)).then(|| self.take_out(NonNull::from(place)))
    }

    /// Takes out what has `place`, which is in this heap.
    fn take_out(&mut self, place: At<T, K>) -> Arc<T> {
        let node = self.node(place);
        let (above, below) = (node.above.take(), mem::take(&mut node.below));
        let owner = node.owner.take();
        let rest = match below {
            [Some(one), Some(other)] => {
                let (one, other) = (self.keyed(one), self.keyed(other));
                Some(self.join(one, other))
            }
            [one, other] => one.or(other).map(|place| self.keyed(place)),
        };
        if let Some((_, rest)) = rest {
            self.node(rest).above = above;
        }
        match above {
            None => self.first = rest,
            Some(above) => {
                let mut below = self.node(above).below.iter_mut();
                let side = below.find(|side| **side == Some(place));
                let side = side.expect("a place that its heap does not lead to");
                *side = rest.map(|(_, place)| place);
            }
        }
        self.len -= 1;
        let owner = owner.expect("nobody has a place in a heap");
        // SAFETY: `owner` keeps the place.
        let heap = unsafe { &place.as_ref().heap };
        // The last step, as it may come to another heap from here on.
        heap.store(NOWHERE, Ordering::Release);
        owner
    }

    /// Makes one heap of two, each given by its top, with the key of that.
    fn join(&mut self, one: (K, At<T, K>), other: (K, At<T, K>)) -> (K, At<T, K>) {
        let (top, mut rest) = match one.0 <= other.0 {
            true => (one, other),
            false => (other, one),
        };
        let mut at = top.1;
        loop {
            let side = self.side();
            let below = self.node(at).below[side];
            if let Some(next) = below {
                if self.node(next).key.is_some_and(|key| key <= rest.0) {
                    at = next;
                    continue;
                }
            }
            let next = rest.1;
            self.node(next).above = Some(at);
            self.node(at).below[side] = Some(next);
            match below {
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

impl<T: ?Sized, K: Copy + Ord> Drop for Heap<T, K> {
    fn drop(&mut self) {
        while self.pop_if(|_| true).is_some() {}
    }
}

#[cfg(test)]
mod tests {
    use alloc::{collections::BTreeMap, vec::Vec};

    use super::*;

    type Sleepers = Heap<Task, (u64, usize)>;

    struct Task {
        number: usize,
        place: Place<Task, (u64, usize)>,
    }

    fn tasks(count: usize) -> Vec<Arc<Task>> {
        let task = |number| {
            let place = Place::new();
            Arc::new(Task { number, place })
        };
        (0..count).map(task).collect()
    }

    fn heap(number: usize) -> Sleepers {
        // SAFETY: no test puts its tasks in two heaps.
        unsafe { Heap::new(number) }
    }

    fn push(sleepers: &mut Sleepers, task: &Arc<Task>, key: (u64, usize)) {
        sleepers.add(task.clone(), |task| &task.place, key);
    }

    /// Fails unless every task is where the one above it and those below it
    /// say, and none is above one that wakes earlier.
    fn check(sleepers: &mut Sleepers) {
        let mut found = 0;
        let mut open = Vec::new();
        if let Some((key, place)) = sleepers.first {
            assert_eq!(key, sleepers.keyed(place).0);
            assert!(sleepers.node(place).above.is_none());
            open.push(place);
        }
        while let Some(at) = open.pop() {
            found += 1;
            let node = sleepers.node(at);
            let (task, key, below) = (node.owner.clone(), node.key, node.below);
            let task = task.expect("a place in the heap without a task");
            assert_eq!(NonNull::from(&task.place), at);
            assert_eq!(task.place.heap(), Some(sleepers.number));
            for below in below.into_iter().flatten() {
                assert!(key <= Some(sleepers.keyed(below).0));
                assert_eq!(sleepers.node(below).above, Some(at));
                open.push(below);
            }
        }
        assert_eq!(found, sleepers.len());
        let mut numbers: Vec<_> = sleepers.iter().map(|task| task.number).collect();
        let first = sleepers.first.map(|(_, place)| place);
        let last = sleepers
            .iter()
            .last()
            .map(|task| NonNull::from(&task.place));
        assert_eq!(first, last);
        numbers.sort();
        numbers.dedup();
        assert_eq!(numbers.len(), found);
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
                    assert_eq!(due.map(|(_, task)| task.number), first);
                    if let Some(first) = first {
                        keys[first] = None;
                    }
                }
                (1, key) => {
                    let left = sleepers.remove(&tasks[number].place);
                    assert_eq!(left.map(|task| task.number), key.map(|_| number));
                    if let Some(key) = key {
                        model.remove(&key);
                    }
                    keys[number] = None;
                }
                (_, None) => {
                    let key = (below(100) as u64, number);
                    push(&mut sleepers, &tasks[number], key);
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
            let mut count = |sleepers: &mut Sleepers| {
                most = most.max(sleepers.steps);
                core::mem::take(&mut sleepers.steps)
            };
            let mut all = 0;
            for (at, task) in tasks.iter().enumerate() {
                push(&mut sleepers, task, (order(at) as u64, at));
                all += count(&mut sleepers);
            }
            check(&mut sleepers);
            for task in tasks.iter().step_by(2) {
                assert!(sleepers.remove(&task.place).is_some());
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
            push(&mut sleepers, &task, (at as u64, at));
        }
        let (_, left) = sleepers.pop_if(|_| true).unwrap();
        assert_eq!((left.number, left.place.heap()), (0, None));
        let task = Arc::downgrade(&left);
        drop(left);
        assert!(task.upgrade().is_none());
        assert_eq!(sleepers.len(), 2);
        let (_, second) = sleepers.pop_if(|_| true).unwrap();
        push(&mut sleepers, &second, (5, 1));
        drop(sleepers);
        assert_eq!((second.place.heap(), Arc::strong_count(&second)), (None, 1));
    }

    /// Who is in a heap already is given back, whichever heap that is.
    #[test]
    fn nobody_has_a_place_twice() {
        let task = tasks(1).remove(0);
        let (mut one, mut other) = (heap(0), heap(1));
        push(&mut one, &task, (1, 0));
        for sleepers in [&mut one, &mut other] {
            // SAFETY: the place is the task's own.
            let again = unsafe { sleepers.push(task.clone(), NonNull::from(&task.place), (2, 0)) };
            assert!(again.is_err_and(|again| Arc::ptr_eq(&again, &task)));
        }
        assert!(other.remove(&task.place).is_none());
        assert_eq!(one.first(), Some((1, 0)));
        assert!(one.remove(&task.place).is_some());
        push(&mut other, &task, (3, 0));
        assert!(other.remove(&task.place).is_some());
        assert_eq!(Arc::strong_count(&task), 1);
    }

    /// One may have more than one place, and others need not be like it.
    #[test]
    fn places_of_unlike_owners_share_a_heap() {
        trait Number: Send + Sync {
            fn number(&self) -> usize;
        }
        type Slot = Place<dyn Number, u64>;
        #[derive(Default)]
        struct Two([Slot; 2]);
        #[derive(Default)]
        struct One(u8, Slot);
        impl Number for Two {
            fn number(&self) -> usize {
                2
            }
        }
        impl Number for One {
            fn number(&self) -> usize {
                1
            }
        }
        let (one, two) = (Arc::new(One::default()), Arc::new(Two::default()));
        // SAFETY: there is no other heap.
        let mut heap = unsafe { Heap::<dyn Number, u64>::new(0) };
        let places: [(Arc<dyn Number>, &Slot); 3] = [
            (two.clone(), &two.0[0]),
            (one.clone(), &one.1),
            (two.clone(), &two.0[1]),
        ];
        for (at, (owner, place)) in places.into_iter().enumerate() {
            // SAFETY: each place is its owner's own.
            let pushed = unsafe { heap.push(owner, NonNull::from(place), 10 - at as u64) };
            assert!(pushed.is_ok());
        }
        assert_eq!(Arc::strong_count(&two), 3);
        let order = [(); 3].map(|()| heap.pop_if(|_| true).map(|(_, one)| one.number()));
        assert_eq!(order, [Some(2), Some(1), Some(2)]);
        assert_eq!((Arc::strong_count(&one), one.0), (1, 0));
    }
}
