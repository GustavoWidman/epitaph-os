//! What happens at a time or has a turn, in the order of that: tasks that sleep,
//! timers that run, tasks that are ready. The tree goes through a place in each
//! of them, so that it takes no memory.

use alloc::sync::Arc;
use core::{
    cell::UnsafeCell,
    ptr::NonNull,
    sync::atomic::{AtomicU64, AtomicUsize, Ordering},
};

/// What a `T` has for a tree it can be in. Only who has that tree to itself
/// looks at the node or changes it.
pub struct Place<T: ?Sized, K> {
    /// The number of the tree and one, above a height of [`HEIGHT`] bits, or
    /// [`NOWHERE`]. A tree has none below that is higher than what is above it.
    tree: AtomicU64,
    node: UnsafeCell<Node<T, K>>,
}

// SAFETY: a node is that of whoever has the tree to itself, or, in no tree, of
// whoever changes `tree` from `NOWHERE`.
unsafe impl<T: ?Sized + Send + Sync, K: Send> Send for Place<T, K> {}
// SAFETY: as above.
unsafe impl<T: ?Sized + Send + Sync, K: Send> Sync for Place<T, K> {}

const NOWHERE: u64 = 0;

/// How many bits a height has. Few of those near the top of a tree have the
/// same one, even if there are a hundred thousand.
const HEIGHT: u32 = 16;

/// The number of a tree that is to get one.
const UNNUMBERED: usize = usize::MAX;
/// The number of the next that gets one.
static NEXT: AtomicUsize = AtomicUsize::new(NUMBERS);
/// The first of the numbers that [`Tree::new`] does not take.
const NUMBERS: usize = 1 << 32;

type At<T, K> = NonNull<Place<T, K>>;

/// The sides of a node: below on the left is what goes before it.
const LEFT: usize = 0;
const RIGHT: usize = 1;

struct Node<T: ?Sized, K> {
    /// `None` until it is first in a tree.
    key: Option<K>,
    /// What has the place, for as long as that is in a tree.
    owner: Option<Arc<T>>,
    above: Option<At<T, K>>,
    below: [Option<At<T, K>>; 2],
}

impl<T: ?Sized, K> Place<T, K> {
    pub const fn new() -> Place<T, K> {
        Place {
            tree: AtomicU64::new(NOWHERE),
            node: UnsafeCell::new(Node {
                key: None,
                owner: None,
                above: None,
                below: [None, None],
            }),
        }
    }

    /// The number of the tree that it is in. One may ask without the tree's
    /// lock: once it is out, whoever took it out is done with the place.
    pub fn tree(&self) -> Option<usize> {
        let number = self.tree.load(Ordering::Acquire) >> HEIGHT;
        (number as usize).checked_sub(1)
    }
}

impl<T: ?Sized, K> Default for Place<T, K> {
    fn default() -> Self {
        Self::new()
    }
}

/// Some `T`s by their keys, those with one key in the order they came.
///
/// Each has a random height, and none is above one that is higher. That gives
/// the tree the shape it had if they came in a random order, whatever order they
/// come and go in: the way down is some logarithm of how many there are. Who
/// comes is looked for from the last one on, so that a place near that is a few
/// steps away however many there are, and so is any that leaves.
pub struct Tree<T: ?Sized, K: Copy + Ord> {
    number: usize,
    top: Option<At<T, K>>,
    first: Option<(K, At<T, K>)>,
    last: Option<(K, At<T, K>)>,
    len: usize,
    random: u32,
    #[cfg(test)]
    steps: core::cell::Cell<usize>,
}

// SAFETY: the tree has a reference to all that is in it.
unsafe impl<T: ?Sized + Send + Sync, K: Copy + Ord + Send> Send for Tree<T, K> {}

impl<T: ?Sized, K: Copy + Ord> Tree<T, K> {
    /// The tree `number`, which each place in it knows it by.
    ///
    /// # Safety
    ///
    /// No other tree of such places has this number, which is below 1 << 32.
    pub const unsafe fn new(number: usize) -> Tree<T, K> {
        Tree {
            number,
            top: None,
            first: None,
            last: None,
            len: 0,
            random: 0x9e37_79b9,
            #[cfg(test)]
            steps: core::cell::Cell::new(0),
        }
    }

    /// An empty tree whose places nobody asks for the number of.
    pub const fn anonymous() -> Tree<T, K> {
        // SAFETY: it takes a number of its own before anything is in it.
        unsafe { Tree::new(UNNUMBERED) }
    }

    /// What [`Tree::new`] was given.
    pub fn number(&self) -> usize {
        self.number
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.top.is_none()
    }

    /// The lowest key.
    #[inline]
    pub fn first(&self) -> Option<K> {
        self.first.map(|(key, _)| key)
    }

    /// What is in the tree, in order.
    pub fn iter(&self) -> impl Iterator<Item = &Arc<T>> {
        self.along(self.first, RIGHT)
    }

    /// [`Tree::iter`] from the last to the first.
    pub fn iter_back(&self) -> impl Iterator<Item = &Arc<T>> {
        self.along(self.last, LEFT)
    }

    fn along(&self, from: Option<(K, At<T, K>)>, side: usize) -> impl Iterator<Item = &Arc<T>> {
        let mut next = from.map(|(_, place)| place);
        core::iter::from_fn(move || {
            let at = next?;
            next = self.beside(at, side);
            self.look(at).owner.as_ref()
        })
    }

    /// The node of `place`, which is in this tree.
    #[inline]
    fn look(&self, place: At<T, K>) -> &Node<T, K> {
        #[cfg(test)]
        self.steps.set(self.steps.get() + 1);
        // SAFETY: a place in the tree is there, as its node keeps what has it,
        // and nobody changes a node of a tree that is borrowed.
        unsafe { &*place.as_ref().node.get() }
    }

    /// The node of `place`, which is in this tree or about to be.
    #[inline]
    fn node(&mut self, place: At<T, K>) -> &mut Node<T, K> {
        // SAFETY: a place in the tree is there, as its node keeps what has it.
        // The node is the tree's, which the caller has to itself, and only one
        // at a time.
        unsafe { &mut *place.as_ref().node.get() }
    }

    fn key(&self, place: At<T, K>) -> K {
        self.look(place).key.expect("a place in a tree has a key")
    }

    /// The one next to `at` on `side`.
    fn beside(&self, at: At<T, K>, side: usize) -> Option<At<T, K>> {
        if let Some(mut next) = self.look(at).below[side] {
            while let Some(nearer) = self.look(next).below[1 - side] {
                next = nearer;
            }
            return Some(next);
        }
        let mut from = at;
        loop {
            let above = self.look(from).above?;
            if self.look(above).below[side] != Some(from) {
                return Some(above);
            }
            from = above;
        }
    }

    /// Adds `owner` by its `place`, behind those with its key. Gives it back if
    /// the place is in a tree.
    ///
    /// # Safety
    ///
    /// `place` is there for as long as `owner` or a clone of it.
    pub unsafe fn push(&mut self, owner: Arc<T>, place: At<T, K>, key: K) -> Result<(), Arc<T>> {
        let mark = self.mark();
        // SAFETY: the caller sees to that.
        let tree = unsafe { &place.as_ref().tree };
        let was = tree.compare_exchange(NOWHERE, mark, Ordering::Acquire, Ordering::Relaxed);
        if was.is_err() {
            return Err(owner);
        }
        self.put(owner, place, key, |other| *other <= key);
        Ok(())
    }

    /// Adds `owner` by the place it has, which is in no tree: behind those with
    /// its key, or before them if it `goes_first`.
    ///
    /// # Safety
    ///
    /// Nobody else adds it meanwhile, to whatever tree.
    pub unsafe fn add(
        &mut self,
        owner: Arc<T>,
        place: for<'a> fn(&'a T) -> &'a Place<T, K>,
        key: K,
        goes_first: bool,
    ) {
        let mark = self.mark();
        let place = place(&owner);
        // No exchange, which would take longer than all else here.
        let was = place.tree.load(Ordering::Acquire);
        assert!(was == NOWHERE, "a place is in two trees");
        place.tree.store(mark, Ordering::Relaxed);
        let place = NonNull::from(place);
        match goes_first {
            true => self.put(owner, place, key, |other| *other < key),
            false => self.put(owner, place, key, |other| *other <= key),
        }
    }

    /// What a place in this tree has, with a height of its own.
    #[inline]
    fn mark(&mut self) -> u64 {
        if self.number == UNNUMBERED {
            self.number = NEXT.fetch_add(1, Ordering::Relaxed);
        }
        self.random ^= self.random << 13;
        self.random ^= self.random >> 17;
        self.random ^= self.random << 5;
        (self.number as u64 + 1) << HEIGHT | u64::from(self.random >> (u32::BITS - HEIGHT))
    }

    /// The height of `place`, which is in this tree.
    #[inline]
    fn height(&self, place: At<T, K>) -> u16 {
        // SAFETY: a place in the tree is there, as its node keeps what has it.
        unsafe { place.as_ref() }.tree.load(Ordering::Relaxed) as u16
    }

    /// Adds `owner` by `place` behind those whose keys go `before`.
    #[inline]
    fn put(&mut self, owner: Arc<T>, place: At<T, K>, key: K, before: impl Fn(&K) -> bool) {
        let end = self.end_for(&before);
        let above = end.map(|(above, _)| above);
        *self.node(place) = Node {
            key: Some(key),
            owner: Some(owner),
            above,
            below: [None, None],
        };
        self.len += 1;
        let Some((above, side)) = end else {
            self.top = Some(place);
            self.first = Some((key, place));
            self.last = self.first;
            return;
        };
        self.node(above).below[side] = Some(place);
        for (end, outer) in [(&mut self.first, LEFT), (&mut self.last, RIGHT)] {
            if side == outer && end.is_some_and(|(_, end)| end == above) {
                *end = Some((key, place));
            }
        }
        self.raise(place);
    }

    /// Below which one there is room behind those whose keys go `before`, and on
    /// which side.
    #[inline]
    fn end_for(&self, before: &impl Fn(&K) -> bool) -> Option<(At<T, K>, usize)> {
        let ((first, leftmost), (last, rightmost)) = self.first.zip(self.last)?;
        if before(&last) {
            return Some((rightmost, RIGHT));
        }
        if !before(&first) {
            return Some((leftmost, LEFT));
        }
        // All above the last one are on the right edge, so that what is between
        // two of them is below the first.
        let mut at = rightmost;
        while let Some(above) = self.look(at).above {
            at = above;
            if before(&self.key(at)) {
                break;
            }
        }
        loop {
            let side = usize::from(before(&self.key(at)));
            match self.look(at).below[side] {
                Some(next) => at = next,
                None => return Some((at, side)),
            }
        }
    }

    /// Takes `place` up until none above it is lower.
    #[inline]
    fn raise(&mut self, place: At<T, K>) {
        let height = self.height(place);
        while let Some(above) = self.look(place).above {
            if self.height(above) >= height {
                return;
            }
            let side = usize::from(self.look(above).below[RIGHT] == Some(place));
            let between = self.node(place).below[1 - side].replace(above);
            let over = self.node(above).above.replace(place);
            self.node(above).below[side] = between;
            if let Some(between) = between {
                self.node(between).above = Some(above);
            }
            self.node(place).above = over;
            self.lead(over, above, Some(place));
        }
    }

    /// Has the way from `over`, or the top, that went to `from` go to `to`.
    #[inline]
    fn lead(&mut self, over: Option<At<T, K>>, from: At<T, K>, to: Option<At<T, K>>) {
        let Some(over) = over else {
            self.top = to;
            return;
        };
        let below = &mut self.node(over).below;
        let side = below.iter_mut().find(|side| **side == Some(from));
        *side.expect("a place that its tree does not lead to") = to;
    }

    /// Takes out the one with the lowest key if `is_due` says so of that. For
    /// what this returns see [`Tree::remove`].
    pub fn pop_if(&mut self, is_due: impl FnOnce(&K) -> bool) -> Option<(K, Arc<T>)> {
        let (key, first) = self.first.filter(|(key, _)| is_due(key))?;
        Some((key, self.take_out(first)))
    }

    /// The key of what has `place`, if that is in this tree.
    pub fn key_of(&self, place: &Place<T, K>) -> Option<K> {
        let is_here = place.tree() == Some(self.number);
        is_here.then(|| self.key(NonNull::from(place)))
    }

    /// Takes out what has `place`, unless somebody else did. It is in no other
    /// tree. The lock of the tree is to be let go before what this returns is
    /// dropped, as it may be the last reference.
    pub fn remove(&mut self, place: &Place<T, K>) -> Option<Arc<T>> {
        (place.tree() == Some(self.number)).then(|| self.take_out(NonNull::from(place)))
    }

    /// Takes out what has `place`, which is in this tree.
    #[inline]
    fn take_out(&mut self, place: At<T, K>) -> Arc<T> {
        if self.first.is_some_and(|(_, first)| first == place) {
            let next = self.beside(place, RIGHT);
            self.first = next.map(|next| (self.key(next), next));
        }
        if self.last.is_some_and(|(_, last)| last == place) {
            let next = self.beside(place, LEFT);
            self.last = next.map(|next| (self.key(next), next));
        }
        let node = self.node(place);
        let (above, below, owner) = (node.above, node.below, node.owner.take());
        let rest = match below {
            [Some(left), Some(right)] => Some(self.join(left, right)),
            [one, other] => one.or(other),
        };
        if let Some(rest) = rest {
            self.node(rest).above = above;
        }
        self.lead(above, place, rest);
        self.len -= 1;
        let owner = owner.expect("nobody has a place in a tree");
        // SAFETY: `owner` keeps the place.
        let tree = unsafe { &place.as_ref().tree };
        // The last step, as it may come to another tree from here on.
        tree.store(NOWHERE, Ordering::Release);
        owner
    }

    /// Makes one tree of two, each given by its top, of which all of `left` go
    /// before `right`. Returns the top of that.
    fn join(&mut self, mut left: At<T, K>, mut right: At<T, K>) -> At<T, K> {
        let mut top = None;
        let mut end: Option<(At<T, K>, usize)> = None;
        loop {
            let is_left = self.height(left) >= self.height(right);
            let (higher, other, side) = match is_left {
                true => (left, right, RIGHT),
                false => (right, left, LEFT),
            };
            match end {
                None => top = Some(higher),
                Some((above, side)) => {
                    self.node(above).below[side] = Some(higher);
                    self.node(higher).above = Some(above);
                }
            }
            end = Some((higher, side));
            match self.look(higher).below[side] {
                Some(next) if is_left => left = next,
                Some(next) => right = next,
                None => {
                    self.node(higher).below[side] = Some(other);
                    self.node(other).above = Some(higher);
                    return top.unwrap_or(higher);
                }
            }
        }
    }
}

impl<T: ?Sized, K: Copy + Ord> Drop for Tree<T, K> {
    fn drop(&mut self) {
        while self.pop_if(|_| true).is_some() {}
    }
}

#[cfg(test)]
mod tests {
    use alloc::{collections::BTreeMap, vec::Vec};

    use super::*;

    type Sleepers = Tree<Task, (u64, usize)>;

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

    fn tree(number: usize) -> Sleepers {
        // SAFETY: no test puts its tasks in two trees.
        unsafe { Tree::new(number) }
    }

    fn push(sleepers: &mut Sleepers, task: &Arc<Task>, key: (u64, usize)) {
        // SAFETY: each task is its test's own.
        unsafe { sleepers.add(task.clone(), |task| &task.place, key, false) };
    }

    /// Fails unless every task is where those around it say, in the order of the
    /// keys and below none that is lower.
    fn check(sleepers: &Sleepers) {
        let mut found = 0;
        let mut open = Vec::new();
        if let Some(top) = sleepers.top {
            assert!(sleepers.look(top).above.is_none());
            open.push(top);
        }
        while let Some(at) = open.pop() {
            found += 1;
            let node = sleepers.look(at);
            let task = node
                .owner
                .as_ref()
                .expect("a place in the tree without a task");
            assert_eq!(NonNull::from(&task.place), at);
            assert_eq!(task.place.tree(), Some(sleepers.number));
            for below in node.below.into_iter().flatten() {
                assert!(sleepers.height(at) >= sleepers.height(below));
                assert_eq!(sleepers.look(below).above, Some(at));
                open.push(below);
            }
        }
        assert_eq!(found, sleepers.len());
        let keys = |task: &Arc<Task>| sleepers.key(NonNull::from(&task.place));
        let order: Vec<_> = sleepers.iter().map(keys).collect();
        assert_eq!(order.len(), found);
        assert!(order.is_sorted());
        assert_eq!(sleepers.first(), order.first().copied());
        assert_eq!(sleepers.last.map(|(key, _)| key), order.last().copied());
        assert!(sleepers.iter_back().map(keys).eq(order.into_iter().rev()));
    }

    #[test]
    fn each_wakes_in_its_turn_or_leaves_on_its_own() {
        const TASKS: usize = 60;
        let tasks = tasks(TASKS);
        let mut sleepers = tree(3);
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
            check(&sleepers);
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
            let mut sleepers = tree(0);
            let mut most = 0;
            let mut count = |sleepers: &mut Sleepers| {
                let steps = sleepers.steps.take();
                most = most.max(steps);
                steps
            };
            let mut all = 0;
            for (at, task) in tasks.iter().enumerate() {
                push(&mut sleepers, task, (order(at) as u64, at));
                all += count(&mut sleepers);
            }
            check(&sleepers);
            sleepers.steps.take();
            for task in tasks.iter().step_by(2) {
                assert!(sleepers.remove(&task.place).is_some());
                all += count(&mut sleepers);
            }
            check(&sleepers);
            sleepers.steps.take();
            while sleepers.pop_if(|_| true).is_some() {
                all += count(&mut sleepers);
            }
            // Each is looked at a few times on the way.
            assert!(all < 2 * TASKS * 3 * LOG, "{all} steps");
            assert!(most < 16 * LOG, "{most} steps at once");
        }
    }

    /// Those that take turns go through few places, however many they are.
    #[test]
    fn a_turn_takes_as_long_among_many() {
        const ROUNDS: usize = 20_000;
        let steps = [100, 10_000].map(|count| {
            let mut sleepers = tree(0);
            for (at, task) in tasks(count).iter().enumerate() {
                push(&mut sleepers, task, (at as u64, 0));
            }
            sleepers.steps.take();
            for round in 0..ROUNDS {
                let (_, first) = sleepers.pop_if(|_| true).unwrap();
                push(&mut sleepers, &first, ((count + round) as u64, 0));
            }
            sleepers.steps.take() / ROUNDS
        });
        assert!(steps.iter().all(|&steps| steps < 16), "{steps:?} steps");
    }

    /// Equals keep the order they came in, but one that goes first.
    #[test]
    fn equals_go_in_the_order_they_came() {
        let tasks = tasks(40);
        let mut sleepers = tree(0);
        for (at, task) in tasks.iter().enumerate() {
            let key = (at as u64 % 2, 0);
            // SAFETY: each task is this test's own.
            unsafe { sleepers.add(task.clone(), |task| &task.place, key, at >= 36) };
        }
        check(&sleepers);
        let order: Vec<_> = sleepers.iter().map(|task| task.number).collect();
        let of = |odd: usize| {
            let came = (0..36).filter(move |at| at % 2 == odd);
            [38 + odd, 36 + odd].into_iter().chain(came)
        };
        assert!(order.into_iter().eq(of(0).chain(of(1))));
    }

    /// The tree may be all that keeps a task, which then goes with what the
    /// caller drops, not in the tree.
    #[test]
    fn a_task_ends_after_it_left() {
        let mut sleepers = tree(0);
        for (at, task) in tasks(3).into_iter().enumerate() {
            push(&mut sleepers, &task, (at as u64, at));
        }
        let (_, left) = sleepers.pop_if(|_| true).unwrap();
        assert_eq!((left.number, left.place.tree()), (0, None));
        let task = Arc::downgrade(&left);
        drop(left);
        assert!(task.upgrade().is_none());
        assert_eq!(sleepers.len(), 2);
        let (_, second) = sleepers.pop_if(|_| true).unwrap();
        push(&mut sleepers, &second, (5, 1));
        drop(sleepers);
        assert_eq!((second.place.tree(), Arc::strong_count(&second)), (None, 1));
    }

    /// Who is in a tree already is given back, whichever tree that is.
    #[test]
    fn nobody_has_a_place_twice() {
        let task = tasks(1).remove(0);
        let (mut one, mut other) = (tree(0), tree(1));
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
    fn places_of_unlike_owners_share_a_tree() {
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
        // SAFETY: there is no other tree.
        let mut tree = unsafe { Tree::<dyn Number, u64>::new(0) };
        let places: [(Arc<dyn Number>, &Slot); 3] = [
            (two.clone(), &two.0[0]),
            (one.clone(), &one.1),
            (two.clone(), &two.0[1]),
        ];
        for (at, (owner, place)) in places.into_iter().enumerate() {
            // SAFETY: each place is its owner's own.
            let pushed = unsafe { tree.push(owner, NonNull::from(place), 10 - at as u64) };
            assert!(pushed.is_ok());
        }
        assert_eq!(Arc::strong_count(&two), 3);
        let order = [(); 3].map(|()| tree.pop_if(|_| true).map(|(_, one)| one.number()));
        assert_eq!(order, [Some(2), Some(1), Some(2)]);
        assert_eq!((Arc::strong_count(&one), one.0), (1, 0));
    }
}
