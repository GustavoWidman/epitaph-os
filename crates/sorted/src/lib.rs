//! Members in the order of their keys, which take no memory: each brings its
//! [`Place`] in itself, and the tree goes through those. So one can come under a
//! spin lock when no memory is left.
//!
//! Each member gets a random weight, and none is below a lighter one. So the
//! shape of the tree follows from the weights, not from the order in which its
//! members come and go, and the way down to one of n is of about 2 ln n steps,
//! whatever their keys are.
//!
//! # Rules
//!
//! The `unsafe` code here rests on these.
//!
//! 1. A member has one place, always the same ([`Member`]). The tree has a
//!    reference to each member that is in it, which keeps the place where it is.
//! 2. A place says which tree it is in, by a number that no other tree ever
//!    gets. One that is in none is given to a tree by an atomic exchange, so of
//!    two who try one gets it, and it is given back by who has that tree to
//!    change, as the last access.
//! 3. The node in a place belongs to the tree that the place is in: who has a
//!    reference to the tree may read it, and who has it to change may write it.

#![no_std]

extern crate alloc;

use alloc::sync::Arc;
use core::{
    cell::UnsafeCell,
    cmp::Ordering as Order,
    iter, mem, ptr,
    sync::atomic::{AtomicU64, Ordering},
};

/// What a place that is in no tree has for the number of one.
const FREE: u64 = 0;

/// The number of the next tree that gets a member.
static NEXT: AtomicU64 = AtomicU64::new(FREE + 1);

/// Where a member is in a [`Sorted`], one at a time.
pub struct Place<T, K> {
    /// The number of the tree that it is in, or `FREE`.
    tree: AtomicU64,
    node: UnsafeCell<Node<T, K>>,
}

// SAFETY: the node goes with the place, and what it has may go to another
// thread.
unsafe impl<T: Send + Sync, K: Send> Send for Place<T, K> {}
// SAFETY: a shared place gives nobody its node without the tree that it is in
// (rule 3), and trees may be on any thread.
unsafe impl<T: Send + Sync, K: Send + Sync> Sync for Place<T, K> {}

struct Node<T, K> {
    /// `None` until it first is in a tree.
    key: Option<K>,
    weight: u32,
    /// Those before it and those behind.
    below: [Below<T>; 2],
}

type Below<T> = Option<Arc<T>>;

impl<T, K> Place<T, K> {
    pub const fn new() -> Place<T, K> {
        Place {
            tree: AtomicU64::new(FREE),
            node: UnsafeCell::new(Node {
                key: None,
                weight: 0,
                below: [None, None],
            }),
        }
    }
}

impl<T, K> Default for Place<T, K> {
    fn default() -> Place<T, K> {
        Place::new()
    }
}

/// What can be in a [`Sorted`].
///
/// # Safety
///
/// A member has one place, always the same, and no other member has it.
pub unsafe trait Member: Sized {
    type Key: Copy + Ord;

    fn place(&self) -> &Place<Self, Self::Key>;
}

/// When it is the turn of one that waits: by its position, and of those at one
/// position by the order in which they came. Both numbers may wrap, so those that
/// wait together are to be within half of what the numbers can be.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Turn {
    pub position: u64,
    pub came: u64,
}

impl Ord for Turn {
    fn cmp(&self, other: &Turn) -> Order {
        let ahead = |own: u64, other: u64| (own.wrapping_sub(other) as i64).cmp(&0);
        ahead(self.position, other.position).then_with(|| ahead(self.came, other.came))
    }
}

impl PartialOrd for Turn {
    fn partial_cmp(&self, other: &Turn) -> Option<Order> {
        Some(self.cmp(other))
    }
}

/// Members by their keys, of which no two are equal.
pub struct Sorted<T: Member> {
    /// `FREE` until it has its first member, so that `new` is for constants too.
    number: u64,
    top: Below<T>,
    /// The first key, for who only asks for that.
    first: Option<T::Key>,
    len: usize,
    random: u64,
}

impl<T: Member> Sorted<T> {
    pub const fn new() -> Sorted<T> {
        Sorted {
            number: FREE,
            top: None,
            first: None,
            len: 0,
            random: 0,
        }
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.len
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.top.is_none()
    }

    /// The key of the first member.
    #[inline]
    pub fn first(&self) -> Option<T::Key> {
        self.first
    }

    /// A weight that nobody can tell beforehand: where the kernel's memory is
    /// has a part in it.
    fn weigh(&mut self, member: &Arc<T>) -> u32 {
        self.random = self.random.wrapping_add(0x9e37_79b9_7f4a_7c15);
        // The end of SplitMix64.
        let mixed = self.random ^ Arc::as_ptr(member).addr() as u64;
        let mixed = (mixed ^ mixed >> 30).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        let mixed = (mixed ^ mixed >> 27).wrapping_mul(0x94d0_49bb_1331_11eb);
        (mixed >> 32) as u32
    }

    /// Adds `member`, which is in no tree.
    pub fn push(&mut self, member: Arc<T>, key: T::Key) {
        if self.number == FREE {
            self.number = NEXT.fetch_add(1, Ordering::Relaxed);
        }
        let tree = &member.place().tree;
        let was = tree.compare_exchange(FREE, self.number, Ordering::Acquire, Ordering::Relaxed);
        assert!(was.is_ok(), "a member is in one tree, and once");
        let weight = self.weigh(&member);
        // SAFETY: the place is this tree's since the exchange, and `way` leads
        // to a node of this tree or to its top (rules 1 to 3).
        unsafe {
            let way = self.way(|node| match node.weight < weight {
                true => None,
                false => Some(key.cmp(&node.key())),
            });
            let below = split((*way).take(), key);
            *node(&*member) = Node {
                key: Some(key),
                weight,
                below,
            };
            *way = Some(member);
        }
        self.len += 1;
        if self.first.is_none_or(|first| key < first) {
            self.first = Some(key);
        }
    }

    /// Goes down from the top, before or behind each node as `goes` says, until
    /// it says neither or there is no more, and returns what leads there.
    fn way(&mut self, goes: impl Fn(&Node<T, T::Key>) -> Option<Order>) -> *mut Below<T> {
        let mut way = ptr::from_mut(&mut self.top);
        // SAFETY: each step is to a node of this tree, which the caller has to
        // change (rule 3), and no reference to one outlasts its step.
        unsafe {
            while let Some(member) = (*way).as_deref() {
                let node = node(member);
                match goes(&*node) {
                    None | Some(Order::Equal) => break,
                    Some(Order::Less) => way = &raw mut (*node).below[0],
                    Some(Order::Greater) => way = &raw mut (*node).below[1],
                }
            }
        }
        way
    }

    /// Takes out the member with this `key`.
    pub fn take(&mut self, key: T::Key) -> Option<Arc<T>> {
        let way = self.way(|node| Some(key.cmp(&node.key())));
        // SAFETY: `way` leads to a node of this tree or to none (rule 3).
        let member = unsafe {
            let member = (*way).take()?;
            let [before, behind] = mem::take(&mut (*node(&*member)).below);
            join(way, before, behind);
            member
        };
        self.len -= 1;
        if self.first == Some(key) {
            self.first = self.behind(None).map(|(key, _)| key);
        }
        // The last access, as it may be in another tree from here on.
        member.place().tree.store(FREE, Ordering::Release);
        Some(member)
    }

    /// Takes out `member`, if it is in this tree.
    pub fn remove(&mut self, member: &T) -> Option<Arc<T>> {
        // Only who has this tree to change makes it so, or ends it. An empty one
        // may have no number.
        let is_here =
            !self.is_empty() && member.place().tree.load(Ordering::Relaxed) == self.number;
        // SAFETY: its node is this tree's (rule 3).
        let key = is_here.then(|| unsafe { (*node(member)).key() })?;
        self.take(key)
    }

    pub fn pop(&mut self) -> Option<Arc<T>> {
        self.take(self.first?)
    }

    /// The next member behind `key`, or the first.
    pub fn behind(&self, key: Option<T::Key>) -> Option<(T::Key, &T)> {
        self.next(|other| key.is_none_or(|key| other > key), 0)
    }

    /// The next member before `key`, or the last.
    pub fn before(&self, key: Option<T::Key>) -> Option<(T::Key, &T)> {
        self.next(|other| key.is_none_or(|key| other < key), 1)
    }

    /// The outermost member on `side` of those whose key `is` meant, which are
    /// all on the other side of the rest.
    fn next(&self, is: impl Fn(T::Key) -> bool, side: usize) -> Option<(T::Key, &T)> {
        let mut found = None;
        let mut below = &self.top;
        while let Some(member) = below.as_deref() {
            // SAFETY: the node is this tree's, which nobody changes while it is
            // borrowed (rule 3).
            let node = unsafe { &*node(member) };
            let key = node.key();
            below = match is(key) {
                true => {
                    found = Some((key, member));
                    &node.below[side]
                }
                false => &node.below[1 - side],
            };
        }
        found
    }

    /// The members in order.
    pub fn iter(&self) -> impl Iterator<Item = (T::Key, &T)> {
        iter::successors(self.behind(None), |(key, _)| self.behind(Some(*key)))
    }
}

impl<T, K: Copy> Node<T, K> {
    fn key(&self) -> K {
        self.key.expect("a member in a tree has a key")
    }
}

/// The node of `member`. Rule 3 says who may use it.
fn node<T: Member>(member: &T) -> *mut Node<T, T::Key> {
    member.place().node.get()
}

/// Makes two trees of the one below `rest`: what is before `key`, and what is
/// behind.
///
/// # Safety
///
/// The caller has the tree to change that `rest` is of.
unsafe fn split<T: Member>(mut rest: Below<T>, key: T::Key) -> [Below<T>; 2] {
    let mut parts = [None, None];
    let [before, behind] = &mut parts;
    // Where the next one goes that belongs to each.
    let mut ends = [ptr::from_mut(before), ptr::from_mut(behind)];
    while let Some(member) = rest {
        let node = node(&*member);
        // SAFETY: the node is of the caller's tree, and the ends are in `parts`
        // or in nodes that are.
        unsafe {
            let side = usize::from((*node).key() > key);
            let end = &raw mut (*node).below[1 - side];
            rest = (*end).take();
            *ends[side] = Some(member);
            ends[side] = end;
        }
    }
    parts
}

/// Has `way` lead to one tree of two, of which one is `before` the other.
///
/// # Safety
///
/// The caller has the tree to change that both are of, and `way` is in it and
/// leads nowhere.
unsafe fn join<T: Member>(mut way: *mut Below<T>, before: Below<T>, behind: Below<T>) {
    let mut parts = [before, behind];
    loop {
        let (before, behind) = match parts {
            [Some(before), Some(behind)] => (before, behind),
            [one, other] => {
                // SAFETY: the caller promises it.
                unsafe { *way = one.or(other) };
                return;
            }
        };
        let nodes = [node(&*before), node(&*behind)];
        // SAFETY: as above, for the nodes too.
        unsafe {
            if (*nodes[0]).weight >= (*nodes[1]).weight {
                let end = &raw mut (*nodes[0]).below[1];
                parts = [(*end).take(), Some(behind)];
                *way = Some(before);
                way = end;
            } else {
                let end = &raw mut (*nodes[1]).below[0];
                parts = [Some(before), (*end).take()];
                *way = Some(behind);
                way = end;
            }
        }
    }
}

impl<T: Member> Default for Sorted<T> {
    fn default() -> Sorted<T> {
        Sorted::new()
    }
}

impl<T: Member> Drop for Sorted<T> {
    /// Its members go one after the other, and their places are free.
    fn drop(&mut self) {
        while self.pop().is_some() {}
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use std::{collections::BTreeMap, vec::Vec};

    use super::*;

    struct Task {
        number: usize,
        place: Place<Task, Turn>,
    }

    // SAFETY: the place is the task's own.
    unsafe impl Member for Task {
        type Key = Turn;

        fn place(&self) -> &Place<Task, Turn> {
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

    fn turn(position: u64, came: usize) -> Turn {
        let came = came as u64;
        Turn { position, came }
    }

    /// The most steps down to a member. Fails if one is below a lighter one.
    fn depth(tree: &Sorted<Task>) -> usize {
        let mut most = 0;
        let mut open: Vec<_> = tree.top.iter().map(|top| (top, 1)).collect();
        while let Some((task, depth)) = open.pop() {
            most = most.max(depth);
            // SAFETY: nobody changes the tree meanwhile.
            let of = |task: &Arc<Task>| unsafe { &*node(&**task) };
            for below in of(task).below.iter().flatten() {
                assert!(of(below).weight <= of(task).weight);
                open.push((below, depth + 1));
            }
        }
        most
    }

    #[test]
    fn members_come_and_go_in_order() {
        const TASKS: usize = 60;
        const ROUNDS: usize = if cfg!(miri) { 1500 } else { 100_000 };
        let tasks = tasks(TASKS);
        let mut tree = Sorted::<Task>::new();
        let mut model: BTreeMap<(u64, usize), usize> = BTreeMap::new();
        let mut keys = [None; TASKS];
        let mut random = 1u32;
        let mut below = |limit: usize| {
            random = random.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            (random >> 16) as usize % limit
        };
        for _ in 0..ROUNDS {
            let number = below(TASKS);
            let gone = match (below(5), keys[number]) {
                (0, _) => {
                    let first = tree.pop().map(|task| task.number);
                    assert_eq!(first, model.pop_first().map(|(_, first)| first));
                    first
                }
                (1, key) => {
                    let left = tree.remove(&tasks[number]);
                    assert_eq!(left.is_some(), key.is_some());
                    key.and_then(|key| model.remove(&key))
                }
                (2, _) => {
                    let at = (below(100) as u64, below(TASKS));
                    let key = Some(turn(at.0, at.1));
                    let number = |found: Option<(Turn, &Task)>| found.map(|(_, task)| task.number);
                    let before = model.range(..at).next_back().map(|(_, &task)| task);
                    assert_eq!(number(tree.before(key)), before);
                    let behind = model.range(at..).find(|(&key, _)| key != at);
                    assert_eq!(number(tree.behind(key)), behind.map(|(_, &task)| task));
                    None
                }
                (_, None) => {
                    let position = below(100) as u64;
                    tree.push(tasks[number].clone(), turn(position, number));
                    model.insert((position, number), number);
                    keys[number] = Some((position, number));
                    None
                }
                (_, Some(_)) => None,
            };
            if let Some(gone) = gone {
                keys[gone] = None;
            }
            let first = model.first_key_value();
            assert_eq!(tree.first(), first.map(|(key, _)| turn(key.0, key.1)));
            assert_eq!(
                (tree.len(), tree.is_empty()),
                (model.len(), model.is_empty())
            );
            assert!(tree
                .iter()
                .map(|(_, task)| task.number)
                .eq(model.values().copied()));
            depth(&tree);
        }
        drop(tree);
        for task in &tasks {
            assert_eq!(Arc::strong_count(task), 1, "task {}", task.number);
        }
    }

    /// In whatever order they come and go.
    #[test]
    fn the_way_down_stays_short() {
        const LOG: usize = if cfg!(miri) { 6 } else { 14 };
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
            let mut tree = Sorted::<Task>::new();
            for (at, task) in tasks.iter().enumerate() {
                tree.push(task.clone(), turn(order(at) as u64, at));
            }
            assert!(depth(&tree) < 5 * LOG, "{}", depth(&tree));
            for task in tasks.iter().step_by(2) {
                assert!(tree.remove(task).is_some());
            }
            assert!(depth(&tree) < 5 * LOG, "{}", depth(&tree));
        }
    }

    #[test]
    fn turns_go_on_where_their_numbers_wrap() {
        let tasks = tasks(4);
        let mut tree = Sorted::<Task>::new();
        let turns = [
            turn(3, 0),
            turn(u64::MAX - 1, 1),
            turn(3, usize::MAX),
            turn(0, 2),
        ];
        for (task, turn) in tasks.iter().zip(turns) {
            tree.push(task.clone(), turn);
        }
        let order: Vec<_> = tree.iter().map(|(_, task)| task.number).collect();
        assert_eq!(order, [1, 3, 2, 0]);
    }

    #[test]
    fn a_member_is_only_taken_from_its_own_tree() {
        let tasks = tasks(2);
        let [mut one, mut other] = [(); 2].map(|()| Sorted::<Task>::new());
        assert!(one.remove(&tasks[0]).is_none());
        one.push(tasks[0].clone(), turn(1, 0));
        assert!(other.remove(&tasks[0]).is_none());
        other.push(tasks[1].clone(), turn(1, 0));
        assert!(other.remove(&tasks[0]).is_none());
        let task = one.remove(&tasks[0]).unwrap();
        other.push(task, turn(0, 0));
        assert_eq!(other.pop().map(|task| task.number), Some(0));
    }

    #[test]
    #[should_panic(expected = "in one tree")]
    fn no_member_is_in_twice() {
        let task = tasks(1).remove(0);
        let mut tree = Sorted::<Task>::new();
        tree.push(task.clone(), turn(1, 0));
        tree.push(task, turn(2, 0));
    }
}
