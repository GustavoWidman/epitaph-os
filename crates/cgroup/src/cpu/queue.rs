//! One CPU's run queue, which shares the CPU among groups by weight.
//!
//! Groups form the tree they form in the hierarchy. In each group, and at
//! the top, its own tasks and the groups below it compete: the tasks with
//! [`TASK_SHARES`](super::TASK_SHARES) each, a group with the part of its
//! shares that the CPU has of its runnable tasks. Each competitor has a
//! position that moves on as it runs, the slower the more it weighs, and
//! the one furthest behind is next. The tasks of one group take turns.
//! Those that give way are next only when their group has nothing else to
//! run, or has kept them waiting for long.
//!
//! Tasks at the top are the only ones there are unless somebody makes
//! groups. Then no position matters and the queue is a plain one.

use alloc::{
    collections::{BTreeMap, VecDeque},
    sync::Arc,
    vec::Vec,
};
use core::sync::atomic::{AtomicU32, Ordering};

use super::TASK_SHARES;
use crate::Id;

/// A group as the queues of all CPUs know it.
pub trait Group {
    fn id(&self) -> Id;

    /// The group above, unless that is the root.
    fn above(&self) -> Option<&Arc<Self>>;

    fn share(&self) -> &Share;
}

/// A task as the queue knows it.
pub trait Task {
    /// Whether it uses what it gets of a CPU, and does not just wake for a
    /// moment now and then. It stays so while it is in a queue, but for
    /// [`RunQueue::turn_busy`].
    fn is_busy(&self) -> bool;

    /// Whether it runs only when its group has nothing else to run. It
    /// stays so while it is in a queue, and is never busy then.
    fn gives_way(&self) -> bool;
}

/// How many nanoseconds a task that gives way waits at most. Its turn then
/// lasts a millisecond, which makes what Linux gives a task of weight 3
/// next to one of 1024.
const PATIENCE: u64 = 341_000_000;

/// What a group weighs and how many tasks it has to run, on every CPU.
#[derive(Debug)]
pub struct Share {
    shares: AtomicU32,
    runnable: AtomicU32,
    /// The busy ones of them.
    busy: AtomicU32,
}

impl Share {
    pub const fn new(shares: u32) -> Share {
        Share {
            shares: AtomicU32::new(shares),
            runnable: AtomicU32::new(0),
            busy: AtomicU32::new(0),
        }
    }

    pub fn set(&self, shares: u32) {
        self.shares.store(shares, Ordering::Relaxed);
    }

    /// How many tasks the group has to run, and how many of them are busy.
    pub fn tasks(&self) -> (u32, u32) {
        let count = |tasks: &AtomicU32| tasks.load(Ordering::Relaxed);
        (count(&self.runnable), count(&self.busy))
    }

    /// What the group weighs on a CPU that has `here` of its `tasks`, as a
    /// fraction.
    fn part(&self, here: u32, tasks: &AtomicU32) -> (u64, u64) {
        let shares = u64::from(self.shares.load(Ordering::Relaxed));
        let all = tasks.load(Ordering::Relaxed).max(here);
        (shares * u64::from(here), u64::from(all.max(1)))
    }
}

/// A node by its place in [`RunQueue::groups`], or the top.
type At = Option<usize>;

struct Node<G, T> {
    /// `None` at the top.
    group: Option<Arc<G>>,
    above: At,
    /// The group's own tasks that wait.
    tasks: VecDeque<Arc<T>>,
    /// Those of them that give way to the others.
    idlers: VecDeque<Arc<T>>,
    /// Since when others went before those.
    passed_over: Option<u64>,
    /// The group's own tasks that wait or run.
    own: u32,
    /// The tasks here and below that wait or run.
    count: u32,
    /// The tasks here and below that wait.
    waiting: u32,
    /// The group's own tasks that are busy.
    own_busy: u32,
    /// The tasks here and below that are.
    busy: u32,
    /// The groups directly below with waiting tasks.
    below: Vec<usize>,
    /// Where the group is among those it competes with.
    position: u64,
    /// Where its own tasks are, against the groups below.
    tasks_position: u64,
    /// The position of whoever is furthest behind here. One that comes
    /// back starts from it, so that sleeping saves nothing up.
    floor: u64,
}

impl<G, T> Node<G, T> {
    const fn new(group: Option<Arc<G>>, above: At) -> Node<G, T> {
        Node {
            group,
            above,
            tasks: VecDeque::new(),
            idlers: VecDeque::new(),
            passed_over: None,
            own: 0,
            count: 0,
            waiting: 0,
            own_busy: 0,
            busy: 0,
            below: Vec::new(),
            position: 0,
            tasks_position: 0,
            floor: 0,
        }
    }

    /// Whether at `now` the own tasks that give way have waited for too
    /// long.
    fn is_overdue(&mut self, now: u64) -> bool {
        if self.idlers.is_empty() {
            return false;
        }
        let since = *self.passed_over.get_or_insert(now);
        now.saturating_sub(since) >= PATIENCE
    }
}

/// Whether position `a` is behind `b`. Positions may wrap.
fn behind(a: u64, b: u64) -> bool {
    (a.wrapping_sub(b) as i64) < 0
}

fn foremost(a: u64, b: u64) -> u64 {
    if behind(a, b) {
        b
    } else {
        a
    }
}

/// The unit of [`RunQueue::load`] for each share.
const LOAD_UNIT: u64 = 1 << 10;

/// A task counts in the queue from when it [joins](RunQueue::join) until it
/// [leaves](RunQueue::leave), whether it waits or runs. The caller says
/// which group a task is in, the same each time, with `None` for the root.
pub struct RunQueue<G, T> {
    top: Node<G, T>,
    groups: Vec<Option<Node<G, T>>>,
    places: BTreeMap<Id, usize>,
}

impl<G: Group, T: Task> RunQueue<G, T> {
    pub const fn new() -> RunQueue<G, T> {
        RunQueue {
            top: Node::new(None, None),
            groups: Vec::new(),
            places: BTreeMap::new(),
        }
    }

    /// Whether no task waits.
    pub fn is_empty(&self) -> bool {
        self.top.waiting == 0
    }

    /// How many tasks wait.
    pub fn len(&self) -> usize {
        self.top.waiting as usize
    }

    fn node(&self, at: At) -> &Node<G, T> {
        match at {
            Some(at) => self.groups[at].as_ref().expect("a group in use is here"),
            None => &self.top,
        }
    }

    fn node_mut(&mut self, at: At) -> &mut Node<G, T> {
        match at {
            Some(at) => self.groups[at].as_mut().expect("a group in use is here"),
            None => &mut self.top,
        }
    }

    /// Where `group` is, which may be new here.
    #[inline]
    fn place(&mut self, group: Option<&Arc<G>>) -> At {
        self.place_of(group?)
    }

    fn place_of(&mut self, group: &Arc<G>) -> At {
        if let Some(&at) = self.places.get(&group.id()) {
            return Some(at);
        }
        let above = self.place(group.above());
        let node = Node::new(Some(group.clone()), above);
        let at = self.groups.iter().position(Option::is_none);
        let at = at.unwrap_or_else(|| {
            self.groups.push(None);
            self.groups.len() - 1
        });
        self.groups[at] = Some(node);
        self.places.insert(group.id(), at);
        Some(at)
    }

    /// A task of `group`, maybe a `busy` one, comes to this CPU to run.
    pub fn join(&mut self, group: Option<&Arc<G>>, busy: bool) {
        let mut at = self.place(group);
        if busy {
            self.count_busy(at, true);
        }
        let node = self.node_mut(at);
        if node.own == 0 {
            node.tasks_position = foremost(node.tasks_position, node.floor);
        }
        node.own += 1;
        loop {
            let node = self.node_mut(at);
            node.count += 1;
            let fresh = node.count == 1;
            let Some(group) = &node.group else {
                return;
            };
            group.share().runnable.fetch_add(1, Ordering::Relaxed);
            let above = node.above;
            if fresh {
                let floor = self.node(above).floor;
                let node = self.node_mut(at);
                node.position = foremost(node.position, floor);
            }
            at = above;
        }
    }

    /// A task of `group` that runs here turns out to be busy.
    pub fn turn_busy(&mut self, group: Option<&Arc<G>>) {
        let at = self.place(group);
        self.count_busy(at, true);
    }

    /// One more of the own tasks of the group at `at` is busy, or one less.
    fn count_busy(&mut self, mut at: At, more: bool) {
        let count = |count: u32| match more {
            true => count + 1,
            false => count - 1,
        };
        let node = self.node_mut(at);
        node.own_busy = count(node.own_busy);
        loop {
            let node = self.node_mut(at);
            node.busy = count(node.busy);
            let Some(group) = &node.group else {
                return;
            };
            match more {
                true => group.share().busy.fetch_add(1, Ordering::Relaxed),
                false => group.share().busy.fetch_sub(1, Ordering::Relaxed),
            };
            at = node.above;
        }
    }

    /// A task of `group` that does not wait, maybe a `busy` one, has nothing
    /// to run any more, or not here.
    pub fn leave(&mut self, group: Option<&Arc<G>>, busy: bool) {
        let mut at = self.place(group);
        if busy {
            self.count_busy(at, false);
        }
        self.node_mut(at).own -= 1;
        loop {
            let node = self.node_mut(at);
            node.count -= 1;
            let Some(group) = &node.group else {
                return;
            };
            group.share().runnable.fetch_sub(1, Ordering::Relaxed);
            at = node.above;
        }
    }

    /// Makes `task` of `group` wait, behind the others of its group.
    pub fn push(&mut self, group: Option<&Arc<G>>, task: Arc<T>) {
        let mut at = self.place(group);
        let node = self.node_mut(at);
        match task.gives_way() {
            false => node.tasks.push_back(task),
            true => node.idlers.push_back(task),
        }
        loop {
            let node = self.node_mut(at);
            node.waiting += 1;
            let first = node.waiting == 1;
            let Some(here) = at else {
                return;
            };
            at = node.above;
            if first {
                self.node_mut(at).below.push(here);
            }
        }
    }

    /// One task of the group at `at` waits no more.
    fn unqueue(&mut self, mut at: At) {
        loop {
            let node = self.node_mut(at);
            node.waiting -= 1;
            let last = node.waiting == 0;
            let Some(here) = at else {
                return;
            };
            at = node.above;
            if last {
                self.node_mut(at).below.retain(|&below| below != here);
            }
        }
    }

    /// The position furthest behind at `at` among those that wait, with the
    /// group it is, or `None` for the own tasks. Those that give way do not
    /// compete.
    fn furthest_behind(&self, at: At) -> Option<(u64, At)> {
        let node = self.node(at);
        let mut found = (!node.tasks.is_empty()).then_some((node.tasks_position, None));
        for &below in &node.below {
            let position = self.node(Some(below)).position;
            if found.is_none_or(|(first, _)| behind(position, first)) {
                found = Some((position, Some(below)));
            }
        }
        found
    }

    /// The task that runs next, at `now` in nanoseconds.
    pub fn pop(&mut self, now: u64) -> Option<Arc<T>> {
        let mut at = None;
        loop {
            let first = self.furthest_behind(at);
            let node = self.node_mut(at);
            let first = first.filter(|_| !node.is_overdue(now));
            let Some((position, below)) = first else {
                let task = node.idlers.pop_front()?;
                node.passed_over = None;
                self.unqueue(at);
                return Some(task);
            };
            node.floor = foremost(node.floor, position);
            if below.is_some() {
                at = below;
                continue;
            }
            let task = node.tasks.pop_front();
            self.unqueue(at);
            return task;
        }
    }

    /// Moves `group` and those above it on for `nanos` that a task of it
    /// ran.
    pub fn charge(&mut self, group: Option<&Arc<G>>, nanos: u64) {
        if self.places.is_empty() {
            return;
        }
        let mut at = self.place(group);
        let node = self.node_mut(at);
        node.tasks_position = node
            .tasks_position
            .wrapping_add(nanos / u64::from(node.own.max(1)));
        let mut running = node.tasks_position;
        loop {
            let waiting = self.furthest_behind(at).map(|(position, _)| position);
            let last = match waiting {
                Some(position) if behind(position, running) => position,
                _ => running,
            };
            let node = self.node_mut(at);
            node.floor = foremost(node.floor, last);
            let Some(group) = &node.group else {
                return;
            };
            let share = group.share();
            let (shares, parts) = share.part(node.count.max(1), &share.runnable);
            let by = u128::from(nanos) * u128::from(TASK_SHARES) * u128::from(parts);
            node.position = node
                .position
                .wrapping_add((by / u128::from(shares.max(1))) as u64);
            running = node.position;
            at = node.above;
        }
    }

    /// How many tasks of `group` and below wait or run here.
    pub fn count(&self, group: &Arc<G>) -> u32 {
        let at = self.places.get(&group.id());
        at.map_or(0, |&at| self.node(Some(at)).count)
    }

    /// Takes the last waiting task that `fits` from the group at `at`. It
    /// leaves the queue.
    fn take_from(&mut self, at: At, fits: impl Fn(&T) -> bool) -> Option<Arc<T>> {
        let node = self.node_mut(at);
        let lists = [&mut node.tasks, &mut node.idlers];
        let task = lists.into_iter().find_map(|list| {
            let found = list.iter().rposition(|task| fits(task))?;
            list.remove(found)
        })?;
        if node.idlers.is_empty() {
            node.passed_over = None;
        }
        let group = node.group.clone();
        self.unqueue(at);
        self.leave(group.as_ref(), task.is_busy());
        Some(task)
    }

    /// The top and every group.
    fn all(&self) -> impl Iterator<Item = At> + '_ {
        let places = self.places.values().map(|&at| Some(at));
        core::iter::once(None).chain(places)
    }

    /// Takes a waiting task that `fits`, for another CPU that has none, and
    /// one that gives way only if there is no other. It leaves the queue.
    pub fn steal(&mut self, fits: impl Fn(&T) -> bool) -> Option<Arc<T>> {
        let has = |list: &VecDeque<Arc<T>>| list.iter().any(|task| fits(task));
        let found = self
            .all()
            .find(|&at| has(&self.node(at).tasks))
            .or_else(|| self.all().find(|&at| has(&self.node(at).idlers)))?;
        self.take_from(found, fits)
    }

    /// Takes the waiting task of `group` that `is` the one meant. It leaves
    /// the queue.
    pub fn remove(&mut self, group: Option<&Arc<G>>, is: impl Fn(&T) -> bool) -> Option<Arc<T>> {
        let at = self.place(group);
        self.take_from(at, is)
    }

    /// What the busy tasks here weigh, those of a group as much as the group
    /// does here.
    pub fn load(&self) -> u64 {
        self.level(None)
    }

    /// What competes at `at` weighs.
    fn level(&self, at: At) -> u64 {
        let tasks = u64::from(self.node(at).own_busy) * u64::from(TASK_SHARES) * LOAD_UNIT;
        let groups = self
            .places
            .values()
            .filter(|&&below| self.node(Some(below)).above == at)
            .map(|&below| self.weight(below));
        tasks + groups.sum::<u64>()
    }

    /// What the group at `at` weighs here.
    fn weight(&self, at: usize) -> u64 {
        let node = self.node(Some(at));
        let Some(group) = node.group.as_ref().filter(|_| node.busy > 0) else {
            return 0;
        };
        let share = group.share();
        let (shares, parts) = share.part(node.busy, &share.busy);
        shares * LOAD_UNIT / parts
    }

    /// What one busy task of the group at `at` adds to the load.
    fn task_load(&self, mut at: At) -> u64 {
        let mut load = u64::from(TASK_SHARES) * LOAD_UNIT;
        while let Some(here) = at {
            let level = u128::from(self.level(at).max(1));
            load = (u128::from(load) * u128::from(self.weight(here)) / level) as u64;
            at = self.node(at).above;
        }
        load
    }

    /// Takes the heaviest busy task that waits, `fits` and weighs less than
    /// `load`. It leaves the queue.
    pub fn take_lighter(&mut self, load: u64, fits: impl Fn(&T) -> bool) -> Option<Arc<T>> {
        let fits = |task: &T| task.is_busy() && fits(task);
        let found = self
            .all()
            .filter(|&at| !self.node(at).tasks.is_empty())
            .map(|at| (self.task_load(at), at))
            .filter(|&(weighs, _)| weighs < load)
            .filter(|&(_, at)| self.node(at).tasks.iter().any(|task| fits(task)))
            .max_by_key(|&(weighs, _)| weighs)?;
        self.take_from(found.1, fits)
    }

    /// Lets go of group `id`, which has no task and no group below it.
    pub fn forget(&mut self, id: Id) {
        if let Some(at) = self.places.remove(&id) {
            self.groups[at] = None;
        }
    }
}

impl<G: Group, T: Task> Default for RunQueue<G, T> {
    fn default() -> RunQueue<G, T> {
        RunQueue::new()
    }
}
