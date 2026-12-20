//! One CPU's run queue, which shares the CPU among groups by weight.
//!
//! Groups form the tree they form in the hierarchy. In each group, and at
//! the top, its own tasks and the groups below it compete: a task with the
//! shares its nice value gives it, a group with the part of its shares that
//! the CPU has of its runnable tasks, by what those weigh. Each competitor
//! has a position that moves on as it runs, the slower the more it weighs,
//! and the one furthest behind is next. One that slept starts a little
//! behind whoever is furthest, so it goes before all that never sleep, as
//! long as it takes no more than its part.
//! Tasks that give way are next only when their group has nothing else to
//! run, or has kept them waiting for long.

use alloc::{
    collections::{BTreeMap, VecDeque},
    sync::Arc,
    vec::Vec,
};
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use super::{
    timeline::{behind, distance, foremost, resume, Standing, Waiting},
    TASK_SHARES,
};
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
    fn standing(&self) -> &Standing;

    /// What it weighs. It stays so while it is in a queue.
    fn shares(&self) -> u32;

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

/// What a group weighs, and the tasks it has to run on every CPU together.
#[derive(Debug)]
pub struct Share {
    shares: AtomicU32,
    runnable: AtomicU64,
    /// The busy ones of them.
    busy: AtomicU64,
}

impl Share {
    pub const fn new(shares: u32) -> Share {
        Share {
            shares: AtomicU32::new(shares),
            runnable: AtomicU64::new(0),
            busy: AtomicU64::new(0),
        }
    }

    pub fn set(&self, shares: u32) {
        self.shares.store(shares, Ordering::Relaxed);
    }

    /// What the tasks weigh that the group has to run, and the busy ones of
    /// them.
    pub fn tasks(&self) -> (u64, u64) {
        let sum = |tasks: &AtomicU64| tasks.load(Ordering::Relaxed);
        (sum(&self.runnable), sum(&self.busy))
    }

    /// What the group weighs on a CPU that has `here` of its `tasks`, as a
    /// fraction.
    fn part(&self, here: u64, tasks: &AtomicU64) -> (u64, u64) {
        let shares = u64::from(self.shares.load(Ordering::Relaxed));
        let all = tasks.load(Ordering::Relaxed).max(here);
        match all == here {
            true => (shares, 1),
            false => (shares * here, all),
        }
    }
}

/// A node by its place in [`RunQueue::groups`], or the top.
type At = Option<usize>;

struct Node<G, T> {
    /// `None` at the top.
    group: Option<Arc<G>>,
    above: At,
    /// How many groups it is in.
    depth: u32,
    /// The group's own tasks that wait.
    tasks: Waiting<T>,
    /// Those of them that give way to the others.
    idlers: VecDeque<Arc<T>>,
    /// Since when others went before those.
    passed_over: Option<u64>,
    /// How many tasks here and below wait or run, and what they weigh.
    count: u32,
    weight: u64,
    /// The tasks here and below that wait.
    waiting: u32,
    /// What the group's own tasks weigh that are busy.
    own_busy: u64,
    /// What the tasks here and below weigh that are.
    busy: u64,
    /// The groups directly below with waiting tasks.
    below: Vec<usize>,
    /// Where the group is among those it competes with.
    position: u64,
    /// The number of the timeline here.
    timeline: u64,
    /// The position of whoever is furthest behind here.
    floor: u64,
}

impl<G, T: Task> Node<G, T> {
    const fn new(group: Option<Arc<G>>, above: At, depth: u32, timeline: u64) -> Node<G, T> {
        Node {
            group,
            above,
            depth,
            tasks: Waiting::new(),
            idlers: VecDeque::new(),
            passed_over: None,
            count: 0,
            weight: 0,
            waiting: 0,
            own_busy: 0,
            busy: 0,
            below: Vec::new(),
            position: 0,
            timeline,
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

/// The unit of [`RunQueue::load`] for each share.
const LOAD_UNIT: u64 = 1 << 10;

/// The number of the next timeline that a group gets. Those before it are for
/// the tops of the queues.
static NEXT_TIMELINE: AtomicU64 = AtomicU64::new(1 << 32);

/// A task counts in the queue from when it [joins](RunQueue::join) until it
/// [leaves](RunQueue::leave), whether it waits or runs. The caller says
/// which group a task is in, the same each time, with `None` for the root.
pub struct RunQueue<G, T> {
    top: Node<G, T>,
    groups: Vec<Option<Node<G, T>>>,
    places: BTreeMap<Id, usize>,
}

impl<G: Group, T: Task> RunQueue<G, T> {
    /// The queue of the CPU with this `number`.
    pub const fn new(number: u32) -> RunQueue<G, T> {
        RunQueue {
            top: Node::new(None, None, 0, number as u64),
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
        let depth = self.node(above).depth + 1;
        let timeline = NEXT_TIMELINE.fetch_add(1, Ordering::Relaxed);
        let node = Node::new(Some(group.clone()), above, depth, timeline);
        let at = self.groups.iter().position(Option::is_none);
        let at = at.unwrap_or_else(|| {
            self.groups.push(None);
            self.groups.len() - 1
        });
        self.groups[at] = Some(node);
        self.places.insert(group.id(), at);
        Some(at)
    }

    /// `task` of `group` comes to this CPU to run.
    pub fn join(&mut self, group: Option<&Arc<G>>, task: &T) {
        let mut at = self.place(group);
        if task.is_busy() {
            self.count_busy(at, task, true);
        }
        let node = self.node(at);
        task.standing().enter(node.timeline, node.floor);
        let shares = u64::from(task.shares());
        loop {
            let node = self.node_mut(at);
            node.count += 1;
            node.weight += shares;
            let fresh = node.count == 1;
            let Some(group) = &node.group else {
                return;
            };
            group.share().runnable.fetch_add(shares, Ordering::Relaxed);
            let above = node.above;
            if fresh {
                let floor = self.node(above).floor;
                let node = self.node_mut(at);
                node.position = resume(node.position, floor);
            }
            at = above;
        }
    }

    /// `task` of `group`, which runs here, turns out to be busy.
    pub fn turn_busy(&mut self, group: Option<&Arc<G>>, task: &T) {
        let at = self.place(group);
        self.count_busy(at, task, true);
    }

    /// Counts `task` of the group at `at` among the busy ones, or no more.
    fn count_busy(&mut self, mut at: At, task: &T, is: bool) {
        let shares = u64::from(task.shares());
        let count = |sum: u64| match is {
            true => sum + shares,
            false => sum - shares,
        };
        let node = self.node_mut(at);
        node.own_busy = count(node.own_busy);
        loop {
            let node = self.node_mut(at);
            node.busy = count(node.busy);
            let Some(group) = &node.group else {
                return;
            };
            match is {
                true => group.share().busy.fetch_add(shares, Ordering::Relaxed),
                false => group.share().busy.fetch_sub(shares, Ordering::Relaxed),
            };
            at = node.above;
        }
    }

    /// `task` of `group`, which does not wait, has nothing to run any more,
    /// or not here.
    pub fn leave(&mut self, group: Option<&Arc<G>>, task: &T) {
        let mut at = self.place(group);
        if task.is_busy() {
            self.count_busy(at, task, false);
        }
        task.standing().leave(self.node(at).floor);
        let shares = u64::from(task.shares());
        loop {
            let node = self.node_mut(at);
            node.count -= 1;
            node.weight -= shares;
            let Some(group) = &node.group else {
                return;
            };
            group.share().runnable.fetch_sub(shares, Ordering::Relaxed);
            at = node.above;
        }
    }

    /// Makes `task` of `group` wait, behind those at its position.
    pub fn push(&mut self, group: Option<&Arc<G>>, task: Arc<T>) {
        let mut at = self.place(group);
        let node = self.node_mut(at);
        match task.gives_way() {
            false => node.tasks.push(task),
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
        let mut found = node.tasks.first().map(|position| (position, None));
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
            let task = node.tasks.pop();
            self.unqueue(at);
            return task;
        }
    }

    /// Moves `task` of `group` and the groups it is in on for `nanos` that it
    /// ran.
    pub fn charge(&mut self, group: Option<&Arc<G>>, task: &T, nanos: u64) {
        let mut at = self.place(group);
        // One that gives way is on no timeline.
        let mut running = (!task.gives_way()).then(|| {
            let standing = task.standing();
            let position = standing.position();
            standing.set_position(position.wrapping_add(distance(nanos, task.shares())));
            standing.position()
        });
        loop {
            let waiting = self.furthest_behind(at).map(|(position, _)| position);
            let last = match (waiting, running) {
                (Some(waiting), Some(running)) if behind(running, waiting) => Some(running),
                (waiting, running) => waiting.or(running),
            };
            let node = self.node_mut(at);
            node.floor = last.map_or(node.floor, |last| foremost(node.floor, last));
            let Some(group) = &node.group else {
                return;
            };
            let share = group.share();
            let by = match share.part(node.weight.max(1), &share.runnable) {
                (shares, 1) => distance(nanos, shares as u32),
                (shares, parts) => {
                    let by = u128::from(nanos) * u128::from(TASK_SHARES) * u128::from(parts);
                    (by / u128::from(shares.max(1))) as u64
                }
            };
            node.position = node.position.wrapping_add(by);
            running = Some(node.position);
            at = node.above;
        }
    }

    /// Whether `task` of `group`, which comes to this CPU, is to run before
    /// `other` of `others`, which it runs: it had no more of what it is due,
    /// or its group where the two are in different ones.
    pub fn goes_before(
        &self,
        (group, task): (Option<&Arc<G>>, &T),
        (others, other): (Option<&Arc<G>>, &T),
    ) -> bool {
        let find = |group: Option<&Arc<G>>| group.and_then(|group| self.places.get(&group.id()));
        let mut own = (find(group).copied(), task.standing().position());
        let mut theirs = (find(others).copied(), other.standing().position());
        while own.0 != theirs.0 {
            let deeper = match self.node(own.0).depth >= self.node(theirs.0).depth {
                true => &mut own,
                false => &mut theirs,
            };
            let node = self.node(deeper.0);
            *deeper = (node.above, node.position);
        }
        !behind(theirs.1, own.1)
    }

    /// Lets others go before `task` of `group`, which runs here: those of its
    /// group as if it had run for `nanos`, and whoever else is next.
    pub fn give_turn(&mut self, group: Option<&Arc<G>>, task: &T, nanos: u64) {
        let mut at = self.place(group);
        let after = distance(nanos, task.shares());
        let after = self.node(at).floor.wrapping_add(after);
        let standing = task.standing();
        standing.set_position(foremost(standing.position(), after));
        while let Some(here) = at {
            let above = self.node(at).above;
            if let Some((position, _)) = self.furthest_behind(above) {
                let node = self.node_mut(Some(here));
                node.position = foremost(node.position, position);
            }
            at = above;
        }
    }

    /// How many tasks of `group` and below wait or run here.
    pub fn count(&self, group: &Arc<G>) -> u32 {
        let at = self.places.get(&group.id());
        at.map_or(0, |&at| self.node(Some(at)).count)
    }

    /// `task`, which waited in the group at `at`, is taken from there. It
    /// leaves the queue.
    fn taken(&mut self, at: At, task: Arc<T>) -> Arc<T> {
        let node = self.node_mut(at);
        if node.idlers.is_empty() {
            node.passed_over = None;
        }
        let group = node.group.clone();
        self.unqueue(at);
        self.leave(group.as_ref(), &task);
        task
    }

    /// Takes a waiting task that `fits` from the group at `at`, and not the
    /// next one if there is another. It leaves the queue.
    fn take_from(&mut self, at: At, fits: impl Fn(&T) -> bool) -> Option<Arc<T>> {
        let node = self.node_mut(at);
        let found = node.tasks.iter().rfind(|(_, task)| fits(task));
        let task = match found.map(|(place, _)| place) {
            Some(place) => node.tasks.take(place),
            None => {
                let place = node.idlers.iter().rposition(|task| fits(task))?;
                node.idlers.remove(place)?
            }
        };
        Some(self.taken(at, task))
    }

    /// The top and every group.
    fn all(&self) -> impl Iterator<Item = At> + '_ {
        let places = self.places.values().map(|&at| Some(at));
        core::iter::once(None).chain(places)
    }

    /// Takes a waiting task that `fits`, for another CPU that has none, and
    /// one that gives way only if there is no other. It leaves the queue.
    pub fn steal(&mut self, fits: impl Fn(&T) -> bool) -> Option<Arc<T>> {
        let waits = |at: &At| self.node(*at).tasks.iter().any(|(_, task)| fits(task));
        let idles = |at: &At| self.node(*at).idlers.iter().any(|task| fits(task));
        let found = self.all().find(waits).or_else(|| self.all().find(idles))?;
        self.take_from(found, fits)
    }

    /// A waiting task that `is`, which stays in the queue.
    pub fn find(&self, is: impl Fn(&T) -> bool) -> Option<&T> {
        self.find_from(None, &is)
    }

    /// A task that `is` of those that wait at `at` and below it.
    fn find_from(&self, at: At, is: &impl Fn(&T) -> bool) -> Option<&T> {
        let node = self.node(at);
        let own = node.tasks.iter().map(|(_, task)| task);
        let idlers = node.idlers.iter().map(|task| &**task);
        own.chain(idlers).find(|task| is(task)).or_else(|| {
            let mut below = node.below.iter();
            below.find_map(|&below| self.find_from(Some(below), is))
        })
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
        let tasks = self.node(at).own_busy * LOAD_UNIT;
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

    /// What `shares` of a busy task of the group at `at` add to the load.
    fn task_load(&self, mut at: At, shares: u32) -> u64 {
        let mut load = u64::from(shares) * LOAD_UNIT;
        while let Some(here) = at {
            let level = u128::from(self.level(at).max(1));
            load = (u128::from(load) * u128::from(self.weight(here)) / level) as u64;
            at = self.node(at).above;
        }
        load
    }

    /// Takes the heaviest busy task that waits, `fits` and weighs less than
    /// `load`, of the first few in each group and not the next one if there is
    /// another. It leaves the queue.
    pub fn take_lighter(&mut self, load: u64, fits: impl Fn(&T) -> bool) -> Option<Arc<T>> {
        const LOOKS_AT: usize = 32;
        let mut found: Option<(u64, At, usize)> = None;
        for at in self.all().filter(|&at| !self.node(at).tasks.is_empty()) {
            // Most weigh the same.
            let mut last = None;
            for (place, task) in self.node(at).tasks.iter().take(LOOKS_AT) {
                let shares = task.shares();
                if !task.is_busy() || !fits(task) {
                    continue;
                }
                let weighs = match last {
                    Some((like, weighs)) if like == shares => weighs,
                    _ => self.task_load(at, shares),
                };
                last = Some((shares, weighs));
                if weighs < load && found.is_none_or(|(most, ..)| weighs >= most) {
                    found = Some((weighs, at, place));
                }
            }
        }
        let (_, at, place) = found?;
        let task = self.node_mut(at).tasks.take(place);
        Some(self.taken(at, task))
    }

    /// Lets go of group `id`, which has no task and no group below it.
    pub fn forget(&mut self, id: Id) {
        if let Some(at) = self.places.remove(&id) {
            self.groups[at] = None;
        }
    }
}
