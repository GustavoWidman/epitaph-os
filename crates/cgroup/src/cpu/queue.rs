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

use alloc::{collections::BTreeMap, sync::Arc};
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use paged::{Pieces, Row};

use super::{
    timeline::{behind, distance, foremost, resume, Standing, Waiting, Waits},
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

    /// The CPUs it may run on, a bit for each, and all bits for one that may
    /// run on every CPU. When that changes while it is in a queue,
    /// [`RunQueue::rebind`] follows under the same lock.
    fn cpus(&self) -> u64;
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
    pub(super) busy: AtomicU64,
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
    pub(super) fn part(&self, here: u64, tasks: &AtomicU64) -> (u64, u64) {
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
    idlers: Row<Arc<T>>,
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
    /// Where the group is in [`RunQueue::busy`], if any are.
    busy_at: usize,
    /// What the group weighed here when that was last counted, and those
    /// directly below together.
    counted: u64,
    below_counted: u64,
    /// The groups directly below with waiting tasks.
    below: Row<usize>,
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
            idlers: Row::new(),
            passed_over: None,
            count: 0,
            weight: 0,
            waiting: 0,
            own_busy: 0,
            busy: 0,
            busy_at: 0,
            counted: 0,
            below_counted: 0,
            below: Row::new(),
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

/// How many groups one look at the load takes in at most, as the caller has
/// interrupts masked. With more on a CPU, the next look goes on with others.
const GROUPS_AT_ONCE: usize = 64;

/// How many tasks one look for a task to move goes over at most, of the whole
/// queue or of each group. The next look goes on behind them.
pub const LOOKS_AT: usize = 32;

/// How far the looks of [`RunQueue::steal`] have come. They go over the tasks
/// of the top and of every group, by their place in [`RunQueue::groups`], and
/// then over those that give way.
struct Round {
    idlers: bool,
    at: At,
    /// How many of the idlers there are left.
    left: usize,
}

impl Round {
    /// Goes on over `idlers`, as [`Waiting::look`] does.
    fn look<T: Task>(
        &mut self,
        idlers: &Row<Arc<T>>,
        looks: &mut usize,
        seen: &mut u64,
        fits: impl Fn(&T) -> bool,
    ) -> Option<usize> {
        // The first ones may have gone, which has the others move up.
        self.left = self.left.min(idlers.len());
        while self.left > 0 && *looks > 0 {
            *looks -= 1;
            self.left -= 1;
            let task = idlers.get(self.left)?;
            if fits(task) {
                return Some(self.left);
            }
            *seen |= task.cpus();
        }
        None
    }
}

/// The number of the next timeline that a group gets. Those before it are for
/// the tops of the queues.
static NEXT_TIMELINE: AtomicU64 = AtomicU64::new(1 << 32);

/// A task counts in the queue from when it [joins](RunQueue::join) until it
/// [leaves](RunQueue::leave), whether it waits or runs. The caller says
/// which group a task is in, the same each time, with `None` for the root.
pub struct RunQueue<G, T> {
    top: Node<G, T>,
    groups: Pieces<Option<Node<G, T>>>,
    /// Which of those are nobody's.
    free: Pieces<usize>,
    places: BTreeMap<Id, usize>,
    /// The groups with busy tasks, in no order.
    busy: Pieces<usize>,
    /// How many of those were counted anew, and how many were looked through
    /// for a task to move.
    counted: usize,
    looked: usize,
    /// How many waiting tasks may run on every CPU.
    anywhere: usize,
    /// Where the others that wait may run. It may have CPUs that none of them
    /// may run on, but lacks none that one may.
    reach: u64,
    /// The looks for a task to steal, if they have begun and not come round.
    round: Option<Round>,
    /// Where the tasks may run that those have gone over, and all that came
    /// since they began.
    seen: u64,
}

impl<G: Group, T: Task> RunQueue<G, T> {
    /// The queue of the CPU with this `number`.
    pub const fn new(number: u32) -> RunQueue<G, T> {
        RunQueue {
            top: Node::new(None, None, 0, number as u64),
            groups: Pieces::new(),
            free: Pieces::new(),
            places: BTreeMap::new(),
            busy: Pieces::new(),
            counted: 0,
            looked: 0,
            anywhere: 0,
            reach: 0,
            round: None,
            seen: 0,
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

    /// The CPUs that may find a task here to [steal](RunQueue::steal), a bit
    /// for each. No other does.
    pub fn reach(&self) -> u64 {
        match self.anywhere {
            0 => self.reach,
            _ => u64::MAX,
        }
    }

    /// Counts `task`, which waits from now on.
    fn count_in(&mut self, task: &T) {
        let cpus = task.cpus();
        let waits = match cpus {
            u64::MAX => {
                self.anywhere += 1;
                Waits::Anywhere
            }
            _ => {
                self.reach |= cpus;
                self.seen |= cpus;
                Waits::Bound
            }
        };
        task.standing().set_waits(waits);
    }

    /// Counts `task` no more, which waited.
    fn count_out(&mut self, task: &T) {
        let standing = task.standing();
        if standing.waits() == Waits::Anywhere {
            self.anywhere -= 1;
        }
        standing.set_waits(Waits::No);
    }

    /// The CPUs of `task` have changed, which may wait here and waits in no
    /// other queue.
    pub fn rebind(&mut self, task: &T) {
        if task.standing().waits() != Waits::No {
            self.count_out(task);
            self.count_in(task);
        }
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
        match self.places.get(&group.id()) {
            Some(&at) => Some(at),
            None => self.make_places(group),
        }
    }

    /// Makes a place for `group` and for the groups above that have none
    /// here, the highest first. There is no greatest depth, so this does not
    /// call itself for them.
    #[cold]
    fn make_places(&mut self, group: &Arc<G>) -> At {
        let mut new = Pieces::new();
        new.push(group);
        let mut at = None;
        while let Some(above) = new[new.len() - 1].above() {
            if let Some(&known) = self.places.get(&above.id()) {
                at = Some(known);
                break;
            }
            new.push(above);
        }
        while let Some(group) = new.pop() {
            at = Some(self.make_place(group, at));
        }
        at
    }

    /// Puts `group` below the one at `above`.
    fn make_place(&mut self, group: &Arc<G>, above: At) -> usize {
        let depth = self.node(above).depth + 1;
        let timeline = NEXT_TIMELINE.fetch_add(1, Ordering::Relaxed);
        let node = Node::new(Some(group.clone()), above, depth, timeline);
        let at = self.free.pop().unwrap_or_else(|| {
            self.groups.push(None);
            self.groups.len() - 1
        });
        self.groups[at] = Some(node);
        self.places.insert(group.id(), at);
        at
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
            let was_busy = node.busy > 0;
            node.busy = count(node.busy);
            let is_busy = node.busy > 0;
            let (Some(group), Some(here)) = (&node.group, at) else {
                return;
            };
            match is {
                true => group.share().busy.fetch_add(shares, Ordering::Relaxed),
                false => group.share().busy.fetch_sub(shares, Ordering::Relaxed),
            };
            at = node.above;
            if is_busy != was_busy {
                self.set_busy(here, is_busy);
            }
            self.count_weight(here);
        }
    }

    /// Adds the group at `at` to those with busy tasks, or takes it out.
    fn set_busy(&mut self, at: usize, is: bool) {
        if is {
            self.node_mut(Some(at)).busy_at = self.busy.len();
            self.busy.push(at);
            return;
        }
        let place = self.node(Some(at)).busy_at;
        self.busy.swap_remove(place);
        if let Some(&moved) = self.busy.get(place) {
            self.node_mut(Some(moved)).busy_at = place;
        }
    }

    /// Counts what the group at `at` weighs here now in what is above it.
    fn count_weight(&mut self, at: usize) {
        let weight = self.weight(at);
        let node = self.node_mut(Some(at));
        let counted = core::mem::replace(&mut node.counted, weight);
        let above = node.above;
        let above = self.node_mut(above);
        above.below_counted = above.below_counted - counted + weight;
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
        self.count_in(&task);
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
                self.node_mut(at).below.push_back(here);
            }
        }
    }

    /// `task` of the group at `at` waits no more.
    fn unqueue(&mut self, mut at: At, task: &T) {
        self.count_out(task);
        if self.top.waiting == 1 {
            self.reach = 0;
            self.round = None;
        }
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
        for &below in node.below.iter() {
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
                self.unqueue(at, &task);
                return Some(task);
            };
            node.floor = foremost(node.floor, position);
            if below.is_some() {
                at = below;
                continue;
            }
            let task = node.tasks.pop()?;
            self.unqueue(at, &task);
            return Some(task);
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

    /// How far `task` of `group`, which comes to this CPU, is behind `other`
    /// of `others`, which it runs, or their groups are where the two are in
    /// different ones. It is negative for one that had more of what it is due.
    pub fn lag(
        &self,
        (group, task): (Option<&Arc<G>>, &T),
        (others, other): (Option<&Arc<G>>, &T),
    ) -> i64 {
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
        theirs.1.wrapping_sub(own.1) as i64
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
        self.unqueue(at, &task);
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
                let behind = node.idlers.iter().rev().position(|task| fits(task))?;
                node.idlers.remove(node.idlers.len() - 1 - behind)?
            }
        };
        Some(self.taken(at, task))
    }

    /// Takes a waiting task that `fits`, for another CPU that has none, and
    /// one that gives way only if there is no other. It leaves the queue.
    ///
    /// This looks at a few tasks, as the caller has the lock of the queue. If
    /// none fits, the next call goes on behind them, for as long as
    /// [`RunQueue::reach`] has the CPU. That a few of many tasks may run there
    /// is known once the looks have come round.
    pub fn steal(&mut self, fits: impl Fn(&T) -> bool) -> Option<Arc<T>> {
        let mut looks = LOOKS_AT;
        let goes_on = self.round.is_some();
        let mut round = match self.round.take() {
            Some(round) => round,
            None => {
                self.seen = 0;
                self.top.tasks.look_anew();
                Round {
                    idlers: false,
                    at: None,
                    left: 0,
                }
            }
        };
        let mut seen = self.seen;
        let found = loop {
            let node = match round.at {
                Some(at) => self.groups[at].as_mut(),
                None => Some(&mut self.top),
            };
            let (found, is_through) = match node {
                Some(node) if round.idlers => {
                    let found = round.look(&node.idlers, &mut looks, &mut seen, &fits);
                    (found, round.left == 0)
                }
                Some(node) => {
                    let found = node.tasks.look(&mut looks, &mut seen, &fits);
                    (found, node.tasks.is_looked_through())
                }
                None => (None, true),
            };
            if found.is_some() || !is_through {
                break found;
            }
            if !self.go_on(&mut round) {
                self.reach = seen;
                return None;
            }
        };
        self.seen = seen;
        let Some(place) = found else {
            self.round = Some(round);
            return None;
        };
        let node = self.node_mut(round.at);
        let task = match round.idlers {
            true => node.idlers.remove(place)?,
            false => node.tasks.take(place),
        };
        let at = round.at;
        // The next look after one that soon found a task starts with the last
        // ones again, which run latest.
        self.round = goes_on.then_some(round);
        Some(self.taken(at, task))
    }

    /// Has `round` go on with the next group, if there is one.
    fn go_on(&mut self, round: &mut Round) -> bool {
        let next = round.at.map_or(0, |at| at + 1);
        round.at = match next < self.groups.len() {
            true => Some(next),
            false if round.idlers => return false,
            false => {
                round.idlers = true;
                None
            }
        };
        let node = match round.at {
            Some(at) => self.groups[at].as_mut(),
            None => Some(&mut self.top),
        };
        match node {
            Some(node) if round.idlers => round.left = node.idlers.len(),
            Some(node) => node.tasks.look_anew(),
            None => {}
        }
        true
    }

    /// A waiting task that `is`, which stays in the queue.
    pub fn find(&self, is: impl Fn(&T) -> bool) -> Option<&T> {
        let mut left = Pieces::new();
        let mut node = &self.top;
        loop {
            let own = node.tasks.iter().map(|(_, task)| task);
            let idlers = node.idlers.iter().map(|task| &**task);
            if let Some(found) = own.chain(idlers).find(|task| is(task)) {
                return Some(found);
            }
            // A line of groups with one below each takes no memory.
            let mut below = node.below.iter();
            let next = match below.next() {
                Some(&first) => {
                    below.for_each(|&other| left.push(other));
                    first
                }
                None => left.pop()?,
            };
            node = self.node(Some(next));
        }
    }

    /// Takes the waiting task of `group` that `is` the one meant. It leaves
    /// the queue.
    pub fn remove(&mut self, group: Option<&Arc<G>>, is: impl Fn(&T) -> bool) -> Option<Arc<T>> {
        let at = self.place(group);
        self.take_from(at, is)
    }

    /// What the busy tasks here weigh, those of a group as much as the group
    /// does here. That also changes with its tasks on other CPUs, and is as it
    /// was at one of the last looks if there are many groups.
    pub fn load(&mut self) -> u64 {
        for _ in 0..self.busy.len().min(GROUPS_AT_ONCE) {
            self.counted = self.counted.wrapping_add(1);
            let at = self.busy[self.counted % self.busy.len()];
            self.count_weight(at);
        }
        self.level(None)
    }

    /// What competes at `at` weighs.
    fn level(&self, at: At) -> u64 {
        let node = self.node(at);
        node.own_busy * LOAD_UNIT + node.below_counted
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
            let node = self.node(Some(here));
            load = (u128::from(load) * u128::from(node.counted) / level) as u64;
            at = node.above;
        }
        load
    }

    /// Takes the heaviest busy task that waits, `fits` and weighs less than
    /// `load`, of a few in each group and not the next one if there is
    /// another. It leaves the queue. With many groups it looks at some of them,
    /// and at others the next time, as with many tasks in one.
    pub fn take_lighter(&mut self, load: u64, fits: impl Fn(&T) -> bool) -> Option<Arc<T>> {
        let len = self.busy.len();
        let groups = len.min(GROUPS_AT_ONCE);
        let first = self.looked;
        self.looked = first.wrapping_add(groups.max(1));
        // Each time that the groups have had their turn, it is that of the next
        // tasks in each.
        let some = (0..groups).map(|n| {
            let turn = first.wrapping_add(n);
            (Some(self.busy[turn % len]), turn / len)
        });
        let top = (None, first / len.max(1));
        let mut found: Option<((u64, Option<Id>), At, usize)> = None;
        for (at, look) in core::iter::once(top).chain(some) {
            let id = self.node(at).group.as_ref().map(|group| group.id());
            // Most weigh the same.
            let mut last = None;
            for (place, task) in self.node(at).tasks.some(look) {
                let shares = task.shares();
                if !task.is_busy() || !fits(task) {
                    continue;
                }
                let weighs = match last {
                    Some((like, weighs)) if like == shares => weighs,
                    _ => self.task_load(at, shares),
                };
                last = Some((shares, weighs));
                let rank = (weighs, id);
                if weighs < load && found.is_none_or(|(most, ..)| rank >= most) {
                    found = Some((rank, at, place));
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
            self.free.push(at);
        }
    }
}
