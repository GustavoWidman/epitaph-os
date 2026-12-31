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

use alloc::sync::Arc;
use core::{
    iter,
    sync::atomic::{AtomicU32, AtomicU64, Ordering},
};

use sorted::{Member, Turn};

use super::{
    slots::{Room, Slot, Table},
    timeline::{behind, distance, foremost, resume, Standing, Waiting, Waits},
    TASK_SHARES,
};
use crate::Id;

/// A group as the queues of all CPUs know it.
pub trait Group {
    fn id(&self) -> Id;

    /// By which the queues find it. All of them have [room](RunQueue::grow) for
    /// it.
    fn slot(&self) -> Slot;

    /// The group above, unless that is the root.
    fn above(&self) -> Option<&Arc<Self>>;

    fn share(&self) -> &Share;
}

/// A task as the queue knows it. Its place is where it waits.
pub trait Task: Member<Key = Turn> {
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

/// The node of the group with a slot, or the top.
type At = Option<Slot>;

/// Groups in a line, which goes through their nodes.
#[derive(Clone, Copy)]
struct Line {
    first: At,
    last: At,
    len: u32,
}

impl Line {
    const EMPTY: Line = Line {
        first: None,
        last: None,
        len: 0,
    };
}

/// The lines that a group can be in, one of each kind.
#[derive(Clone, Copy)]
enum Kind {
    /// [`Node::below`] of the one above.
    Below,
    /// [`RunQueue::busy`].
    Busy,
    /// [`RunQueue::waits`].
    Waits,
}

/// The neighbours of a group in a line.
#[derive(Clone, Copy)]
struct Links {
    before: At,
    behind: At,
}

/// What a queue has of a group.
pub struct Node<G, T: Task> {
    /// `None` at the top.
    group: Option<Arc<G>>,
    above: At,
    /// How many groups it is in.
    depth: u32,
    /// The group's own tasks that wait.
    tasks: Waiting<T>,
    /// Those of them that give way to the others.
    idlers: Waiting<T>,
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
    /// What the group weighed here when that was last counted, and those
    /// directly below together.
    counted: u64,
    below_counted: u64,
    /// The groups directly below with waiting tasks.
    below: Line,
    /// By [`Kind`].
    links: [Links; 3],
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
            idlers: Waiting::new(),
            passed_over: None,
            count: 0,
            weight: 0,
            waiting: 0,
            own_busy: 0,
            busy: 0,
            counted: 0,
            below_counted: 0,
            below: Line::EMPTY,
            links: [Links {
                before: None,
                behind: None,
            }; 3],
            position: 0,
            timeline,
            floor: 0,
        }
    }

    /// Whether own tasks of the group wait.
    fn has_waiting(&self) -> bool {
        !self.tasks.is_empty() || !self.idlers.is_empty()
    }

    /// Those that give way, or the others.
    fn side(&mut self, idlers: bool) -> &mut Waiting<T> {
        match idlers {
            true => &mut self.idlers,
            false => &mut self.tasks,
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

/// The top and the groups below it.
struct Nodes<G, T: Task> {
    top: Node<G, T>,
    groups: Table<Option<Node<G, T>>>,
}

impl<G, T: Task> Nodes<G, T> {
    #[inline]
    fn has(&self, slot: Slot) -> bool {
        matches!(self.groups.get(slot), Some(Some(_)))
    }

    #[inline]
    fn node(&self, at: At) -> &Node<G, T> {
        match at {
            Some(at) => match self.groups.get(at) {
                Some(Some(node)) => node,
                _ => panic!("a group in use is here"),
            },
            None => &self.top,
        }
    }

    #[inline]
    fn node_mut(&mut self, at: At) -> &mut Node<G, T> {
        match at {
            Some(at) => match self.groups.get_mut(at) {
                Some(Some(node)) => node,
                _ => panic!("a group in use is here"),
            },
            None => &mut self.top,
        }
    }

    fn links(&mut self, at: Slot, kind: Kind) -> &mut Links {
        &mut self.node_mut(Some(at)).links[kind as usize]
    }

    /// The group behind the one at `at` in a line of this `kind`.
    fn behind(&self, at: Slot, kind: Kind) -> At {
        self.node(Some(at)).links[kind as usize].behind
    }

    /// The groups in `line`, which is of this `kind`.
    fn iter(&self, line: Line, kind: Kind) -> impl Iterator<Item = Slot> + '_ {
        iter::successors(line.first, move |&at| self.behind(at, kind))
    }

    /// Puts the group at `at` at the end of `line`.
    fn append(&mut self, line: &mut Line, kind: Kind, at: Slot) {
        let before = line.last.replace(at);
        *self.links(at, kind) = Links {
            before,
            behind: None,
        };
        match before {
            Some(before) => self.links(before, kind).behind = Some(at),
            None => line.first = Some(at),
        }
        line.len += 1;
    }

    /// Takes the group at `at` out of `line`, which it is in, and returns
    /// between which ones it was.
    fn unlink(&mut self, line: &mut Line, kind: Kind, at: Slot) -> Links {
        let links = *self.links(at, kind);
        match links.before {
            Some(before) => self.links(before, kind).behind = links.behind,
            None => line.first = links.behind,
        }
        match links.behind {
            Some(behind) => self.links(behind, kind).before = links.before,
            None => line.last = links.before,
        }
        line.len -= 1;
        links
    }
}

/// The unit of [`RunQueue::load`] for each share.
const LOAD_UNIT: u64 = 1 << 10;

/// How many groups one look at the load takes in at most, as the caller has
/// interrupts masked. With more on a CPU, the next look goes on with others.
const GROUPS_AT_ONCE: u32 = 64;

/// How many tasks one look for a task to move goes over at most, of the whole
/// queue or of each group. The next look goes on behind them.
pub const LOOKS_AT: usize = 32;

/// How far the looks of [`RunQueue::steal`] have come. They go over the tasks
/// of the top and of every group in [`RunQueue::waits`], and then over those that
/// give way.
#[derive(Clone, Copy)]
struct Round {
    idlers: bool,
    at: At,
}

/// The number of the next timeline that a group gets. Those before it are for
/// the tops of the queues.
static NEXT_TIMELINE: AtomicU64 = AtomicU64::new(1 << 32);

/// A task counts in the queue from when it [joins](RunQueue::join) until it
/// [leaves](RunQueue::leave), whether it waits or runs. The caller says
/// which group a task is in, the same each time, with `None` for the root.
///
/// Nothing here takes memory, but for what [`RunQueue::grow`] is given: a queue is
/// used with a CPU's scheduler locked.
pub struct RunQueue<G, T: Task> {
    nodes: Nodes<G, T>,
    /// The groups with busy tasks, in no order.
    busy: Line,
    /// The groups with own tasks that wait, in no order.
    waits: Line,
    /// Which of the busy ones are next to be counted anew, and to be looked
    /// through for a task to move, if not the first.
    counted: At,
    looked: At,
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
            nodes: Nodes {
                top: Node::new(None, None, 0, number as u64),
                groups: Table::new(),
            },
            busy: Line::EMPTY,
            waits: Line::EMPTY,
            counted: None,
            looked: None,
            anywhere: 0,
            reach: 0,
            round: None,
            seen: 0,
        }
    }

    /// Takes in `room` for more groups, as all queues do before a group has a
    /// slot that there is no room for.
    pub fn grow(&mut self, room: &mut Room<Option<Node<G, T>>>) {
        self.nodes.groups.grow(room);
    }

    /// How many blocks there are, if there is no room for `slot`.
    #[cfg(test)]
    pub(super) fn lacks(&self, slot: Slot) -> Option<usize> {
        let groups = &self.nodes.groups;
        groups.get(slot).is_none().then(|| groups.blocks())
    }

    /// Whether no task waits.
    pub fn is_empty(&self) -> bool {
        self.nodes.top.waiting == 0
    }

    /// How many tasks wait.
    pub fn len(&self) -> usize {
        self.nodes.top.waiting as usize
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
        self.nodes.node(at)
    }

    fn node_mut(&mut self, at: At) -> &mut Node<G, T> {
        self.nodes.node_mut(at)
    }

    /// Where `group` is, which may be new here.
    #[inline]
    fn place(&mut self, group: Option<&Arc<G>>) -> At {
        let group = group?;
        let slot = group.slot();
        if !self.nodes.has(slot) {
            self.make_places(group);
        }
        Some(slot)
    }

    /// Makes nodes for `group` and for the groups above that have none here.
    /// There is no greatest depth, so this does not call itself for them.
    #[cold]
    fn make_places(&mut self, group: &Arc<G>) {
        let above = |group: &Arc<G>| group.above().cloned();
        let mut depth = iter::successors(Some(group), |group| group.above()).count() as u32;
        let mut next = Some(group.clone());
        while let Some(group) = next.filter(|group| !self.nodes.has(group.slot())) {
            next = above(&group);
            let slot = group.slot();
            let timeline = NEXT_TIMELINE.fetch_add(1, Ordering::Relaxed);
            let above = next.as_ref().map(|above| above.slot());
            let node = Node::new(Some(group), above, depth, timeline);
            let place = self.nodes.groups.get_mut(slot);
            *place.expect("no room for a group") = Some(node);
            depth -= 1;
        }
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
    fn set_busy(&mut self, at: Slot, is: bool) {
        if is {
            return self.nodes.append(&mut self.busy, Kind::Busy, at);
        }
        let behind = self.nodes.unlink(&mut self.busy, Kind::Busy, at).behind;
        for next in [&mut self.counted, &mut self.looked] {
            if *next == Some(at) {
                *next = behind;
            }
        }
    }

    /// The group whose turn it is by `next`, and the one after it.
    fn next_busy(&self, next: At) -> (At, At) {
        let at = next.or(self.busy.first);
        (at, at.and_then(|at| self.nodes.behind(at, Kind::Busy)))
    }

    /// Counts what the group at `at` weighs here now in what is above it.
    fn count_weight(&mut self, at: Slot) {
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
        let first = !node.has_waiting();
        match task.gives_way() {
            false => {
                let position = task.standing().position();
                node.tasks.push(task, position);
            }
            true => node.idlers.push(task, 0),
        }
        if let Some(here) = at.filter(|_| first) {
            self.nodes.append(&mut self.waits, Kind::Waits, here);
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
                let mut below = self.node(at).below;
                self.nodes.append(&mut below, Kind::Below, here);
                self.node_mut(at).below = below;
            }
        }
    }

    /// `task` of the group at `at` waits no more.
    fn unqueue(&mut self, mut at: At, task: &T) {
        self.count_out(task);
        if self.nodes.top.waiting == 1 {
            self.reach = 0;
            self.round = None;
        }
        if let Some(here) = at.filter(|_| !self.node(at).has_waiting()) {
            let links = self.nodes.unlink(&mut self.waits, Kind::Waits, here);
            // The looks are through with the one before it.
            if let Some(round) = self.round.as_mut().filter(|round| round.at == at) {
                round.at = links.before;
            }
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
                let mut below = self.node(at).below;
                self.nodes.unlink(&mut below, Kind::Below, here);
                self.node_mut(at).below = below;
            }
        }
    }

    /// The position furthest behind at `at` among those that wait, with the
    /// group it is, or `None` for the own tasks. Those that give way do not
    /// compete.
    fn furthest_behind(&self, at: At) -> Option<(u64, At)> {
        let node = self.node(at);
        let mut found = node.tasks.first().map(|position| (position, None));
        for below in self.nodes.iter(node.below, Kind::Below) {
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
                let task = node.idlers.pop()?;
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
        let find = |group: Option<&Arc<G>>| group.and_then(|group| self.find_group(group));
        let mut own = (find(group), task.standing().position());
        let mut theirs = (find(others), other.standing().position());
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
        let at = self.find_group(group);
        at.map_or(0, |at| self.node(Some(at)).count)
    }

    /// Where `group` is, if it has a node here.
    fn find_group(&self, group: &G) -> At {
        Some(group.slot()).filter(|&slot| self.nodes.has(slot))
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
                self.nodes.top.tasks.look_anew();
                Round {
                    idlers: false,
                    at: None,
                }
            }
        };
        let mut seen = self.seen;
        let found = loop {
            let waiting = self.node_mut(round.at).side(round.idlers);
            let found = waiting.look(&mut looks, &mut seen, &fits);
            let is_through = waiting.is_looked_through();
            if found.is_some() || !is_through {
                break found;
            }
            if !self.go_on(&mut round) {
                self.reach = seen;
                return None;
            }
        };
        self.seen = seen;
        let Some(turn) = found else {
            self.round = Some(round);
            return None;
        };
        let at = round.at;
        let task = self.node_mut(at).side(round.idlers).take(turn)?;
        // The next look after one that soon found a task starts with the last
        // ones again, which run latest.
        self.round = goes_on.then_some(round);
        Some(self.taken(at, task))
    }

    /// Has `round` go on with the next group, if there is one.
    fn go_on(&mut self, round: &mut Round) -> bool {
        let next = match round.at {
            Some(at) => self.nodes.behind(at, Kind::Waits),
            None => self.waits.first,
        };
        if next.is_none() {
            if round.idlers {
                return false;
            }
            round.idlers = true;
        }
        round.at = next;
        self.node_mut(next).side(round.idlers).look_anew();
        true
    }

    /// A waiting task that `is`, which stays in the queue.
    pub fn find(&self, is: impl Fn(&T) -> bool) -> Option<&T> {
        let groups = self.nodes.iter(self.waits, Kind::Waits).map(Some);
        let mut nodes = iter::once(None).chain(groups).map(|at| self.node(at));
        nodes.find_map(|node| {
            let mut tasks = node.tasks.iter().chain(node.idlers.iter());
            tasks.find(|task| is(task))
        })
    }

    /// Takes `task` of `group` if it waits here. It leaves the queue.
    pub fn remove(&mut self, group: Option<&Arc<G>>, task: &T) -> Option<Arc<T>> {
        let at = self.place(group);
        let node = self.node_mut(at);
        let task = match node.tasks.remove(task) {
            Some(task) => task,
            None => node.idlers.remove(task)?,
        };
        Some(self.taken(at, task))
    }

    /// What the busy tasks here weigh, those of a group as much as the group
    /// does here. That also changes with its tasks on other CPUs, and is as it
    /// was at one of the last looks if there are many groups.
    pub fn load(&mut self) -> u64 {
        for _ in 0..self.busy.len.min(GROUPS_AT_ONCE) {
            let (at, behind) = self.next_busy(self.counted);
            self.counted = behind;
            if let Some(at) = at {
                self.count_weight(at);
            }
        }
        self.level(None)
    }

    /// What competes at `at` weighs.
    fn level(&self, at: At) -> u64 {
        let node = self.node(at);
        node.own_busy * LOAD_UNIT + node.below_counted
    }

    /// What the group at `at` weighs here.
    fn weight(&self, at: Slot) -> u64 {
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
        let mut found: Option<((u64, Option<Id>), At, Turn)> = None;
        for number in 0..=self.busy.len.min(GROUPS_AT_ONCE) {
            let at = match number {
                0 => None,
                _ => {
                    let (at, behind) = self.next_busy(self.looked);
                    self.looked = behind;
                    at
                }
            };
            let id = self.node(at).group.as_ref().map(|group| group.id());
            // Most weigh the same.
            let mut last = None;
            // Each time it is the turn of the next tasks.
            let mut look = self.node(at).tasks.some();
            for _ in 0..LOOKS_AT {
                let Some((turn, task)) = self.node(at).tasks.next_of_some(&mut look) else {
                    break;
                };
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
                if weighs < load && found.is_none_or(|(most, ..)| rank > most) {
                    found = Some((rank, at, turn));
                }
            }
            self.node_mut(at).tasks.end_some(look);
        }
        let (_, at, turn) = found?;
        let task = self.node_mut(at).tasks.take(turn)?;
        Some(self.taken(at, task))
    }

    /// Lets go of `group`, which has no task and no group below it.
    pub fn forget(&mut self, group: &G) {
        if let Some(node) = self.nodes.groups.get_mut(group.slot()) {
            *node = None;
        }
    }
}
