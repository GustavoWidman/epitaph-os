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
//!
//! What a queue knows of a group is in the group itself, in the [`Seat`] that
//! this has for the CPU, and its lines go through those. So the queue asks for
//! no memory: its caller holds a lock that others spin on.

use alloc::sync::Arc;
use core::{
    cell::UnsafeCell,
    iter, mem,
    ptr::NonNull,
    sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering},
};

use sched::turn::{behind, Waiting, Waits};

use super::{
    timeline::{distance, foremost, resume, Standing},
    TASK_SHARES,
};
use crate::Id;

/// A group as the queues of all CPUs know it.
///
/// # Safety
///
/// `above` and `seat` give the same each time, for each CPU a seat that no
/// other group gives and that is there for as long as the group.
pub unsafe trait Group: Sized {
    type Task: Task;

    fn id(&self) -> Id;

    /// The group above, unless that is the root.
    fn above(&self) -> Option<&Arc<Self>>;

    fn share(&self) -> &Share;

    /// The group's seat in the queue of `cpu`.
    fn seat(&self, cpu: u32) -> &Seat<Self>;
}

/// A task as the queue knows it.
pub trait Task: Waits {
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

/// What the queue of one CPU has of a group. Only that queue looks at the node
/// or changes it.
pub struct Seat<G: Group> {
    /// The number of the queue, or [`NOBODY`].
    queue: AtomicUsize,
    node: UnsafeCell<Node<G>>,
}

// SAFETY: a node is that of whoever has the queue to itself, or, in no queue, of
// whoever changes `queue` from `NOBODY`.
unsafe impl<G: Group + Send + Sync> Send for Seat<G> where G::Task: Send + Sync {}
// SAFETY: as above.
unsafe impl<G: Group + Send + Sync> Sync for Seat<G> where G::Task: Send + Sync {}

const NOBODY: usize = 0;

/// The number of a queue that is to get one.
const UNNUMBERED: usize = usize::MAX;
/// The number of the next that gets one.
static NEXT: AtomicUsize = AtomicUsize::new(1);

impl<G: Group> Seat<G> {
    pub const fn new() -> Seat<G> {
        Seat {
            queue: AtomicUsize::new(NOBODY),
            node: UnsafeCell::new(Node::new(None, None, 0, 0)),
        }
    }
}

impl<G: Group> Default for Seat<G> {
    fn default() -> Self {
        Self::new()
    }
}

type Seated<G> = NonNull<Seat<G>>;

/// The seat of a group, or the top.
type At<G> = Option<Seated<G>>;

/// Some of the groups in a queue.
struct Line<G: Group> {
    first: At<G>,
    last: At<G>,
}

/// Which groups are next to one in a line.
struct Links<G: Group> {
    before: At<G>,
    behind: At<G>,
}

impl<G: Group> Line<G> {
    const EMPTY: Line<G> = Line {
        first: None,
        last: None,
    };
}

impl<G: Group> Clone for Line<G> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<G: Group> Copy for Line<G> {}

impl<G: Group> Links<G> {
    const NONE: Links<G> = Links {
        before: None,
        behind: None,
    };
}

struct Node<G: Group> {
    /// `None` at the top. The group is there as long as it has the seat.
    group: Option<Arc<G>>,
    above: At<G>,
    /// How many groups it is in.
    depth: u32,
    /// How many groups directly below have a seat.
    seats_below: u32,
    /// The group's own tasks that wait.
    tasks: Waiting<G::Task>,
    /// Those of them that give way to the others.
    idlers: Waiting<G::Task>,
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
    /// The group's links in [`RunQueue::busy`], if any are.
    among_busy: Links<G>,
    /// What the group weighed here when that was last counted, and those
    /// directly below together.
    counted: u64,
    below_counted: u64,
    /// The groups directly below with waiting tasks.
    below: Line<G>,
    /// The group's links among those, if it has any.
    among_waiting: Links<G>,
    /// Where the group is among those it competes with.
    position: u64,
    /// The number of the timeline here.
    timeline: u64,
    /// The position of whoever is furthest behind here.
    floor: u64,
}

impl<G: Group> Node<G> {
    const fn new(group: Option<Arc<G>>, above: At<G>, depth: u32, timeline: u64) -> Node<G> {
        Node {
            group,
            above,
            depth,
            seats_below: 0,
            tasks: Waiting::new(),
            idlers: Waiting::new(),
            passed_over: None,
            count: 0,
            weight: 0,
            waiting: 0,
            own_busy: 0,
            busy: 0,
            among_busy: Links::NONE,
            counted: 0,
            below_counted: 0,
            below: Line::EMPTY,
            among_waiting: Links::NONE,
            position: 0,
            timeline,
            floor: 0,
        }
    }

    fn among_busy(&mut self) -> &mut Links<G> {
        &mut self.among_busy
    }

    fn among_waiting(&mut self) -> &mut Links<G> {
        &mut self.among_waiting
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

/// The number of the next timeline that a group gets. Those before it are for
/// the tops of the queues.
static NEXT_TIMELINE: AtomicU64 = AtomicU64::new(1 << 32);

/// A task counts in the queue from when it [joins](RunQueue::join) until it
/// [leaves](RunQueue::leave), whether it waits or runs. The caller says
/// which group a task is in, the same each time, with `None` for the root.
pub struct RunQueue<G: Group> {
    cpu: u32,
    /// What the seats know the queue by.
    number: usize,
    top: Node<G>,
    /// The groups with busy tasks, in no order, and how many those are.
    busy: Line<G>,
    busy_groups: usize,
    /// Which of those is the next to be counted anew, and which the next to be
    /// looked through for a task to move, unless that is the first.
    to_count: At<G>,
    to_look: At<G>,
}

// SAFETY: the queue has a reference to every group whose seat it has, and those
// to each of their tasks that waits.
unsafe impl<G: Group + Send + Sync> Send for RunQueue<G> where G::Task: Send + Sync {}

impl<G: Group> RunQueue<G> {
    /// The queue of `cpu`.
    pub const fn new(cpu: u32) -> RunQueue<G> {
        RunQueue {
            cpu,
            number: UNNUMBERED,
            top: Node::new(None, None, 0, cpu as u64),
            busy: Line::EMPTY,
            busy_groups: 0,
            to_count: None,
            to_look: None,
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

    fn node(&self, at: At<G>) -> &Node<G> {
        match at {
            // SAFETY: as in `node_mut`, and nobody changes a node of a queue
            // that is borrowed.
            Some(at) => unsafe { &*at.as_ref().node.get() },
            None => &self.top,
        }
    }

    fn node_mut(&mut self, at: At<G>) -> &mut Node<G> {
        match at {
            // SAFETY: a seat that the queue has is there, as its node keeps the
            // group. The node is the queue's, which the caller has to itself,
            // and only one at a time.
            Some(at) => unsafe { &mut *at.as_ref().node.get() },
            None => &mut self.top,
        }
    }

    /// Whether this queue has `seat`.
    #[inline]
    fn has(&self, seat: &Seat<G>) -> bool {
        seat.queue.load(Ordering::Relaxed) == self.number
    }

    /// Where `group` is, which may be new here.
    #[inline]
    fn place(&mut self, group: Option<&Arc<G>>) -> At<G> {
        let group = group?;
        let seat = group.seat(self.cpu);
        if !self.has(seat) {
            self.take_seats(group);
        }
        Some(NonNull::from(seat))
    }

    /// Where `group` is, if it is not new here.
    fn known_place(&self, group: &G) -> At<G> {
        let seat = group.seat(self.cpu);
        self.has(seat).then(|| NonNull::from(seat))
    }

    /// Takes the seats of `group` and of the groups above that have none here.
    /// There is no greatest depth, so this does not call itself for them.
    #[cold]
    fn take_seats(&mut self, group: &Arc<G>) {
        if self.number == UNNUMBERED {
            self.number = NEXT.fetch_add(1, Ordering::Relaxed);
        }
        let mut new = 0;
        let mut depth = 0;
        for group in iter::successors(Some(group), |group| group.above()) {
            if let Some(known) = self.known_place(group) {
                depth = self.node(Some(known)).depth;
                break;
            }
            let queue = &group.seat(self.cpu).queue;
            let (acquire, relaxed) = (Ordering::Acquire, Ordering::Relaxed);
            let was = queue.compare_exchange(NOBODY, self.number, acquire, relaxed);
            assert!(was.is_ok(), "another queue has the group's seat");
            new += 1;
        }
        let groups = iter::successors(Some(group), |group| group.above());
        for (group, depth) in groups.zip((depth + 1..=depth + new).rev()) {
            let above = group.above().map(|above| above.seat(self.cpu).into());
            let timeline = NEXT_TIMELINE.fetch_add(1, Ordering::Relaxed);
            let node = Node::new(Some(group.clone()), above, depth, timeline);
            *self.node_mut(Some(group.seat(self.cpu).into())) = node;
        }
        let groups = iter::successors(Some(group), |group| group.above());
        for group in groups.take(new as usize) {
            let above = group.above().map(|above| above.seat(self.cpu).into());
            self.node_mut(above).seats_below += 1;
        }
    }

    /// Adds the group at `at` to the end of `line`, which its `links` are for.
    #[inline]
    fn link(
        &mut self,
        line: Line<G>,
        links: impl Fn(&mut Node<G>) -> &mut Links<G>,
        at: Seated<G>,
    ) -> Line<G> {
        *links(self.node_mut(Some(at))) = Links {
            before: line.last,
            behind: None,
        };
        if line.last.is_some() {
            links(self.node_mut(line.last)).behind = Some(at);
        }
        Line {
            first: line.first.or(Some(at)),
            last: Some(at),
        }
    }

    /// Takes the group at `at` out of `line`, which its `links` are for.
    #[inline]
    fn unlink(
        &mut self,
        mut line: Line<G>,
        links: impl Fn(&mut Node<G>) -> &mut Links<G>,
        at: Seated<G>,
    ) -> Line<G> {
        let own = links(self.node_mut(Some(at)));
        let Links { before, behind } = mem::replace(own, Links::NONE);
        match before {
            Some(_) => links(self.node_mut(before)).behind = behind,
            None => line.first = behind,
        }
        match behind {
            Some(_) => links(self.node_mut(behind)).before = before,
            None => line.last = before,
        }
        line
    }

    /// `task` of `group` comes to this CPU to run.
    pub fn join(&mut self, group: Option<&Arc<G>>, task: &G::Task) {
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
    pub fn turn_busy(&mut self, group: Option<&Arc<G>>, task: &G::Task) {
        let at = self.place(group);
        self.count_busy(at, task, true);
    }

    /// Counts `task` of the group at `at` among the busy ones, or no more.
    fn count_busy(&mut self, mut at: At<G>, task: &G::Task, is: bool) {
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
    fn set_busy(&mut self, at: Seated<G>, is: bool) {
        if is {
            self.busy = self.link(self.busy, Node::among_busy, at);
            self.busy_groups += 1;
            return;
        }
        let behind = self.node(Some(at)).among_busy.behind;
        for next in [&mut self.to_count, &mut self.to_look] {
            if *next == Some(at) {
                *next = behind;
            }
        }
        self.busy = self.unlink(self.busy, Node::among_busy, at);
        self.busy_groups -= 1;
    }

    /// Counts what the group at `at` weighs here now in what is above it.
    fn count_weight(&mut self, at: Seated<G>) {
        let weight = self.weight(at);
        let node = self.node_mut(Some(at));
        let counted = mem::replace(&mut node.counted, weight);
        let above = node.above;
        let above = self.node_mut(above);
        above.below_counted = above.below_counted - counted + weight;
    }

    /// `task` of `group`, which does not wait, has nothing to run any more,
    /// or not here.
    pub fn leave(&mut self, group: Option<&Arc<G>>, task: &G::Task) {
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
    pub fn push(&mut self, group: Option<&Arc<G>>, task: Arc<G::Task>) {
        let mut at = self.place(group);
        let node = self.node_mut(at);
        match task.gives_way() {
            false => {
                let position = task.standing().position();
                node.tasks.push(task, position);
            }
            true => node.idlers.push(task, 0),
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
                let line = self.node(at).below;
                self.node_mut(at).below = self.link(line, Node::among_waiting, here);
            }
        }
    }

    /// One task of the group at `at` waits no more.
    fn unqueue(&mut self, mut at: At<G>) {
        loop {
            let node = self.node_mut(at);
            node.waiting -= 1;
            let last = node.waiting == 0;
            let Some(here) = at else {
                return;
            };
            at = node.above;
            if last {
                let line = self.node(at).below;
                self.node_mut(at).below = self.unlink(line, Node::among_waiting, here);
            }
        }
    }

    /// The position furthest behind at `at` among those that wait, with the
    /// group it is, or `None` for the own tasks. Those that give way do not
    /// compete.
    fn furthest_behind(&self, at: At<G>) -> Option<(u64, At<G>)> {
        let node = self.node(at);
        let mut found = node.tasks.first().map(|position| (position, None));
        let mut below = node.below.first;
        while below.is_some() {
            let node = self.node(below);
            if found.is_none_or(|(first, _)| behind(node.position, first)) {
                found = Some((node.position, below));
            }
            below = node.among_waiting.behind;
        }
        found
    }

    /// The task that runs next, at `now` in nanoseconds.
    pub fn pop(&mut self, now: u64) -> Option<Arc<G::Task>> {
        let mut at = None;
        loop {
            let first = self.furthest_behind(at);
            let node = self.node_mut(at);
            let first = first.filter(|_| !node.is_overdue(now));
            let Some((position, below)) = first else {
                let task = node.idlers.pop()?;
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
    pub fn charge(&mut self, group: Option<&Arc<G>>, task: &G::Task, nanos: u64) {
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
        (group, task): (Option<&Arc<G>>, &G::Task),
        (others, other): (Option<&Arc<G>>, &G::Task),
    ) -> bool {
        let find = |group: Option<&Arc<G>>| self.known_place(group?);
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
        !behind(theirs.1, own.1)
    }

    /// Lets others go before `task` of `group`, which runs here: those of its
    /// group as if it had run for `nanos`, and whoever else is next.
    pub fn give_turn(&mut self, group: Option<&Arc<G>>, task: &G::Task, nanos: u64) {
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
    pub fn count(&self, group: &G) -> u32 {
        let at = self.known_place(group);
        at.map_or(0, |at| self.node(Some(at)).count)
    }

    /// `task`, which waited in the group at `at`, is taken from there. It
    /// leaves the queue.
    fn taken(&mut self, at: At<G>, task: Arc<G::Task>) -> Arc<G::Task> {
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
    fn take_from(&mut self, at: At<G>, fits: impl Fn(&G::Task) -> bool) -> Option<Arc<G::Task>> {
        let node = self.node_mut(at);
        let task = node.tasks.take(&fits);
        let task = task.or_else(|| node.idlers.take(&fits))?;
        Some(self.taken(at, task))
    }

    /// The top and every group with waiting tasks, a group before those in it.
    fn waiting(&self) -> impl Iterator<Item = At<G>> + '_ {
        iter::successors(Some(None), |&at| self.next_waiting(at).map(Some))
    }

    /// The group after the one at `at` in [`RunQueue::waiting`].
    fn next_waiting(&self, mut at: At<G>) -> At<G> {
        let node = self.node(at);
        if node.below.first.is_some() {
            return node.below.first;
        }
        while at.is_some() {
            let node = self.node(at);
            if node.among_waiting.behind.is_some() {
                return node.among_waiting.behind;
            }
            at = node.above;
        }
        None
    }

    /// Takes a waiting task that `fits`, for another CPU that has none, and
    /// one that gives way only if there is no other. It leaves the queue.
    pub fn steal(&mut self, fits: impl Fn(&G::Task) -> bool) -> Option<Arc<G::Task>> {
        let waits = |at: &At<G>| self.node(*at).tasks.iter().any(&fits);
        let idles = |at: &At<G>| self.node(*at).idlers.iter().any(&fits);
        let found = self.waiting().find(waits);
        let found = found.or_else(|| self.waiting().find(idles))?;
        self.take_from(found, fits)
    }

    /// A waiting task that `is`, which stays in the queue.
    pub fn find(&self, is: impl Fn(&G::Task) -> bool) -> Option<&G::Task> {
        self.waiting().find_map(|at| {
            let node = self.node(at);
            let mut own = node.tasks.iter().chain(node.idlers.iter());
            own.find(|task| is(task))
        })
    }

    /// Takes `task` of `group`, if it waits. It leaves the queue.
    pub fn remove(&mut self, group: Option<&Arc<G>>, task: &G::Task) -> Option<Arc<G::Task>> {
        let at = self.place(group);
        let node = self.node_mut(at);
        let found = node.tasks.remove(task);
        let found = found.or_else(|| node.idlers.remove(task))?;
        Some(self.taken(at, found))
    }

    /// What the busy tasks here weigh, those of a group as much as the group
    /// does here. That also changes with its tasks on other CPUs, and is as it
    /// was at one of the last looks if there are many groups.
    pub fn load(&mut self) -> u64 {
        for _ in 0..self.busy_groups.min(GROUPS_AT_ONCE) {
            let Some(at) = self.to_count.or(self.busy.first) else {
                break;
            };
            self.to_count = self.node(Some(at)).among_busy.behind;
            self.count_weight(at);
        }
        self.level(None)
    }

    /// What competes at `at` weighs.
    fn level(&self, at: At<G>) -> u64 {
        let node = self.node(at);
        node.own_busy * LOAD_UNIT + node.below_counted
    }

    /// What the group at `at` weighs here.
    fn weight(&self, at: Seated<G>) -> u64 {
        let node = self.node(Some(at));
        let Some(group) = node.group.as_ref().filter(|_| node.busy > 0) else {
            return 0;
        };
        let share = group.share();
        let (shares, parts) = share.part(node.busy, &share.busy);
        shares * LOAD_UNIT / parts
    }

    /// What `shares` of a busy task of the group at `at` add to the load.
    fn task_load(&self, mut at: At<G>, shares: u32) -> u64 {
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
    /// `load`, of the first few in each group and not the next one if there is
    /// another. It leaves the queue. With many groups it looks at some of them,
    /// and at others the next time.
    pub fn take_lighter(
        &mut self,
        load: u64,
        fits: impl Fn(&G::Task) -> bool,
    ) -> Option<Arc<G::Task>> {
        const LOOKS_AT: usize = 32;
        type Rank = (u64, Option<Id>);
        let groups = self.busy_groups.min(GROUPS_AT_ONCE);
        let mut next = self.to_look;
        let some = iter::from_fn(|| {
            let at = next.or(self.busy.first)?;
            next = self.node(Some(at)).among_busy.behind;
            Some(Some(at))
        });
        let mut found: Option<(Rank, At<G>, NonNull<G::Task>)> = None;
        for at in iter::once(None).chain(some.take(groups)) {
            let id = self.node(at).group.as_ref().map(|group| group.id());
            // Most weigh the same.
            let mut last = None;
            for task in self.node(at).tasks.iter().take(LOOKS_AT) {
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
                    found = Some((rank, at, NonNull::from(task)));
                }
            }
        }
        self.to_look = next;
        let (_, at, found) = found?;
        // SAFETY: it waits here, and nothing changed since.
        let found = unsafe { found.as_ref() };
        let task = self.node_mut(at).tasks.remove(found)?;
        Some(self.taken(at, task))
    }

    /// Lets go of `group`, which has no task and no group below it. The caller
    /// drops what this returns once others need not wait for it.
    pub fn forget(&mut self, group: &G) -> Option<Arc<G>> {
        let at = self.known_place(group)?;
        let node = self.node_mut(Some(at));
        let is_empty = node.count == 0 && node.seats_below == 0;
        assert!(is_empty, "a group in use is let go");
        let (group, above) = (node.group.take(), node.above);
        self.node_mut(above).seats_below -= 1;
        let seat = group.as_ref().map(|group| &group.seat(self.cpu).queue);
        seat.inspect(|queue| queue.store(NOBODY, Ordering::Release));
        group
    }
}
