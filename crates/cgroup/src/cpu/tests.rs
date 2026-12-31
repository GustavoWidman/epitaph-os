use core::{
    cell::{Cell, RefCell},
    sync::atomic::{AtomicU64, Ordering},
};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
    vec::Vec,
};

use abi::Errno;

use sorted::{Member, Place, Turn};

use super::{Task as _, *};
use crate::Id;

struct Shared {
    id: Id,
    above: Option<G>,
    share: Share,
}

type G = Arc<Shared>;

impl Group for Shared {
    fn id(&self) -> Id {
        self.id
    }

    /// No two groups of a test have one ID, and the first is 2.
    fn slot(&self) -> Slot {
        Slot::new(self.id as u32 - 1).unwrap()
    }

    fn above(&self) -> Option<&Arc<Shared>> {
        self.above.as_ref()
    }

    fn share(&self) -> &Share {
        &self.share
    }
}

fn group(id: Id, above: Option<&G>, weight: u32) -> G {
    Arc::new(Shared {
        id,
        above: above.cloned(),
        share: Share::new(weight * TASK_SHARES / 100),
    })
}

const MS: u64 = 1_000_000;

struct Task {
    group: Option<G>,
    number: usize,
    /// How long it runs before it waits for something, and how long that
    /// takes.
    burst: u64,
    rest: u64,
    gives_way: bool,
    shares: u32,
    standing: Standing,
    /// The CPUs it may run on, a bit for each.
    cpus: AtomicU64,
    place: Place<Task, Turn>,
}

// SAFETY: the place is the task's own.
unsafe impl Member for Task {
    type Key = Turn;

    fn place(&self) -> &Place<Task, Turn> {
        &self.place
    }
}

impl super::Task for Task {
    fn standing(&self) -> &Standing {
        &self.standing
    }

    fn shares(&self) -> u32 {
        self.shares
    }

    fn is_busy(&self) -> bool {
        self.burst == u64::MAX && !self.gives_way
    }

    fn gives_way(&self) -> bool {
        self.gives_way
    }

    fn cpus(&self) -> u64 {
        self.cpus.load(Ordering::Relaxed)
    }
}

fn busy(group: Option<&G>, number: usize) -> Task {
    Task {
        group: group.cloned(),
        number,
        burst: u64::MAX,
        rest: 0,
        gives_way: false,
        shares: TASK_SHARES,
        standing: Standing::new(),
        cpus: AtomicU64::new(u64::MAX),
        place: Place::new(),
    }
}

fn nice(nice: i32, number: usize) -> Task {
    Task {
        shares: shares(nice),
        ..busy(None, number)
    }
}

fn idler(group: Option<&G>, number: usize) -> Task {
    Task {
        gives_way: true,
        ..busy(group, number)
    }
}

type Queue = RunQueue<Shared, Task>;

/// `task`, which may run on `cpus` alone, a bit for each.
fn on(cpus: u64, task: Task) -> Arc<Task> {
    task.cpus.store(cpus, Ordering::Relaxed);
    Arc::new(task)
}

/// Whether a task may run on `cpu`.
fn fits(cpu: usize) -> impl Fn(&Task) -> bool {
    move |task| task.cpus.load(Ordering::Relaxed) & 1 << cpu != 0
}

/// Makes room in `queue` for `groups`.
fn grow<'a>(queue: &mut Queue, groups: impl IntoIterator<Item = &'a G>) {
    let most = groups.into_iter().map(|group| group.slot()).max();
    while let Some(blocks) = most.and_then(|most| queue.lacks(most)) {
        queue.grow(&mut Room::new(blocks));
    }
}

fn add(queue: &mut Queue, task: Arc<Task>) {
    let groups = core::iter::successors(task.group.as_ref(), |group| group.above.as_ref());
    grow(queue, groups);
    queue.join(task.group.as_ref(), &task);
    queue.push(task.group.clone().as_ref(), task);
}

/// Runs `tasks` on one CPU for `time` with slices of 10 ms, or 1 ms for those
/// that give way, and returns how long each ran.
fn run(queue: &mut Queue, tasks: Vec<Task>, time: u64) -> Vec<u64> {
    let mut ran = std::vec![0; tasks.len()];
    let mut asleep: Vec<(u64, Arc<Task>)> = Vec::new();
    let mut left: Vec<u64> = tasks.iter().map(|task| task.burst).collect();
    for task in tasks {
        add(queue, Arc::new(task));
    }
    let mut now = 0;
    while now < time {
        let due = asleep.extract_if(.., |(at, _)| *at <= now);
        for (_, task) in due {
            add(queue, task);
        }
        let Some(task) = queue.pop(now) else {
            now += MS;
            continue;
        };
        let group = task.group.clone();
        let slice = if task.gives_way { MS } else { 10 * MS };
        let span = left[task.number].min(slice);
        now += span;
        ran[task.number] += span;
        left[task.number] -= span;
        queue.charge(group.as_ref(), &task, span);
        if left[task.number] == 0 {
            left[task.number] = task.burst;
            queue.leave(group.as_ref(), &task);
            asleep.push((now + task.rest, task));
        } else {
            queue.push(group.as_ref(), task);
        }
    }
    ran
}

/// Fails unless `ran` is shared as `parts`, but for a slice or two.
#[track_caller]
fn shared(ran: &[u64], parts: &[u64]) {
    let (time, all): (u64, u64) = (ran.iter().sum(), parts.iter().sum());
    for (&ran, &part) in ran.iter().zip(parts) {
        let due = time * part / all;
        assert!(ran.abs_diff(due) <= 25 * MS, "{ran} of {time}, not {due}");
    }
}

#[test]
fn tasks_outside_groups_take_turns() {
    let mut queue = Queue::new(0);
    for number in 0..3 {
        add(&mut queue, Arc::new(busy(None, number)));
    }
    assert_eq!((queue.len(), queue.load()), (3, 3 << 20));
    for turn in 0..7 {
        let task = queue.pop(0).unwrap();
        assert_eq!(task.number, turn % 3);
        queue.charge(None, &task, 10 * MS);
        queue.push(None, task);
    }
    for _ in 0..3 {
        let task = queue.pop(0).unwrap();
        queue.leave(None, &task);
    }
    assert!(queue.is_empty() && queue.pop(0).is_none());
    assert_eq!(queue.load(), 0);
}

#[test]
fn nice_values_share_a_cpu() {
    let tasks = std::vec![nice(0, 0), nice(5, 1), nice(0, 2), nice(-5, 3)];
    let ran = run(&mut Queue::new(0), tasks, 10_000 * MS);
    shared(&ran, &[1024, 335, 1024, 3121]);
    // The least of all gets a slice in 69.
    let ran = run(
        &mut Queue::new(0),
        std::vec![nice(0, 0), nice(19, 1)],
        10_000 * MS,
    );
    shared(&ran, &[1024, 15]);
}

/// Adds `task` next to `other`, which runs, and reports whether it goes
/// first.
fn comes_before(queue: &mut Queue, task: &Arc<Task>, other: &Task) -> bool {
    add(queue, task.clone());
    queue.lag((task.group.as_ref(), task), (other.group.as_ref(), other)) >= 0
}

#[test]
fn whoever_had_less_than_its_part_goes_first() {
    let mut queue = Queue::new(0);
    let hog = Arc::new(busy(None, 0));
    add(&mut queue, hog.clone());
    queue.pop(0).unwrap();
    queue.charge(None, &hog, 50 * MS);
    let naps = Arc::new(busy(None, 1));
    for _ in 0..20 {
        // It slept while the other ran.
        assert!(comes_before(&mut queue, &naps, &hog));
        queue.push(None, hog.clone());
        assert_eq!(queue.pop(0).unwrap().number, 1);
        queue.charge(None, &naps, MS);
        queue.leave(None, &naps);
        assert_eq!(queue.pop(0).unwrap().number, 0);
        queue.charge(None, &hog, MS);
    }
    // Once it had more, sleeping for a moment does not help.
    assert!(comes_before(&mut queue, &naps, &hog));
    queue.push(None, hog.clone());
    queue.pop(0).unwrap();
    queue.charge(None, &naps, 5 * MS);
    queue.leave(None, &naps);
    queue.pop(0).unwrap();
    queue.charge(None, &hog, 2 * MS);
    assert!(!comes_before(&mut queue, &naps, &hog));
    queue.charge(None, &hog, 3 * MS);
    assert!(queue.lag((None, &naps), (None, &hog)) >= 0);
}

#[test]
fn groups_decide_who_goes_first_between_their_tasks() {
    let (a, b) = (group(2, None, 100), group(3, None, 100));
    let low = group(4, Some(&a), 100);
    let mut queue = Queue::new(0);
    let hog = Arc::new(busy(Some(&low), 0));
    let other = Arc::new(busy(Some(&a), 1));
    for task in [&hog, &other] {
        add(&mut queue, task.clone());
        queue.remove(task.group.as_ref(), task).unwrap();
        queue.join(task.group.as_ref(), task);
    }
    queue.charge(Some(&low), &hog, 10 * MS);
    // One of `a` had nothing yet, and neither had `b`.
    assert!(queue.lag((Some(&a), &other), (Some(&low), &hog)) >= 0);
    let fresh = Arc::new(busy(Some(&b), 2));
    assert!(comes_before(&mut queue, &fresh, &hog));
    queue.charge(Some(&b), &fresh, 11 * MS);
    assert!(queue.lag((Some(&b), &fresh), (Some(&low), &hog)) < 0);
    assert!(queue.lag((Some(&low), &hog), (Some(&b), &fresh)) >= 0);
}

#[test]
fn a_task_takes_its_lead_to_another_queue() {
    let mut queues = [Queue::new(0), Queue::new(1)];
    let (first, second) = (Arc::new(busy(None, 0)), Arc::new(busy(None, 1)));
    add(&mut queues[0], first.clone());
    add(&mut queues[0], second.clone());
    queues[0].pop(0).unwrap();
    queues[0].charge(None, &first, 7 * MS);
    queues[0].leave(None, &first);
    let hog = Arc::new(busy(None, 2));
    add(&mut queues[1], hog.clone());
    queues[1].pop(0).unwrap();
    queues[1].charge(None, &hog, 100 * MS);
    assert!(!comes_before(&mut queues[1], &first, &hog));
    queues[1].charge(None, &hog, 7 * MS);
    assert!(queues[1].lag((None, &first), (None, &hog)) >= 0);
    // Half the weight makes the lead twice as long.
    let first = queues[1].remove(None, &first).unwrap();
    queues[0].join(None, &first);
    queues[0].charge(None, &first, 4 * MS);
    queues[0].leave(None, &first);
    first.standing.reweigh(1024, 512);
    queues[0].join(None, &first);
    queues[0].push(None, first);
    assert_eq!(queues[0].pop(0).unwrap().number, 1);
    queues[0].charge(None, &second, 7 * MS);
    queues[0].push(None, second.clone());
    assert_eq!(queues[0].pop(0).unwrap().number, 1);
    queues[0].charge(None, &second, 2 * MS);
    queues[0].push(None, second);
    assert_eq!(queues[0].pop(0).unwrap().number, 0);
}

#[test]
fn giving_a_turn_lets_the_others_run() {
    let a = group(2, None, 100);
    let mut queue = Queue::new(0);
    for number in 0..4 {
        let group = (number == 3).then_some(&a);
        add(&mut queue, Arc::new(busy(group, number)));
    }
    let mut turns = Vec::new();
    for _ in 0..8 {
        let task = queue.pop(0).unwrap();
        turns.push(task.number);
        let group = task.group.clone();
        queue.charge(group.as_ref(), &task, 1000);
        queue.give_turn(group.as_ref(), &task, 4 * MS);
        queue.push(group.as_ref(), task);
    }
    turns[..4].sort();
    turns[4..].sort();
    assert_eq!(turns, [0, 1, 2, 3, 0, 1, 2, 3]);
}

#[test]
fn the_heaviest_that_fits_moves() {
    let mut queue = Queue::new(0);
    for (number, value) in [5, -5, 0, 0].into_iter().enumerate() {
        add(&mut queue, Arc::new(nice(value, number)));
    }
    assert_eq!(queue.load(), (335 + 3121 + 2048) << 10);
    let taken = queue.take_lighter(3121 << 10, |_| true).unwrap();
    assert_eq!(shares(0), taken.shares);
    assert_eq!(queue.take_lighter(336 << 10, |_| true).unwrap().number, 0);
    assert!(queue.take_lighter(336 << 10, |_| true).is_none());
}

#[test]
fn weights_share_a_cpu() {
    let (a, b) = (group(2, None, 100), group(3, None, 300));
    let mut tasks: Vec<Task> = (0..3).map(|number| busy(Some(&a), number)).collect();
    tasks.push(busy(Some(&b), 3));
    tasks.push(busy(None, 4));
    let ran = run(&mut Queue::new(0), tasks, 10_000 * MS);
    // However many tasks a group has; one outside weighs 100.
    shared(&ran, &[1, 1, 1, 9, 3]);
}

#[test]
fn a_group_shares_what_the_one_above_gets() {
    let (a, b) = (group(2, None, 100), group(3, None, 100));
    let (low, high) = (group(4, Some(&a), 100), group(5, Some(&a), 400));
    let tasks = std::vec![
        busy(Some(&low), 0),
        busy(Some(&high), 1),
        busy(Some(&b), 2),
        // Own tasks of a group compete with those below it.
        busy(Some(&a), 3),
    ];
    let ran = run(&mut Queue::new(0), tasks, 10_000 * MS);
    shared(&ran, &[1, 4, 6, 1]);
}

#[test]
fn sleeping_saves_nothing_up() {
    let (a, b) = (group(2, None, 100), group(3, None, 100));
    let mut queue = Queue::new(0);
    run(&mut queue, std::vec![busy(Some(&a), 0)], 5_000 * MS);
    // `a` ran alone for long. `b`, which comes now, owes it nothing and
    // gets no more than its half.
    let task = queue.pop(0).unwrap();
    queue.leave(Some(&a), &task);
    let ran = run(
        &mut queue,
        std::vec![busy(Some(&a), 0), busy(Some(&b), 1)],
        1_000 * MS,
    );
    shared(&ran, &[1, 1]);
}

#[test]
fn a_group_that_sleeps_often_gets_no_more_than_its_part() {
    let light = group(2, None, 1);
    let mut queue = Queue::new(0);
    let naps = Task {
        burst: 5 * MS,
        rest: MS,
        ..busy(Some(&light), 1)
    };
    let ran = run(&mut queue, std::vec![busy(None, 0), naps], 10_000 * MS);
    assert!(ran[1] <= 10_000 * MS / 50, "{} of 10 s", ran[1] / MS);
}

#[test]
fn a_group_weighs_where_its_tasks_are() {
    let (a, b) = (group(2, None, 100), group(3, None, 100));
    let mut queues = [Queue::new(0), Queue::new(0)];
    // Three of the tasks of `a` are elsewhere.
    for number in 0..3 {
        add(&mut queues[1], Arc::new(busy(Some(&a), number)));
    }
    let tasks = std::vec![busy(Some(&a), 0), busy(Some(&b), 1)];
    let ran = run(&mut queues[0], tasks, 5_000 * MS);
    shared(&ran, &[1, 4]);
    // `a` and `b` together weigh two tasks.
    assert_eq!(queues[0].load() + queues[1].load(), 2 << 20);
}

#[test]
fn moving_the_load_moves_what_fits() {
    let (light, heavy) = (group(2, None, 50), group(3, None, 400));
    let mut queue = Queue::new(0);
    for (at, number) in [(&light, 0), (&light, 1), (&heavy, 2), (&heavy, 3)] {
        add(&mut queue, Arc::new(busy(Some(at), number)));
    }
    let number = |task: Option<Arc<Task>>| task.map(|task| task.number);
    let unit = 1 << 20;
    assert_eq!(queue.load(), unit * 9 / 2);
    assert_eq!(number(queue.take_lighter(unit / 4, |_| true)), None);
    let taken = queue.take_lighter(unit * 3, |task| task.number != 3);
    assert_eq!(number(taken), Some(2));
    assert_eq!(number(queue.take_lighter(unit, |_| true)), Some(1));
    assert!(queue.steal(|_| true).is_some());
    assert_eq!(queue.len(), 1);
    assert_eq!(queue.count(&light) + queue.count(&heavy), 1);
}

#[test]
fn only_busy_tasks_are_a_load() {
    let a = group(2, None, 100);
    let mut queue = Queue::new(0);
    for at in [None, Some(&a)] {
        let naps = Task {
            burst: MS,
            ..busy(at, 0)
        };
        add(&mut queue, Arc::new(naps));
    }
    assert_eq!(queue.load(), 0);
    assert!(queue.take_lighter(u64::MAX, |_| true).is_none());
    // The one outside runs for longer than anybody thought.
    let naps = queue.pop(0).unwrap();
    let hog = Task {
        standing: Standing::new(),
        ..busy(None, 0)
    };
    queue.turn_busy(None, &hog);
    assert_eq!(queue.load(), 1 << 20);
    queue.leave(None, &hog);
    drop(naps);
    assert_eq!(queue.load(), 0);
    // An idle CPU takes whatever waits.
    assert!(queue.steal(|_| true).is_some());
}

#[test]
fn tasks_that_give_way_get_next_to_nothing() {
    let a = group(2, None, 100);
    for at in [None, Some(&a)] {
        let tasks = std::vec![idler(at, 0), busy(at, 1), idler(at, 2)];
        let ran = run(&mut Queue::new(0), tasks, 10_000 * MS);
        let given = [ran[0], ran[2]].map(|ran| ran / MS);
        assert!(given.iter().sum::<u64>().abs_diff(29) <= 2, "{given:?}");
        assert!(given[0].abs_diff(given[1]) <= 1, "{given:?}");
    }
}

#[test]
fn tasks_that_give_way_do_so_only_in_their_group() {
    let a = group(2, None, 100);
    let tasks = std::vec![idler(Some(&a), 0), busy(None, 1)];
    let ran = run(&mut Queue::new(0), tasks, 10_000 * MS);
    shared(&ran, &[1, 1]);
    // What the others leave is theirs.
    let naps = Task {
        burst: 10 * MS,
        rest: 10 * MS,
        ..busy(None, 1)
    };
    let tasks = std::vec![idler(None, 0), naps];
    let ran = run(&mut Queue::new(0), tasks, 10_000 * MS);
    shared(&ran, &[1, 1]);
}

#[test]
fn an_idle_cpu_takes_tasks_that_give_way_last() {
    let a = group(2, None, 100);
    let mut queue = Queue::new(0);
    add(&mut queue, Arc::new(idler(None, 0)));
    add(&mut queue, Arc::new(busy(Some(&a), 1)));
    assert_eq!(queue.load(), 1 << 20);
    let stolen = [(); 3].map(|()| queue.steal(|_| true).map(|task| task.number));
    assert_eq!(stolen, [Some(1), Some(0), None]);
    assert_eq!(queue.count(&a), 0);
}

#[test]
fn a_task_is_found_in_its_group_and_a_group_is_let_go() {
    let (a, b) = (group(2, None, 100), group(3, None, 100));
    let mut queue = Queue::new(0);
    let task = Arc::new(busy(Some(&a), 7));
    add(&mut queue, task.clone());
    grow(&mut queue, [&b]);
    assert!(queue.remove(Some(&b), &task).is_none());
    let found = queue.remove(Some(&a), &task);
    drop(task);
    assert_eq!(found.map(|task| task.number), Some(7));
    assert!(queue.is_empty());
    queue.forget(&a);
    queue.forget(&b);
    assert_eq!((Arc::strong_count(&a), Arc::strong_count(&b)), (1, 1));
}

#[test]
fn numbers_of_the_files() {
    let mut settings = Settings::DEFAULT;
    assert_eq!((settings.weight(), settings.nice()), (100, 0));
    // As Linux answers, which rounds to what it keeps.
    for (text, weight, nice) in [
        ("1", 1, 19),
        ("2", 2, 18),
        ("3", 3, 16),
        ("50", 50, 3),
        ("150", 150, -2),
        ("9999", 9999, -20),
        ("0x20", 32, 5),
    ] {
        settings.set_weight(text).unwrap();
        assert_eq!((settings.weight(), settings.nice()), (weight, nice));
    }
    for (text, error) in [
        ("0", Errno::ERANGE),
        ("10001", Errno::ERANGE),
        ("-1", Errno::EINVAL),
        ("x", Errno::EINVAL),
    ] {
        assert_eq!(settings.set_weight(text), Err(error));
    }
    for (text, weight) in [("-20", 8668), ("-7", 479), ("1", 80), ("19", 1)] {
        settings.set_nice(text).unwrap();
        assert_eq!(settings.weight(), weight);
        assert_eq!(settings.nice(), text.parse().unwrap());
    }
    assert_eq!(settings.set_nice("20"), Err(Errno::ERANGE));
    assert_eq!(settings.set_nice("-21"), Err(Errno::ERANGE));

    let mut limit = Limit::NONE;
    for (text, line) in [
        ("50000", "50000 100000\n"),
        ("1000 1000", "1000 1000\n"),
        ("max", "max 1000\n"),
        ("18446744073709551615 100000", "max 100000\n"),
        ("5000  20000 1", "5000 20000\n"),
        ("17592186044415", "17592186044415 20000\n"),
    ] {
        limit = limit.parse(text).unwrap();
        assert_eq!(limit.line(), line);
    }
    for text in [
        "",
        "x",
        "999",
        "5 x",
        "-1",
        "0x2710",
        "5000 0x2710",
        "1000 1000001",
        "1000 999",
        "max 0",
        "17592186044416",
    ] {
        assert_eq!(limit.parse(text), Err(Errno::EINVAL), "{text:?}");
    }
}

#[test]
fn a_pool_fills_each_period() {
    let mut pool = Pool::new();
    let limit = Limit {
        quota: Some(8_000),
        period: 20_000,
    };
    assert!(!pool.set(limit, 100 * MS));
    assert_eq!(pool.take(5 * MS, 100 * MS), 5 * MS);
    assert_eq!(pool.take(5 * MS, 101 * MS), 3 * MS);
    assert_eq!(pool.take(5 * MS, 119 * MS), 0);
    pool.give(MS);
    assert_eq!(pool.take(5 * MS, 119 * MS), MS);
    // The next period, with nothing left over from this one.
    assert_eq!(pool.take(20 * MS, 120 * MS), 8 * MS);
    assert_eq!((pool.periods, pool.throttled_periods), (1, 0));
    // One that nobody used does not count.
    pool.look(141 * MS);
    pool.look(161 * MS);
    assert_eq!(pool.periods, 2);
    // What is given back late does not add to a whole quota.
    pool.give(5 * MS);
    assert_eq!(pool.take(20 * MS, 161 * MS), 8 * MS);
}

#[test]
fn a_pool_counts_what_had_to_stop() {
    let mut pool = Pool::new();
    let limit = Limit {
        quota: Some(5_000),
        period: 20_000,
    };
    pool.set(limit, 0);
    pool.take(5 * MS, 0);
    assert!(!pool.can_release());
    pool.starve(0, 5 * MS);
    pool.starve(1, 8 * MS);
    assert_eq!(pool.end(), 20 * MS);
    assert!(pool.is_starving() && !pool.can_release());
    let before = pool.releases();
    pool.look(20 * MS);
    assert!(pool.can_release());
    assert!(pool.release(20 * MS));
    assert_eq!(pool.releases(), before + 1);
    assert_eq!((pool.periods, pool.throttled_periods), (1, 1));
    assert_eq!(pool.throttled_time, 15 * MS + 12 * MS);
    // Periods that pass while it is stopped count each.
    pool.starve(0, 21 * MS);
    pool.look(85 * MS);
    assert_eq!((pool.periods, pool.throttled_periods), (4, 4));
    // A new limit lets everybody go on.
    assert!(pool.set(Limit::NONE, 90 * MS));
    assert!(!pool.is_starving());
}

#[test]
fn a_pool_goes_on_within_its_period() {
    let limit = Limit {
        quota: Some(8_000),
        period: 20_000,
    };
    let mut old = Pool::new();
    old.set(limit, 0);
    old.take(5 * MS, 0);
    // A CPU still has 2 ms of these.
    let kept = old.kept(2 * MS as i64, 6 * MS);
    assert_eq!((kept.left, kept.end), (5 * MS as i64, Some(20 * MS)));
    let mut new = Pool::new();
    assert_eq!(new.go_on(limit, kept, 9 * MS), 0);
    assert_eq!(new.take(20 * MS, 9 * MS), 5 * MS);
    assert_eq!(new.take(20 * MS, 20 * MS), 8 * MS);
    assert_eq!(new.periods, 1);

    // One that ran on without time, while another waits.
    new.starve(1, 30 * MS);
    let kept = new.kept(-3 * MS as i64, 34 * MS);
    let mut again = Pool::new();
    assert_eq!(again.go_on(limit, kept, 90 * MS), -3 * MS as i64);
    assert!(!again.is_starving());
    // The time in which nobody could run counts for nothing.
    assert_eq!(again.throttled_time, 4 * MS);
    assert_eq!(again.take(MS, 39 * MS), 0);
    assert_eq!(again.take(MS, 90 * MS), MS);
    assert_eq!((again.periods, again.throttled_periods), (2, 0));

    // Without a limit there is nothing but what was counted.
    let mut free = Pool::new();
    assert_eq!(free.go_on(Limit::NONE, Kept { left: 0, ..kept }, 0), 0);
    assert_eq!((free.periods, free.throttled_time), (1, 4 * MS));
}

#[test]
fn a_task_is_found_in_any_group_without_leaving() {
    let a = group(2, None, 100);
    let b = group(3, Some(&a), 100);
    let mut queue = Queue::new(0);
    add(&mut queue, Arc::new(busy(None, 0)));
    add(&mut queue, Arc::new(idler(Some(&a), 1)));
    add(&mut queue, Arc::new(busy(Some(&b), 2)));
    for number in 0..3 {
        let found = queue.find(|task| task.number == number);
        assert_eq!(found.map(|task| task.number), Some(number));
    }
    assert!(queue.find(|task| task.number == 3).is_none());
    assert_eq!(queue.len(), 3);
}

#[test]
fn a_group_can_be_deeper_than_a_stack_would_hold() {
    let mut groups: Vec<G> = Vec::new();
    for id in 2..100_002 {
        let deeper = group(id, groups.last(), 100);
        groups.push(deeper);
    }
    let mut queue = Queue::new(0);
    let task = Arc::new(busy(groups.last(), 7));
    add(&mut queue, task.clone());
    let found = queue.find(|task| task.number == 7);
    assert_eq!(found.map(|task| task.number), Some(7));
    let found = queue.remove(groups.last(), &task);
    assert_eq!(found.map(|task| task.number), Some(7));
    // The deepest first, as the groups of this test hold those above them.
    drop((queue, task));
    while groups.pop().is_some() {}
}

struct Random(u64);

impl Random {
    fn below(&mut self, limit: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 20) % limit
    }

    fn pick<'a, T>(&mut self, of: &'a [T]) -> &'a T {
        &of[self.below(of.len() as u64) as usize]
    }
}

/// The groups of a tree, each above those that come after it, if at all.
fn tree(count: u64, random: &mut Random) -> Vec<G> {
    let mut groups: Vec<G> = Vec::new();
    for id in 2..count + 2 {
        let above = match groups.is_empty() || random.below(3) == 0 {
            true => None,
            false => Some(random.pick(&groups).clone()),
        };
        let weight = 1 + random.below(400) as u32;
        groups.push(group(id as Id, above.as_ref(), weight));
    }
    groups
}

/// What competes in `group` on a CPU with `tasks`, or at the top, and what
/// weighs how much of it, worked out from the tasks alone.
fn level_of(tasks: &[Arc<Task>], groups: &[G], group: Option<&G>) -> u64 {
    let same = |a: Option<&G>, b: Option<&G>| a.map(|it| it.id) == b.map(|it| it.id);
    let own = tasks.iter().filter(|it| same(it.group.as_ref(), group));
    let own: u64 = own.map(|task| u64::from(task.shares)).sum();
    let below = groups.iter().filter(|it| same(it.above.as_ref(), group));
    (own << 10) + below.map(|it| weight_of(tasks, it)).sum::<u64>()
}

fn weight_of(tasks: &[Arc<Task>], group: &G) -> u64 {
    let is_in = |task: &Arc<Task>| {
        let mut at = task.group.as_ref();
        while at.is_some_and(|it| it.id != group.id) {
            at = at.and_then(|it| it.above.as_ref());
        }
        at.is_some()
    };
    let here = tasks.iter().filter(|task| is_in(task));
    let here: u64 = here.map(|task| u64::from(task.shares)).sum();
    if here == 0 {
        return 0;
    }
    let (shares, parts) = group.share.part(here, &group.share.busy);
    (shares << 10) / parts
}

/// What `task`, one of `tasks`, adds to the load.
fn load_of(tasks: &[Arc<Task>], groups: &[G], task: &Task) -> u64 {
    let mut load = u64::from(task.shares) << 10;
    let mut at = task.group.as_ref();
    while let Some(group) = at {
        let level = u128::from(level_of(tasks, groups, at).max(1));
        load = (u128::from(load) * u128::from(weight_of(tasks, group)) / level) as u64;
        at = group.above.as_ref();
    }
    load
}

#[test]
fn the_load_is_what_the_tasks_say() {
    let mut random = Random(0x9e37_79b9_7f4a_7c15);
    for _ in 0..60 {
        let groups = tree(12, &mut random);
        let mut queues = [Queue::new(0), Queue::new(1)];
        let mut tasks: [Vec<Arc<Task>>; 2] = Default::default();
        for number in 0..200 {
            let at = random.below(2) as usize;
            match random.below(5) {
                0 | 1 => {
                    let task = Arc::new(Task {
                        shares: shares(random.below(40) as i32 - 20),
                        ..busy(Some(random.pick(&groups)), number)
                    });
                    tasks[at].push(task.clone());
                    add(&mut queues[at], task);
                }
                2 => {
                    let Some(task) = queues[at].steal(|_| true) else {
                        continue;
                    };
                    tasks[at].retain(|it| !Arc::ptr_eq(it, &task));
                }
                3 => {
                    let weight = 1 + random.below(20_000) as u32;
                    random.pick(&groups).share.set(weight);
                }
                _ => {
                    let load = queues[at].load();
                    assert_eq!(load, level_of(&tasks[at], &groups, None));
                    let most = random.below(load + 2);
                    let loads = tasks[at].iter();
                    let loads = loads.map(|it| (it.number, load_of(&tasks[at], &groups, it)));
                    let loads: BTreeMap<_, _> = loads.collect();
                    let best = loads.values().copied().filter(|&it| it < most).max();
                    let taken = queues[at].take_lighter(most, |_| true);
                    assert_eq!(taken.as_ref().map(|it| loads[&it.number]), best);
                    if let Some(task) = taken {
                        tasks[at].retain(|it| !Arc::ptr_eq(it, &task));
                    }
                }
            }
        }
    }
}

#[test]
fn many_groups_are_looked_at_in_turn() {
    let mut random = Random(1);
    let groups = tree(1000, &mut random);
    let mut queues = [Queue::new(0), Queue::new(1)];
    for (number, group) in groups.iter().enumerate() {
        for queue in &mut queues {
            add(queue, Arc::new(busy(Some(group), number)));
        }
    }
    let last = |task: &Task| task.number == 777;
    let mut looks = (0..).take_while(|_| queues[1].take_lighter(u64::MAX, last).is_none());
    assert!(looks.by_ref().count() <= 1000 / 64);
    // What changed on the other CPU counts here after as many looks.
    for _ in 0..=1000 / 64 {
        queues[0].load();
    }
    let numbered = groups.iter().enumerate();
    let here: Vec<_> = numbered
        .map(|(number, group)| Arc::new(busy(Some(group), number)))
        .collect();
    assert_eq!(queues[0].load(), level_of(&here, &groups, None));
}

/// Whatever happens in a queue, a CPU that one of its tasks may run on is among
/// those that look, and finds one in as many looks as go over the queue once and
/// a part of it twice. One that none may run on learns it as soon.
#[test]
fn a_queue_knows_where_its_tasks_may_run() {
    let mut random = Random(11);
    for round in 0..200 {
        let groups = tree(1 + round % 12, &mut random);
        let mut queue = Queue::new(0);
        grow(&mut queue, &groups);
        let mut list: Vec<Arc<Task>> = Vec::new();
        let some = [0b1, 0b1, 0b1, 0b1, 0b11, 0b1100, 0b10_0000, u64::MAX];
        // Few that may run anywhere, or none, as those hide what is wrong.
        let some = &some[..some.len() - round as usize % 4];
        for number in 0..1500 {
            // Many come at first, and then again.
            let grows = number / 300 % 2 == 0 && random.below(2) == 0;
            let gone = match random.below(if grows { 7 } else { 16 }) {
                0..7 => {
                    let group = match random.below(4) {
                        0 => None,
                        _ => Some(random.pick(&groups)),
                    };
                    let task = Task {
                        gives_way: random.below(3) == 0,
                        ..busy(group, number)
                    };
                    let task = on(*random.pick(some), task);
                    // Some come before others that wait.
                    task.standing.set_position(random.below(1000));
                    list.push(task.clone());
                    let group = task.group.clone();
                    queue.join(group.as_ref(), &task);
                    let position = task.standing.position();
                    let position = position.wrapping_add(random.below(1000));
                    task.standing.set_position(position);
                    queue.push(group.as_ref(), task);
                    None
                }
                7..9 => {
                    let task = queue.pop(number as u64 * MS);
                    assert_eq!(task.is_some(), !list.is_empty());
                    if let Some(task) = &task {
                        queue.leave(task.group.as_ref(), task);
                    }
                    task
                }
                9 if !list.is_empty() => {
                    let task = random.pick(&list).clone();
                    queue.remove(task.group.as_ref(), &task)
                }
                10 => queue.take_lighter(u64::MAX, fits(2 + random.below(5) as usize)),
                11..14 => queue.steal(fits(1 + random.below(6) as usize)),
                14.. if !list.is_empty() => {
                    let task = random.pick(&list);
                    task.cpus.store(*random.pick(some), Ordering::Relaxed);
                    queue.rebind(task);
                    None
                }
                _ => None,
            };
            if let Some(gone) = gone {
                list.retain(|it| !Arc::ptr_eq(it, &gone));
                // It waits no more, so this changes nothing.
                queue.rebind(&gone);
            }
            assert_eq!(queue.len(), list.len());
            let all = list.iter().fold(0, |all, it| all | it.cpus());
            assert_eq!(all & !queue.reach(), 0, "a CPU does not know of a task");
        }
        for cpu in 1..8 {
            loop {
                let waits = list.iter().any(|it| fits(cpu)(it));
                let most = 2 * list.len().div_ceil(LOOKS_AT) + 2;
                let task = (0..most).find_map(|_| {
                    let looks = queue.reach() & 1 << cpu != 0;
                    looks.then(|| queue.steal(fits(cpu))).flatten()
                });
                assert_eq!(task.is_some(), waits);
                let Some(task) = task else {
                    assert_eq!(queue.reach() & 1 << cpu, 0, "it looks for nothing");
                    break;
                };
                list.retain(|it| !Arc::ptr_eq(it, &task));
            }
        }
        while let Some(task) = queue.pop(0) {
            queue.leave(task.group.as_ref(), &task);
        }
        assert_eq!((queue.reach(), queue.len()), (0, 0));
    }
}

/// A look goes over a few tasks, and the next one goes on behind them, also
/// while the CPU of the queue runs its tasks in turn.
#[test]
fn a_task_for_a_cpu_is_found_behind_many_that_are_not() {
    const MANY: usize = 2000;
    for gives_way in [false, true] {
        for cpus in [0b101, u64::MAX] {
            let mut queue = Queue::new(0);
            let task = |number| Task {
                gives_way,
                ..busy(None, number)
            };
            add(&mut queue, on(cpus, task(MANY)));
            for number in 0..MANY {
                add(&mut queue, on(0b11, task(number)));
            }
            let looked = Cell::new(0);
            let looks = 1..=MANY.div_ceil(LOOKS_AT) + 1;
            let found = looks.clone().find_map(|_| {
                let before = looked.get();
                let found = queue.steal(|task| {
                    looked.set(looked.get() + 1);
                    fits(2)(task)
                });
                assert!(looked.get() - before <= LOOKS_AT);
                found
            });
            assert_eq!(found.map(|task| task.number), Some(MANY));
            for _ in looks.clone().chain(looks) {
                assert!(queue.steal(fits(2)).is_none());
                let task = queue.pop(0).unwrap();
                queue.charge(None, &task, 4 * MS);
                queue.push(None, task);
            }
            assert_eq!(queue.reach(), 0b11);
        }
    }
}

/// An idle CPU takes one of those that run latest each time, also if others
/// come.
#[test]
fn an_idle_cpu_leaves_the_next_task() {
    let mut queue = Queue::new(0);
    for number in 0..200 {
        let task = Arc::new(busy(None, number));
        queue.join(None, &task);
        task.standing.set_position(number as u64 * MS);
        queue.push(None, task);
        if number >= 100 {
            assert!(queue.steal(|_| true).unwrap().number >= 50);
        }
    }
}

#[test]
fn busy_tasks_that_may_not_move_hide_none_that_may() {
    let group = group(2, None, 100);
    for bound in [31, 32, 2000] {
        let mut queue = Queue::new(0);
        for number in 0..bound {
            add(&mut queue, on(0b11, busy(Some(&group), number)));
        }
        add(&mut queue, on(0b101, busy(Some(&group), bound)));
        let looks = 0..=bound.div_ceil(LOOKS_AT);
        let taken = looks
            .into_iter()
            .find_map(|_| queue.take_lighter(u64::MAX, fits(2)));
        assert_eq!(taken.map(|task| task.number), Some(bound));
    }
    // Every task of every one of many groups has its turn.
    const GROUPS: usize = 128;
    let mut queue = Queue::new(0);
    let groups: Vec<_> = (0..GROUPS)
        .map(|n| self::group(n as Id + 3, None, 100))
        .collect();
    for number in 0..GROUPS * 2 * LOOKS_AT {
        add(
            &mut queue,
            Arc::new(busy(Some(&groups[number % GROUPS]), number)),
        );
    }
    let seen = RefCell::new(BTreeSet::new());
    // Twice as many as there are groups to look at at once, for both parts.
    for _ in 0..4 {
        let taken = queue.take_lighter(u64::MAX, |task| {
            seen.borrow_mut().insert(task.number);
            false
        });
        assert!(taken.is_none());
    }
    assert_eq!(seen.borrow().len(), queue.len());
}

#[test]
fn a_slot_is_of_one_group_at_a_time() {
    let mut slots = Slots::new();
    let mut given = BTreeSet::new();
    let mut random = Random(5);
    for _ in 0..10_000 {
        if random.below(2) == 0 {
            let slot = slots.take().unwrap_or_else(|| {
                // Only once none is free.
                assert_eq!(given.len(), slots.blocks() * 8);
                slots.grow(&mut Room::new(slots.blocks()));
                slots.take().unwrap()
            });
            assert!(given.insert(slot));
        } else if !given.is_empty() {
            let slots_given: Vec<_> = given.iter().copied().collect();
            let slot = *random.pick(&slots_given);
            given.remove(&slot);
            slots.give(slot);
        }
        let least = given.last().map_or(0, |last| last.get() as usize);
        assert!(least <= slots.blocks() * 8);
    }
}
