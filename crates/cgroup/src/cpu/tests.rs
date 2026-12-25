use std::{collections::BTreeMap, iter, sync::Arc, vec::Vec};

use abi::Errno;
use sched::{
    tree::Place,
    turn::{Turn, Waits},
};

use super::*;
use crate::Id;

struct Shared {
    id: Id,
    above: Option<G>,
    share: Share,
    seats: [Seat<Shared>; 2],
}

type G = Arc<Shared>;

// SAFETY: nothing changes `above` and `seats`, which are the group's own.
unsafe impl Group for Shared {
    type Task = Task;

    fn id(&self) -> Id {
        self.id
    }

    fn above(&self) -> Option<&Arc<Shared>> {
        self.above.as_ref()
    }

    fn share(&self) -> &Share {
        &self.share
    }

    fn seat(&self, cpu: u32) -> &Seat<Shared> {
        &self.seats[cpu as usize]
    }
}

fn group(id: Id, above: Option<&G>, weight: u32) -> G {
    Arc::new(Shared {
        id,
        above: above.cloned(),
        share: Share::new(weight * TASK_SHARES / 100),
        seats: [Seat::new(), Seat::new()],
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
    place: Place<Task, Turn>,
}

// SAFETY: each task is its test's own.
unsafe impl Waits for Task {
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

type Queue = RunQueue<Shared>;

fn add(queue: &mut Queue, task: Arc<Task>) {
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
    queue.goes_before((task.group.as_ref(), task), (other.group.as_ref(), other))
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
    assert!(queue.goes_before((None, &naps), (None, &hog)));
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
    assert!(queue.goes_before((Some(&a), &other), (Some(&low), &hog)));
    let fresh = Arc::new(busy(Some(&b), 2));
    assert!(comes_before(&mut queue, &fresh, &hog));
    queue.charge(Some(&b), &fresh, 11 * MS);
    assert!(!queue.goes_before((Some(&b), &fresh), (Some(&low), &hog)));
    assert!(queue.goes_before((Some(&low), &hog), (Some(&b), &fresh)));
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
    assert!(queues[1].goes_before((None, &first), (None, &hog)));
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
    let mut queues = [Queue::new(0), Queue::new(1)];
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
        place: Place::new(),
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
    assert!(queue.remove(groups.last(), &task).is_some());
    drop(task);
    // The deepest first, as the groups of this test hold those above them.
    drop(queue);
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

/// A queue where `count` groups have a busy task each, and those groups
/// with their tasks.
fn many_groups(count: usize) -> (Queue, Vec<(G, Arc<Task>)>) {
    let groups: Vec<(G, Arc<Task>)> = (0..count)
        .map(|number| {
            let group = group(2 + number as Id, None, 100);
            let task = Arc::new(busy(Some(&group), number));
            (group, task)
        })
        .collect();
    let mut queue = Queue::new(0);
    for (_, task) in &groups {
        add(&mut queue, task.clone());
    }
    (queue, groups)
}

#[test]
fn looks_get_to_every_one_of_many_groups() {
    const GROUPS: usize = 100;
    let (mut queue, groups) = many_groups(GROUPS);
    assert_eq!(queue.load(), (GROUPS as u64) << 20);
    for (group, _) in &groups {
        group.share.set(2 * TASK_SHARES);
    }
    assert!(queue.load() < (2 * GROUPS as u64) << 20);
    assert_eq!(queue.load(), (2 * GROUPS as u64) << 20);
    for number in [GROUPS - 1, 0, GROUPS / 2] {
        let mut looks = (0..2).map(|_| queue.take_lighter(u64::MAX, |task| task.number == number));
        let taken = looks.find_map(|taken| taken).unwrap();
        assert_eq!(taken.number, number);
    }
}

#[test]
fn groups_go_while_others_are_looked_at() {
    let (mut queue, groups) = many_groups(100);
    // One goes after each look, so that some look was to begin with it.
    for (number, (group, task)) in groups.into_iter().enumerate() {
        queue.load();
        queue.take_lighter(0, |_| true);
        assert!(queue.remove(Some(&group), &task).is_some());
        drop(task);
        assert!(queue.forget(&group).is_some());
        assert_eq!(queue.len(), 99 - number);
        assert_eq!(Arc::strong_count(&group), 1);
    }
    assert_eq!(queue.load(), 0);
}

#[test]
fn a_task_is_found_however_the_groups_branch() {
    let mut groups = std::vec![group(2, None, 100)];
    // Each has two below it.
    for number in 1..31 {
        let above = groups[(number - 1) / 2].clone();
        groups.push(group(2 + number as Id, Some(&above), 100));
    }
    let mut queue = Queue::new(0);
    for (number, group) in groups.iter().enumerate() {
        add(&mut queue, Arc::new(busy(Some(group), number)));
    }
    add(&mut queue, Arc::new(busy(None, 31)));
    for number in 0..32 {
        let found = queue.find(|task| task.number == number);
        assert_eq!(found.map(|task| task.number), Some(number));
    }
    assert!(queue.find(|_| false).is_none());
    let mut stolen: Vec<usize> = iter::from_fn(|| queue.steal(|_| true))
        .map(|task| task.number)
        .collect();
    stolen.sort();
    assert!(stolen.into_iter().eq(0..32));
}

#[test]
fn a_deep_group_comes_and_goes() {
    const DEPTH: usize = 1000;
    let mut groups = std::vec![group(2, None, 100)];
    for number in 1..DEPTH {
        let above = groups[number - 1].clone();
        groups.push(group(2 + number as Id, Some(&above), 100));
    }
    let mut queue = Queue::new(0);
    for _ in 0..2 {
        // The groups above get their places before the lowest does.
        for at in [DEPTH / 2, DEPTH - 1] {
            add(&mut queue, Arc::new(busy(Some(&groups[at]), at)));
        }
        let first = queue.pop(0).unwrap();
        let group = first.group.clone();
        queue.charge(group.as_ref(), &first, MS);
        let second = queue.pop(0).unwrap();
        assert!(queue.goes_before(
            (second.group.as_ref(), &second),
            (first.group.as_ref(), &first)
        ));
        for task in [first, second] {
            queue.leave(task.group.as_ref(), &task);
        }
        for group in groups.iter().rev() {
            assert_eq!(queue.count(group), 0);
            assert!(queue.forget(group).is_some());
        }
    }
    assert_eq!(Arc::strong_count(&groups[DEPTH - 1]), 1);
}

#[test]
#[should_panic = "a group in use is let go"]
fn a_group_stays_while_one_below_does() {
    let above = group(2, None, 100);
    let below = group(3, Some(&above), 100);
    let mut queue = Queue::new(0);
    let task = busy(Some(&below), 0);
    assert!(queue.remove(Some(&below), &task).is_none());
    queue.forget(&above);
}

#[test]
#[should_panic = "another queue has the group's seat"]
fn a_seat_is_in_one_queue() {
    let a = group(2, None, 100);
    let mut queues = [Queue::new(0), Queue::new(0)];
    let task = busy(Some(&a), 0);
    for queue in &mut queues {
        queue.remove(Some(&a), &task);
    }
}
