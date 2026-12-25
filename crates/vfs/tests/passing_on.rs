//! Tasks that share their work, as readers and writers of a pipe do: one is
//! woken for each event, and none sleeps on while there is what it waits for,
//! whether others can use what they were woken for, give up or die.

use std::sync::{
    atomic::{AtomicBool, AtomicU32, Ordering::Relaxed},
    Arc,
};

use vfs::{PollEvents, Watcher, WatcherRoom, Watchers};

/// Small deterministic pseudo-random numbers (xorshift).
struct Random(u64);

impl Random {
    fn below(&mut self, limit: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        ((self.0 >> 8) % limit as u64) as usize
    }
}

/// What a kernel task has of a wait.
#[derive(Default)]
struct Task {
    woken: AtomicBool,
    dozes: AtomicBool,
    wakes: AtomicU32,
}

impl Watcher for Task {
    fn wake(self: Arc<Self>, _events: PollEvents) {
        self.woken.store(true, Relaxed);
        self.wakes.fetch_add(1, Relaxed);
    }

    fn wake_to_share(self: Arc<Self>, events: PollEvents) -> bool {
        let was_woken = self.woken.load(Relaxed);
        self.clone().wake(events);
        !was_woken && self.dozes.load(Relaxed)
    }
}

/// How far a waiter is. What it does between two of these, others do not come
/// in between of.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Step {
    /// Clears its wake, and looks whether there is enough.
    Looks,
    /// Found too little, and is to tell the next of that.
    PassesOn,
    FallsAsleep,
    /// Until a wake or a signal.
    Sleeps,
    /// Found enough, and does not watch any more.
    Takes,
    /// Leaves the rest to the next.
    Took,
}

struct Waiter {
    task: Arc<Task>,
    needs: usize,
    step: Step,
    interrupted: bool,
}

fn watch(watchers: &mut Watchers, watcher: &Arc<dyn Watcher>, events: PollEvents) {
    let mut room = WatcherRoom::new();
    while !watchers.add(watcher, events, &mut room) {
        room.make().unwrap();
    }
}

struct Pipe {
    watchers: Watchers,
    waiters: Vec<Waiter>,
    /// How much there is.
    amount: usize,
    wakes: u32,
}

impl Pipe {
    fn new() -> Pipe {
        Pipe {
            watchers: Watchers::new(),
            waiters: Vec::new(),
            amount: 0,
            wakes: 0,
        }
    }

    fn come(&mut self, needs: usize) {
        let task = Arc::new(Task::default());
        let events = PollEvents::IN | PollEvents::SHARED;
        watch(
            &mut self.watchers,
            &(task.clone() as Arc<dyn Watcher>),
            events,
        );
        self.waiters.push(Waiter {
            task,
            needs,
            step: Step::Looks,
            interrupted: false,
        });
    }

    fn fill(&mut self, more: usize) {
        self.amount += more;
        self.watchers.wake(PollEvents::IN);
    }

    fn can_go_on(waiter: &Waiter) -> bool {
        waiter.step != Step::Sleeps || waiter.task.woken.load(Relaxed) || waiter.interrupted
    }

    /// Has waiter `at` do its next step.
    fn go_on(&mut self, at: usize) {
        let waiter = &mut self.waiters[at];
        let watcher: Arc<dyn Watcher> = waiter.task.clone();
        waiter.step = match waiter.step {
            Step::Looks => {
                waiter.task.woken.store(false, Relaxed);
                match self.amount >= waiter.needs {
                    true => {
                        self.watchers.remove(&watcher);
                        Step::Takes
                    }
                    false if self.amount > 0 => Step::PassesOn,
                    false => Step::FallsAsleep,
                }
            }
            Step::PassesOn => {
                self.watchers.pass_on(Some(&watcher), PollEvents::IN);
                Step::FallsAsleep
            }
            Step::FallsAsleep if waiter.interrupted => {
                self.watchers.remove(&watcher);
                self.wakes += waiter.task.wakes.load(Relaxed);
                self.waiters.swap_remove(at);
                return;
            }
            Step::FallsAsleep => {
                waiter.task.dozes.store(true, Relaxed);
                Step::Sleeps
            }
            Step::Sleeps => {
                waiter.task.dozes.store(false, Relaxed);
                Step::Looks
            }
            // Somebody who did not wait may have come first.
            Step::Takes if self.amount < waiter.needs => {
                let events = PollEvents::IN | PollEvents::SHARED;
                watch(&mut self.watchers, &watcher, events);
                Step::Looks
            }
            Step::Takes => {
                self.amount -= waiter.needs;
                Step::Took
            }
            Step::Took => {
                if self.amount > 0 {
                    self.watchers.pass_on(None, PollEvents::IN);
                }
                self.wakes += waiter.task.wakes.load(Relaxed);
                self.waiters.swap_remove(at);
                return;
            }
        };
    }

    /// Has the waiters go on in any order until all of them sleep.
    fn settle(&mut self, random: &mut Random) {
        loop {
            let ready = |at: &usize| Pipe::can_go_on(&self.waiters[*at]);
            let ready: Vec<_> = (0..self.waiters.len()).filter(ready).collect();
            if ready.is_empty() {
                return;
            }
            self.go_on(ready[random.below(ready.len())]);
        }
    }
}

#[test]
fn nobody_sleeps_on_what_another_left() {
    for seed in 1..4000 {
        let mut random = Random(seed);
        let mut pipe = Pipe::new();
        // Of some pipes, everyone takes what there is, as readers do.
        let most = [1, 5][random.below(2)];
        for _ in 0..200 {
            match random.below(12) {
                0..=1 => pipe.come(1 + random.below(most)),
                2 => pipe.fill(1 + random.below(3)),
                // One that finds something without having waited.
                3 => pipe.amount -= random.below(pipe.amount + 1),
                4 if !pipe.waiters.is_empty() => {
                    let at = random.below(pipe.waiters.len());
                    pipe.waiters[at].interrupted = true;
                }
                _ if !pipe.waiters.is_empty() => {
                    let at = random.below(pipe.waiters.len());
                    if Pipe::can_go_on(&pipe.waiters[at]) {
                        pipe.go_on(at);
                    }
                }
                _ => {}
            }
        }
        pipe.settle(&mut random);
        for waiter in &pipe.waiters {
            let (needs, amount) = (waiter.needs, pipe.amount);
            assert!(needs > amount, "seed {seed}: {needs} of {amount} are there");
        }
    }
}

#[test]
fn an_event_wakes_one() {
    const WAITERS: usize = 100;
    let mut random = Random(1);
    let mut pipe = Pipe::new();
    (0..WAITERS).for_each(|_| pipe.come(1));
    pipe.settle(&mut random);
    for woken in 1..=WAITERS {
        pipe.fill(1);
        pipe.settle(&mut random);
        assert_eq!(
            (pipe.wakes, pipe.waiters.len()),
            (woken as u32, WAITERS - woken)
        );
    }
}

#[test]
fn what_everyone_has_to_hear_wakes_all() {
    let mut random = Random(1);
    let mut pipe = Pipe::new();
    (0..9).for_each(|_| pipe.come(1));
    pipe.settle(&mut random);
    pipe.watchers.wake_all(PollEvents::IN);
    let woken = |waiter: &Waiter| waiter.task.woken.load(Relaxed);
    assert!(pipe.waiters.iter().all(woken));
}
