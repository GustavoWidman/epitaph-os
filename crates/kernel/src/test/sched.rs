use alloc::{sync::Arc, vec::Vec};
use core::{
    sync::atomic::{AtomicU64, AtomicUsize, Ordering},
    time::Duration,
};

use super::{check, Test, TestResult};
use crate::{
    mm::{self, PAGE_SIZE},
    percpu::{self, CpuSet},
    sched::{self, Task, WaitQueue},
    sync::IrqSpinLock,
    time,
};

const PING_PONG_ROUNDS: u64 = 1000;
const YIELDERS: usize = 4;
const YIELD_ROUNDS: usize = 50;
const SLEEP: Duration = Duration::from_millis(50);
const SLEEP_LIMIT: Duration = Duration::from_millis(200);
const SHORT_LIVED: usize = 200;
/// Room for page tables and slab pages that new threads leave behind.
const LEAK_SLACK_PAGES: u64 = 64;

/// Collects the results of threads and wakes the thread joining them.
pub(super) struct Join {
    results: IrqSpinLock<Vec<TestResult>>,
    finished: WaitQueue,
}

impl Join {
    pub(super) fn new() -> Arc<Self> {
        Arc::new(Self {
            results: IrqSpinLock::new(Vec::new()),
            finished: WaitQueue::new(),
        })
    }

    pub(super) fn spawn(
        self: &Arc<Self>,
        body: impl FnOnce() -> TestResult + Send + 'static,
    ) -> TestResult {
        self.spawn_on(CpuSet::ALL, body).map(drop)
    }

    /// Starts a thread that runs only on `cpus`.
    pub(super) fn spawn_on(
        self: &Arc<Self>,
        cpus: CpuSet,
        body: impl FnOnce() -> TestResult + Send + 'static,
    ) -> Result<Arc<Task>, &'static str> {
        let join = self.clone();
        sched::spawn_on("ktest", cpus, move || {
            let result = body();
            join.results.lock().push(result);
            join.finished.wake_all();
        })
        .map_err(|_| "cannot spawn a thread")
    }

    pub(super) fn wait(&self, threads: usize) -> TestResult {
        self.finished.wait_until(|| {
            let results = self.results.lock();
            (results.len() == threads).then(|| results.iter().copied().collect::<TestResult>())
        })
    }
}

pub(super) const TESTS: &[Test] = &[
    ("ping_pong", ping_pong),
    ("sleep", sleep),
    ("yield_order", yield_order),
    ("exits_free_stacks", exits_free_stacks),
];

fn ping_pong() -> TestResult {
    let join = Join::new();
    let game = Arc::new(PingPong {
        turn: AtomicU64::new(0),
        players: [WaitQueue::new(), WaitQueue::new()],
    });
    for side in 0..2 {
        let game = game.clone();
        join.spawn(move || game.play(side))?;
    }
    join.wait(2)?;
    check(
        game.turn.load(Ordering::Acquire) == 2 * PING_PONG_ROUNDS,
        "ping-pong stopped early",
    )
}

fn sleep() -> TestResult {
    let start = time::now();
    sched::sleep(SLEEP);
    let slept = time::now().saturating_duration_since(start);
    check(
        (SLEEP..=SLEEP_LIMIT).contains(&slept),
        "a 50 ms sleep took less than 50 or more than 200 ms",
    )
}

fn yield_order() -> TestResult {
    let join = Join::new();
    let order = Arc::new(IrqSpinLock::new(Vec::new()));
    // On one CPU, so that each yield has the others to go to.
    let here = CpuSet(1 << percpu::this().id);
    for id in 0..YIELDERS {
        let order = order.clone();
        join.spawn_on(here, move || {
            let mut work = 0u64;
            for round in 0..YIELD_ROUNDS {
                for step in 0..1_000u64 {
                    work = work.wrapping_mul(31).wrapping_add(step ^ round as u64);
                }
                order.lock().push(id);
                sched::yield_now();
            }
            core::hint::black_box(work);
            Ok(())
        })?;
    }
    join.wait(YIELDERS)?;
    let order = order.lock();
    check(
        order.len() == YIELDERS * YIELD_ROUNDS,
        "a yielding thread lost rounds",
    )?;
    check(
        order.windows(2).all(|pair| pair[0] != pair[1]),
        "a yield went back to the same thread while others were runnable",
    )
}

struct PingPong {
    turn: AtomicU64,
    players: [WaitQueue; 2],
}

impl PingPong {
    /// Side 0 moves on even turns, side 1 on odd ones; each wakes the other.
    fn play(&self, side: usize) -> TestResult {
        for round in 0..PING_PONG_ROUNDS {
            let mine = round * 2 + side as u64;
            self.players[side]
                .wait_until(|| (self.turn.load(Ordering::Acquire) == mine).then_some(()));
            self.turn.store(mine + 1, Ordering::Release);
            self.players[1 - side].wake_one();
        }
        Ok(())
    }
}

fn exits_free_stacks() -> TestResult {
    let baseline = mm::settled_stats().free_bytes;
    let join = Join::new();
    let ran = Arc::new(AtomicUsize::new(0));
    for _ in 0..SHORT_LIVED {
        let ran = ran.clone();
        join.spawn(move || {
            ran.fetch_add(1, Ordering::Relaxed);
            Ok(())
        })?;
    }
    join.wait(SHORT_LIVED)?;
    drop(join);
    check(
        ran.load(Ordering::Relaxed) == SHORT_LIVED,
        "a short-lived thread did not run",
    )?;
    check(
        mm::settled_stats().free_bytes + LEAK_SLACK_PAGES * PAGE_SIZE as u64 >= baseline,
        "exited threads kept their stacks",
    )
}
