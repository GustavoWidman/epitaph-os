// standalone: Executes itself through /proc/self/exe.
//! How a machine does whose CPUs all have work: a thread that starts and
//! ends, more jobs than CPUs, a pool of workers that take small jobs off a
//! queue, and a build, in which programs start, compute and end, with how
//! late a thread wakes that shares the machine with it. Each number is one
//! line `bench <name> <value> <unit>` on /dev/console. They are not judged:
//! the test passes whenever it runs to the end.

use std::collections::VecDeque;
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use cases::{bench, cpu, fail};

/// What the program is called with to be a step of the build.
const COMPILE: &str = "compile";

fn main() {
    let mut args = std::env::args().skip(1);
    if args.next().as_deref() == Some(COMPILE) {
        let rounds = args.next().and_then(|rounds| rounds.parse().ok());
        return compile(rounds.unwrap_or_else(|| fail("no work to do")));
    }
    let mut report = bench::report();
    let cpus = cpu::usable().len();
    report(
        "thread_start_join",
        bench::least_micros_per(100, || join(thread::spawn(|| ()))),
        "us",
    );
    let least = |work: &dyn Fn() -> Duration| (0..3).map(|_| work()).min().unwrap_or_default();
    let jobs = least(&|| finish_jobs(2 * cpus + cpus / 2));
    report("jobs_finish", jobs.as_secs_f64() * 1e3, "ms");
    let pool = least(&|| drain_pool(2 * cpus));
    report("pool_jobs", TASKS as f64 / pool.as_secs_f64() / 1e3, "k/s");
    // Under a hypervisor the first builds also pay for memory it maps as
    // the machine gets to it.
    let builds = (0..3).map(|_| build(cpus + 1));
    let (build, late) = builds.min_by_key(|(taken, _)| *taken).unwrap_or_default();
    report("build_steps", STEPS as f64 / build.as_secs_f64(), "/s");
    for (part, at) in [("p50", 50), ("p99", 99)] {
        let late = late[(late.len() * at / 100).min(late.len() - 1)];
        report(
            &format!("build_wake_{part}"),
            late.as_secs_f64() * 1e6,
            "us",
        );
    }
}

fn join<T>(thread: thread::JoinHandle<T>) -> T {
    thread.join().unwrap_or_else(|_| fail("a thread panicked"))
}

fn compute(rounds: u64) {
    std::hint::black_box(cpu::spin(rounds));
}

/// How long `count` threads take that all compute for 20 ms.
fn finish_jobs(count: usize) -> Duration {
    let work = cpu::spins_in(Duration::from_millis(20));
    let start = Instant::now();
    let jobs: Vec<_> = (0..count)
        .map(|_| thread::spawn(move || compute(work)))
        .collect();
    jobs.into_iter().for_each(join);
    start.elapsed()
}

const TASKS: usize = 8000;

#[derive(Default)]
struct Pool {
    tasks: Mutex<VecDeque<u64>>,
    come: Condvar,
}

/// How long `count` workers take for [`TASKS`] tasks of 5 to 20 µs that one
/// thread hands them, a few at a time.
fn drain_pool(count: usize) -> Duration {
    const END: u64 = u64::MAX;
    let unit = cpu::spins_in(Duration::from_micros(5));
    let pool = Arc::new(Pool::default());
    let start = Instant::now();
    let workers: Vec<_> = (0..count)
        .map(|_| {
            let pool = pool.clone();
            thread::spawn(move || loop {
                let tasks = pool.tasks.lock().unwrap();
                let mut tasks = pool.come.wait_while(tasks, |tasks| tasks.is_empty());
                let task = tasks.as_mut().ok().and_then(|tasks| tasks.pop_front());
                drop(tasks);
                match task {
                    Some(END) => return,
                    Some(task) => compute(task),
                    None => fail("the queue is gone"),
                }
            })
        })
        .collect();
    for at in 0..TASKS {
        pool.tasks
            .lock()
            .unwrap()
            .push_back(unit * (1 + at as u64 % 4));
        pool.come.notify_one();
        if at % 8 == 7 {
            compute(unit);
        }
    }
    pool.tasks
        .lock()
        .unwrap()
        .extend(std::iter::repeat_n(END, count));
    pool.come.notify_all();
    workers.into_iter().for_each(join);
    start.elapsed()
}

const STEPS: usize = 300;

/// How long [`STEPS`] programs take of which `at_once` run at a time, and how
/// late a thread was meanwhile that woke every millisecond, in order of size.
fn build(at_once: usize) -> (Duration, Vec<Duration>) {
    let rounds = cpu::spins_in(Duration::from_millis(2)).to_string();
    let is_over = Arc::new(AtomicBool::new(false));
    let sleeper = {
        let is_over = is_over.clone();
        thread::spawn(move || {
            let mut late = Vec::new();
            while !is_over.load(Ordering::Relaxed) {
                let due = Instant::now() + Duration::from_millis(1);
                thread::sleep(Duration::from_millis(1));
                late.push(due.elapsed());
            }
            late.sort();
            late
        })
    };
    let left = Arc::new(AtomicUsize::new(STEPS));
    let start = Instant::now();
    let makers: Vec<_> = (0..at_once)
        .map(|_| {
            let (left, rounds) = (left.clone(), rounds.clone());
            thread::spawn(move || {
                let next = |left: usize| left.checked_sub(1);
                let order = Ordering::Relaxed;
                while left.try_update(order, order, next).is_ok() {
                    let mut step = Command::new("/proc/self/exe");
                    match step.args([COMPILE, &rounds]).status() {
                        Ok(status) if status.success() => {}
                        Ok(status) => fail(format!("a step ended with {status}")),
                        Err(err) => fail(format!("a step did not start: {err}")),
                    }
                }
            })
        })
        .collect();
    makers.into_iter().for_each(join);
    let taken = start.elapsed();
    is_over.store(true, Ordering::Relaxed);
    (taken, join(sleeper))
}

/// A step of the build: fills some memory and computes.
fn compile(rounds: u64) {
    let filled: Vec<u64> = (0..64 << 10).collect();
    std::hint::black_box(&filled);
    compute(rounds);
}
