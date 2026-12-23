//! `cpu.max`: a quota holds a group and those below it to their part of each
//! period, and what it did is counted.

use std::time::{Duration, Instant};

use cases::cputime::stolen;
use cases::groups::{hog, spawn_in, until_out_of_time, usage, used, Group};
use cases::identity::{expect, must};
use cases::sched::{set, FIFO, OTHER};
use cases::supervise::{end_with_parent, put_down, until};
use cases::uring::{enter, setup, sq, Params, Ring, Sqe};
use cases::{cpu, fail, sys};

fn main() {
    quota();
    quota_above();
    ends_without_time();
    real_time_without_time();
    poller();
}

fn ms(milliseconds: u64) -> Duration {
    Duration::from_millis(milliseconds)
}

fn quota() {
    let group = Group::new("quota", "+cpu");
    group.set("cpu.max", "20000 100000");
    for _ in 0..2 {
        hog(&group, false);
    }
    until("it stops", || group.number("cpu.stat", "nr_throttled ") > 0);
    let counters = || {
        ["nr_periods ", "nr_throttled ", "throttled_usec "].map(|key| group.number("cpu.stat", key))
    };
    let (start, before) = (Instant::now(), counters());
    let [used_usec] = used([&group], ms(800));
    let (took, after) = (start.elapsed(), counters());
    // A fifth of one CPU, and a slice for each CPU at either end.
    if !cases::shared_host() {
        let part = used_usec.as_secs_f64() / took.as_secs_f64();
        if !(0.1..0.3).contains(&part) {
            fail(format!("{used_usec:?} of {took:?} with a quota of 20%"));
        }
    }
    let [periods, throttled, time] = [0, 1, 2].map(|at| after[at] - before[at]);
    let most = took.as_millis() as u64 / 100 + 1;
    expect(
        periods <= most && periods >= most / 2 && throttled <= periods && throttled > periods / 2,
        true,
        &format!("{throttled} of {periods} periods in {took:?}"),
    );
    expect(time > 100_000, true, &format!("throttled_usec {time}"));

    group.set("cpu.max", "max");
    let [_, throttled, _] = counters();
    let cpus = cpu::usable();
    let before: Vec<_> = cpus.iter().map(|&id| stolen(id)).collect();
    let [free] = used([&group], ms(200));
    // The host may take a CPU away from the group, but no task of it lost more
    // than the most that was taken from one CPU.
    let taken = cpus.iter().zip(before);
    let taken = taken.map(|(&id, before)| stolen(id).saturating_sub(before));
    let taken = taken.max().unwrap_or_default();
    expect(
        free + taken > ms(120),
        true,
        &format!("{free:?} without a quota, and {taken:?} stolen"),
    );
    let [_, still, _] = counters();
    expect(still, throttled, "nr_throttled without a quota");
}

/// The quota of a group holds for the ones below it together.
fn quota_above() {
    let top = Group::new("top", "+cpu");
    top.set("cgroup.subtree_control", "+cpu");
    top.set("cpu.max", "10000 50000");
    let (a, b) = (top.below("a"), top.below("b"));
    hog(&a, false);
    hog(&b, false);
    let start = Instant::now();
    let [all, one, other] = used([&top, &a, &b], ms(600));
    let part = all.as_secs_f64() / start.elapsed().as_secs_f64();
    if !cases::shared_host() && !(0.1..0.32).contains(&part) {
        fail(format!("{part:.2} of a CPU with a quota of 0.2 above"));
    }
    // Neither starves. How even their parts are is up to the host, which may
    // give one virtual CPU less time than another.
    let least = one.min(other);
    expect(
        least > all / 10,
        true,
        &format!("{one:?} and {other:?} of {all:?} below one quota"),
    );
}

/// Nothing that has no time left waits for it to end.
fn ends_without_time() {
    let group = Group::new("slow", "+cpu");
    group.set("cpu.max", "1000 1000000");
    let child = hog(&group, false);
    until("it stops", || usage(&group) > ms(0));
    group.set("cgroup.kill", 1);
    expect(sys::term_signal(sys::wait(child)), Some(9), "cgroup.kill");
    group.remove();
}

/// A quota does not hold for real-time threads, so one that waits for time
/// when it becomes one goes on.
fn real_time_without_time() {
    let group = Group::new("urgent", "+cpu");
    group.set("cpu.max", "1000 1000000");
    let child = hog(&group, false);
    until_out_of_time(&group);
    // This one has to look on a machine with one CPU too.
    must(set(0, FIFO, 2), "sched_setscheduler");
    let (start, before) = (Instant::now(), usage(&group));
    must(set(child, FIFO, 1), "sched_setscheduler");
    until("it goes on", || usage(&group) - before > ms(20));
    let took = start.elapsed();
    put_down(child);
    must(set(0, OTHER, 0), "sched_setscheduler");
    if took > ms(700) {
        fail(format!(
            "a real-time thread waited for a quota for {took:?}"
        ));
    }
    group.remove();
}

/// The thread that watches a ring never goes to user mode. The quota holds it
/// all the same, and it ends without time left.
fn poller() {
    let group = Group::new("poller", "+cpu");
    group.set("cpu.max", "10000 100000");
    let child = spawn_in(&group, || {
        end_with_parent();
        let params = Params {
            sq_thread_idle: 60_000,
            ..Params::flags(setup::SQPOLL)
        };
        let ring = must(Ring::create(8, params), "a ring with a poller");
        // On Linux it sleeps until the first entry, and then looks for more.
        ring.push(Sqe::nop(0));
        if ring.flags() & sq::NEED_WAKEUP != 0 {
            must(ring.enter(0, 0, enter::SQ_WAKEUP), "wake the poller");
        }
        loop {
            std::thread::sleep(ms(1000));
        }
    });
    until("it stops", || group.number("cpu.stat", "nr_throttled ") > 0);
    let start = Instant::now();
    let [used] = used([&group], ms(800));
    let part = used.as_secs_f64() / start.elapsed().as_secs_f64();
    expect(
        part < 0.5,
        true,
        &format!("{part:.2} of a CPU with a quota of 0.1"),
    );
    group.set("cpu.max", "1000 1000000");
    group.set("cgroup.kill", 1);
    expect(sys::term_signal(sys::wait(child)), Some(9), "cgroup.kill");
    group.remove();
}
