//! What it costs to block, to wake and to arm a timer: two threads that take
//! turns by each means there is, on one CPU and on two, and timers beside none
//! and beside 10,000 others.

use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::Instant;

use cases::namespaces::must;
use cases::raw::{call, Sys};
use cases::{bench, cpu, sys};

const TRIPS: u32 = 20_000;
const TIMES: usize = 5;
const CROWD: usize = 10_000;

/// Nanoseconds for one round of two threads, on `cpus`, that take turns.
fn trips(cpus: [usize; 2], pass: impl Fn(usize) + Clone + Send + 'static) -> f64 {
    let run = || {
        let threads = [0, 1].map(|side| {
            let pass = pass.clone();
            thread::spawn(move || {
                cpu::pin(cpus[side]);
                let start = Instant::now();
                (0..TRIPS).for_each(|_| pass(side));
                start.elapsed().as_nanos() as f64 / f64::from(TRIPS)
            })
        });
        let [first, second] = threads.map(|one| one.join().expect("a thread panicked"));
        first.max(second)
    };
    (0..TIMES).map(|_| run()).fold(f64::INFINITY, f64::min)
}

fn pipes() -> impl Fn(usize) + Clone + Send + 'static {
    let (ping, pong) = (sys::pipe_pair(), sys::pipe_pair());
    move |side| {
        let mut byte = [0u8; 1];
        let at = byte.as_mut_ptr() as u64;
        let read = |fd: i32| must(call(Sys::read, [fd as u64, at, 1]), "read");
        let write = |fd: i32| must(call(Sys::write, [fd as u64, at, 1]), "write");
        if side == 0 {
            write(ping.1);
            read(pong.0);
        } else {
            read(ping.0);
            write(pong.1);
        }
    }
}

/// [`pipes`], whose sides wait with `poll` or `epoll` for the pipe among `files`
/// files of which nothing comes.
fn polled(epoll: bool, files: usize) -> impl Fn(usize) + Clone + Send + 'static {
    let (ping, pong) = (sys::pipe_pair(), sys::pipe_pair());
    let quiet: Vec<i32> = (1..files).map(|_| sys::pipe_pair().0).collect();
    let sets = [ping.0, pong.0].map(|own| {
        let all: Vec<u64> = quiet
            .iter()
            .chain([&own])
            .map(|&fd| fd as u64 | 1 << 32)
            .collect();
        let set = must(call(Sys::epoll_create1, [0]), "epoll_create1") as u64;
        for &fd in quiet.iter().chain([&own]) {
            // As packed as x86_64 has it, or with a word between.
            let event = [1u32, fd as u32, fd as u32, 0];
            let at = event.as_ptr() as u64;
            must(call(Sys::epoll_ctl, [set, 1, fd as u64, at]), "epoll_ctl");
        }
        (all, set)
    });
    let sets = Arc::new(sets);
    move |side| {
        let mut byte = [0u8; 1];
        let at = byte.as_mut_ptr() as u64;
        let write = |fd: i32| must(call(Sys::write, [fd as u64, at, 1]), "write");
        let read = |fd: i32| {
            let (all, set) = &sets[usize::from(fd == pong.0)];
            let ready = if epoll {
                let mut events = [0u32; 8];
                let room = events.as_mut_ptr() as u64;
                call(Sys::epoll_pwait, [*set, room, 1, u64::MAX, 0, 8])
            } else {
                let mut all = all.clone();
                call(
                    Sys::ppoll,
                    [all.as_mut_ptr() as u64, all.len() as u64, 0, 0, 8],
                )
            };
            must(ready, "wait");
            must(call(Sys::read, [fd as u64, at, 1]), "read");
        };
        if side == 0 {
            write(ping.1);
            read(pong.0);
        } else {
            read(ping.0);
            write(pong.1);
        }
    }
}

/// Nanoseconds for one switch on `cpu` among `count` threads that yield.
fn yields_among(cpu: usize, count: usize) -> f64 {
    let rounds = (200_000 / count).max(20);
    let gate = Arc::new(Barrier::new(count));
    let threads: Vec<_> = (0..count)
        .map(|_| {
            let gate = gate.clone();
            thread::spawn(move || {
                cpu::pin(cpu);
                gate.wait();
                let start = Instant::now();
                (0..rounds).for_each(|_| {
                    let _ = call(Sys::sched_yield, [0]);
                });
                start.elapsed().as_nanos() as f64
            })
        })
        .collect();
    let times = threads
        .into_iter()
        .map(|one| one.join().expect("a thread panicked"));
    times.fold(0.0, f64::max) / (rounds * count) as f64
}

/// Nanoseconds for a `FUTEX_WAKE` of `count` threads that wait on `cpu`, and for
/// each of them to run and wait again, by the thread.
fn herd(cpu: usize, count: usize) -> (f64, f64) {
    let rounds = (100_000 / count).clamp(40, 5000) as u32;
    let turn = Arc::new(AtomicU32::new(0));
    let back = Arc::new(AtomicU32::new(0));
    let threads: Vec<_> = (0..count)
        .map(|_| {
            let (turn, back) = (turn.clone(), back.clone());
            thread::spawn(move || {
                cpu::pin(cpu);
                for round in 0..=rounds {
                    back.fetch_add(1, Ordering::AcqRel);
                    while turn.load(Ordering::Acquire) == round {
                        let _ = call(
                            Sys::futex,
                            [turn.as_ptr() as u64, 128, round.into(), 0, 0, 0],
                        );
                    }
                }
            })
        })
        .collect();
    cpu::pin(cpu);
    let gathered = |round: u32| {
        while back.load(Ordering::Acquire) < (round + 1) * count as u32 {
            let _ = call(Sys::sched_yield, [0]);
        }
        // The last of them goes to sleep.
        let _ = call(Sys::sched_yield, [0]);
        let _ = call(Sys::sched_yield, [0]);
    };
    let (mut woken, mut whole) = (0.0, 0.0);
    for round in 0..=rounds {
        gathered(round);
        let start = Instant::now();
        turn.store(round + 1, Ordering::Release);
        let _ = call(
            Sys::futex,
            [turn.as_ptr() as u64, 129, count as u64, 0, 0, 0],
        );
        woken += start.elapsed().as_nanos() as f64;
        if round < rounds {
            gathered(round + 1);
            whole += start.elapsed().as_nanos() as f64;
        }
    }
    threads
        .into_iter()
        .for_each(|one| one.join().expect("a thread panicked"));
    let each = f64::from(rounds) * count as f64;
    (woken / each, whole / each)
}

fn messages() -> impl Fn(usize) + Clone + Send + 'static {
    let queue = must(call(Sys::msgget, [0, 0o1600]), "msgget") as u64;
    move |side| {
        let send = |kind: u64| {
            let message = [kind, 7];
            let at = message.as_ptr() as u64;
            must(call(Sys::msgsnd, [queue, at, 8, 0]), "msgsnd");
        };
        let receive = |kind: u64| {
            let mut message = [0u64; 2];
            let at = message.as_mut_ptr() as u64;
            must(call(Sys::msgrcv, [queue, at, 8, kind, 0]), "msgrcv");
        };
        if side == 0 {
            send(1);
            receive(2);
        } else {
            receive(1);
            send(2);
        }
    }
}

fn futexes() -> impl Fn(usize) + Clone + Send + 'static {
    // Whose turn it is.
    let turn = Arc::new(AtomicU32::new(0));
    move |side| {
        let (own, other) = (side as u32, 1 - side as u32);
        let word = turn.as_ptr() as u64;
        while turn.load(Ordering::Acquire) != own {
            let _ = call(Sys::futex, [word, 128, other.into(), 0, 0, 0]);
        }
        turn.store(other, Ordering::Release);
        let _ = call(Sys::futex, [word, 129, 1, 0, 0, 0]);
    }
}

fn timer() -> u64 {
    must(call(Sys::timerfd_create, [1, 0]), "timerfd_create") as u64
}

fn arm(timer: u64, nanos: u64) {
    let spec = [0, 0, nanos / 1_000_000_000, nanos % 1_000_000_000];
    must(
        call(Sys::timerfd_settime, [timer, 0, spec.as_ptr() as u64, 0]),
        "timerfd_settime",
    );
}

fn main() {
    let mut report = bench::report();
    let cpus = cpu::usable();
    cpu::pin(cpus[0]);
    let yields = trips([cpus[0]; 2], |_| {
        must(call(Sys::sched_yield, [0]), "sched_yield");
    });
    report("yield_switch", yields / 2.0, "ns");
    for (name, there) in [("same", Some(&cpus[0])), ("cross", cpus.get(1))] {
        let Some(&there) = there else { continue };
        let on = [cpus[0], there];
        report(&format!("pipe_{name}_cpu"), trips(on, pipes()), "ns");
        report(&format!("futex_{name}_cpu"), trips(on, futexes()), "ns");
        report(&format!("message_{name}_cpu"), trips(on, messages()), "ns");
        for files in [1, 64] {
            for (call, epoll) in [("poll", false), ("epoll", true)] {
                let took = trips(on, polled(epoll, files));
                report(&format!("{call}_{files}_{name}_cpu"), took, "ns");
            }
        }
    }
    let least = |run: &dyn Fn() -> f64| (0..TIMES).map(|_| run()).fold(f64::INFINITY, f64::min);
    for count in [64, 1000] {
        let took = least(&|| yields_among(cpus[0], count));
        report(&format!("yield_among_{count}"), took, "ns");
    }
    for count in [1, 64, 1000] {
        let times = [(); TIMES].map(|()| herd(cpus[0], count));
        let least = |of: fn(&(f64, f64)) -> f64| times.iter().map(of).fold(f64::INFINITY, f64::min);
        report(&format!("futex_wake_{count}"), least(|time| time.0), "ns");
        report(&format!("futex_herd_{count}"), least(|time| time.1), "ns");
    }

    let limit = [CROWD as u64 + 100; 2];
    must(
        call(Sys::prlimit64, [0, 7, limit.as_ptr() as u64, 0]),
        "prlimit64",
    );
    let mut crowd = Vec::new();
    for others in [0, CROWD] {
        while crowd.len() < others {
            let one = timer();
            arm(
                one,
                3_600_000_000_000 + crowd.len() as u64 * 7919 % 10_007 * 1_000_000,
            );
            crowd.push(one);
        }
        let own = timer();
        for (name, seconds) in [("near", 10), ("among", 3605), ("far", 7200)] {
            let mut at = 0;
            let micros = bench::least_micros_per(20_000, || {
                at += 1;
                arm(own, seconds * 1_000_000_000 + at % 997 * 1000);
            });
            report(&format!("arm_{name}_beside_{others}"), micros * 1e3, "ns");
        }
        let micros = bench::least_micros_per(3000, || {
            arm(own, 1);
            let mut count = 0u64;
            let at = &raw mut count as u64;
            must(call(Sys::read, [own, at, 8]), "read");
        });
        report(&format!("timer_fires_beside_{others}"), micros * 1e3, "ns");
    }
}
