//! How long a thread that wakes waits for a CPU, next to none, one and two
//! busy threads for each CPU: one that sleeps until a time, and one that
//! answers a request over a pipe. Then what the busy threads got done
//! meanwhile, and how long many threads take that only pass messages on.
//! Each number is one line `bench <name> <value> <unit>` on /dev/console.
//! They are not judged: the test passes whenever it runs to the end.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use cases::{bench, cpu, fail, sys};

const PERIOD: Duration = Duration::from_micros(1300);
const SAMPLES: usize = 600;
const GROUPS: usize = 4;
const PEERS: usize = 8;
const MESSAGES: usize = 60;

fn main() {
    let mut report = bench::report();
    let cpus = cpu::usable().len();
    for load in 0..=2 {
        let busy = Busy::start(load * cpus);
        thread::sleep(Duration::from_millis(100));
        let begin = busy.rounds.load(Ordering::Relaxed);
        let start = Instant::now();
        for (name, late) in [("timer", sleeper()), ("request", requests())] {
            for (part, at) in [("p50", 50), ("p99", 99), ("max", 100)] {
                let micros = percentile(&late, at).as_secs_f64() * 1e6;
                report(&format!("wake_{name}_{part}_{load}busy"), micros, "us");
            }
        }
        let rounds = busy.rounds.load(Ordering::Relaxed) - begin;
        let rate = rounds as f64 / start.elapsed().as_secs_f64() / 1e3;
        busy.stop();
        if load > 0 {
            report(&format!("wake_work_{load}busy"), rate, "k/s");
        }
    }
    let least = (0..3).map(|_| messages()).min().unwrap_or_default();
    report("wake_messages", least.as_secs_f64() * 1e3, "ms");
}

/// Threads that never sleep, and how much they got done.
struct Busy {
    stop: Arc<AtomicBool>,
    rounds: Arc<AtomicU64>,
    threads: Vec<thread::JoinHandle<()>>,
}

impl Busy {
    fn start(count: usize) -> Busy {
        let (stop, rounds) = (Arc::<AtomicBool>::default(), Arc::<AtomicU64>::default());
        let threads = (0..count).map(|_| {
            let (stop, rounds) = (stop.clone(), rounds.clone());
            thread::spawn(move || {
                while !stop.load(Ordering::Relaxed) {
                    cpu::spin(1 << 14);
                    rounds.fetch_add(1, Ordering::Relaxed);
                }
            })
        });
        let threads = threads.collect();
        Busy {
            stop,
            rounds,
            threads,
        }
    }

    fn stop(self) {
        self.stop.store(true, Ordering::Relaxed);
        for thread in self.threads {
            thread.join().unwrap_or_else(|_| fail("a thread panicked"));
        }
    }
}

fn percentile(sorted: &[Duration], at: usize) -> Duration {
    sorted[(sorted.len() * at / 100).min(sorted.len() - 1)]
}

/// How late a thread runs that sleeps until a time, in order of size.
fn sleeper() -> Vec<Duration> {
    let mut late = Vec::with_capacity(SAMPLES);
    for _ in 0..SAMPLES {
        let due = Instant::now() + PERIOD;
        thread::sleep(PERIOD);
        late.push(due.elapsed());
    }
    late.sort();
    late
}

/// How long an answer takes, in order of size, from a thread that works for
/// some 20 µs on it.
fn requests() -> Vec<Duration> {
    let (ask_read, ask_write) = sys::pipe_pair();
    let (answer_read, answer_write) = sys::pipe_pair();
    let work = cpu::calibrate(Duration::from_micros(20));
    let server = thread::spawn(move || {
        for _ in 0..SAMPLES {
            take(ask_read);
            cpu::spin(work);
            give(answer_write);
        }
    });
    let mut taken = Vec::with_capacity(SAMPLES);
    for _ in 0..SAMPLES {
        thread::sleep(PERIOD);
        let start = Instant::now();
        give(ask_write);
        take(answer_read);
        taken.push(start.elapsed());
    }
    server
        .join()
        .unwrap_or_else(|_| fail("the server panicked"));
    close([ask_read, ask_write, answer_read, answer_write]);
    taken.sort();
    taken
}

/// How long groups of threads take in each of which every sender writes to
/// every receiver.
fn messages() -> Duration {
    let start = Instant::now();
    let groups = (0..GROUPS).flat_map(|_| {
        let pipes: Vec<_> = (0..PEERS).map(|_| sys::pipe_pair()).collect();
        let receivers = pipes
            .clone()
            .into_iter()
            .map(|(read, _)| thread::spawn(move || (0..PEERS * MESSAGES).for_each(|_| take(read))));
        let senders = (0..PEERS).map(|_| {
            let pipes = pipes.clone();
            thread::spawn(move || {
                for _ in 0..MESSAGES {
                    pipes.iter().for_each(|&(_, write)| give(write));
                }
            })
        });
        let threads: Vec<_> = receivers.chain(senders).collect();
        threads.into_iter().zip(std::iter::repeat(pipes))
    });
    let groups: Vec<_> = groups.collect();
    let mut pipes = Vec::new();
    for (thread, used) in groups {
        thread.join().unwrap_or_else(|_| fail("a thread panicked"));
        pipes.extend(used);
    }
    let taken = start.elapsed();
    pipes.sort_unstable();
    pipes.dedup();
    pipes
        .into_iter()
        .for_each(|(read, write)| close([read, write]));
    taken
}

const MESSAGE: usize = 100;

fn give(fd: i32) {
    sys::write_all(fd, &[1; MESSAGE]).unwrap_or_else(|err| fail(format!("write: {err}")));
}

fn take(fd: i32) {
    let mut buf = [0u8; MESSAGE];
    let mut got = 0;
    while got < MESSAGE {
        let rest = &mut buf[got..];
        // SAFETY: the buffer has room for what is asked for.
        match unsafe { sys::read(fd, rest.as_mut_ptr().cast(), rest.len()) } {
            count @ 1.. => got += count as usize,
            _ => fail("a pipe ended"),
        }
    }
}

fn close<const N: usize>(fds: [i32; N]) {
    for fd in fds {
        // SAFETY: nobody uses the descriptor any more.
        unsafe { sys::close(fd) };
    }
}
