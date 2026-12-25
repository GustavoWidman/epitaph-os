//! What a `FUTEX_WAKE_BITSET` of 1000 threads costs behind none and behind 3000
//! others that wait on the same word for another bit.

use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use cases::raw::{call, Sys};
use cases::{bench, cpu};

const WAIT: u64 = 9 | 128;
const WAKE: u64 = 10 | 128;
const COUNT: usize = 1000;
const ROUNDS: u32 = 60;

fn spawn(
    cpu: usize,
    turn: &Arc<AtomicU32>,
    back: &Arc<AtomicU32>,
    bit: u64,
) -> thread::JoinHandle<()> {
    let (turn, back) = (turn.clone(), back.clone());
    let thread = thread::Builder::new().stack_size(32 << 10);
    let thread = thread.spawn(move || {
        cpu::pin(cpu);
        let mut seen = 0;
        while seen < ROUNDS {
            back.fetch_add(1, Ordering::AcqRel);
            while turn.load(Ordering::Acquire) == seen {
                let word = turn.as_ptr() as u64;
                let _ = call(Sys::futex, [word, WAIT, seen.into(), 0, 0, bit]);
            }
            seen = if bit == 1 { ROUNDS } else { seen + 1 };
        }
    });
    thread.expect("a thread")
}

fn main() {
    let mut report = bench::report();
    let cpus = cpu::usable();
    cpu::pin(cpus[0]);
    for others in [0, 3000] {
        let [turn, back] = [(); 2].map(|()| Arc::new(AtomicU32::new(0)));
        // The first word they wait for is the first of all.
        let mut threads: Vec<_> = (0..others)
            .map(|_| spawn(cpus[0], &turn, &back, 1))
            .collect();
        while back.load(Ordering::Acquire) < others {
            thread::sleep(Duration::from_millis(5));
        }
        thread::sleep(Duration::from_millis(50));
        threads.extend((0..COUNT).map(|_| spawn(cpus[0], &turn, &back, 2)));
        let mut least = f64::INFINITY;
        for round in 0..ROUNDS {
            while back.load(Ordering::Acquire) < others + (round + 1) * COUNT as u32 {
                thread::sleep(Duration::from_millis(1));
            }
            thread::sleep(Duration::from_millis(2));
            let start = Instant::now();
            turn.store(round + 1, Ordering::Release);
            let woken = call(
                Sys::futex,
                [turn.as_ptr() as u64, WAKE, COUNT as u64, 0, 0, 2],
            );
            assert_eq!(woken, Ok(COUNT as u64));
            least = least.min(start.elapsed().as_nanos() as f64);
        }
        report(
            &format!("futex_wake_behind_{others}"),
            least / COUNT as f64,
            "ns",
        );
        let _ = call(
            Sys::futex,
            [
                turn.as_ptr() as u64,
                WAKE,
                u64::from(u32::MAX >> 1),
                0,
                0,
                3,
            ],
        );
        threads
            .into_iter()
            .for_each(|one| one.join().expect("a thread panicked"));
    }
}
