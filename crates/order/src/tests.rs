use core::{
    hint::spin_loop,
    sync::atomic::{AtomicU32, Ordering},
};
use std::thread;

use super::store_first;

/// What one thread tells the other, in a cache line of its own.
#[derive(Default)]
#[repr(align(128))]
struct Side {
    ready: AtomicU32,
    stored: Apart,
    done: Apart,
    missed: AtomicU32,
}

#[derive(Default)]
#[repr(align(128))]
struct Apart(AtomicU32);

fn wait_for(atomic: &AtomicU32, round: u32) {
    let mut spins = 0;
    while atomic.load(Ordering::Acquire) < round {
        spins += 1;
        match spins % 10_000 {
            0 => thread::yield_now(),
            _ => spin_loop(),
        }
    }
}

/// Two threads that start each round together, store and look at what the
/// other stored: never do both miss it.
#[test]
fn one_of_two_sees_the_other() {
    const ROUNDS: u32 = 200_000;
    let sides = [Side::default(), Side::default()];
    let run = |own: usize| {
        let (own, other) = (&sides[own], &sides[1 - own]);
        let mut both_missed = 0;
        for round in 1..=ROUNDS {
            own.ready.store(round, Ordering::Release);
            wait_for(&other.ready, round);
            store_first(&own.stored.0, round);
            let missed = other.stored.0.load(Ordering::Relaxed) < round;
            own.missed.store(missed.into(), Ordering::Relaxed);
            own.done.0.store(round, Ordering::Release);
            wait_for(&other.done.0, round);
            both_missed += u32::from(missed && other.missed.load(Ordering::Relaxed) == 1);
        }
        both_missed
    };
    let both_missed = thread::scope(|scope| {
        let other = scope.spawn(|| run(1));
        run(0) + other.join().unwrap()
    });
    assert_eq!(both_missed, 0);
}
