//! Threads: spawn and join several, a counter behind a contended `Mutex`, a
//! `Condvar` handoff between two threads, thread-locals that each thread
//! sees on its own, and the memory of threads that ended.

use std::cell::Cell;
use std::sync::{Arc, Condvar, Mutex};
use std::thread;

use cases::fail;

const THREADS: usize = 8;
const INCREMENTS: usize = 20_000;
const HANDOFFS: usize = 500;

thread_local! {
    static SLOT: Cell<usize> = const { Cell::new(0) };
}

fn main() {
    spawn_and_join();
    contended_mutex();
    condvar_handoff();
    thread_locals();
    ended_threads();
}

fn spawn_and_join() {
    let handles: Vec<_> = (0..THREADS).map(|i| thread::spawn(move || i * i)).collect();
    for (i, handle) in handles.into_iter().enumerate() {
        match handle.join() {
            Ok(value) if value == i * i => {}
            Ok(value) => fail(format!("thread {i} returned {value}, expected {}", i * i)),
            Err(_) => fail(format!("thread {i} panicked")),
        }
    }
}

fn contended_mutex() {
    let counter = Arc::new(Mutex::new(0usize));
    let handles: Vec<_> = (0..THREADS)
        .map(|_| {
            let counter = Arc::clone(&counter);
            thread::spawn(move || {
                for i in 0..INCREMENTS {
                    let mut value = counter.lock().unwrap();
                    // Read, give up the CPU now and then while holding the
                    // lock, then write: a lock that lets two threads in at
                    // once loses increments.
                    let read = *value;
                    if i % 1000 == 0 {
                        thread::yield_now();
                    }
                    *value = read + 1;
                }
            })
        })
        .collect();
    for handle in handles {
        handle
            .join()
            .unwrap_or_else(|_| fail("a counting thread panicked"));
    }
    let total = *counter.lock().unwrap();
    if total != THREADS * INCREMENTS {
        fail(format!(
            "mutex counter is {total}, expected {}",
            THREADS * INCREMENTS
        ));
    }
}

fn condvar_handoff() {
    // The turn number: even for the main thread, odd for the other.
    let state = Arc::new((Mutex::new(0usize), Condvar::new()));
    let other = {
        let state = Arc::clone(&state);
        thread::spawn(move || take_turns(&state, 1))
    };
    take_turns(&state, 0);
    other
        .join()
        .unwrap_or_else(|_| fail("the handoff thread panicked"));
    let turn = *state.0.lock().unwrap();
    if turn != 2 * HANDOFFS {
        fail(format!(
            "handoff ended at turn {turn}, expected {}",
            2 * HANDOFFS
        ));
    }
}

fn take_turns(state: &(Mutex<usize>, Condvar), parity: usize) {
    let (turn, changed) = state;
    let mut turn = turn.lock().unwrap();
    while *turn < 2 * HANDOFFS {
        if *turn % 2 == parity {
            *turn += 1;
            changed.notify_one();
        } else {
            turn = changed.wait(turn).unwrap();
        }
    }
}

fn thread_locals() {
    SLOT.with(|slot| slot.set(usize::MAX));
    let handles: Vec<_> = (1..=THREADS)
        .map(|i| {
            thread::spawn(move || {
                let initial = SLOT.with(Cell::get);
                SLOT.with(|slot| slot.set(i));
                thread::yield_now();
                (initial, SLOT.with(Cell::get))
            })
        })
        .collect();
    for (i, handle) in (1..=THREADS).zip(handles) {
        let (initial, last) = handle
            .join()
            .unwrap_or_else(|_| fail("a thread-local thread panicked"));
        if initial != 0 {
            fail(format!(
                "thread {i} started with thread-local {initial}, expected 0"
            ));
        }
        if last != i {
            fail(format!(
                "thread {i} read back thread-local {last}, expected {i}"
            ));
        }
    }
    let main = SLOT.with(Cell::get);
    if main != usize::MAX {
        fail(format!(
            "main thread's thread-local is {main} after the others ran"
        ));
    }
}

/// Threads that end give back all the memory they took. Other memory comes
/// and goes, so one batch that cost nothing will do.
fn ended_threads() {
    const BATCH: u64 = 2500;
    let free = || {
        let text = std::fs::read_to_string("/proc/meminfo").unwrap_or_else(|err| fail(err));
        let line = text.lines().find_map(|line| line.strip_prefix("MemFree:"));
        let kib = line.and_then(|line| line.split_whitespace().next()?.parse::<u64>().ok());
        kib.unwrap_or_else(|| fail("no MemFree")) * 1024
    };
    let costs = (0..5).map(|_| {
        let before = free();
        for _ in 0..BATCH {
            if thread::spawn(|| ()).join().is_err() {
                fail("a thread panicked");
            }
        }
        before.saturating_sub(free()) / BATCH
    });
    match costs.min() {
        Some(..100) => {}
        least => fail(format!("a thread that ended keeps {least:?} bytes")),
    }
}
