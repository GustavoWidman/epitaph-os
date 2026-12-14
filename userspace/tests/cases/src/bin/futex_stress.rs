//! Futex-backed locks under contention from many threads at once: a
//! counter behind one `Mutex` that every thread increments, and a token
//! passed around a ring of threads through one `Condvar` each. A lock that
//! lets two threads in loses increments; a lost wakeup leaves the ring
//! stuck, which the test reports instead of hanging.

use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::Duration;

use cases::fail;

const THREADS: usize = 12;
const INCREMENTS: usize = 2_000;
/// Times the token goes around the ring.
const LAPS: usize = 200;
/// Longer than any handoff takes when no wakeup is lost.
const STUCK: Duration = Duration::from_secs(4);

fn main() {
    contended_counter();
    token_ring();
}

fn contended_counter() {
    let counter = Arc::new(Mutex::new(0usize));
    let handles: Vec<_> = (0..THREADS)
        .map(|_| {
            let counter = Arc::clone(&counter);
            thread::spawn(move || {
                for i in 0..INCREMENTS {
                    let mut value = counter.lock().unwrap();
                    // Read, sometimes give up the CPU while holding the lock,
                    // then write: another thread inside the lock at the same
                    // time loses an increment.
                    let read = *value;
                    if i % 256 == 0 {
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
            "{THREADS} threads counted to {total} behind one mutex, expected {}",
            THREADS * INCREMENTS
        ));
    }
}

/// The turn, and one condition variable per thread: thread `i` waits on
/// its own for the turns `i`, `i + THREADS`, and so on, and the thread
/// before it wakes it with `notify_one`. No other thread waits there, so a
/// wakeup the kernel loses is never made up by another.
struct Ring {
    turn: Mutex<usize>,
    wake: Vec<Condvar>,
}

fn token_ring() {
    let ring = Arc::new(Ring {
        turn: Mutex::new(0),
        wake: (0..THREADS).map(|_| Condvar::new()).collect(),
    });
    let handles: Vec<_> = (0..THREADS)
        .map(|me| {
            let ring = Arc::clone(&ring);
            thread::spawn(move || {
                for lap in 0..LAPS {
                    let mine = lap * THREADS + me;
                    let turn = ring.turn.lock().unwrap();
                    let (mut turn, waited) = ring.wake[me]
                        .wait_timeout_while(turn, STUCK, |turn| *turn != mine)
                        .unwrap();
                    if waited.timed_out() {
                        fail(format!(
                            "thread {me} waited {} s for turn {mine}, still at turn {}: a wakeup was lost",
                            STUCK.as_secs(),
                            *turn
                        ));
                    }
                    *turn += 1;
                    ring.wake[(me + 1) % THREADS].notify_one();
                }
            })
        })
        .collect();
    for handle in handles {
        handle
            .join()
            .unwrap_or_else(|_| fail("a ring thread panicked"));
    }
    let turn = *ring.turn.lock().unwrap();
    if turn != THREADS * LAPS {
        fail(format!(
            "the token ring ended at turn {turn}, expected {}",
            THREADS * LAPS
        ));
    }
}
