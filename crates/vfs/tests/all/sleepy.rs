//! The lock whose waiters sleep.

use crate::common;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{mpsc, Arc};
use std::thread;

use common::sleep::{sleep_as_tasks_do, sleepers_at, until, Killable, PATIENCE};
use vfs::{Errno, SleepyMutex};

/// How many threads sleep for `lock`.
fn asleep<T>(lock: &SleepyMutex<T>) -> usize {
    let place = std::ptr::from_ref(lock) as usize;
    sleepers_at(place..place + size_of::<SleepyMutex<T>>())
}

/// Runs `body` in `count` threads and fails if one of them never ends.
fn threads(count: usize, body: impl Fn(usize) + Send + Sync + 'static) {
    let body = Arc::new(body);
    let (done, all) = mpsc::channel();
    for at in 0..count {
        let (body, done) = (body.clone(), done.clone());
        thread::spawn(move || {
            body(at);
            done.send(()).unwrap();
        });
    }
    for _ in 0..count {
        all.recv_timeout(PATIENCE).expect("every thread ends");
    }
}

#[test]
fn a_lock_costs_a_word() {
    assert_eq!(size_of::<SleepyMutex<()>>(), 4);
}

#[test]
fn many_threads_all_get_it() {
    sleep_as_tasks_do();
    const THREADS: usize = 16;
    const ROUNDS: usize = 20_000;
    let lock = Arc::new(SleepyMutex::new(0));
    let (counted, inside) = (lock.clone(), AtomicUsize::new(0));
    threads(THREADS, move |at| {
        for round in 0..ROUNDS {
            let mut count = counted.lock();
            assert_eq!(inside.fetch_add(1, Ordering::Relaxed), 0);
            if (round + at) % 97 == 0 {
                thread::yield_now();
            }
            *count += 1;
            inside.fetch_sub(1, Ordering::Relaxed);
        }
    });
    assert_eq!(*lock.lock(), THREADS * ROUNDS);
    assert_eq!(asleep(&lock), 0);
}

/// Has a thread wait for `lock`.
fn waiter(lock: &Arc<SleepyMutex<()>>, killable: bool) -> Killable<Result<(), Errno>> {
    let lock = lock.clone();
    Killable::spawn(move || match killable {
        true => lock.lock_killable().map(drop),
        false => {
            drop(lock.lock());
            Ok(())
        }
    })
}

#[test]
fn only_a_killable_wait_ends_with_the_thread() {
    sleep_as_tasks_do();
    let lock = Arc::new(SleepyMutex::new(()));
    let held = lock.lock();
    let ends = waiter(&lock, true);
    let stays = waiter(&lock, false);
    until(|| asleep(&lock) == 2);
    ends.kill();
    stays.kill();
    assert_eq!(ends.join(), Err(Errno::EINTR));
    assert_eq!(asleep(&lock), 1);
    assert!(!stays.is_finished());
    drop(held);
    assert_eq!(stays.join(), Ok(()));
    assert!(lock.lock_killable().is_ok());
}

/// One that is woken and killed at the same moment does not keep the wake-up
/// from those that sleep behind it.
#[test]
fn a_wake_up_does_not_end_with_who_gets_it() {
    sleep_as_tasks_do();
    for _ in 0..500 {
        let lock = Arc::new(SleepyMutex::new(()));
        let held = lock.lock();
        let first = waiter(&lock, true);
        until(|| asleep(&lock) == 1);
        let second = waiter(&lock, false);
        until(|| asleep(&lock) == 2);
        first.kill_and(|| drop(held));
        until(|| second.is_finished());
        assert!(matches!(first.join(), Ok(()) | Err(Errno::EINTR)));
        assert_eq!(second.join(), Ok(()));
    }
}
