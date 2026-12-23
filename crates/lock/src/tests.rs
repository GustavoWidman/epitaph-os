use core::{
    hint::spin_loop,
    ptr,
    sync::atomic::{AtomicUsize, Ordering},
};
use std::{thread, vec::Vec};

use super::{marked, plain, Mutex};

const THREADS: usize = 4;
const ROUNDS: usize = 10_000;

/// Lets another thread run now and then, as the machine may have fewer CPUs
/// than a test has threads.
fn relax() {
    static LOOKS: AtomicUsize = AtomicUsize::new(0);
    match LOOKS.fetch_add(1, Ordering::Relaxed) % 1000 {
        0 => thread::yield_now(),
        _ => spin_loop(),
    }
}

fn wait_until(is_so: impl Fn() -> bool) {
    while !is_so() {
        relax();
    }
}

/// Changes a pair of numbers one after the other, and returns whether they were
/// the same. Two threads that do so at a time find them different, or undo each
/// other's change.
fn change(pair: *mut [usize; 2]) -> bool {
    let [first, second] = [pair.cast::<usize>(), pair.cast::<usize>().wrapping_add(1)];
    // SAFETY: the caller holds the lock of the pair, which lives.
    unsafe {
        let seen = ptr::read_volatile(first);
        ptr::write_volatile(first, seen + 1);
        let is_same = ptr::read_volatile(second) == seen;
        ptr::write_volatile(second, seen + 1);
        is_same
    }
}

/// Every way to take a lock keeps the others out, also side by side. A thread
/// that finds a fault goes on, as the others wait for the lock that it has.
macro_rules! one_at_a_time {
    ($raw:ty) => {
        let (lock, faults) = (<$raw>::new(), AtomicUsize::new(0));
        let mut pair = [0; 2];
        let shared = &raw mut pair as usize;
        thread::scope(|scope| {
            for thread in 0..THREADS {
                let (lock, faults) = (&lock, &faults);
                scope.spawn(move || {
                    for round in 0..ROUNDS {
                        match (thread + round) % 3 {
                            0 => _ = lock.take(relax),
                            1 => _ = lock.take_in_order(relax),
                            _ => {
                                wait_until(|| {
                                    lock.mark();
                                    lock.try_take()
                                });
                                lock.unmark();
                            }
                        }
                        let is_held = lock.is_held();
                        if !change(shared as *mut [usize; 2]) || !is_held {
                            faults.fetch_add(1, Ordering::Relaxed);
                        }
                        // SAFETY: this thread took it.
                        unsafe { lock.free() };
                    }
                });
            }
        });
        assert_eq!(faults.into_inner(), 0);
        assert_eq!(pair, [THREADS * ROUNDS; 2]);
        assert!(!lock.is_held());
    };
}

#[test]
fn marked_lock_has_one_holder() {
    one_at_a_time!(marked::Raw);
}

#[test]
fn plain_lock_has_one_holder() {
    one_at_a_time!(plain::Raw);
}

/// Who waits marks the lock, gets it soon after it is free, and clears the mark.
#[test]
fn who_waits_marks_the_lock() {
    let lock = marked::Raw::new();
    assert!(lock.take(relax));
    let mut looks = 0;
    let is_first_try = lock.take(|| {
        looks += 1;
        if looks == 50 {
            assert!(lock.is_marked());
            // SAFETY: the test took it, and is done with it.
            unsafe { lock.free() };
        }
    });
    assert!(!is_first_try);
    // A store may fail for no reason, so not at the very next look.
    assert!((50..100).contains(&looks), "had it after {looks} looks");
    assert!(lock.is_held() && !lock.is_marked());
}

/// A newcomer leaves a marked lock to who waits for it, though it is free.
#[test]
fn newcomer_leaves_a_marked_lock() {
    let lock = marked::Raw::new();
    lock.mark();
    let mut looks = 0;
    lock.take(|| {
        looks += 1;
        match looks {
            // The one that waits gets there late.
            100 => assert!(lock.try_take()),
            // SAFETY: it took the lock, and is done with it.
            200 => unsafe { lock.free() },
            _ => {}
        }
    });
    assert!(looks >= 200, "passed after {looks} looks");
}

/// A try takes a lock that is free, whoever waits, and leaves the mark, which
/// who set it takes back.
#[test]
fn try_passes_who_waits_once() {
    let lock = marked::Raw::new();
    lock.mark();
    assert!(lock.try_take());
    assert!(!lock.try_take());
    assert!(lock.is_marked());
    // SAFETY: the try took it.
    unsafe { lock.free() };
    assert!(lock.is_marked() && !lock.is_held());
    assert!(lock.try_take());
    lock.unmark();
    assert!(lock.is_held() && !lock.is_marked());
}

/// A mark that nobody stands by keeps no one out for good, and is gone after.
#[test]
fn mark_left_behind_runs_out() {
    let lock = marked::Raw::new();
    lock.mark();
    let mut looks = 0;
    lock.take(|| looks += 1);
    assert!(looks > 100, "passed after {looks} looks");
    assert!(lock.is_held() && !lock.is_marked());
}

/// Nor does it with others that come by for a moment again and again.
#[test]
fn mark_left_behind_runs_out_in_use() {
    let lock = marked::Raw::new();
    lock.mark();
    let mut looks = 0;
    lock.take(|| {
        looks += 1;
        assert!(looks < 1_000_000, "kept out");
        match looks % 10 {
            0 => assert!(lock.try_take()),
            // SAFETY: it took the lock, and is done with it.
            1 if looks > 1 => unsafe { lock.free() },
            _ => {}
        }
    });
    assert!(lock.is_held() && !lock.is_marked());
}

#[test]
fn mutex_gives_the_value_to_one() {
    let lock = Mutex::new(0);
    thread::scope(|scope| {
        for _ in 0..THREADS {
            scope.spawn(|| (0..ROUNDS).for_each(|_| *lock.lock() += 1));
        }
    });
    let held = lock.try_lock().unwrap();
    assert!(lock.try_lock().is_none());
    drop(held);
    assert_eq!(lock.into_inner(), THREADS * ROUNDS);
}

/// The second byte costs nothing beside a value that is aligned.
#[test]
fn sizes() {
    assert_eq!(size_of::<Mutex<u16>>(), 4);
    assert_eq!(size_of::<Mutex<u32>>(), 8);
    assert_eq!(size_of::<Mutex<Vec<u8>>>(), 32);
}
