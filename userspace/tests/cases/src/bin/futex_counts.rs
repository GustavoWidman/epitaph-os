//! How many waiters `FUTEX_WAKE` wakes for counts that are no number of
//! waiters: one, as Linux compares after it woke one. `futex_wake` takes 0 at
//! its word.

use std::sync::atomic::{AtomicU32, Ordering::SeqCst};
use std::thread;

use cases::identity::expect;
use cases::ipc::until;
use cases::raw::{call, Sys};

const WAITERS: u32 = 3;
const FUTEX_WAIT_PRIVATE: u64 = 128;
const FUTEX_WAKE_PRIVATE: u64 = 129;
const FUTEX_REQUEUE_PRIVATE: u64 = 131;
const FUTEX_WAKE_BITSET_PRIVATE: u64 = 138;
const FUTEX2_PRIVATE_U32: u64 = 130;
const ANY: u64 = u32::MAX as u64;

fn main() {
    let word = AtomicU32::new(0);
    let at = word.as_ptr() as u64;
    let wake = |op: u64, count: i32| call(Sys::futex, [at, op, count as u32 as u64, 0, 0, ANY]);
    let wait = || {
        while word.load(SeqCst) == 0 {
            let _ = call(Sys::futex, [at, FUTEX_WAIT_PRIVATE, 0, 0]);
        }
    };
    let counts = [
        (FUTEX_WAKE_PRIVATE, 0, 1),
        (FUTEX_WAKE_PRIVATE, -1, 1),
        (FUTEX_WAKE_PRIVATE, i32::MIN, 1),
        (FUTEX_WAKE_BITSET_PRIVATE, 0, 1),
        (FUTEX_WAKE_PRIVATE, 1, 1),
        (FUTEX_WAKE_PRIVATE, 2, 2),
        (FUTEX_WAKE_PRIVATE, i32::MAX, WAITERS.into()),
    ];
    for (op, count, woken) in counts {
        word.store(0, SeqCst);
        thread::scope(|scope| {
            for _ in 0..WAITERS {
                scope.spawn(wait);
            }
            // A requeue to the same word counts them and leaves them there.
            until("all waiting", || {
                let args = [at, FUTEX_REQUEUE_PRIVATE, 0, i32::MAX as u64, at, 0];
                call(Sys::futex, args) == Ok(WAITERS.into())
            });
            let none = call(Sys::futex_wake, [at, ANY, 0, FUTEX2_PRIVATE_U32]);
            expect(none, Ok(0), "futex_wake of none");
            word.store(1, SeqCst);
            expect(wake(op, count), Ok(woken), &format!("{op} of {count}"));
            until("the rest", || wake(FUTEX_WAKE_PRIVATE, i32::MAX) == Ok(0));
        });
    }
}
