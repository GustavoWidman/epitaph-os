//! Threads that wait on a futex wait on after their process was stopped and
//! went on, however soon that was: no such wait ends as if its time were up.

use std::sync::atomic::{AtomicBool, AtomicU32, Ordering::SeqCst};
use std::thread::{scope, sleep};
use std::time::{Duration, Instant};

use cases::identity::{expect, must};
use cases::memory::{Region, MAP_ANONYMOUS, MAP_SHARED, PROT_RW};
use cases::raw::{call, Sys};
use cases::{fail, sys};

const FUTEX_WAIT: u64 = 0;
const FUTEX_WAKE: u64 = 1;
const FUTEX_LOCK_PI: u64 = 6;
const FUTEX_UNLOCK_PI: u64 = 7;
const SIGCONT: i32 = 18;
const SIGSTOP: i32 = 19;
const EAGAIN: i32 = 11;

type Answer = Result<u64, i32>;
type Way = fn(&AtomicU32) -> Answer;

/// How many threads wait in each way.
const EACH: usize = 3;
/// How long the process is stopped and goes on, over and over.
const STORM: Duration = Duration::from_millis(1500);

/// `struct futex_waitv` for a word of 32 bits.
#[repr(C)]
struct Wanted {
    value: u64,
    address: u64,
    flags: u32,
    reserved: u32,
}

fn wake_all(word: &AtomicU32) {
    word.store(1, SeqCst);
    let args = [word.as_ptr() as u64, FUTEX_WAKE, i32::MAX as u64];
    must(call(Sys::futex, args), "a wake");
}

fn wait(word: &AtomicU32) -> Answer {
    call(Sys::futex, [word.as_ptr() as u64, FUTEX_WAIT, 0, 0])
}

fn wait_for_a_day(word: &AtomicU32) -> Answer {
    let day = [86_400u64, 0];
    let args = [word.as_ptr() as u64, FUTEX_WAIT, 0, day.as_ptr() as u64];
    call(Sys::futex, args)
}

fn wait_for_any(word: &AtomicU32) -> Answer {
    let wanted = Wanted {
        value: 0,
        address: word.as_ptr() as u64,
        flags: 2,
        reserved: 0,
    };
    let args = [&raw const wanted as u64, 1, 0, 0, 0];
    call(Sys::futex_waitv, args)
}

/// Waits in all ways until `over` is woken. Nothing else ends a wait.
fn waiters(over: &AtomicU32) -> i32 {
    let (word, lock) = (AtomicU32::new(0), AtomicU32::new(0));
    let is_over = AtomicBool::new(false);
    let locks = |what| call(Sys::futex, [lock.as_ptr() as u64, what, 0, 0]);
    must(locks(FUTEX_LOCK_PI), "a lock nobody has");
    let ways: [(&str, Way); 3] = [
        ("FUTEX_WAIT", wait),
        ("FUTEX_WAIT with a timeout", wait_for_a_day),
        ("futex_waitv", wait_for_any),
    ];
    scope(|scope| {
        for (name, way) in ways.into_iter().cycle().take(EACH * ways.len()) {
            let (word, is_over) = (&word, &is_over);
            scope.spawn(move || {
                let answer = way(word);
                // One that is made again finds that the word has changed.
                if !is_over.load(SeqCst) || !matches!(answer, Ok(0) | Err(EAGAIN)) {
                    fail(format!("{name} ended with {answer:?}"));
                }
            });
        }
        for _ in 0..EACH {
            scope.spawn(|| {
                let answer = locks(FUTEX_LOCK_PI);
                if !is_over.load(SeqCst) || answer != Ok(0) {
                    fail(format!("FUTEX_LOCK_PI ended with {answer:?}"));
                }
                must(locks(FUTEX_UNLOCK_PI), "an unlock");
            });
        }
        while over.load(SeqCst) == 0 {
            expect(matches!(wait(over), Ok(0) | Err(EAGAIN)), true, "a wait");
        }
        is_over.store(true, SeqCst);
        wake_all(&word);
        must(locks(FUTEX_UNLOCK_PI), "an unlock");
    });
    0
}

fn main() {
    let shared = Region::map(1, PROT_RW, MAP_SHARED | MAP_ANONYMOUS, -1);
    let shared = must(shared, "shared memory");
    // SAFETY: the page stays mapped, and is only used as this word.
    let over = unsafe { AtomicU32::from_ptr(shared.page(0) as *mut u32) };
    let child = sys::spawn(|| waiters(over));
    // SAFETY: the child is there until it is waited for.
    let send = |signal| expect(unsafe { sys::kill(child, signal) }, 0, "kill");
    let start = Instant::now();
    for pause in (0..200).step_by(7).cycle() {
        if start.elapsed() > STORM {
            break;
        }
        send(SIGSTOP);
        sleep(Duration::from_micros(pause));
        send(SIGCONT);
        sleep(Duration::from_micros(200 - pause));
    }
    wake_all(over);
    expect(sys::exit_code(sys::wait(child)), Some(0), "those that wait");
}
