//! What the tests of the debuggers look into: a program with a few threads
//! and variables, which a script tells what to do with its argument.

use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::thread;
use std::time::Duration;

/// What `fault` reads is at this address, where nothing is.
const NOWHERE: usize = 0x10;

#[no_mangle]
static COUNTER: AtomicI32 = AtomicI32::new(0);

static GO_ON: AtomicBool = AtomicBool::new(true);

/// How many threads have come to `waiter`.
static WAITING: AtomicI32 = AtomicI32::new(0);

#[no_mangle]
#[inline(never)]
extern "C" fn triple(number: i32) -> i32 {
    number * 3
}

#[no_mangle]
#[inline(never)]
extern "C" fn inner(number: i32) -> i32 {
    let tripled = triple(number);
    COUNTER.fetch_add(tripled, Ordering::SeqCst);
    tripled + 1
}

#[no_mangle]
#[inline(never)]
extern "C" fn outer(number: i32) -> i32 {
    let mut sum = 0;
    for round in 0..number {
        sum += inner(round);
    }
    sum
}

/// Waits in a thread of its own until the program ends.
#[no_mangle]
#[inline(never)]
extern "C" fn waiter(_number: i32) {
    WAITING.fetch_add(1, Ordering::SeqCst);
    while GO_ON.load(Ordering::SeqCst) {
        thread::sleep(Duration::from_millis(20));
    }
}

#[no_mangle]
#[inline(never)]
extern "C" fn fault(address: usize) -> i32 {
    // SAFETY: none. The program is here to crash.
    unsafe { *(address as *const i32) }
}

fn main() {
    let task = std::env::args().nth(1).unwrap_or_default();
    let threads: Vec<_> = (0..2)
        .map(|number| thread::spawn(move || waiter(number)))
        .collect();
    // So that a debugger sees them come there before anything else happens.
    while WAITING.load(Ordering::SeqCst) < 2 {
        thread::yield_now();
    }
    let sum = outer(4);
    println!("sum {sum} counter {}", COUNTER.load(Ordering::SeqCst));
    match task.as_str() {
        "crash" => {
            // So that the others are where they wait.
            thread::sleep(Duration::from_millis(50));
            println!("read {}", fault(NOWHERE));
        }
        "wait" => {
            while GO_ON.load(Ordering::SeqCst) {
                COUNTER.fetch_add(1, Ordering::SeqCst);
                thread::sleep(Duration::from_millis(10));
            }
        }
        _ => {}
    }
    GO_ON.store(false, Ordering::SeqCst);
    threads
        .into_iter()
        .for_each(|thread| thread.join().unwrap());
    println!("done");
}
