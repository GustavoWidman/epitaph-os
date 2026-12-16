// standalone: Executes itself through /proc/self/exe.
//! Threads of a process that run programs at the same moment, while others
//! start more threads: one program runs, and everything else ends.

use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use cases::fail;
use cases::raw::{at, call, text, Sys};
use cases::sys;

/// For how long it goes on, as what can go wrong does so seldom.
const LASTS: Duration = Duration::from_millis(500);
const THREADS: u32 = 4;
const RAN: i32 = 7;

/// Becomes this program again from every thread at once.
fn run_at_once() -> i32 {
    let ready = Arc::new(AtomicU32::new(0));
    let over = Arc::new(AtomicBool::new(false));
    for at_once in 0..THREADS {
        let (ready, over) = (ready.clone(), over.clone());
        thread::spawn(move || {
            let (path, arg) = (text("/proc/self/exe"), text("ran"));
            let (argv, envp) = ([at(&arg), 0], [0u64]);
            let args = [at(&path), argv.as_ptr() as u64, envp.as_ptr() as u64];
            ready.fetch_add(1, Ordering::AcqRel);
            while ready.load(Ordering::Acquire) < THREADS {
                thread::yield_now();
            }
            if at_once == 0 {
                // Until the program of another thread runs.
                while !over.load(Ordering::Relaxed) {
                    let _ = thread::Builder::new()
                        .stack_size(16384)
                        .spawn(|| ())
                        .map(|t| t.join());
                }
            }
            let _ = call(Sys::execve, args);
            over.store(true, Ordering::Relaxed);
        });
    }
    thread::sleep(Duration::from_secs(5));
    1
}

fn main() {
    if std::env::args().next().as_deref() == Some("ran") {
        std::process::exit(RAN);
    }
    let start = Instant::now();
    for round in 0.. {
        if start.elapsed() > LASTS {
            return;
        }
        let child = sys::spawn(run_at_once);
        let code = sys::exit_code(sys::wait(child));
        if code != Some(RAN) {
            fail(format!("round {round}: the program ended with {code:?}"));
        }
    }
}
