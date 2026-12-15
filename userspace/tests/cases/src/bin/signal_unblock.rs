//! A signal sent while its target unblocks it is taken at once, whether the
//! target runs on after `rt_sigprocmask` or sleeps in `rt_sigsuspend`, and
//! whether it was sent to the process or to the thread. One that only the
//! mask of a `ppoll` blocks is taken when the call returns.

use std::ffi::c_int;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use cases::identity::must;
use cases::raw::{call, Sys};
use cases::supervise::{put_down, shared, PATIENCE};
use cases::{cpu, fail, sys};

/// The most rounds, and how long they may go on: an emulated machine whose
/// CPUs take turns on one of the host's needs milliseconds for a round that
/// takes microseconds elsewhere.
const ROUNDS: u64 = 20_000;
const SPAN: Duration = Duration::from_secs(2);

const SIG_BLOCK: u64 = 0;
const SIG_UNBLOCK: u64 = 1;
const USR1: u64 = 1 << (sys::SIGUSR1 - 1);

/// The round whose signal the target is ready for, and how many it took.
struct Progress {
    ready: &'static AtomicU64,
    taken: &'static AtomicU64,
}

static PROGRESS: OnceLock<Progress> = OnceLock::new();

extern "C" fn handler(_signal: c_int) {
    if let Some(progress) = PROGRESS.get() {
        progress.taken.fetch_add(1, Ordering::SeqCst);
    }
}

fn change_mask(how: u64) {
    let set = USR1;
    let args = [how, &raw const set as u64, 0, 8];
    must(call(Sys::rt_sigprocmask, args), "rt_sigprocmask");
}

/// Blocks the signal, says so, and unblocks it at a time that moves from
/// round to round.
fn target(progress: &Progress, suspend: bool) -> c_int {
    for round in 1..=ROUNDS {
        change_mask(SIG_BLOCK);
        progress.ready.store(round, Ordering::SeqCst);
        cpu::spin(round % 601);
        if suspend {
            let nothing = 0u64;
            let _ = call(Sys::rt_sigsuspend, [&raw const nothing as u64, 8]);
        } else {
            change_mask(SIG_UNBLOCK);
        }
        while progress.taken.load(Ordering::SeqCst) < round {
            std::hint::spin_loop();
        }
    }
    0
}

/// Waits until `count` gets to `round`; `false` when it takes too long.
fn reaches(count: &AtomicU64, round: u64) -> bool {
    let start = Instant::now();
    while count.load(Ordering::SeqCst) < round {
        if start.elapsed() > PATIENCE {
            return false;
        }
        std::hint::spin_loop();
    }
    true
}

/// A child sends the signal while `ppoll` waits out its time with the signal
/// blocked.
fn blocked_for_a_call(progress: &Progress) {
    progress.taken.store(0, Ordering::SeqCst);
    let child = sys::spawn(|| {
        std::thread::sleep(Duration::from_millis(20));
        // SAFETY: plain libc calls.
        unsafe { sys::kill(sys::getppid(), sys::SIGUSR1) }
    });
    let (set, limit) = (USR1, [0u64, 100_000_000]);
    let args = [0, 0, limit.as_ptr() as u64, &raw const set as u64, 8];
    let ready = must(call(Sys::ppoll, args), "ppoll");
    let taken = progress.taken.load(Ordering::SeqCst);
    sys::wait(child);
    if (ready, taken) != (0, 1) {
        fail(format!(
            "ppoll returned {ready}, with {taken} signals taken after it"
        ));
    }
}

fn main() {
    cpu::need(2);
    sys::set_handler(
        sys::SIGUSR1,
        handler as extern "C" fn(c_int) as usize,
        sys::SA_RESTART,
    );
    let [ready, taken] = shared::<2>();
    let progress = PROGRESS.get_or_init(|| Progress { ready, taken });
    blocked_for_a_call(progress);
    'ways: for (suspend, how) in [(false, "rt_sigprocmask"), (true, "rt_sigsuspend")] {
        progress.ready.store(0, Ordering::SeqCst);
        progress.taken.store(0, Ordering::SeqCst);
        let child = sys::spawn(|| target(progress, suspend));
        let pid = child as u64;
        let start = Instant::now();
        for round in 1..=ROUNDS {
            if start.elapsed() > SPAN {
                put_down(child);
                continue 'ways;
            }
            let arrived = reaches(progress.ready, round);
            cpu::spin(round % 89);
            let (sent, to) = match round % 2 {
                0 => (call(Sys::kill, [pid, sys::SIGUSR1 as u64]), "process"),
                _ => (call(Sys::tgkill, [pid, pid, sys::SIGUSR1 as u64]), "thread"),
            };
            must(sent, "kill");
            if !arrived || !reaches(progress.taken, round) {
                put_down(child);
                fail(format!("{how} missed signal {round}, sent to the {to}"));
            }
        }
        if sys::exit_code(sys::wait(child)) != Some(0) {
            fail(format!("the target of {how} failed"));
        }
    }
}
