//! A signal to a process group reaches the children that its processes are
//! in the middle of making.

use std::ffi::c_int;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use cases::identity::{expect, must};
use cases::raw::{call, Sys, ESRCH};
use cases::supervise::{clone3, pause, shared, CloneArgs, PATIENCE};
use cases::trace::wait_status;
use cases::{cpu, fail, sys};

const PR_SET_CHILD_SUBREAPER: u64 = 36;
/// How long the rounds with one signal go on.
const TIME: Duration = Duration::from_millis(1500);
const FORKERS: usize = 2;

/// A child of the system call alone: a C library blocks signals around it,
/// and one that comes before the call is not for the child.
fn fork(child: impl FnOnce() -> c_int) -> sys::Pid {
    must(clone3(&CloneArgs::fork(), child), "clone3")
}

/// Forks without end, and counts the children.
fn fork_on(made: &AtomicU64) -> c_int {
    loop {
        fork(|| {
            made.fetch_add(1, Ordering::Relaxed);
            pause()
        });
    }
}

/// Reaps what is left of group `group`, which was sent a signal that ends
/// it. Returns how many there were.
fn reap(group: sys::Pid, round: u32) -> u64 {
    let start = Instant::now();
    let mut reaped = 0;
    loop {
        match wait_status(-group, sys::WNOHANG) {
            Ok((0, _)) if start.elapsed() > PATIENCE => {
                let _ = call(Sys::kill, [-group as u64, sys::SIGKILL as u64]);
                fail(format!(
                    "round {round}: one of a group lives on, {reaped} are gone"
                ));
            }
            Ok((0, _)) => std::thread::sleep(Duration::from_micros(100)),
            Ok(_) => reaped += 1,
            Err(sys::ECHILD) => return reaped,
            Err(errno) => fail(format!("wait4: error {errno}")),
        }
    }
}

fn main() {
    // The children come here once the processes that made them are gone.
    must(call(Sys::prctl, [PR_SET_CHILD_SUBREAPER, 1]), "prctl");
    let [made] = shared::<1>();
    let cpus = cpu::usable().len();
    for signal in [sys::SIGKILL, sys::SIGTERM] {
        let start = Instant::now();
        let mut round = 0;
        while start.elapsed() < TIME {
            made.store(0, Ordering::Relaxed);
            let leader = sys::spawn(|| {
                must(call(Sys::setpgid, [0, 0]), "setpgid");
                for _ in 1..FORKERS {
                    fork(|| fork_on(made));
                }
                fork_on(made)
            });
            // A few forks are enough, each time another number of them.
            let wanted = u64::from(round % 23);
            while made.load(Ordering::Relaxed) < wanted {
                if cpus == 1 {
                    std::thread::yield_now();
                }
            }
            let kill = || call(Sys::kill, [-leader as u64, signal as u64]);
            // Until it has a group.
            let sent = std::iter::repeat_with(kill).find(|sent| *sent != Err(ESRCH));
            expect(sent, Some(Ok(0)), "kill");
            reap(leader, round);
            round += 1;
        }
        println!("{round} rounds with signal {signal}");
    }
}
