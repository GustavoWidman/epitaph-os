//! A signal to a process group reaches the children that its processes are
//! in the middle of making, whoever sends it.

use std::ffi::c_int;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use cases::identity::{expect, must};
use cases::pty::{self, TIOCSCTTY};
use cases::raw::{call, Sys};
use cases::supervise::{clone3, pause, shared, CloneArgs, PATIENCE};
use cases::trace::wait_status;
use cases::turns::is_epitaph;
use cases::{cpu, fail, sys};

const PR_SET_CHILD_SUBREAPER: u64 = 36;
const F_SETFL: u64 = 4;
const F_SETOWN: u64 = 8;
const O_ASYNC: u64 = 0o20000;
/// What the terminal makes a `SIGINT` of.
const INTERRUPT: &[u8] = b"\x03";
/// How long the rounds with one sender go on.
const TIME: Duration = Duration::from_secs(1);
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

/// What a group shares with this process.
struct Forkers {
    round: u32,
    cpus: usize,
    is_ready: &'static AtomicU64,
    made: &'static AtomicU64,
}

impl Forkers {
    /// Starts processes that fork without end, in the group that the first of
    /// them makes with `begin`. Returns the group once it has made some.
    fn start(&self, begin: impl FnOnce()) -> sys::Pid {
        self.is_ready.store(0, Ordering::Relaxed);
        self.made.store(0, Ordering::Relaxed);
        let leader = sys::spawn(|| {
            begin();
            self.is_ready.store(1, Ordering::Relaxed);
            for _ in 1..FORKERS {
                fork(|| fork_on(self.made));
            }
            fork_on(self.made)
        });
        // A few forks are enough, each time another number of them.
        let wanted = u64::from(self.round % 23);
        let has_begun = || self.is_ready.load(Ordering::Relaxed) == 1;
        while !has_begun() || self.made.load(Ordering::Relaxed) < wanted {
            if self.cpus == 1 {
                std::thread::yield_now();
            }
        }
        leader
    }

    /// [`Self::start`] in the foreground of a terminal, which comes with its
    /// master. Nobody else has that one open.
    fn start_on_terminal(&self) -> (sys::Pid, c_int) {
        let (master, terminal) = pty::pair();
        let leader = self.start(|| {
            pty::close(master);
            must(call(Sys::setsid, [0; 1]), "setsid");
            must(pty::control(terminal, TIOCSCTTY, 0), "TIOCSCTTY");
        });
        pty::close(terminal);
        (leader, master)
    }

    /// Reaps what is left of `group`, which was sent a signal that ends it.
    fn reap(&self, group: sys::Pid) {
        let start = Instant::now();
        let mut reaped = 0;
        loop {
            match wait_status(-group, sys::WNOHANG) {
                Ok((0, _)) if start.elapsed() > PATIENCE => {
                    let _ = call(Sys::kill, [-group as u64, sys::SIGKILL as u64]);
                    let round = self.round;
                    fail(format!(
                        "round {round}: one of a group lives on, {reaped} are gone"
                    ));
                }
                Ok((0, _)) => std::thread::sleep(Duration::from_micros(100)),
                Ok(_) => reaped += 1,
                Err(sys::ECHILD) => return,
                Err(errno) => fail(format!("wait4: error {errno}")),
            }
        }
    }
}

fn make_group() {
    must(call(Sys::setpgid, [0, 0]), "setpgid");
}

fn kill(forkers: &Forkers, signal: c_int) {
    let group = forkers.start(make_group);
    must(call(Sys::kill, [-group as u64, signal as u64]), "kill");
    forkers.reap(group);
}

fn interrupt(forkers: &Forkers) {
    let (group, master) = forkers.start_on_terminal();
    expect(pty::write(master, INTERRUPT), Ok(INTERRUPT.len()), "write");
    forkers.reap(group);
    pty::close(master);
}

/// The leader of the session hears of it, and the others once that one ends.
fn hang_up(forkers: &Forkers) {
    let (group, master) = forkers.start_on_terminal();
    pty::close(master);
    forkers.reap(group);
}

/// A pipe that sends the group `SIGIO`.
fn fill(forkers: &Forkers) {
    let (from, to) = sys::pipe_pair();
    let group = forkers.start(make_group);
    let set = |command, value| call(Sys::fcntl, [from as u64, command, value]);
    must(set(F_SETOWN, -group as u64), "F_SETOWN");
    must(set(F_SETFL, O_ASYNC), "F_SETFL");
    expect(pty::write(to, &[1]), Ok(1), "write");
    forkers.reap(group);
    pty::close(from);
    pty::close(to);
}

fn main() {
    // The children come here once the processes that made them are gone.
    must(call(Sys::prctl, [PR_SET_CHILD_SUBREAPER, 1]), "prctl");
    let [is_ready, made] = shared::<2>();
    let rounds = |sender: &str, one: &dyn Fn(&Forkers)| {
        println!("{sender}");
        let start = Instant::now();
        let mut forkers = Forkers {
            round: 0,
            cpus: cpu::usable().len(),
            is_ready,
            made,
        };
        while start.elapsed() < TIME {
            one(&forkers);
            forkers.round += 1;
        }
        println!("{} rounds", forkers.round);
    };
    rounds("SIGKILL", &|forkers| kill(forkers, sys::SIGKILL));
    rounds("SIGTERM", &|forkers| kill(forkers, sys::SIGTERM));
    rounds("a key of the terminal", &interrupt);
    rounds("the end of the terminal", &hang_up);
    // Linux goes over the group that owns a file without the lock that `fork`
    // takes, and can miss a child.
    if is_epitaph() {
        rounds("a file that is ready", &fill);
    }
}
