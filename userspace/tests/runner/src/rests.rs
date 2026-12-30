//! Has all programs come to rest and go on, over and over while tests run. A
//! kernel that boots with `epitaph.handover=rest` does that when it is asked
//! to start another one, and stays.

use std::io::{self, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

const LINUX_REBOOT_CMD_KEXEC: i32 = 0x4558_4543;
/// What the kernel says once all programs rested and went on.
const ECANCELED: i32 = 125;
/// What it says if a server of a FUSE filesystem owes an answer, for which others
/// wait, and if a thread stands still for a tracer that rests.
const EAGAIN: i32 = 11;
/// From the end of one rest to the next, in turn. The last one is as long as
/// calls that a test has to find asleep.
const PAUSES_MS: [u64; 6] = [1, 7, 0, 3, 12, 30];

/// Tests that see a rest although most programs cannot. They measure how long
/// something takes or who has the CPUs, count how often a thread wakes or how
/// many of them one call wakes, go by the order in which equals began to wait
/// or came to a CPU, move a file's position while another program copies from
/// it, have a thread wait for so long in the kernel that no rest begins, close
/// the descriptor that another thread waits on, look at how a tracer, a
/// supervisor or a translator sees the calls of a program, or at what a server
/// of FUSE has not got yet, which gets all that changed before a rest.
const APART: [&str; 31] = [
    "cgroup_cpu",
    "cgroup_cpu_max",
    "core_pipe",
    "core_socket",
    "epoll_exclusive",
    "fork_leftovers",
    "fuse_left",
    "futex_pi",
    "futex_pi_rank",
    "futex_wake_op",
    "links_of_others",
    "local_streams",
    "lock_waiters",
    "long_calls",
    "long_unmaps",
    "message_waiters",
    "nice",
    "oom_stuck",
    "pipe_waiters",
    "ptrace_calls",
    "ptrace_exec",
    "ptrace_races",
    "ptrace_storm",
    "sched_order",
    "seccomp_notify",
    "splice_shared",
    "timer_slack",
    "translated_program",
    "translator_code",
    "translator_limits",
    "uring_ends",
];

pub struct Rests {
    is_over: Arc<AtomicBool>,
    /// Whoever has it keeps programs from resting.
    turn: Arc<Mutex<()>>,
    thread: JoinHandle<Seen>,
}

#[derive(Default)]
struct Seen {
    count: u32,
    put_off: u32,
    total: Duration,
    longest: Duration,
    failed: Vec<io::Error>,
}

impl Rests {
    pub fn start() -> Self {
        let is_over = Arc::new(AtomicBool::new(false));
        let turn = Arc::new(Mutex::new(()));
        let (ends, turns) = (is_over.clone(), turn.clone());
        let thread = thread::spawn(move || {
            let mut seen = Seen::default();
            for pause in PAUSES_MS.into_iter().cycle() {
                if ends.load(Ordering::Relaxed) {
                    break;
                }
                thread::sleep(Duration::from_millis(pause));
                let _turn = turns.lock();
                let start = Instant::now();
                // SAFETY: it takes no pointer.
                unsafe { crate::reboot(LINUX_REBOOT_CMD_KEXEC) };
                let error = io::Error::last_os_error();
                let took = start.elapsed();
                seen.count += 1;
                seen.total += took;
                seen.longest = seen.longest.max(took);
                match error.raw_os_error() {
                    Some(ECANCELED) => {}
                    Some(EAGAIN) => seen.put_off += 1,
                    _ => seen.failed.push(error),
                }
            }
            seen
        });
        Self {
            is_over,
            turn,
            thread,
        }
    }

    /// Has no program rest for as long as the caller has what this returns, if
    /// `test` is one that sees it.
    pub fn stay_away_from(&self, test: &str) -> Option<MutexGuard<'_, ()>> {
        let is_apart = APART.contains(&test);
        is_apart.then(|| self.turn.lock().unwrap_or_else(PoisonError::into_inner))
    }

    /// Says how it went, which is an error if programs did not come to rest
    /// once.
    pub fn stop(self, console: &mut dyn Write) -> Result<(), String> {
        self.is_over.store(true, Ordering::Relaxed);
        let seen = self.thread.join().map_err(|_| "the rests panicked")?;
        let mean = seen.total / seen.count.max(1);
        let (count, put_off, longest) = (seen.count, seen.put_off, seen.longest);
        crate::line_out(
            console,
            &format!("runner: asked all to rest {count} times, {put_off} of them put off, {mean:?} each, {longest:?} at most"),
        );
        match &seen.failed[..] {
            [] => Ok(()),
            [first, ..] => Err(format!(
                "programs did not come to rest {} times of {count}: {first}",
                seen.failed.len()
            )),
        }
    }
}
