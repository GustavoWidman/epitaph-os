//! What is done to all of a group, a session or the processes of a tracer is
//! done to the children that one of them is in the middle of making as well.

use std::ffi::c_int;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use cases::groups::{spawn_in, touch, Group};
use cases::identity::must;
use cases::raw::{call, Sys};
use cases::supervise::{clone3, pause, shared, CloneArgs, PATIENCE};
use cases::trace::{wait_status, WALL};
use cases::{cpu, fail, sys};

const PR_SET_CHILD_SUBREAPER: u64 = 36;
/// How long the rounds of one kind go on.
const TIME: Duration = Duration::from_secs(1);
const FORKERS: usize = 2;
const M: u64 = 1 << 20;

/// What the processes of a round share.
struct Round {
    number: u32,
    cpus: usize,
    has_begun: &'static AtomicU64,
    made: &'static AtomicU64,
}

impl Round {
    /// Forks without end, and counts the children, which stay. Goes on when
    /// there is no memory for one.
    fn fork_on(&self) -> c_int {
        loop {
            let _ = clone3(&CloneArgs::fork(), || {
                self.made.fetch_add(1, Ordering::Relaxed);
                pause()
            });
        }
    }

    /// Waits until the processes of the round have made less than `most`
    /// children, each time another number of them.
    fn wait_for_some(&self, most: u32) {
        let wanted = u64::from(self.number % most);
        let has_begun = || self.has_begun.load(Ordering::Relaxed) == 1;
        while !has_begun() || self.made.load(Ordering::Relaxed) < wanted {
            if self.cpus == 1 {
                std::thread::yield_now();
            }
        }
    }

    /// Reaps the processes of `group`, all of which are to be gone soon.
    fn reap(&self, group: sys::Pid, what: &str) {
        let start = Instant::now();
        let mut reaped = 0;
        loop {
            match wait_status(-group, sys::WNOHANG | WALL) {
                Ok((0, _)) if start.elapsed() > PATIENCE => {
                    let _ = call(Sys::kill, [-group as u64, sys::SIGKILL as u64]);
                    let number = self.number;
                    fail(format!(
                        "{what}, round {number}: one lives on, {reaped} are gone"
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

/// Gives the process memory in so many pieces that a fork takes a while. One
/// that is under way when its group comes to its limit is then still so when
/// the group is ended.
fn scatter() {
    const PAGE: usize = 4096;
    const SIZE: usize = 32 << 20;
    const PROT_READ: u64 = 1;
    let memory = Box::leak(vec![0u8; SIZE + PAGE].into_boxed_slice());
    let start = memory.as_ptr().align_offset(PAGE);
    let (pages, _) = memory[start..][..SIZE].as_chunks_mut::<PAGE>();
    for (at, page) in pages.iter_mut().enumerate() {
        page.fill(1);
        if at % 2 == 1 {
            let args = [page.as_ptr() as u64, PAGE as u64, PROT_READ];
            must(call(Sys::mprotect, args), "mprotect");
        }
    }
}

/// `memory.oom.group` ends every process of a control group once one of them
/// has to.
fn out_of_memory(round: &Round) {
    let group = Group::new("leftovers", "+memory");
    group.set("memory.max", 64 * M);
    group.set("memory.oom.group", 1);
    let leader = spawn_in(&group, || {
        make_group();
        scatter();
        round.has_begun.store(1, Ordering::Relaxed);
        for _ in 0..2 * FORKERS {
            let _ = clone3(&CloneArgs::fork(), || round.fork_on());
        }
        round.wait_for_some(5);
        touch(128 * M);
        0
    });
    // The group is there from then on. It may end before it made any child.
    round.wait_for_some(1);
    round.reap(leader, "a group out of memory");
}

fn main() {
    // The children come here once the processes that made them are gone.
    must(call(Sys::prctl, [PR_SET_CHILD_SUBREAPER, 1]), "prctl");
    let [has_begun, made] = shared::<2>();
    let rounds = |what: &str, one: &dyn Fn(&Round)| {
        println!("{what}");
        let start = Instant::now();
        let mut number = 0;
        while start.elapsed() < TIME {
            has_begun.store(0, Ordering::Relaxed);
            made.store(0, Ordering::Relaxed);
            one(&Round {
                number,
                cpus: cpu::usable().len(),
                has_begun,
                made,
            });
            number += 1;
        }
        println!("{number} rounds");
    };
    rounds("a group out of memory", &out_of_memory);
}
