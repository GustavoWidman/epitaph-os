//! Landlock: processes that run out of memory while they enter domains cost
//! themselves their lives, not the machine.

use std::os::fd::AsRawFd;
use std::sync::atomic::Ordering::SeqCst;
use std::thread;
use std::time::{Duration, Instant};

use cases::groups::{spawn_in, Group};
use cases::identity::{become_user, expect, must, PR_SET_NO_NEW_PRIVS};
use cases::landlock::{add_port, restrict, Rules, BIND_TCP};
use cases::raw::{call, Sys};
use cases::supervise::shared;
use cases::sys;

const LIMIT: u64 = 128 << 20;
const PROCESSES: usize = 96;
/// The most domains a process may enter.
const LAYERS: usize = 16;
const FILLING: Duration = Duration::from_secs(4);
const ENTERING: Duration = Duration::from_secs(2);

const READY: usize = 0;
const GO: usize = 1;

fn main() {
    let group = Group::new("landlock-storm", "+memory");
    group.set("memory.max", LIMIT);
    let notes = shared::<2>();
    let mut children: Vec<sys::Pid> = Vec::new();
    for _ in 0..PROCESSES {
        children.push(spawn_in(&group, || {
            become_user(1000, 1000, &[]);
            must(call(Sys::prctl, [PR_SET_NO_NEW_PRIVS, 1]), "prctl");
            let rules = Rules::new(0, BIND_TCP, 0);
            for port in 0..=u16::MAX {
                if add_port(rules.0.as_raw_fd(), port.into(), BIND_TCP).is_err() {
                    break;
                }
            }
            notes[READY].fetch_add(1, SeqCst);
            while notes[GO].load(SeqCst) == 0 {
                thread::sleep(Duration::from_millis(1));
            }
            for _ in 0..LAYERS {
                let _ = restrict(rules.0.as_raw_fd(), 0);
            }
            0
        }));
    }
    // Those that the kernel ended are never ready.
    let start = Instant::now();
    while notes[READY].load(SeqCst) < PROCESSES as u64 && start.elapsed() < FILLING {
        thread::sleep(Duration::from_millis(5));
    }
    notes[GO].store(1, SeqCst);
    thread::sleep(ENTERING);
    for &child in &children {
        // The child may have ended by itself, but nobody has reaped it.
        must(call(Sys::kill, [child as u64, sys::SIGKILL as u64]), "kill");
    }
    children.into_iter().for_each(|child| {
        sys::wait(child);
    });
    let after = sys::wait(sys::spawn(|| 0));
    expect(after, 0, "a process after all of them");
}
