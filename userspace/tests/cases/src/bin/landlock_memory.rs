//! Landlock: the rules of a process count as its memory, which its control
//! group limits.

use std::mem;
use std::os::fd::AsRawFd;

use cases::groups::{spawn_in, Group};
use cases::identity::{become_user, expect};
use cases::landlock::{add_port, Rules, BIND_TCP};
use cases::sys;

const LIMIT: u64 = 32 << 20;
const RULESETS: usize = 64;

/// Fills rulesets, which together take several times the limit.
fn fill() -> i32 {
    become_user(1000, 1000, &[]);
    for _ in 0..RULESETS {
        let rules = Rules::new(0, BIND_TCP, 0);
        for port in 0..=u16::MAX {
            if add_port(rules.0.as_raw_fd(), port.into(), BIND_TCP).is_err() {
                return 2;
            }
        }
        mem::forget(rules);
    }
    0
}

fn main() {
    let group = Group::new("landlock", "+memory");
    group.set("memory.max", LIMIT);
    let status = sys::wait(spawn_in(&group, fill));
    let ended = sys::term_signal(status);
    expect(ended, Some(sys::SIGKILL), "the end of who takes too much");
}
