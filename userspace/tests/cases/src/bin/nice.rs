//! Nice values: who may set which, who they are about, that children have
//! their parent's, and that a thread with a high one gives way to another
//! on the same CPU.

use std::fs;
use std::time::{Duration, Instant};

use cases::identity::{become_user, expect, isolated, must};
use cases::raw::{call, Sys, EACCES, EINVAL, EPERM, ESRCH};
use cases::{cpu, fail, sys};

const PRIO_PROCESS: u64 = 0;
const PRIO_PGRP: u64 = 1;
const PRIO_USER: u64 = 2;

fn set(which: u64, who: i32, nice: i32) -> Result<u64, i32> {
    call(Sys::setpriority, [which, who as u64, nice as u64])
}

fn get(which: u64, who: i32) -> Result<i32, i32> {
    let found = call(Sys::getpriority, [which, who as u64])?;
    Ok(20 - found as i32)
}

/// The priority and the nice value that `/proc` shows.
fn shown(pid: &str) -> (i32, i32) {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat"))
        .unwrap_or_else(|err| fail(format!("reading the stat of {pid}: {err}")));
    let fields: Vec<&str> = stat.rsplit(") ").next().unwrap_or("").split(' ').collect();
    let field = |number: usize| {
        let field = fields.get(number - 3).and_then(|field| field.parse().ok());
        field.unwrap_or_else(|| fail(format!("field {number} of {stat:?}")))
    };
    (field(18), field(19))
}

/// How many rounds of work a child with each nice value gets done while
/// both run on one CPU.
fn share(nices: [i32; 2]) -> [u64; 2] {
    let one = cpu::usable()[0];
    // Both read the end of this once they are ready and the parent lets go.
    let (gate, gatekeeper) = sys::pipe_pair();
    let (ready, tell) = sys::pipe_pair();
    let children = nices.map(|nice| {
        let (read, write) = sys::pipe_pair();
        sys::spawn(|| {
            cpu::pin(one);
            must(set(PRIO_PROCESS, 0, nice), "setpriority");
            // SAFETY: the child has no other use of its copies of the ends.
            unsafe {
                sys::close(gatekeeper);
                sys::close(tell);
            }
            let _ = sys::read_to_end(gate);
            let mut rounds = 0u64;
            let begin = Instant::now();
            while begin.elapsed() < Duration::from_millis(500) {
                cpu::spin(1 << 10);
                rounds += 1;
            }
            let told = sys::write_all(write, &rounds.to_ne_bytes());
            told.map_or(1, |()| 0)
        });
        // SAFETY: the parent has no other use of its copy of the end.
        unsafe { sys::close(write) };
        read
    });
    // SAFETY: the parent has no other use of its copies of the ends.
    unsafe { sys::close(tell) };
    let _ = sys::read_to_end(ready);
    // SAFETY: as above.
    unsafe { sys::close(gatekeeper) };
    children.map(|read| {
        let told = sys::read_to_end(read).unwrap_or_default();
        let told = told.try_into();
        u64::from_ne_bytes(told.unwrap_or_else(|_| fail("a child did not count")))
    })
}

fn main() {
    expect(get(PRIO_PROCESS, 0), Ok(0), "the value to start with");
    expect(shown("self"), (20, 0), "what /proc shows of it");
    expect(get(3, 0), Err(EINVAL), "another kind of target");
    expect(get(PRIO_PROCESS, 1 << 22), Err(ESRCH), "no such thread");
    expect(set(PRIO_PGRP, 1 << 22, 0), Err(ESRCH), "no such group");

    isolated(|| {
        must(call(Sys::setpgid, [0, 0]), "setpgid");
        must(set(PRIO_PROCESS, 0, 5), "setpriority");
        expect(shown("self"), (25, 5), "what /proc shows of 5");
        isolated(|| expect(get(PRIO_PROCESS, 0), Ok(5), "a child's value"));
        isolated(|| {
            must(set(PRIO_PROCESS, 0, -3), "setpriority");
            expect(get(PRIO_PGRP, 0), Ok(-3), "the least nice of the group");
            must(set(PRIO_PGRP, 0, 40), "setpriority of the group");
        });
        expect(get(PRIO_PROCESS, 0), Ok(19), "the value past the highest");
        must(set(PRIO_PROCESS, 0, -40), "setpriority");
        expect(get(PRIO_PROCESS, 0), Ok(-20), "the value past the lowest");
    });
    expect(get(PRIO_PROCESS, 0), Ok(0), "the parent's value");

    isolated(|| {
        become_user(1234, 1234, &[]);
        must(set(PRIO_USER, 0, 4), "setpriority of the user");
        expect(get(PRIO_USER, 1234), Ok(4), "the user's value");
        expect(set(PRIO_PROCESS, 0, 3), Err(EACCES), "a user's lower value");
        expect(set(PRIO_PROCESS, 0, 4), Ok(0), "a user's same value");
        expect(
            set(PRIO_PROCESS, 1, 10),
            Err(EPERM),
            "another user's thread",
        );
    });

    let [normal, nice] = share([0, 19]);
    if nice * 4 > normal {
        fail(format!(
            "a thread of nice 19 got {nice} rounds done next to {normal} of nice 0"
        ));
    }
}
