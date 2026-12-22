//! The priority of a user's processes is, in a pid namespace, that of those it
//! has numbers for: nobody in it changes or reads one outside.

use cases::identity::{become_user, expect, isolated, must};
use cases::namespaces::{turns, unshare, CLONE_NEWPID};
use cases::raw::{call, Sys, ESRCH};
use cases::sys;

const PRIO_PROCESS: u64 = 0;
const PRIO_USER: u64 = 2;
const IOPRIO_WHO_PROCESS: u64 = 1;
const IOPRIO_WHO_USER: u64 = 3;
/// `IOPRIO_CLASS_BE`, at two of its levels.
const LOW: u64 = 2 << 13 | 7;
const HIGH: u64 = 2 << 13 | 1;

const SHARED: u32 = 1234;
const OUTSIDE: u32 = 5678;

fn set(which: u64, who: i32, nice: i32) -> Result<u64, i32> {
    call(Sys::setpriority, [which, who as u64, nice as u64])
}

fn get(which: u64, who: i32) -> Result<i32, i32> {
    let found = call(Sys::getpriority, [which, who as u64])?;
    Ok(20 - found as i32)
}

fn set_io(which: u64, who: i32, priority: u64) -> Result<u64, i32> {
    call(Sys::ioprio_set, [which, who as u64, priority])
}

fn get_io(which: u64, who: i32) -> Result<u64, i32> {
    call(Sys::ioprio_get, [which, who as u64])
}

fn main() {
    isolated(|| {
        let outside = [SHARED, OUTSIDE].map(|uid| {
            let (here, there) = turns();
            let child = sys::spawn(|| {
                become_user(uid, uid, &[]);
                must(set(PRIO_PROCESS, 0, 2), "setpriority");
                must(set_io(IOPRIO_WHO_PROCESS, 0, HIGH), "ioprio_set");
                there.give();
                there.take();
                0
            });
            here.take();
            (child, here)
        });
        let mine = outside[0].0;

        must(unshare(CLONE_NEWPID), "unshare");
        let (here, there) = turns();
        let first = sys::spawn(|| {
            become_user(SHARED, SHARED, &[]);
            must(set(PRIO_PROCESS, 0, 4), "setpriority");
            expect(get(PRIO_USER, 0), Ok(4), "the least nice in the namespace");
            expect(set(PRIO_USER, 0, 6), Ok(0), "setpriority of the user");
            expect(get(PRIO_PROCESS, 0), Ok(6), "the caller's");
            expect(
                set_io(IOPRIO_WHO_USER, SHARED as i32, LOW),
                Ok(0),
                "ioprio_set",
            );
            expect(
                get_io(IOPRIO_WHO_USER, SHARED as i32),
                Ok(LOW),
                "the best in it",
            );
            for call in [
                get(PRIO_USER, OUTSIDE as i32).err(),
                set(PRIO_USER, OUTSIDE as i32, 9).err(),
                get_io(IOPRIO_WHO_USER, OUTSIDE as i32).err(),
                set_io(IOPRIO_WHO_USER, OUTSIDE as i32, LOW).err(),
            ] {
                expect(call, Some(ESRCH), "a user with no process in it");
            }
            there.give();
            there.take();
            0
        });
        here.take();
        expect(get(PRIO_PROCESS, mine), Ok(2), "one of the user outside");
        let io = get_io(IOPRIO_WHO_PROCESS, mine);
        expect(io, Ok(HIGH), "its I/O priority");

        // Who is outside has numbers for those in it.
        must(set(PRIO_USER, SHARED as i32, 8), "setpriority from outside");
        for (pid, whose) in [(mine, "the one outside"), (first, "the one in it")] {
            expect(get(PRIO_PROCESS, pid), Ok(8), whose);
        }
        here.give();
        expect(sys::wait(first), 0, "how the first process ended");
        for (child, turn) in outside {
            turn.give();
            expect(sys::wait(child), 0, "how one outside ended");
        }
    });
}
