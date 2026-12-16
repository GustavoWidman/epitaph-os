// standalone: Executes itself through /proc/self/exe.
//! Requests that wait for a futex, for a child, or for a worker's call.

use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use cases::identity::{expect, must};
use cases::raw::{EAGAIN, EINVAL};
use cases::sys;
use cases::uring::{setup, sqe, Op, Ring, Sqe, Time};

const ECANCELED: i32 = 125;
const ECHILD: i32 = 10;
const ETIME: i32 = 62;

/// `FUTEX2_SIZE_U32` and `FUTEX2_PRIVATE`
const PRIVATE: i32 = 2 | 128;
/// `FUTEX_BITSET_MATCH_ANY`
const ANY: u64 = u32::MAX as u64;

fn futex(op: Op, data: u64, word: &AtomicU32, value: u64) -> Sqe {
    Sqe {
        addr3: ANY,
        ..Sqe::new(op, data)
            .fd(PRIVATE)
            .at(word as *const AtomicU32 as u64, 0)
            .off(value)
    }
}

fn futexes(flags: u32) {
    let ring = Ring::with(16, flags);
    let word = AtomicU32::new(5);
    let wait = |data: u64, value: u64| futex(Op::FUTEX_WAIT, data, &word, value);
    let wake = |count: u64| futex(Op::FUTEX_WAKE, 9, &word, count);
    expect(ring.run(wait(1, 4)), -EAGAIN, "another value");
    expect(ring.run(wake(1)), 0, "nobody waits");
    ring.start(&[wait(1, 5), wait(2, 5), wait(3, 5)]);
    ring.expect_none("nobody has woken them");
    expect(ring.run(wake(1)) >= 0, true, "wake one");
    let mut seen = vec![ring.wait().res];
    expect(ring.run(wake(9)) >= 0, true, "wake the rest");
    seen.extend(ring.collect(2).iter().map(|cqe| cqe.res));
    expect(seen, vec![0; 3], "all are woken");

    // By a thread that knows nothing of rings.
    let address = &word as *const AtomicU32 as u64;
    let waker = std::thread::spawn(move || {
        // `FUTEX_WAKE_PRIVATE`
        let number = if cfg!(target_arch = "x86_64") {
            202
        } else {
            98
        };
        // SAFETY: the word lives until the thread is joined.
        while unsafe { syscall(number, address, 129u64, 1u64) } == 0 {
            std::thread::sleep(Duration::from_millis(1));
        }
    });
    ring.start(&[wait(1, 5)]);
    expect(ring.wait().res, 0, "woken by a system call");
    must(waker.join().map_err(|_| "a panic"), "join");
    ring.start(&[wait(1, 5)]);
    ring.start(&[Sqe::new(Op::ASYNC_CANCEL, 2).at(1, 0)]);
    let seen = ring.results(2);
    expect(seen[0], (1, -ECANCELED), "cancel a wait");
    expect(seen[1].1 >= 0, true, "what the cancel says");
    expect(ring.run(wake(1)), 0, "it no longer waits");
    let short = Time::millis(10);
    let limit = Sqe::new(Op::LINK_TIMEOUT, 2).at(short.address(), 1);
    ring.start(&[wait(1, 5).with(sqe::IO_LINK), limit]);
    let seen = ring.results(2);
    expect(seen[0], (1, -ECANCELED), "no more than 10 ms");
    // Linux hands on what its cancellation returned.
    expect([-ETIME, 1].contains(&seen[1].1), true, "what limited it");

    // Any of several.
    let words = [AtomicU32::new(1), AtomicU32::new(2)];
    // `struct futex_waitv`
    let vector: Vec<[u64; 3]> = (1..)
        .zip(&words)
        .map(|(value, word)| [value, word as *const AtomicU32 as u64, PRIVATE as u64])
        .collect();
    let any = Sqe::new(Op::FUTEX_WAITV, 1)
        .fd(0)
        .at(vector.as_ptr() as u64, 2);
    ring.start(&[any]);
    ring.expect_none("nobody has woken either");
    ring.start(&[futex(Op::FUTEX_WAKE, 2, &words[1], 1)]);
    expect(ring.results(2), vec![(1, 1), (2, 1)], "the second of them");
    words[0].store(7, Ordering::Release);
    expect(ring.run(any), -EAGAIN, "another value in one");
    let wrong = Sqe {
        file_index: 5,
        ..wait(1, 5)
    };
    expect(ring.run(wrong), -EINVAL, "a field with nothing to say");
}

extern "C" {
    fn syscall(number: i64, ...) -> i64;
}

// The ring waits for the first child.
#[allow(clippy::zombie_processes)]
fn children() {
    let ring = Ring::new(8);
    let mut info = [0u32; 32];
    // `P_PID` and `WEXITED`
    let wait = |pid: i32, info: &mut [u32; 32]| Sqe {
        len: 1,
        file_index: 4,
        ..Sqe::new(Op::WAITID, 1)
            .fd(pid)
            .off(info.as_mut_ptr() as u64)
    };
    let mut child = must(
        Command::new("/proc/self/exe")
            .arg("child")
            .stdin(Stdio::piped())
            .spawn(),
        "spawn",
    );
    let pid = child.id() as i32;
    ring.start(&[wait(pid, &mut info)]);
    ring.expect_none("the child runs");
    drop(child.stdin.take());
    expect(ring.wait().res, 0, "the child is over");
    let seen = std::hint::black_box(info);
    // `si_signo`, `si_code`, `si_pid` and `si_status`
    let seen = [seen[0], seen[2], seen[4], seen[6]];
    expect(seen, [17, 1, pid as u32, 3], "how it ended");
    let nobody = ring.run(wait(pid, &mut info));
    expect(nobody, -ECHILD, "it is gone");

    let mut child = must(
        Command::new("/proc/self/exe")
            .arg("child")
            .stdin(Stdio::piped())
            .spawn(),
        "spawn",
    );
    ring.start(&[wait(child.id() as i32, &mut info)]);
    ring.start(&[Sqe::new(Op::ASYNC_CANCEL, 2).at(1, 0)]);
    let seen = ring.results(2);
    expect(seen[0], (1, -ECANCELED), "cancel it");
    expect(seen[1].1 >= 0, true, "what the cancel says");
    drop(child.stdin.take());
    let status = must(child.wait(), "wait for a child");
    expect(status.code(), Some(3), "the child is still there");
}

fn main() {
    if std::env::args().nth(1).is_some() {
        // Ends once its parent lets go of the pipe.
        let _ = sys::read_to_end(0);
        std::process::exit(3);
    }
    futexes(0);
    futexes(setup::SINGLE_ISSUER | setup::DEFER_TASKRUN);
    children();
}
