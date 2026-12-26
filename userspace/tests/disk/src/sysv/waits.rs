//! Those who wait for semaphores and messages of System V while one kernel after
//! another starts, and what the next one owes them.

use cases::identity::{expect, must};
use cases::ipc::{look_for_a_rest, until, until_asleep, IPC_NOWAIT, IPC_PRIVATE, IPC_RMID};
use cases::namespaces::CLONE_NEWIPC;
use cases::raw::{call, Sys};
use cases::sys::{self, Pid};

use super::{
    ask, operate, receive, send, set_value, spawn, GETNCNT, GETVAL, GETZCNT, LONGEST, NEW,
    PR_SET_PDEATHSIG, SEM_UNDO,
};

const EINTR: i32 = 4;
const EAGAIN: i32 = 11;
const EIDRM: i32 = 43;
const SIGALRM: i32 = 14;
const SIGSTOP: i32 = 19;
const SIGCONT: i32 = 18;

/// A new set without a key, whose semaphores are all zero.
fn semaphores(count: u64) -> u64 {
    let args = [IPC_PRIVATE as u64, count, NEW];
    must(call(Sys::semget, args), "semget")
}

fn queue() -> u64 {
    must(call(Sys::msgget, [IPC_PRIVATE as u64, NEW]), "msgget")
}

fn signal(pid: Pid, number: i32) {
    must(call(Sys::kill, [pid as u64, number as u64]), "kill");
}

/// Has a child stop, and waits until it has.
fn stop(pid: Pid) {
    const WUNTRACED: u64 = 2;
    signal(pid, SIGSTOP);
    must(call(Sys::wait4, [pid as u64, 0, WUNTRACED, 0]), "a stop");
}

/// A child that ends with the error of `wait`, which it calls once, and which a
/// signal can interrupt.
fn fails(wait: impl FnOnce() -> Result<u64, i32>) -> Pid {
    extern "C" fn nothing(_signal: i32) {}
    let child = || {
        must(call(Sys::prctl, [PR_SET_PDEATHSIG, 9]), "PR_SET_PDEATHSIG");
        sys::set_handler(SIGALRM, nothing as extern "C" fn(i32) as usize, 0);
        wait().err().unwrap_or(0)
    };
    sys::spawn(child)
}

fn expect_error(pid: Pid, wanted: i32, what: &str) {
    expect(sys::exit_code(sys::wait(pid)), Some(wanted), what);
}

/// In an IPC namespace of its own, a semaphore that is zero for no longer than a
/// call, over and over, and each time everybody who waits for that has to go on.
/// Another one waits with a time that runs out again and again.
pub fn never_rest() -> impl FnMut() {
    const WAITERS: u64 = 8;
    const SEEN: i16 = 2;
    const ZEROS: i16 = 3;
    const TIMES: i16 = 4;
    must(call(Sys::unshare, [CLONE_NEWIPC]), "unshare");
    let id = semaphores(6);
    operate(id, &[[0, 1, 0], [1, 1, 0]]);
    for _ in 0..WAITERS {
        spawn(|| loop {
            operate(id, &[[0, 0, 0], [SEEN, 1, 0]]);
            operate(id, &[[1, 0, 0], [SEEN, 1, 0]]);
        });
    }
    spawn(|| {
        for one in [0u16, 1].into_iter().cycle() {
            let waiting = || ask(id, one.into(), GETZCNT);
            until("everybody waiting for a zero", || waiting() == WAITERS);
            look_for_a_rest();
            operate(id, &[[one as i16, -1, 0]]);
            operate(id, &[[one as i16, 1, 0]]);
            let seen = ask(id, SEEN as u64, GETVAL);
            expect(seen, WAITERS, "who saw a zero");
            operate(id, &[[SEEN, -(WAITERS as i16), 0], [ZEROS, 1, 0]]);
        }
    });
    spawn(|| loop {
        let ops = [[5i16, -1, 0]];
        let time = [0u64, 200_000_000];
        let start = std::time::Instant::now();
        let args = [id, ops.as_ptr() as u64, 1, time.as_ptr() as u64];
        expect(call(Sys::semtimedop, args), Err(EAGAIN), "semtimedop");
        let is_over = start.elapsed().as_millis() >= 200;
        expect(is_over, true, "the time ran out");
        operate(id, &[[TIMES, 1, 0]]);
    });
    move || {
        for count in [ZEROS, TIMES] {
            set_value(id, count as u64, 0);
            until("another round", || ask(id, count as u64, GETVAL) > 1);
        }
    }
}

/// Three who wait for one semaphore go on in the order in which they came.
pub fn in_line() -> impl FnMut() {
    const WAITERS: u64 = 3;
    let id = semaphores(1 + WAITERS);
    for number in 1..=WAITERS {
        spawn(|| loop {
            operate(id, &[[0, -1, 0], [number as i16, 1, 0]]);
        });
        until("one more in the line", || ask(id, 0, GETNCNT) == number);
    }
    let mut first = 0;
    move || {
        expect(ask(id, 0, GETNCNT), WAITERS, "who is in the line");
        for _ in 0..2 {
            operate(id, &[[0, 1, 0]]);
            let on = (0..WAITERS).filter(|at| ask(id, at + 1, GETVAL) == 1);
            expect(on.collect(), vec![first], "whose turn it was");
            operate(id, &[[first as i16 + 1, -1, 0]]);
            until("a new end of the line", || ask(id, 0, GETNCNT) == WAITERS);
            first = (first + 1) % WAITERS;
        }
    }
}

/// Some whose wait ends with an error under the next kernel: the set or the queue
/// is gone, or a signal comes, or comes and stops them.
pub fn give_up() -> impl FnMut() {
    let begin = || {
        let [set, alone] = [1, 3].map(semaphores);
        let [empty, full] = [(); 2].map(|()| queue());
        for _ in 0..2 {
            send(full, 1, 1, LONGEST);
        }
        let rises = |id, number: i16| {
            let ops = [[number, -1, 0]];
            fails(|| call(Sys::semop, [id, ops.as_ptr() as u64, 1]))
        };
        let message = [1u64; 2];
        let more = [full, message.as_ptr() as u64, 8, 0];
        let waiters = [
            rises(set, 0),
            fails(|| receive(empty, 0, 0).map(|_| 0)),
            fails(|| call(Sys::msgsnd, more)),
            rises(alone, 0),
            rises(alone, 1),
            rises(alone, 2),
        ];
        waiters.into_iter().for_each(until_asleep);
        let stopped = waiters[5];
        stop(stopped);
        (set, alone, [empty, full], waiters)
    };
    let mut own = begin();
    move || {
        let (set, alone, queues, waiters) = own;
        let counts = [0, 1, 2].map(|number| ask(alone, number, GETNCNT));
        expect(counts, [1, 1, 0], "who waits and who is stopped");
        must(call(Sys::semctl, [set, 0, IPC_RMID, 0]), "IPC_RMID");
        for queue in queues {
            must(call(Sys::msgctl, [queue, IPC_RMID, 0]), "IPC_RMID");
        }
        signal(waiters[3], SIGALRM);
        stop(waiters[4]);
        signal(waiters[4], SIGCONT);
        signal(waiters[5], SIGCONT);
        for gone in &waiters[..3] {
            expect_error(*gone, EIDRM, "waiting for what is gone");
        }
        for told in &waiters[3..] {
            expect_error(*told, EINTR, "a wait that a signal ends");
        }
        must(call(Sys::semctl, [alone, 0, IPC_RMID, 0]), "IPC_RMID");
        own = begin();
    }
}

/// Two threads share what is taken back once the last of them ends. One of them
/// ends under the next kernel, which takes back nothing.
pub fn share() -> impl FnMut() {
    const ENDS: i16 = 1;
    const HELD: u64 = 5;
    let id = semaphores(2);
    let begin = move || {
        let pid = spawn(|| {
            let other = std::thread::spawn(move || {
                operate(id, &[[0, 2, SEM_UNDO]]);
                operate(id, &[[ENDS, -1, SEM_UNDO]]);
            });
            operate(id, &[[0, 3, SEM_UNDO]]);
            must(other.join().map_err(|_| "a panic"), "the other thread");
            loop {
                std::thread::park();
            }
        });
        until("what both add", || ask(id, 0, GETVAL) == HELD);
        until("a thread waiting", || ask(id, ENDS as u64, GETNCNT) == 1);
        pid
    };
    let mut pid = begin();
    move || {
        expect(ask(id, 0, GETVAL), HELD, "what two threads hold");
        operate(id, &[[ENDS, 1, 0]]);
        let threads = format!("/proc/{pid}/task");
        until("the end of a thread", || {
            must(std::fs::read_dir(&threads), &threads).count() == 1
        });
        let found = [0, ENDS as u64].map(|number| ask(id, number, GETVAL));
        expect(found, [HELD, 0], "what is left with one thread");
        signal(pid, 9);
        sys::wait(pid);
        let found = [0, ENDS as u64].map(|number| ask(id, number, GETVAL));
        expect(found, [0, 1], "what both take back");
        operate(id, &[[ENDS, -1, IPC_NOWAIT as i16]]);
        pid = begin();
    }
}
