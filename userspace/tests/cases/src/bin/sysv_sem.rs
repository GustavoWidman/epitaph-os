//! System V semaphores: lists of operations, waiting and what ends it,
//! `SEM_UNDO`, the commands of `semctl`, permissions, limits, and the lists
//! of sets.

use std::sync::atomic::{AtomicU32, Ordering};
use std::thread;

use cases::identity::{become_user, expect, isolated, must, GROUP, USER};
use cases::ipc::*;
use cases::raw::{
    call, Sys, E2BIG, EACCES, EAGAIN, EEXIST, EFBIG, EIDRM, EINTR, EINVAL, ENOENT, ENOSPC, EPERM,
    ERANGE,
};
use cases::sys::{self, SA_RESTART, SIGUSR1};
use cases::{fail, skip};

const KEY: i32 = 0x4550_0002;

const GETPID: u64 = 11;
const GETVAL: u64 = 12;
const GETALL: u64 = 13;
const GETNCNT: u64 = 14;
const GETZCNT: u64 = 15;
const SETVAL: u64 = 16;
const SETALL: u64 = 17;
const SEM_STAT: u64 = 18;
const SEM_INFO: u64 = 19;
const SEM_STAT_ANY: u64 = 20;
const SEM_UNDO: i16 = 0x1000;
const NOWAIT: i16 = IPC_NOWAIT as i16;
const VALUE_MAX: i16 = 32767;

/// `struct sembuf`.
#[repr(C)]
#[derive(Clone, Copy)]
struct Op {
    semaphore: u16,
    change: i16,
    flags: i16,
}

const fn op(semaphore: u16, change: i16) -> Op {
    with(semaphore, change, 0)
}

const fn with(semaphore: u16, change: i16, flags: i16) -> Op {
    Op {
        semaphore,
        change,
        flags,
    }
}

/// `struct semid64_ds`, with room for its longest form.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
struct Set {
    perm: Perm,
    rest: [u64; 7],
}

impl Set {
    /// When something was done to it last, when it was changed, and how many
    /// semaphores it has.
    fn numbers(&self) -> (u64, u64, u64) {
        let at = if cfg!(target_arch = "x86_64") {
            [0, 2, 4]
        } else {
            [0, 1, 2]
        };
        let [operated, changed, count] = at.map(|at| self.rest[at]);
        (operated, changed, count)
    }
}

fn get(key: i32, count: i32, flags: u64) -> Result<i32, i32> {
    call(Sys::semget, [key as u64, count as u64, flags]).map(|id| id as i32)
}

fn create(count: i32) -> i32 {
    must(get(IPC_PRIVATE, count, 0o600), "semget")
}

fn operate(id: i32, ops: &[Op]) -> Result<u64, i32> {
    call(
        Sys::semop,
        [id as u64, ops.as_ptr() as u64, ops.len() as u64],
    )
}

fn control(id: i32, number: i32, command: u64, arg: u64) -> Result<u64, i32> {
    call(Sys::semctl, [id as u64, number as u64, command, arg])
}

fn value(id: i32, number: i32) -> u64 {
    must(control(id, number, GETVAL, 0), "GETVAL")
}

fn values<const N: usize>(id: i32) -> [u16; N] {
    let mut values = [u16::MAX; N];
    must(control(id, 0, GETALL, values.as_mut_ptr() as u64), "GETALL");
    values
}

fn stat(id: i32) -> Result<Set, i32> {
    let mut set = Set::default();
    control(id, 0, IPC_STAT, &raw mut set as u64).map(|_| set)
}

fn remove(id: i32) {
    must(control(id, 0, IPC_RMID, 0), "IPC_RMID");
}

/// Waits until `count` wait for semaphore `number` to rise or, with `GETZCNT`,
/// to be zero.
fn until_waiting(id: i32, number: i32, kind: u64, count: u64) {
    until("a process waiting for a semaphore", || {
        must(control(id, number, kind, 0), "GETNCNT") == count
    });
}

/// A child that does `ops` and ends with the error they fail with.
fn operator(id: i32, ops: &[Op]) -> sys::Pid {
    sys::spawn(|| operate(id, ops).err().unwrap_or(0))
}

fn expect_end(child: sys::Pid, error: i32, what: &str) {
    expect(sys::exit_code(sys::wait(child)), Some(error), what);
}

fn keys_name_sets() {
    expect(get(KEY, 1, 0), Err(ENOENT), "a key nobody has");
    expect(get(KEY, 0, IPC_CREAT), Err(EINVAL), "an empty set");
    expect(get(KEY, -1, IPC_CREAT), Err(EINVAL), "less than that");
    let id = must(get(KEY, 3, IPC_CREAT | 0o600), "semget");
    expect(get(KEY, 0, 0), Ok(id), "the set by its key");
    expect(get(KEY, 2, IPC_CREAT), Ok(id), "a set with fewer");
    expect(get(KEY, 4, 0), Err(EINVAL), "more than it has");
    let exclusive = get(KEY, 3, IPC_CREAT | IPC_EXCL);
    expect(exclusive, Err(EEXIST), "a new set by its key");
    let set = must(stat(id), "IPC_STAT");
    let (operated, changed, count) = set.numbers();
    expect(
        (set.perm.key, set.perm.mode),
        (KEY, 0o600),
        "its key and mode",
    );
    expect((operated, count, changed != 0), (0, 3, true), "a new set");
    remove(id);
    expect(get(KEY, 0, 0), Err(ENOENT), "the key of a set that is gone");
    expect(operate(id, &[op(0, 1)]), Err(EINVAL), "semop on it");
}

fn operations_and_values() {
    let id = create(3);
    let me = u64::from(std::process::id());
    expect(values(id), [0; 3], "a new set");
    expect(control(id, 0, GETPID, 0), Ok(0), "who changed it last");
    must(operate(id, &[op(0, 3), op(1, 1)]), "semop");
    expect(values(id), [3, 1, 0], "after semop");
    expect(control(id, 1, GETPID, 0), Ok(me), "who changed it last");
    expect(control(id, 2, GETPID, 0), Ok(0), "who changed the other");
    if must(stat(id), "IPC_STAT").numbers().0 == 0 {
        fail("semop left no time");
    }

    let all_or_nothing = [op(0, -1), op(1, -1), with(2, -1, NOWAIT)];
    expect(operate(id, &all_or_nothing), Err(EAGAIN), "IPC_NOWAIT");
    expect(values(id), [3, 1, 0], "after a semop that failed");
    let in_turn = [op(2, 1), op(2, -1), op(2, 0), op(0, -3), op(0, 0), op(0, 2)];
    must(operate(id, &in_turn), "a list that depends on itself");
    expect(values(id), [2, 1, 0], "after it");

    let new = [5u16, 0, 7];
    must(control(id, 0, SETALL, new.as_ptr() as u64), "SETALL");
    must(control(id, 1, SETVAL, 6), "SETVAL");
    expect(values(id), [5, 6, 7], "after SETALL and SETVAL");
    expect(control(id, 0, SETVAL, 32768), Err(ERANGE), "a high SETVAL");
    expect(
        control(id, 0, SETVAL, u64::MAX),
        Err(ERANGE),
        "SETVAL of -1",
    );
    expect(control(id, 3, SETVAL, 1), Err(EINVAL), "SETVAL of none");
    expect(control(id, 3, GETVAL, 0), Err(EINVAL), "GETVAL of none");
    let high = [0u16, 40000, 0];
    let set = control(id, 0, SETALL, high.as_ptr() as u64);
    expect(set, Err(ERANGE), "a high SETALL");
    expect(
        operate(id, &[op(0, VALUE_MAX)]),
        Err(ERANGE),
        "a high semop",
    );
    expect(operate(id, &[op(3, 1)]), Err(EFBIG), "semop on none");
    expect(operate(id, &[]), Err(EINVAL), "semop of nothing");
    expect(operate(id, &[op(0, 1); 501]), Err(E2BIG), "a long list");
    expect(values(id), [5, 6, 7], "after all that failed");
    expect(control(id, 0, 99, 0), Err(EINVAL), "an unknown command");
    remove(id);
}

fn waiting() {
    let id = create(2);
    // One that waits for zero sees a zero that does not last.
    must(operate(id, &[op(0, 1)]), "semop");
    let zero = operator(id, &[op(0, 0)]);
    let taker = operator(id, &[op(1, -2), op(0, -1)]);
    until_waiting(id, 0, GETZCNT, 1);
    until_waiting(id, 1, GETNCNT, 1);
    expect(control(id, 0, GETNCNT, 0), Ok(0), "who waits elsewhere");
    must(operate(id, &[op(1, 1)]), "semop");
    expect(control(id, 1, GETNCNT, 0), Ok(1), "still not enough");
    must(operate(id, &[op(0, -1)]), "semop");
    must(operate(id, &[op(0, 1)]), "semop");
    expect_end(zero, 0, "waiting for zero");
    expect(control(id, 0, GETZCNT, 0), Ok(0), "nobody waits for zero");
    must(operate(id, &[op(1, 1)]), "semop");
    expect_end(taker, 0, "waiting for two");
    expect(values(id), [0, 0], "after everyone");
    expect(
        control(id, 1, GETPID, 0),
        Ok(taker as u64),
        "the last to change it",
    );

    // What ends a wait without the semaphores.
    let late = [0i64, 1_000_000];
    let ops = [op(0, -1)];
    let timed = |timeout: &[i64; 2]| {
        let args = [id as u64, ops.as_ptr() as u64, 1, timeout.as_ptr() as u64];
        call(Sys::semtimedop, args)
    };
    expect(timed(&late), Err(EAGAIN), "semtimedop");
    expect(timed(&[0, 0]), Err(EAGAIN), "semtimedop without time");
    expect(timed(&[0, 1_000_000_000]), Err(EINVAL), "an odd time");
    expect(control(id, 0, GETNCNT, 0), Ok(0), "nobody waits after that");
    catch(SIGUSR1, SA_RESTART);
    let interrupted = operator(id, &[op(0, -1)]);
    until_waiting(id, 0, GETNCNT, 1);
    interrupt(interrupted, SIGUSR1);
    expect_end(interrupted, EINTR, "semop when a handler runs");
    let orphan = operator(id, &[op(0, 1), op(1, -1)]);
    until_waiting(id, 1, GETNCNT, 1);
    remove(id);
    expect_end(orphan, EIDRM, "semop on a set that goes");
}

/// Whoever waits for a zero goes on with one that lasts no longer than a call,
/// also if it comes right after all programs stood still for a moment.
fn a_short_zero() {
    const WAITERS: u64 = 8;
    const ZEROS: u16 = 50;
    const ANSWERS: u16 = 2;
    let id = create(3);
    must(operate(id, &[op(0, 1), op(1, 1)]), "semop");
    let wait = || {
        for zero in 0..ZEROS {
            must(operate(id, &[op(zero % 2, 0), op(ANSWERS, 1)]), "semop");
        }
        0
    };
    let waiters: Vec<_> = (0..WAITERS).map(|_| sys::spawn(wait)).collect();
    for zero in 0..ZEROS {
        let one = zero % 2;
        until_waiting(id, one.into(), GETZCNT, WAITERS);
        look_for_a_rest();
        must(operate(id, &[op(one, -1)]), "semop");
        must(operate(id, &[op(one, 1)]), "semop");
        let found = value(id, ANSWERS.into());
        expect(found, WAITERS * (u64::from(zero) + 1), "who saw a zero");
    }
    for pid in waiters {
        expect_end(pid, 0, "waiting for zeros");
    }
    remove(id);
}

fn waiters_go_in_turn() {
    let id = create(1);
    let two = operator(id, &[op(0, -2)]);
    until_waiting(id, 0, GETNCNT, 1);
    let one = operator(id, &[op(0, -1)]);
    until_waiting(id, 0, GETNCNT, 2);
    must(operate(id, &[op(0, 1)]), "semop");
    expect_end(one, 0, "the one that one is enough for");
    must(control(id, 0, SETVAL, 2), "SETVAL");
    expect_end(two, 0, "the other");
    expect(value(id, 0), 0, "what is left");
    remove(id);
}

fn undo() {
    let id = create(2);
    must(operate(id, &[op(0, 5)]), "semop");
    let child = operator(id, &[with(0, -3, SEM_UNDO), with(1, 4, SEM_UNDO), op(1, 1)]);
    expect_end(child, 0, "semop with SEM_UNDO");
    expect(values(id), [5, 1], "after the child");
    expect(control(id, 0, GETPID, 0), Ok(child as u64), "who undid it");

    // A lock whose holder ends goes to who waits for it.
    must(control(id, 0, SETVAL, 1), "SETVAL");
    let (read, write) = sys::pipe_pair();
    let holder = sys::spawn(|| {
        must(operate(id, &[with(0, -1, SEM_UNDO)]), "semop");
        // SAFETY: the parent has its own copy of the write end.
        unsafe { sys::close(write) };
        let _ = sys::read_to_end(read);
        0
    });
    until("the child taking the lock", || value(id, 0) == 0);
    let waiter = sys::spawn(|| {
        // SAFETY: the parent has its own copy of the write end.
        unsafe { sys::close(write) };
        operate(id, &[op(0, -1)]).err().unwrap_or(0)
    });
    until_waiting(id, 0, GETNCNT, 1);
    // SAFETY: nothing else uses them.
    unsafe { (sys::close(write), sys::close(read)) };
    expect_success(holder, "the holder");
    expect_end(waiter, 0, "the one that waits for the lock");

    // SETVAL forgets what there is to undo.
    let child = sys::spawn(|| {
        must(operate(id, &[with(0, 3, SEM_UNDO)]), "semop");
        must(control(id, 0, SETVAL, 2), "SETVAL");
        0
    });
    expect_success(child, "a child that sets a value");
    expect(value(id, 0), 2, "a value set after SEM_UNDO");

    // The threads of a process undo together, when the last ends; a child
    // has nothing to undo of its parent's.
    let child = sys::spawn(|| {
        static STEP: AtomicU32 = AtomicU32::new(0);
        let other = thread::spawn(move || {
            must(operate(id, &[with(0, 1, SEM_UNDO)]), "semop");
            STEP.store(1, Ordering::SeqCst);
        });
        other.join().unwrap_or_else(|_| fail("the thread failed"));
        expect(STEP.load(Ordering::SeqCst), 1, "the thread");
        expect(value(id, 0), 3, "after a thread that ended");
        expect_success(sys::spawn(|| 0), "a grandchild");
        expect(value(id, 0), 3, "after a child of its own");
        0
    });
    expect_success(child, "a child with threads");
    expect(value(id, 0), 2, "after the process");

    let too_much = [with(0, -1, SEM_UNDO), op(0, 1)];
    let child = sys::spawn(|| {
        for _ in 0..VALUE_MAX {
            must(operate(id, &too_much), "semop");
        }
        operate(id, &too_much).err().unwrap_or(0)
    });
    expect_end(child, ERANGE, "more than can be undone");
    remove(id);
}

fn permissions() {
    let id = must(get(KEY, 1, IPC_CREAT | 0o604), "semget");
    isolated(|| {
        become_user(USER, GROUP, &[]);
        expect(get(KEY, 1, 0o600), Err(EACCES), "semget for more");
        expect(operate(id, &[op(0, 1)]), Err(EACCES), "semop");
        expect(operate(id, &[op(0, 0)]), Ok(0), "semop that only reads");
        expect(value(id, 0), 0, "GETVAL");
        expect(control(id, 0, SETVAL, 1), Err(EACCES), "SETVAL");
        expect(control(id, 0, IPC_RMID, 0), Err(EPERM), "IPC_RMID");
        let set = must(stat(id), "IPC_STAT");
        let set = control(id, 0, IPC_SET, &raw const set as u64);
        expect(set, Err(EPERM), "IPC_SET");
    });
    let mut set = must(stat(id), "IPC_STAT");
    (set.perm.uid, set.perm.mode) = (USER, 0o200);
    must(control(id, 0, IPC_SET, &raw const set as u64), "IPC_SET");
    isolated(|| {
        become_user(USER, GROUP, &[]);
        must(operate(id, &[op(0, 1)]), "semop");
        expect(control(id, 0, GETVAL, 0), Err(EACCES), "GETVAL");
        remove(id);
    });
    expect(stat(id).map(|_| ()), Err(EINVAL), "what its owner removed");
}

fn lists_and_limits() {
    let mut info = [0i32; 10];
    let buf = info.as_mut_ptr() as u64;
    must(control(0, 0, IPC_INFO, buf), "IPC_INFO");
    let want = [
        1024000000, 32000, 1024000000, 1024000000, 32000, 500, 500, 20, 32767, 32767,
    ];
    expect(info, want, "IPC_INFO");
    must(control(0, 0, SEM_INFO, buf), "SEM_INFO");
    let (sets, semaphores) = (info[7], info[9]);
    let id = must(get(KEY, 2, IPC_CREAT | 0o620), "semget");
    let highest = must(control(0, 0, SEM_INFO, buf), "SEM_INFO");
    expect((info[7], info[9]), (sets + 1, semaphores + 2), "SEM_INFO");
    let mut seen = false;
    for index in 0..=highest as i32 {
        for command in [SEM_STAT, SEM_STAT_ANY] {
            let mut set = Set::default();
            let found = control(index, 0, command, &raw mut set as u64);
            seen |= found == Ok(id as u64) && set.perm.key == KEY && set.numbers().2 == 2;
        }
    }
    expect(seen, true, "the set among all");

    let columns = columns("sem");
    let want =
        "       key      semid perms      nsems   uid   gid  cuid  cgid      otime      ctime";
    expect(columns.as_str(), want, "the columns of /proc/sysvipc/sem");
    let row = row("sem", id).unwrap_or_else(|| fail("/proc/sysvipc/sem lacks the set"));
    let want = [KEY as u64, id as u64, 0o620, 2, 0, 0, 0, 0, 0];
    expect(&row[..9], &want, "the set in /proc/sysvipc/sem");

    let limits = std::fs::read_to_string("/proc/sys/kernel/sem").unwrap_or_default();
    expect(
        limits.as_str(),
        "32000\t1024000000\t500\t32000\n",
        "the limits",
    );
    with_limit("kernel/sem", "5 1024000000 2 32000", || {
        expect(get(IPC_PRIVATE, 6, 0), Err(EINVAL), "a large set");
        let ops = [with(0, 1, NOWAIT); 3];
        expect(operate(id, &ops), Err(E2BIG), "three operations");
    });
    with_limit("kernel/sem", &format!("32000 {}", info[9] + 1), || {
        expect(get(IPC_PRIVATE, 2, 0), Err(ENOSPC), "too many semaphores");
    });
    with_limit(
        "kernel/sem",
        &format!("32000 32000 500 {}", info[7]),
        || {
            expect(get(IPC_PRIVATE, 1, 0), Err(ENOSPC), "too many sets");
        },
    );
    remove(id);
}

fn main() {
    if !std::fs::exists("/proc/sysvipc/sem").unwrap_or(false) {
        skip("the kernel has no System V IPC");
    }
    keys_name_sets();
    operations_and_values();
    isolated(waiting);
    a_short_zero();
    waiters_go_in_turn();
    undo();
    permissions();
    lists_and_limits();
}
