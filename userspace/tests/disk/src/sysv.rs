//! Shared memory, semaphores and messages of System V under one kernel after
//! another, with those who wait for them and what somebody takes back at the
//! end, also in IPC namespaces that only a file, a mount or a mapping keeps.

use std::fs::{self, File};
use std::os::fd::AsRawFd;

use cases::identity::{expect, must};
use cases::ipc::{until, IPC_CREAT, IPC_EXCL, IPC_NOWAIT, IPC_PRIVATE, IPC_RMID, IPC_STAT};
use cases::memory::PAGE;
use cases::namespaces::CLONE_NEWIPC;
use cases::raw::{call, Sys};
use cases::sys::{self, Pid};

use disk::stay::{self, BIND};

use crate::KERNELS;

pub mod waits;

const KEY: u64 = 0x4550_0009;
const NEW: u64 = IPC_CREAT | IPC_EXCL | 0o600;
const SHM_RDONLY: u64 = 0o10000;
const SHM_LOCK: u64 = 11;
const GETPID: u64 = 11;
const GETVAL: u64 = 12;
const GETNCNT: u64 = 14;
const GETZCNT: u64 = 15;
const SETVAL: u64 = 16;
const SEM_UNDO: i16 = 0x1000;
const PR_SET_PDEATHSIG: u64 = 1;
/// More than one table of pages has.
const PAGES: usize = 600;
/// The most in a message, of which two fill a queue.
const LONGEST: usize = 8192;

/// A child of the caller that goes with it.
fn spawn(body: impl FnOnce()) -> Pid {
    sys::spawn(|| {
        must(call(Sys::prctl, [PR_SET_PDEATHSIG, 9]), "PR_SET_PDEATHSIG");
        body();
        0
    })
}

/// What `IPC_STAT` says, with room for the longest.
fn stat(kind: Sys, id: u64) -> Result<[u64; 16], i32> {
    let mut stat = [0u64; 16];
    let buf = &raw mut stat as u64;
    let args = match kind {
        Sys::semctl => [id, 0, IPC_STAT, buf],
        _ => [id, IPC_STAT, buf, 0],
    };
    call(kind, args).map(|_| stat)
}

fn segment(key: u64, pages: usize) -> u64 {
    must(
        call(Sys::shmget, [key, (pages * PAGE) as u64, NEW]),
        "shmget",
    )
}

fn attach(id: u64, flags: u64) -> *mut u8 {
    must(call(Sys::shmat, [id, 0, flags]), "shmat") as *mut u8
}

fn detach(at: *mut u8) {
    must(call(Sys::shmdt, [at as u64]), "shmdt");
}

fn get(at: *mut u8, page: usize) -> u8 {
    // SAFETY: the caller has as many pages there.
    unsafe { at.add(page * PAGE).read_volatile() }
}

fn set(at: *mut u8, page: usize, value: u8) {
    // SAFETY: the caller has as many pages there, to which it may write.
    unsafe { at.add(page * PAGE).write_volatile(value) }
}

/// One that is attached twice and has a key, one that goes with its last
/// attachment, and one that nobody has attached.
pub fn segments() -> impl FnMut() {
    let keyed = segment(KEY, PAGES);
    let at = attach(keyed, 0);
    let seen = attach(keyed, SHM_RDONLY);
    must(call(Sys::shmctl, [keyed, SHM_LOCK, 0]), "SHM_LOCK");
    let doomed = segment(IPC_PRIVATE as u64, 1);
    let last = attach(doomed, 0);
    must(call(Sys::shmctl, [doomed, IPC_RMID, 0]), "IPC_RMID");
    let idle = segment(IPC_PRIVATE as u64, 2);
    let all = [keyed, doomed, idle];
    let mut wanted = all.map(|id| stat(Sys::shmctl, id));
    let mut number = 0;
    move || {
        let found = all.map(|id| stat(Sys::shmctl, id));
        expect(found, wanted, "what is known of the segments");
        let found = call(Sys::shmget, [KEY, 0, 0]);
        expect(found, Ok(keyed), "the segment with a key");
        for old in 0..number {
            expect(get(seen, old * 97), old as u8 + 1, "what was stored");
        }
        expect(get(seen, PAGES - 1), 0, "a page nobody wrote to");
        set(at, number * 97, number as u8 + 1);
        expect(get(last, 0), number as u8, "one that goes with this");
        set(last, 0, number as u8 + 1);
        let now = attach(idle, 0);
        expect(get(now, 1), number as u8, "one that nobody had attached");
        set(now, 1, number as u8 + 1);
        detach(now);
        if number == KERNELS as usize {
            detach(last);
            let found = stat(Sys::shmctl, doomed).is_err();
            expect(found, true, "it goes with the last who had it");
        }
        wanted = all.map(|id| stat(Sys::shmctl, id));
        number += 1;
    }
}

fn operate(id: u64, ops: &[[i16; 3]]) {
    let args = [id, ops.as_ptr() as u64, ops.len() as u64];
    must(call(Sys::semop, args), "semop");
}

fn ask(id: u64, number: u64, what: u64) -> u64 {
    must(call(Sys::semctl, [id, number, what, 0]), "semctl")
}

fn set_value(id: u64, number: u64, value: u64) {
    let args = [id, number, SETVAL, value];
    must(call(Sys::semctl, args), "SETVAL");
}

/// Somebody waits for a semaphore to rise, somebody else for one to be zero, and
/// one with a time that does not run out. Another one has what is taken back once
/// it ends.
pub fn semaphores() -> impl FnMut() {
    let id = must(call(Sys::semget, [KEY, 300, NEW]), "semget");
    set_value(id, 3, 1);
    set_value(id, 4, 1);
    set_value(id, 299, 32767);
    spawn(|| loop {
        operate(id, &[[0, -2, 0], [1, 1, 0]]);
    });
    spawn(|| loop {
        operate(id, &[[4, 0, 0], [4, 1, 0], [5, 1, 0]]);
    });
    spawn(|| loop {
        let ops = [[6i16, -1, SEM_UNDO], [7, 1, 0]];
        let time = [100_000u64, 0];
        let args = [id, ops.as_ptr() as u64, 2, time.as_ptr() as u64];
        must(call(Sys::semtimedop, args), "semtimedop");
    });
    let hold = move || {
        let pid = spawn(|| {
            operate(id, &[[2, 5, SEM_UNDO], [3, -1, SEM_UNDO]]);
            loop {
                std::thread::park();
            }
        });
        until("somebody holding them", || ask(id, 3, GETVAL) == 0);
        pid
    };
    let mut holder = hold();
    let waiting = move || {
        let all = [(0, GETNCNT), (4, GETZCNT), (6, GETNCNT)];
        all.map(|(number, what)| ask(id, number, what))
    };
    let settled = move || {
        until("a wait for each semaphore", || waiting() == [1; 3]);
        stat(Sys::semctl, id)
    };
    let mut wanted = settled();
    move || {
        expect(waiting(), [1; 3], "who waits");
        let found = stat(Sys::semctl, id);
        expect(found, wanted, "what is known of the semaphores");
        let found = call(Sys::semget, [KEY, 0, 0]);
        expect(found, Ok(id), "the semaphores with a key");
        expect(ask(id, 299, GETVAL), 32767, "the last semaphore");
        for (raised, by, answer) in [(0, 2, 1), (4, -1, 5), (6, 1, 7)] {
            expect(ask(id, answer, GETVAL), 0, "an answer to nobody");
            operate(id, &[[raised, by, 0]]);
            operate(id, &[[answer as i16, -1, 0]]);
        }
        let values = [2, 3].map(|number| ask(id, number, GETVAL));
        expect(values, [5, 0], "what somebody holds");
        expect(ask(id, 2, GETPID), holder as u64, "who holds it");
        must(call(Sys::kill, [holder as u64, 9]), "kill");
        sys::wait(holder);
        let values = [2, 3].map(|number| ask(id, number, GETVAL));
        expect(values, [0, 1], "what was taken back");
        holder = hold();
        wanted = settled();
    }
}

#[repr(C)]
struct Message {
    kind: i64,
    data: [u8; LONGEST],
}

fn send(id: u64, kind: i64, byte: u8, len: usize) {
    let message = Message {
        kind,
        data: [byte; LONGEST],
    };
    let args = [id, &raw const message as u64, len as u64, 0];
    must(call(Sys::msgsnd, args), "msgsnd");
}

/// The kind, the first byte and the length of a message.
fn receive(id: u64, kind: i64, flags: u64) -> Result<(i64, u8, u64), i32> {
    let mut message = Message {
        kind: 0,
        data: [0; LONGEST],
    };
    let buf = &raw mut message as u64;
    let len = call(Sys::msgrcv, [id, buf, LONGEST as u64, kind as u64, flags])?;
    let data = &message.data[..len as usize];
    let is_whole = data.iter().all(|&byte| byte == message.data[0]);
    expect(is_whole, true, "the bytes of a message");
    Ok((message.kind, message.data[0], len))
}

fn messages_in(id: u64) -> u64 {
    // After the permissions, three times and the count of bytes.
    const AT: usize = 48 / 8 + 4;
    must(stat(Sys::msgctl, id), "IPC_STAT")[AT]
}

/// Somebody waits for a message of a kind behind others that nobody takes, and
/// somebody else for room in a queue that is full.
pub fn messages() -> impl FnMut() {
    let id = must(call(Sys::msgget, [KEY, NEW]), "msgget");
    let full = must(call(Sys::msgget, [IPC_PRIVATE as u64, NEW]), "msgget");
    let stay = [(3, 1, 5), (1, 0, 0), (2, 2, 3000)];
    for (kind, byte, len) in stay {
        send(id, kind, byte, len);
    }
    let receiver = spawn(|| loop {
        let (_, byte, len) = must(receive(id, 7, 0), "msgrcv");
        send(id, 8, byte + 1, len as usize);
    });
    let sender = spawn(|| {
        for byte in 1..=u8::MAX {
            send(full, 1, byte, LONGEST);
        }
    });
    let settled = move || {
        until("a full queue", || messages_in(full) == 2);
        for pid in [receiver, sender] {
            cases::ipc::until_asleep(pid);
        }
        [id, full].map(|id| stat(Sys::msgctl, id))
    };
    let mut wanted = settled();
    let mut next = 1;
    move || {
        expect(settled(), wanted, "what is known of the queues");
        let found = call(Sys::msgget, [KEY, 0]);
        expect(found, Ok(id), "the queue with a key");
        send(id, 7, next, 99);
        let answer = receive(id, 8, 0);
        expect(answer, Ok((8, next + 1, 99)), "the answer");
        for (kind, byte, len) in stay {
            let found = receive(id, 0, IPC_NOWAIT);
            expect(found, Ok((kind, byte, len as u64)), "one that waited");
            send(id, kind, byte, len);
        }
        let found = receive(full, 0, IPC_NOWAIT);
        expect(found, Ok((1, next, LONGEST as u64)), "one that filled it");
        next += 1;
        wanted = settled();
    }
}

fn enter(namespace: &File) {
    let args = [namespace.as_raw_fd() as u64, CLONE_NEWIPC];
    must(call(Sys::setns, args), "setns");
}

/// Three namespaces with other objects of the same key and the same id, in one of
/// which this is, while a mount keeps another, and a segment of a fourth, which
/// nothing else keeps.
pub fn apart() -> impl FnMut() {
    const MOUNTED: &str = "/run/ipc";
    const LIMITS: [&str; 5] = [
        "kernel/msgmax",
        "kernel/shmmni",
        "kernel/sem",
        "fs/mqueue/msg_max",
        "kernel/msg_next_id",
    ];
    let limits = || {
        LIMITS.map(|name| {
            let path = format!("/proc/sys/{name}");
            must(fs::read_to_string(&path), &path)
        })
    };
    let leave = || must(call(Sys::unshare, [CLONE_NEWIPC]), "unshare");
    let kept = [1u8, 2, 3].map(|number| {
        leave();
        let id = segment(KEY, 1);
        let at = attach(id, 0);
        set(at, 0, 10 * number);
        let set = must(call(Sys::semget, [KEY, 1, NEW]), "semget");
        set_value(set, 0, number.into());
        let queue = must(call(Sys::msgget, [KEY, NEW]), "msgget");
        send(queue, 1, number, 10);
        let values = [
            format!("{number}00"),
            format!("4{number}"),
            format!("7 80 9 {number}0"),
            format!("2{number}"),
            format!("{number}0"),
        ];
        for (name, value) in LIMITS.iter().zip(values) {
            let path = format!("/proc/sys/{name}");
            must(fs::write(&path, value), &path);
        }
        let own = "/proc/self/ns/ipc";
        let file = match number {
            3 => {
                must(File::create(MOUNTED), MOUNTED);
                stay::mount(own, MOUNTED, "", BIND, "");
                None
            }
            _ => Some(must(File::open(own), own)),
        };
        (file, [id, set, queue], at, limits())
    });
    let enter = |namespace: &Option<File>| match namespace {
        Some(file) => enter(file),
        None => enter(&must(File::open(MOUNTED), MOUNTED)),
    };
    leave();
    let id = segment(IPC_PRIVATE as u64, 1);
    let lone = attach(id, 0);
    must(call(Sys::shmctl, [id, IPC_RMID, 0]), "IPC_RMID");
    enter(&kept[0].0);
    let mut round = 0;
    move || {
        for (number, (file, [id, set_id, queue], at, limits_there)) in (1u8..).zip(&kept) {
            enter(file);
            expect(call(Sys::shmget, [KEY, 0, 0]), Ok(*id), "the segment");
            expect(get(*at, 0), 10 * number + round, "what is in there");
            let another = attach(*id, 0);
            set(another, 0, 10 * number + round + 1);
            expect(get(*at, 0), 10 * number + round + 1, "it is another one");
            detach(another);
            expect(ask(*set_id, 0, GETVAL), number.into(), "the semaphore");
            let found = receive(*queue, 0, IPC_NOWAIT);
            expect(found, Ok((1, number, 10)), "the message");
            send(*queue, 1, number, 10);
            expect(limits(), limits_there.clone(), "the limits");
        }
        expect(get(lone, 0), round, "one of a namespace that nobody is in");
        set(lone, 0, round + 1);
        round += 1;
        // Each kernel has it in another one than the last.
        enter(&kept[round as usize % 3].0);
    }
}
