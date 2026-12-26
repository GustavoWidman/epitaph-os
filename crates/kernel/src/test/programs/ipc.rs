//! The objects of System V and the message queues of POSIX as the next kernel
//! gets them.

use alloc::{collections::BTreeMap, format, sync::Arc, vec, vec::Vec};

use abi::Errno;
use cred::{Cred, UserNs};
use handover::{
    parts::{
        Change, FileTime, Granted, Holder, Ipc, Kind, Letter, MessageQueue, Namespace as Left,
        Operation, Owned, Place, PosixLetter, PosixQueue, QueueDirectory, Segment, Semaphore,
        SemaphoreSet, SemaphoreUndo, SemaphoreWait, Table, Told, WaitNow, Waited, INITIAL,
    },
    waiting::Writer,
    Bytes, Record,
};
use vfs::Dev;

use super::{machine, Before, PAGE};
use crate::{
    fs,
    ipc::{
        mqueue::Queue,
        record::Arrived,
        sem::{Undo, Wait},
        Namespace,
    },
    kexec::programs::pages_to_make,
    mm,
    process::QUEUE_BYTES,
    test::{check, process::Lone, TestResult},
};

const OBJECTS: u32 = 200;
/// Those of one set.
const SEMAPHORES: usize = 1000;
const MESSAGES: usize = 40;
/// Those who wait for one set.
const WAITERS: u32 = 20;

fn granted(namespace: u32, id: i32) -> Granted {
    Granted {
        namespace,
        id,
        key: 0x1234 + id,
        user: 1,
        group: 2,
        creator_user: 3,
        creator_group: 4,
        mode: 0o640,
    }
}

fn table(place: u32) -> Table {
    Table {
        place,
        requested: Some(77),
        last: Some(place),
        sequence: 5,
    }
}

fn tables(namespace: u32) -> Ipc {
    Ipc {
        namespace,
        segments: table(1),
        sets: table(2),
        queues: Table {
            requested: None,
            ..table(3)
        },
        segment_limits: [1 << 30, 1 << 20, 7],
        set_limits: [300, 4000, 50, 60],
        queue_limits: [70, 1 << 14, 80],
        posix_limits: [11, 8193, 12, 8194, 257],
    }
}

fn set(number: u32, granted: Granted, count: usize) -> SemaphoreSet {
    let semaphores = (0..count).map(|at| Semaphore {
        value: at as u16,
        changer: 20001,
    });
    SemaphoreSet {
        number,
        granted,
        times: [8, 9],
        semaphores: semaphores.collect(),
    }
}

/// The first semaphore has the value 0.
fn waited(set: u32) -> Waited {
    let operation = |semaphore, change| Operation {
        semaphore,
        change,
        is_hasty: false,
        is_undone: true,
    };
    Waited {
        set,
        operations: vec![operation(2, 1), operation(0, -1), operation(1, 0)],
    }
}

/// With these messages, whose bytes go to `record`.
fn queue(record: &mut Record, number: u32, granted: Granted, messages: &[&[u8]]) {
    let mut writer = Writer::new(&mut record.waiting, Holder::messages(number));
    for message in messages {
        writer.add(message).expect("no memory for a message");
    }
    let letters = messages.iter().zip(1..).map(|(message, kind)| Letter {
        kind,
        len: message.len() as u32,
    });
    record.message_queues.push(MessageQueue {
        number,
        granted,
        room: 1 << 20,
        sender: 20001,
        receiver: 1,
        times: [10, 11, 12],
        letters: letters.collect(),
    });
}

/// Has the first namespace of `record` and the one with the number `inner` have
/// sets and queues, some with one id. Threads with `semaphores` 1, which are in
/// the first one, take something back, and `thread` of them waits for a semaphore.
pub fn add(record: &mut Record, inner: u32, thread: i32) {
    let first = tables(INITIAL);
    let other = Ipc {
        queue_limits: [9, 8, 7],
        ..tables(inner)
    };
    record.ipc = vec![first, other];
    let [one, another] = [granted(INITIAL, 3 << 15), granted(inner, 3 << 15)];
    let last = granted(inner, 2);
    record.semaphore_sets = vec![
        set(1, one.clone(), 3),
        set(2, another.clone(), 1),
        set(3, last.clone(), 700),
    ];
    let change = |semaphore, by| Change { semaphore, by };
    record.semaphore_undos.push(SemaphoreUndo {
        set: 1,
        owner: 1,
        changes: vec![change(0, -7), change(2, 32767)],
    });
    let now = WaitNow::For(waited(1));
    record.semaphore_waits.push(SemaphoreWait { thread, now });
    let long = vec![b'x'; 100_000];
    queue(record, 1, one, &[b"first", b"", &long, b"last"]);
    queue(record, 2, another, &[]);
    queue(record, 3, last, &[b"of another"]);
}

/// The next kernel has them all, with what somebody takes back at the end and how
/// often a segment is attached. They take no more than the last one thought.
pub fn objects_of_system_v_come_back() -> TestResult {
    let file = fs::unnamed(b"SYSV", 0o600, &Cred::root()).map_err(|_| "no file")?;
    let before = Before::at_rest()?;
    {
        let mut record = machine();
        record.ipc.push(tables(INITIAL));
        let messages: Vec<&[u8]> = vec![b"a message"; MESSAGES];
        for at in 0..OBJECTS {
            let (number, granted) = (at + 1, granted(INITIAL, at as i32));
            record.segments.push(Segment {
                number,
                granted: granted.clone(),
                file: Place { mount: 0, file: 1 },
                size: PAGE + 1,
                creator: 1,
                last: 2,
                times: [3, 4, 5],
            });
            let set = set(number, granted.clone(), SEMAPHORES);
            record.semaphore_sets.push(set);
            record.semaphore_undos.push(SemaphoreUndo {
                set: number,
                owner: 1,
                changes: Vec::new(),
            });
            for thread in 0..WAITERS {
                let thread = (at * WAITERS + thread) as i32 + 1;
                let now = WaitNow::For(waited(number));
                record.semaphore_waits.push(SemaphoreWait { thread, now });
            }
            queue(&mut record, number, granted, &messages);
        }
        let left = Left {
            number: 1,
            inode: 1 << 40,
            owner: INITIAL,
            maker: 0,
            kind: Kind::Ipc,
        };
        let namespace = Namespace::arrived(&left, UserNs::INITIAL);
        let undo = Undo::new(namespace.clone());
        let free = || mm::settled_stats().free_bytes / PAGE;
        let had = free();
        let arrived = Arrived::of(&record, |_| Ok(namespace.clone()), |_| Ok(file.clone()));
        let arrived = arrived.map_err(|_| "they are refused")?;
        for left in &record.semaphore_undos {
            let done = arrived.take_back(left, &undo);
            done.map_err(|_| "nobody takes anything back")?;
        }
        let mut waits = Vec::with_capacity(record.semaphore_waits.len());
        for left in &record.semaphore_waits {
            let wait = arrived.wait(left, left.thread, Some(&undo));
            waits.push(wait.map_err(|_| "nobody waits")?);
        }
        let took = had.saturating_sub(free());
        check(
            took <= pages_to_make(&record) - pages_to_make(&machine()),
            "they take more than the last kernel thought",
        )?;
        is_there(&namespace, &arrived)?;
        check(waits.iter().all(Wait::cancel), "one waits no more")?;
        let again = Arrived::of(&record, |_| Ok(namespace.clone()), |_| Ok(file.clone()));
        check(again.is_err(), "two have one place")?;
        Undo::leave(undo, 1);
    }
    before.is_back()
}

fn is_there(namespace: &Arc<Namespace>, arrived: &Arrived) -> TestResult {
    let usage = namespace.shm.usage();
    check(
        (usage.segments, usage.pages) == (OBJECTS as usize, 2 * u64::from(OBJECTS)),
        "other segments",
    )?;
    let all = SEMAPHORES * OBJECTS as usize;
    check(
        namespace.sem.usage() == (OBJECTS as usize, all),
        "other semaphores",
    )?;
    let messages = MESSAGES * OBJECTS as usize;
    let bytes = messages * b"a message".len();
    check(
        namespace.msg.totals() == [OBJECTS as usize, messages, bytes],
        "other messages",
    )?;
    let segment = || {
        let own = namespace.shm.list(1, 1).into_iter().next();
        own.map(|(id, _, own)| (id, own.attached, own.last, own.attach_time, own.detach_time))
    };
    let attached = arrived.attach(2).map_err(|_| "it cannot be attached")?;
    check(
        segment() == Some((1, 1, 2, 3, 4)),
        "it is as if somebody attached it",
    )?;
    let refused = arrived.attach(OBJECTS + 1);
    check(refused == Err(Errno::EINVAL), "a segment nobody left")?;
    drop(attached);
    check(
        segment().is_some_and(|own| own.1 == 0),
        "nobody can detach it",
    )
}

fn owned() -> Owned {
    let time = |seconds| FileTime { seconds, nanos: 7 };
    Owned {
        mode: 0o620,
        user: 3,
        group: 4,
        accessed: time(1),
        modified: time(2),
        changed: time(3),
    }
}

/// One of `mq_open`. The first has no name.
fn posix_queue(number: u32, letters: Vec<PosixLetter>) -> PosixQueue {
    PosixQueue {
        number,
        namespace: 1,
        inode: u64::from(number) + 1,
        name: (number > 1).then(|| Bytes(format!("queue-{number}").into_bytes())),
        file: owned(),
        counts_for: 4242,
        most_messages: MESSAGES as u64,
        most_bytes: 8192,
        told: None,
        letters,
    }
}

/// Has `namespace` have the queues of `record`, which join `all`.
fn arrive_in(
    namespace: &Namespace,
    record: &Record,
    all: &mut BTreeMap<u32, Arc<Queue>>,
) -> TestResult {
    let directory = QueueDirectory {
        namespace: 1,
        filesystem: 1,
        root: owned(),
        next_inode: 1000,
    };
    let dev = Dev::new(0, 4242);
    let arrived = namespace.mqueue.go_on_as(&directory, dev, record, all);
    arrived.map_err(|_| "they are refused")
}

/// The next kernel has each queue with its messages, in the order that they had,
/// and leaves them as it found them. They take no more than the last one thought,
/// also if each message has a priority of its own.
pub fn queues_of_posix_come_back() -> TestResult {
    // The list of who has how many keeps a node once anybody had some.
    drop(QUEUE_BYTES.add(4242, 1, u64::MAX));
    let before = Before::at_rest()?;
    {
        let mut record = machine();
        for number in 1..=OBJECTS {
            let mut writer = Writer::new(&mut record.waiting, Holder::posix_messages(number));
            let mut letters = Vec::new();
            for at in 0..MESSAGES as u32 {
                let message = vec![at as u8; at as usize];
                writer.add(&message).map_err(|_| "no memory")?;
                letters.push(PosixLetter {
                    priority: (32767 - at) / (number % 2 * 7 + 1),
                    len: at,
                });
            }
            record.posix_queues.push(posix_queue(number, letters));
        }
        let counted = || QUEUE_BYTES.of(4242);
        let free = || mm::settled_stats().free_bytes / PAGE;
        let namespace = Namespace::initial();
        let had = free();
        let mut all = BTreeMap::new();
        arrive_in(&namespace, &record, &mut all)?;
        let took = had.saturating_sub(free());
        check(
            took <= pages_to_make(&record) - pages_to_make(&machine()),
            "they take more than the last kernel thought",
        )?;
        check(counted() != 0, "they count for nobody")?;
        let mut again = machine();
        for left in &record.posix_queues {
            let own = all.get(&left.number).ok_or("one is not there")?;
            let name = left.name.as_ref().map(|name| &name.0[..]);
            let recorded = own.recorded(left.number, 1, name, &mut again);
            check(recorded.as_ref() == Ok(left), "another queue")?;
        }
        check(again.waiting == record.waiting, "other messages")?;
        check(
            all.values().filter(|own| own.is_unlinked()).count() == 1,
            "a name where there was none, or none",
        )?;
        drop((namespace, all));
        check(counted() == 0, "one stays when nobody has it")?;
    }
    before.is_back()
}

/// A queue tells the program that asked by `mq_notify`, and none that its
/// process runs later, under whichever kernel. A process that somebody has
/// waited for is not in the record, also if it is held.
pub fn a_queue_tells_the_program_that_asked() -> TestResult {
    let mut record = machine();
    record.posix_queues.push(posix_queue(1, Vec::new()));
    let (namespace, mut all) = (Namespace::initial(), BTreeMap::new());
    arrive_in(&namespace, &record, &mut all)?;
    let queue = &all[&1];
    let told = || {
        let left = queue.recorded(1, 1, None, &mut machine());
        left.map(|left| left.told).map_err(|_| "it cannot be left")
    };

    let lone = Lone::new(&Arc::default(), || {})?;
    let process = lone.process.clone();
    process.publish();
    let look = || {
        for number in 1..=4 {
            process.runs_another();
            for was_another in [false, true] {
                let left = Told {
                    process: process.pid(),
                    is_another_program: was_another,
                    signal: None,
                };
                queue.go_on_telling(&left, &process);
                check(told()? == Some(left.clone()), "it tells somebody else")?;
                process.runs_another();
                let next = Told {
                    is_another_program: true,
                    ..left
                };
                check(told()? == Some(next), "it tells a later program")?;
            }
            check(process.execs() == number * 3, "another count of programs")?;
        }
        Ok(())
    };
    let result = look();
    lone.end();
    result?;
    check(told()?.is_none(), "it tells a process that is gone")
}
