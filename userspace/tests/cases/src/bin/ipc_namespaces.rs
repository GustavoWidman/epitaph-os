//! IPC namespaces: System V objects and message queues are those of the
//! namespace, belong to who owns it, and show ids as the reader names them.

use std::fs;

use cases::identity::{become_user, expect, isolated, GROUP, USER};
use cases::ipc::{Perm, IPC_CREAT, IPC_EXCL, IPC_RMID, IPC_SET, IPC_STAT};
use cases::namespaces::*;
use cases::raw::*;
use cases::sys;

const HERE: &str = "/tmp/ipc_namespaces";
const KEY: u64 = 0x4550_0101;
const CLONE_SYSVSEM: u64 = 0x4_0000;
const NEW: u64 = IPC_CREAT | IPC_EXCL;

const GETVAL: u64 = 12;
const SETVAL: u64 = 16;
const SEM_UNDO: i16 = 0x1000;

const O_RDWR: u64 = 2;
const O_CREAT: u64 = 0o100;
const O_EXCL: u64 = 0o200;

fn segment(key: u64, flags: u64) -> Result<u64, i32> {
    call(Sys::shmget, [key, 4096, flags])
}

fn semaphore(key: u64, flags: u64) -> Result<u64, i32> {
    call(Sys::semget, [key, 1, flags])
}

fn messages(key: u64, flags: u64) -> Result<u64, i32> {
    call(Sys::msgget, [key, flags])
}

/// The start of `struct shmid64_ds`, with room for the rest.
#[repr(C)]
#[derive(Default)]
struct Segment {
    perm: Perm,
    size: u64,
    times: [i64; 3],
    creator: i32,
    last: i32,
    rest: [u64; 3],
}

fn status(id: u64) -> Result<Segment, i32> {
    let mut segment = Segment::default();
    call(Sys::shmctl, [id, IPC_STAT, &raw mut segment as u64]).map(|_| segment)
}

fn set_owner(id: u64, uid: u32) -> Result<u64, i32> {
    let mut segment = status(id)?;
    segment.perm.uid = uid;
    call(Sys::shmctl, [id, IPC_SET, &raw const segment as u64])
}

fn remove(id: u64) {
    must(call(Sys::shmctl, [id, IPC_RMID, 0]), "IPC_RMID");
}

fn value(id: u64) -> Result<u64, i32> {
    call(Sys::semctl, [id, 0, GETVAL, 0])
}

/// Adds `change` to the semaphore until the thread lets go of it.
fn add_for_now(id: u64, change: i16) {
    let op = [0i16, change, SEM_UNDO];
    must(call(Sys::semop, [id, op.as_ptr() as u64, 1]), "semop");
}

fn queue(name: &str, flags: u64) -> Result<u64, i32> {
    let name = text(name);
    call(Sys::mq_open, [at(&name), O_RDWR | flags, 0o600, 0])
}

/// How many objects of a kind the caller's namespace has.
fn count(kind: &str) -> usize {
    get("sysvipc", kind).lines().count() - 1
}

fn objects() {
    let segment_here = must(segment(KEY, NEW | 0o600), "shmget");
    let semaphore_here = must(semaphore(KEY, NEW | 0o600), "semget");
    let messages_here = must(messages(KEY, NEW | 0o600), "msgget");
    must(queue("ipc_namespaces", O_CREAT | O_EXCL), "mq_open");
    let limit = "/proc/sys/kernel/msgmnb";
    let before = must(fs::read_to_string(limit), "a limit");
    inside(CLONE_NEWIPC, || {
        expect(segment(KEY, 0), Err(ENOENT), "a segment of the host");
        expect(semaphore(KEY, 0), Err(ENOENT), "a semaphore of the host");
        expect(messages(KEY, 0), Err(ENOENT), "messages of the host");
        expect(queue("ipc_namespaces", 0), Err(ENOENT), "its queue");
        for kind in ["shm", "sem", "msg"] {
            expect(count(kind), 0, kind);
        }
        must(segment(KEY, NEW | 0o600), "shmget in here");
        must(semaphore(KEY, NEW | 0o600), "semget in here");
        must(messages(KEY, NEW | 0o600), "msgget in here");
        must(queue("inner", O_CREAT | O_EXCL), "mq_open in here");
        expect(count("shm"), 1, "the segments in here");
        must(mount("none", HERE, "mqueue", 0), "a mount of the queues");
        let names = must(fs::read_dir(HERE), "the queues");
        let names: Vec<_> = names.flatten().map(|entry| entry.file_name()).collect();
        expect(names, vec!["inner".into()], "the queues in here");
        must(fs::write(limit, "4096"), "a limit in here");
        must(enter("/proc/1/ns/ipc", CLONE_NEWIPC), "setns");
        expect(segment(KEY, 0), Ok(segment_here), "the host's segment");
        expect(queue("inner", 0), Err(ENOENT), "the queue left behind");
    });
    expect(
        must(fs::read_to_string(limit), "a limit"),
        before,
        "the host's limit",
    );
    expect(queue("inner", 0), Err(ENOENT), "a queue that went");
    remove(segment_here);
    let done = call(Sys::semctl, [semaphore_here, 0, IPC_RMID, 0]);
    must(done, "IPC_RMID");
    must(call(Sys::msgctl, [messages_here, IPC_RMID, 0]), "IPC_RMID");
    must(
        call(Sys::mq_unlink, [at(&text("ipc_namespaces"))]),
        "mq_unlink",
    );
}

/// Who leaves a namespace lets go of the semaphores it holds there.
fn leaving() {
    let id = must(semaphore(KEY, NEW | 0o600), "semget");
    must(call(Sys::semctl, [id, 0, SETVAL, 1]), "SETVAL");
    for flags in [CLONE_NEWIPC, CLONE_SYSVSEM] {
        let (here, there) = turns();
        let child = sys::spawn(|| {
            add_for_now(id, 2);
            there.pass();
            must(unshare(flags), "unshare");
            there.pass();
            0
        });
        here.take();
        expect(value(id), Ok(3), "while the child holds it");
        here.pass();
        expect(value(id), Ok(1), "once the child has left");
        here.give();
        expect(sys::wait(child), 0, "how it ended");
    }
    isolated(|| {
        let other = sys::spawn(|| {
            must(unshare(CLONE_NEWIPC), "unshare");
            std::thread::sleep(std::time::Duration::from_secs(60));
            0
        });
        let path = format!("/proc/{other}/ns/ipc");
        let host = namespace("self", "ipc");
        cases::ipc::until("the child's namespace", || {
            fs::read_link(&path).is_ok_and(|link| link.to_string_lossy() != host)
        });
        add_for_now(id, 2);
        must(enter(&path, CLONE_NEWIPC), "setns");
        expect(value(id), Err(EINVAL), "the semaphore from in there");
        must(enter("/proc/1/ns/ipc", 0), "the way back");
        expect(value(id), Ok(1), "once back");
        must(call(Sys::kill, [other as u64, 9]), "kill");
    });
    must(call(Sys::semctl, [id, 0, IPC_RMID, 0]), "IPC_RMID");
}

/// Root of a user namespace rules over the objects of its own IPC
/// namespace, and no others.
fn owners() {
    let hosts = must(segment(KEY, NEW), "shmget");
    isolated(|| {
        become_user(USER, GROUP, &[]);
        must(call(Sys::prctl, [4, 1]), "dumpable");
        must(unshare(CLONE_NEWUSER), "a user namespace");
        map_to_root(USER, GROUP);
        expect(status(hosts).err(), Some(EACCES), "the host's segment");
        must(unshare(CLONE_NEWIPC), "an IPC namespace");
        let id = must(segment(KEY, NEW), "shmget");
        let found = must(status(id), "a segment without permissions");
        let perm = found.perm;
        let ids = [perm.uid, perm.gid, perm.cuid, perm.cgid];
        expect(ids, [0; 4], "its ids in here");
        expect(set_owner(id, 1), Err(EINVAL), "a user without a name here");
        must(set_owner(id, 0), "IPC_SET");
        must(mount_queues(), "a mount of the queues");
    });
    remove(hosts);
}

fn mount_queues() -> Result<u64, i32> {
    unshare(CLONE_NEWNS)?;
    mount("", "/", "", MS_REC | MS_PRIVATE)?;
    mount("none", HERE, "mqueue", 0)
}

/// The processes that used an object go by the numbers the reader knows.
fn processes() {
    isolated(|| {
        must(unshare(CLONE_NEWPID), "unshare");
        let (here, there) = turns();
        let first = sys::spawn(|| {
            let id = must(segment(KEY, NEW | 0o600), "shmget");
            let found = must(status(id), "IPC_STAT");
            expect(found.creator, 1, "who made it, in here");
            there.pass();
            0
        });
        here.take();
        let id = must(segment(KEY, 0), "shmget");
        let found = must(status(id), "IPC_STAT");
        expect(found.creator, first, "who made it, outside");
        here.give();
        expect(sys::wait(first), 0, "how it ended");
        remove(id);
    });
}

fn chosen_ids() {
    inside(CLONE_NEWIPC, || {
        for (kind, create) in [
            ("msg", messages as fn(u64, u64) -> _),
            ("sem", semaphore),
            ("shm", segment),
        ] {
            let path = format!("/proc/sys/kernel/{kind}_next_id");
            let read = || must(fs::read_to_string(&path), "read next id");
            assert_eq!(read().trim(), "-1");
            for bad in ["-1", "2147483648"] {
                assert_eq!(
                    fs::write(&path, bad).unwrap_err().raw_os_error(),
                    Some(EINVAL)
                );
            }
            for id in [65545, 65546] {
                must(fs::write(&path, "65545"), "choose id");
                inside(CLONE_NEWIPC, || assert_eq!(read().trim(), "-1"));
                assert_eq!(read().trim(), "65545");
                expect(
                    create(0, 0o600),
                    Ok(id),
                    "first free id at or above the choice",
                );
                assert_eq!(read().trim(), "-1");
            }
            expect(create(0, 0o600), Ok(0), "normal allocation is independent");
        }
    });
}

fn main() {
    chosen_ids();
    must(fs::create_dir_all(HERE), "mkdir");
    objects();
    leaving();
    owners();
    processes();
    let _ = fs::remove_dir_all(HERE);
}
