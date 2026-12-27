//! System V message queues: which message a receiver gets, full and empty
//! queues, what ends a wait, the commands of `msgctl`, permissions, limits,
//! and the lists of queues.

use cases::identity::{become_user, expect, isolated, must, GROUP, USER};
use cases::ipc::*;
use cases::raw::{
    call, Sys, E2BIG, EACCES, EAGAIN, EEXIST, EFAULT, EIDRM, EINTR, EINVAL, ENOENT, ENOMSG, ENOSPC,
    EPERM,
};
use cases::sys::{self, SA_RESTART, SIGUSR1};
use cases::{fail, skip};

const KEY: i32 = 0x4550_0003;

const MSG_STAT: u64 = 11;
const MSG_INFO: u64 = 12;
const MSG_STAT_ANY: u64 = 13;
const MSG_NOERROR: u64 = 0o10000;
const MSG_EXCEPT: u64 = 0o20000;
const MSG_COPY: u64 = 0o40000;

/// `struct msqid64_ds`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
struct Queue {
    perm: Perm,
    sent_at: i64,
    received_at: i64,
    changed_at: i64,
    bytes: u64,
    messages: u64,
    room: u64,
    sender: i32,
    receiver: i32,
    unused: [u64; 2],
}

#[repr(C)]
struct Message {
    kind: i64,
    data: [u8; 8192],
}

fn get(key: i32, flags: u64) -> Result<i32, i32> {
    call(Sys::msgget, [key as u64, flags]).map(|id| id as i32)
}

fn create() -> i32 {
    must(get(IPC_PRIVATE, 0o600), "msgget")
}

fn send_with(id: i32, kind: i64, data: &[u8], flags: u64) -> Result<u64, i32> {
    let mut message = Message {
        kind,
        data: [0; 8192],
    };
    message.data[..data.len()].copy_from_slice(data);
    let buf = &raw const message as u64;
    call(Sys::msgsnd, [id as u64, buf, data.len() as u64, flags])
}

fn send(id: i32, kind: i64, data: &str) {
    must(send_with(id, kind, data.as_bytes(), IPC_NOWAIT), "msgsnd");
}

fn receive_with(id: i32, kind: i64, max: u64, flags: u64) -> Result<(i64, String), i32> {
    let mut message = Message {
        kind: -1,
        data: [0; 8192],
    };
    let buf = &raw mut message as u64;
    let args = [id as u64, buf, max, kind as u64, flags];
    let len = call(Sys::msgrcv, args)?;
    let data = String::from_utf8_lossy(&message.data[..len as usize]);
    Ok((message.kind, data.into_owned()))
}

fn receive(id: i32, kind: i64, flags: u64) -> Result<(i64, String), i32> {
    receive_with(id, kind, 8192, IPC_NOWAIT | flags)
}

fn control(id: i32, command: u64, buf: u64) -> Result<u64, i32> {
    call(Sys::msgctl, [id as u64, command, buf])
}

fn stat(id: i32) -> Result<Queue, i32> {
    let mut queue = Queue::default();
    control(id, IPC_STAT, &raw mut queue as u64).map(|_| queue)
}

fn remove(id: i32) {
    must(control(id, IPC_RMID, 0), "IPC_RMID");
}

fn expect_end(child: sys::Pid, error: i32, what: &str) {
    expect(sys::exit_code(sys::wait(child)), Some(error), what);
}

fn is(kind: i64, data: &str) -> Result<(i64, String), i32> {
    Ok((kind, data.to_string()))
}

fn keys_name_queues() {
    expect(get(KEY, 0), Err(ENOENT), "a key nobody has");
    let id = must(get(KEY, IPC_CREAT | 0o600), "msgget");
    expect(get(KEY, IPC_CREAT), Ok(id), "the queue by its key");
    let exclusive = get(KEY, IPC_CREAT | IPC_EXCL);
    expect(exclusive, Err(EEXIST), "a new queue by its key");
    let queue = must(stat(id), "IPC_STAT");
    expect(
        (queue.perm.key, queue.perm.mode),
        (KEY, 0o600),
        "its key and mode",
    );
    expect(
        (queue.messages, queue.bytes, queue.room),
        (0, 0, 16384),
        "its size",
    );
    expect((queue.sender, queue.sent_at), (0, 0), "who sent");
    if queue.changed_at == 0 {
        fail("the queue was made at no time");
    }
    remove(id);
    expect(get(KEY, 0), Err(ENOENT), "the key of a queue that is gone");
    expect(receive(id, 0, 0), Err(EINVAL), "msgrcv of it");
}

fn messages_by_kind() {
    let id = create();
    for (kind, data) in [(5, "a"), (3, "bb"), (9, ""), (3, "dddd"), (1, "eeeee")] {
        send(id, kind, data);
    }
    let queue = must(stat(id), "IPC_STAT");
    expect((queue.messages, queue.bytes), (5, 12), "what it holds");
    expect(queue.sender, std::process::id() as i32, "who sent");

    expect(
        receive(id, 3, MSG_COPY),
        is(3, "dddd"),
        "MSG_COPY of the fourth",
    );
    expect(
        receive(id, 5, MSG_COPY),
        Err(ENOMSG),
        "MSG_COPY past the last",
    );
    let waiting = receive_with(id, 0, 10, MSG_COPY);
    expect(waiting, Err(EINVAL), "MSG_COPY that waits");
    let odd = receive(id, 0, MSG_COPY | MSG_EXCEPT);
    expect(odd, Err(EINVAL), "MSG_COPY with MSG_EXCEPT");

    expect(receive(id, 9, 0), is(9, ""), "the first of a kind");
    expect(receive(id, 9, 0), Err(ENOMSG), "the second of it");
    expect(receive(id, 5, MSG_EXCEPT), is(3, "bb"), "any but a kind");
    expect(receive(id, -4, 0), is(1, "eeeee"), "the lowest kind");
    let long = |flags| receive_with(id, 3, 2, IPC_NOWAIT | flags);
    expect(long(0), Err(E2BIG), "a long message");
    expect(long(MSG_NOERROR), is(3, "dd"), "a long message, cut");
    expect(receive(id, -4, 0), Err(ENOMSG), "what is not that low");
    expect(receive(id, 0, 0), is(5, "a"), "the first");
    expect(receive(id, 0, 0), Err(ENOMSG), "an empty queue");
    let queue = must(stat(id), "IPC_STAT");
    expect((queue.messages, queue.bytes), (0, 0), "what is left");
    expect(queue.receiver, std::process::id() as i32, "who received");

    for kind in [0, -1] {
        expect(send_with(id, kind, b"x", 0), Err(EINVAL), "an odd kind");
    }
    let args = [id as u64, 0, 1, 0];
    expect(call(Sys::msgsnd, args), Err(EFAULT), "msgsnd of nothing");
    let message = Message {
        kind: 1,
        data: [0; 8192],
    };
    let args = [id as u64, &raw const message as u64, 8193, 0];
    expect(call(Sys::msgsnd, args), Err(EINVAL), "a long msgsnd");
    expect(receive_with(id, 0, u64::MAX, 0), Err(EINVAL), "an odd size");
    remove(id);
}

fn waiting() {
    let id = create();
    let child = sys::spawn(|| {
        expect(
            receive_with(id, 7, 10, 0),
            is(7, "late"),
            "a message to come",
        );
        0
    });
    until_asleep(child);
    send(id, 6, "other");
    send(id, 7, "late");
    expect_success(child, "a receiver that waits");
    expect(receive(id, 0, 0), is(6, "other"), "what is left");

    // A queue is full when its bytes are.
    let block = [b'x'; 8192];
    for _ in 0..2 {
        must(send_with(id, 1, &block, IPC_NOWAIT), "msgsnd");
    }
    expect(
        send_with(id, 2, b"y", IPC_NOWAIT),
        Err(EAGAIN),
        "a full queue",
    );
    let child = sys::spawn(|| send_with(id, 2, b"y", 0).err().unwrap_or(0));
    until_asleep(child);
    expect(must(stat(id), "IPC_STAT").messages, 2, "a full queue");
    expect(receive(id, 2, 0), Err(ENOMSG), "a message without room");
    must(receive(id, 0, 0), "msgrcv");
    expect_end(child, 0, "a sender that waits");
    expect(receive(id, 2, 0), is(2, "y"), "what it sent");
    must(receive(id, 0, 0), "msgrcv");

    // It also takes no more messages than bytes.
    let mut queue = must(stat(id), "IPC_STAT");
    queue.room = 2;
    must(control(id, IPC_SET, &raw const queue as u64), "IPC_SET");
    for _ in 0..2 {
        send(id, 1, "");
    }
    expect(send_with(id, 1, b"", IPC_NOWAIT), Err(EAGAIN), "many small");
    let child = sys::spawn(|| send_with(id, 2, b"z", 0).err().unwrap_or(0));
    until_asleep(child);
    queue.room = 3;
    must(control(id, IPC_SET, &raw const queue as u64), "IPC_SET");
    expect_end(child, 0, "a sender when there is more room");

    catch(SIGUSR1, SA_RESTART);
    let receiver = || sys::spawn(|| receive_with(id, 50, 10, 0).err().unwrap_or(0));
    let interrupted = receiver();
    interrupt(interrupted, SIGUSR1);
    expect_end(interrupted, EINTR, "msgrcv when a handler runs");
    let sender = sys::spawn(|| send_with(id, 2, b"zzzz", 0).err().unwrap_or(0));
    let receiver = receiver();
    until_asleep(sender);
    until_asleep(receiver);
    remove(id);
    expect_end(sender, EIDRM, "msgsnd to a queue that goes");
    expect_end(receiver, EIDRM, "msgrcv from a queue that goes");
}

/// Whoever waits for a queue that goes hears of that also if it goes right after
/// all programs stood still for a moment.
fn a_queue_that_goes() {
    const LONGEST: [u8; 8192] = [b'x'; 8192];
    let error = |outcome: Result<(), i32>| outcome.err().unwrap_or(0);
    for _ in 0..30 {
        let id = create();
        for _ in 0..2 {
            must(send_with(id, 1, &LONGEST, IPC_NOWAIT), "msgsnd");
        }
        let sender = sys::spawn(|| error(send_with(id, 1, b"more", 0).map(drop)));
        let receiver = sys::spawn(|| error(receive_with(id, 2, 10, 0).map(drop)));
        until_asleep(sender);
        until_asleep(receiver);
        look_for_a_rest();
        remove(id);
        expect_end(sender, EIDRM, "msgsnd to one that goes at once");
        expect_end(receiver, EIDRM, "msgrcv from one that goes at once");
    }
}

fn permissions() {
    let id = must(get(KEY, IPC_CREAT | 0o602), "msgget");
    isolated(|| {
        become_user(USER, GROUP, &[]);
        expect(get(KEY, 0o600), Err(EACCES), "msgget for more");
        send(id, 1, "x");
        expect(receive(id, 0, 0), Err(EACCES), "msgrcv");
        expect(stat(id).map(|_| ()), Err(EACCES), "IPC_STAT");
        expect(control(id, IPC_RMID, 0), Err(EPERM), "IPC_RMID");
        let mut queue = Queue::default();
        let found = control(id & 0x7fff, MSG_STAT_ANY, &raw mut queue as u64);
        expect((found, queue.messages), (Ok(id as u64), 1), "MSG_STAT_ANY");
    });
    let mut queue = must(stat(id), "IPC_STAT");
    (queue.perm.uid, queue.room) = (USER, 20000);
    must(control(id, IPC_SET, &raw const queue as u64), "IPC_SET");
    expect(must(stat(id), "IPC_STAT").room, 20000, "its room");
    isolated(|| {
        become_user(USER, GROUP, &[]);
        let set = control(id, IPC_SET, &raw const queue as u64);
        expect(set, Err(EPERM), "more room than others have");
        queue.room = 100;
        must(control(id, IPC_SET, &raw const queue as u64), "IPC_SET");
        expect(receive(id, 0, 0), is(1, "x"), "msgrcv by the owner");
        remove(id);
    });
}

/// Who waits needs the permission again once `IPC_SET` changed the queue.
fn permissions_of_who_waits() {
    let id = must(get(IPC_PRIVATE, 0o606), "msgget");
    let set = |mode, room| {
        let mut queue = must(stat(id), "IPC_STAT");
        (queue.perm.mode, queue.room) = (mode, room);
        must(control(id, IPC_SET, &raw const queue as u64), "IPC_SET");
    };
    let receiver = || {
        let child = sys::spawn(|| {
            become_user(USER, GROUP, &[]);
            receive_with(id, 7, 10, 0).err().unwrap_or(0)
        });
        until_asleep(child);
        child
    };
    let allowed = receiver();
    set(0o606, 16384);
    send(id, 7, "for others");
    expect_end(allowed, 0, "a receiver that still may");
    let excluded = receiver();
    set(0o600, 16384);
    // It ends without a message. On Linux one that comes before it runs still
    // goes to it.
    expect_end(excluded, EACCES, "a receiver that may not any more");

    set(0o606, 16384);
    let block = [b'x'; 8192];
    for _ in 0..2 {
        must(send_with(id, 1, &block, IPC_NOWAIT), "msgsnd");
    }
    let sender = sys::spawn(|| {
        become_user(USER, GROUP, &[]);
        send_with(id, 2, b"y", 0).err().unwrap_or(0)
    });
    until_asleep(sender);
    // A sender only wakes when there is room for its message.
    set(0o600, 20000);
    expect_end(sender, EACCES, "a sender that may not any more");
    expect(must(stat(id), "IPC_STAT").messages, 2, "what was sent");
    remove(id);
}

fn lists_and_limits() {
    let mut info = [0i32; 8];
    let buf = info.as_mut_ptr() as u64;
    must(control(0, IPC_INFO, buf), "IPC_INFO");
    let want = [512000, 16384, 8192, 16384, 32000, 16, 16384];
    expect(&info[..7], &want, "IPC_INFO");
    expect(info[7] & 0xffff, 0xffff, "the segments of IPC_INFO");
    must(control(0, MSG_INFO, buf), "MSG_INFO");
    let before = info;
    let id = must(get(KEY, IPC_CREAT | 0o620), "msgget");
    send(id, 1, "abc");
    send(id, 2, "de");
    let highest = must(control(0, MSG_INFO, buf), "MSG_INFO");
    let grown = [0, 1, 6].map(|at| info[at] - before[at]);
    expect(grown, [1, 2, 5], "MSG_INFO");
    let mut seen = false;
    for index in 0..=highest as i32 {
        let mut queue = Queue::default();
        let found = control(index, MSG_STAT, &raw mut queue as u64);
        seen |= found == Ok(id as u64) && queue.perm.key == KEY;
    }
    expect(seen, true, "the queue among all");

    let columns = columns("msg");
    let want = "       key      msqid perms      cbytes       qnum lspid lrpid   uid   gid  cuid  \
                cgid      stime      rtime      ctime";
    expect(columns.as_str(), want, "the columns of /proc/sysvipc/msg");
    let row = row("msg", id).unwrap_or_else(|| fail("/proc/sysvipc/msg lacks the queue"));
    let me = u64::from(std::process::id());
    let want = [KEY as u64, id as u64, 0o620, 5, 2, me, 0, 0, 0, 0, 0];
    expect(&row[..11], &want, "the queue in /proc/sysvipc/msg");

    with_limit("kernel/msgmax", "4", || {
        expect(send_with(id, 1, b"12345", 0), Err(EINVAL), "msgmax");
    });
    with_limit("kernel/msgmni", &info[0].to_string(), || {
        expect(get(IPC_PRIVATE, 0), Err(ENOSPC), "msgmni");
    });
    with_limit("kernel/msgmnb", "77", || {
        let id = create();
        expect(must(stat(id), "IPC_STAT").room, 77, "msgmnb");
        remove(id);
    });
    remove(id);
}

fn main() {
    if !std::fs::exists("/proc/sysvipc/msg").unwrap_or(false) {
        skip("the kernel has no System V IPC");
    }
    keys_name_queues();
    messages_by_kind();
    isolated(waiting);
    a_queue_that_goes();
    permissions();
    permissions_of_who_waits();
    lists_and_limits();
}
