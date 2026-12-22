// standalone: Executes a copy of itself.
//! POSIX message queues: names, rooms and permissions, the order of the
//! messages, what ends a wait, readiness, notification, the `mqueue`
//! filesystem, and limits.

use std::ffi::{c_int, c_void};
use std::fs;
use std::io::{self, Read};
use std::os::fd::FromRawFd;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use cases::ev::{epoll_add, epoll_create1, epoll_events, EPOLLIN, EPOLLOUT};
use cases::identity::{become_user, expect, isolated, must, GROUP, USER};
use cases::ipc::*;
use cases::raw::{
    at, call, text, Sys, EACCES, EAGAIN, EBADF, EBUSY, EEXIST, EFAULT, EINTR, EINVAL, EMFILE,
    EMSGSIZE, ENOENT, ENOSPC, ENOSYS, ETIMEDOUT,
};
use cases::signals::{self, SI_MESGQ};
use cases::sys::{self, SA_RESTART, SIGTERM, SIGUSR1};
use cases::{fail, skip};

const RDONLY: u64 = 0;
const WRONLY: u64 = 1;
const RDWR: u64 = 2;
const CREAT: u64 = 0o100;
const EXCL: u64 = 0o200;
const NONBLOCK: u64 = 0o4000;

const NAME: &str = "epitaph-test";

/// The argument that has this program wait for a signal.
const WAIT: &str = "wait";

/// `struct mq_attr`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Attr {
    flags: i64,
    messages: i64,
    size: i64,
    held: i64,
    reserved: [i64; 4],
}

fn attr(messages: i64, size: i64) -> Attr {
    Attr {
        messages,
        size,
        ..Attr::default()
    }
}

fn open_with(name: &str, flags: u64, mode: u64, attr: Option<Attr>) -> Result<i32, i32> {
    let name = text(name);
    let attr = attr.as_ref().map_or(0, |attr| &raw const *attr as u64);
    call(Sys::mq_open, [at(&name), flags, mode, attr]).map(|fd| fd as i32)
}

fn open(flags: u64) -> Result<i32, i32> {
    open_with(NAME, flags, 0, None)
}

/// A new queue for `messages` of 16 bytes that does not block.
fn create(messages: i64) -> i32 {
    let flags = RDWR | CREAT | EXCL | NONBLOCK;
    let queue = open_with(NAME, flags, 0o600, Some(attr(messages, 16)));
    must(queue, "mq_open of a new queue")
}

fn unlink(name: &str) -> Result<u64, i32> {
    let name = text(name);
    call(Sys::mq_unlink, [at(&name)])
}

fn close(queue: i32) {
    // SAFETY: only the test uses the descriptor.
    unsafe { sys::close(queue) };
}

/// Gives up the only descriptor of the queue, and its name.
fn remove(queue: i32) {
    close(queue);
    must(unlink(NAME), "mq_unlink");
}

fn send_by(queue: i32, data: &[u8], priority: u64, time: Option<[i64; 2]>) -> Result<u64, i32> {
    let time = time.as_ref().map_or(0, |time| time.as_ptr() as u64);
    let data = [data.as_ptr() as u64, data.len() as u64];
    let args = [queue as u64, data[0], data[1], priority, time];
    call(Sys::mq_timedsend, args)
}

fn send(queue: i32, data: &str, priority: u64) {
    must(
        send_by(queue, data.as_bytes(), priority, None),
        "mq_timedsend",
    );
}

fn receive_by(queue: i32, time: Option<[i64; 2]>) -> Result<(String, u32), i32> {
    let mut data = [0u8; 8192];
    let mut priority = u32::MAX;
    let time = time.as_ref().map_or(0, |time| time.as_ptr() as u64);
    let args = [
        queue as u64,
        data.as_mut_ptr() as u64,
        data.len() as u64,
        &raw mut priority as u64,
        time,
    ];
    let len = call(Sys::mq_timedreceive, args)?;
    let data = String::from_utf8_lossy(&data[..len as usize]);
    Ok((data.into_owned(), priority))
}

fn receive(queue: i32) -> Result<(String, u32), i32> {
    receive_by(queue, None)
}

fn got(data: &str, priority: u32) -> Result<(String, u32), i32> {
    Ok((data.to_string(), priority))
}

fn change(queue: i32, new: Option<Attr>) -> Result<Attr, i32> {
    let mut old = Attr::default();
    let new = new.as_ref().map_or(0, |new| &raw const *new as u64);
    let args = [queue as u64, new, &raw mut old as u64];
    call(Sys::mq_getsetattr, args).map(|_| old)
}

fn set_blocking(queue: i32) {
    must(change(queue, Some(attr(0, 0))), "mq_setattr");
}

fn names_and_rooms() {
    expect(open(RDWR), Err(ENOENT), "a name nobody made");
    expect(unlink(NAME), Err(ENOENT), "mq_unlink of it");
    for (name, errno) in [
        ("", ENOENT),
        ("a/b", EACCES),
        ("/a", EACCES),
        ("..", EACCES),
    ] {
        let opened = open_with(name, RDWR | CREAT, 0o600, None);
        expect(opened, Err(errno), &format!("the name {name:?}"));
    }
    for (messages, size) in [(0, 1), (1, 0), (-1, 8), (65537, 1), (1, (16 << 20) + 1)] {
        let room = Some(attr(messages, size));
        let opened = open_with(NAME, RDWR | CREAT, 0o600, room);
        expect(opened, Err(EINVAL), &format!("{messages} of {size}"));
    }
    expect(open(RDWR), Err(ENOENT), "after queues without room");

    let queue = must(open_with(NAME, RDWR | CREAT, 0o600, None), "mq_open");
    let usual = attr(10, 8192);
    expect(change(queue, None), Ok(usual), "the usual room");
    let cloexec = must(call(Sys::fcntl, [queue as u64, 1]), "F_GETFD");
    expect(cloexec, 1, "FD_CLOEXEC");
    let other = must(
        open_with(NAME, RDWR | CREAT, 0, Some(attr(1, 1))),
        "another",
    );
    expect(
        change(other, None),
        Ok(usual),
        "the room of one that was there",
    );
    expect(open(RDWR | CREAT | EXCL), Err(EEXIST), "O_EXCL");
    expect(open(3), Err(EINVAL), "an access mode there is not");

    // The flag is that of the description.
    let unset = Attr {
        flags: NONBLOCK as i64,
        ..usual
    };
    expect(change(queue, Some(unset)), Ok(usual), "mq_setattr");
    expect(change(queue, None), Ok(unset), "what it set");
    expect(change(other, None), Ok(usual), "the other's flags");
    let wrong = Attr { flags: 1, ..usual };
    expect(change(queue, Some(wrong)), Err(EINVAL), "another flag");
    expect(change(0, None), Err(EBADF), "mq_getattr of no queue");

    // A queue lives on without its name.
    must(unlink(NAME), "mq_unlink");
    send(queue, "left", 0);
    expect(receive(other), got("left", 0), "a queue without a name");
    close(queue);
    close(other);
}

fn messages() {
    let queue = create(4);
    for (data, priority) in [("low", 0), ("first", 9), ("", 32767), ("second", 9)] {
        send(queue, data, priority);
    }
    expect(send_by(queue, b"", 0, None), Err(EAGAIN), "a full queue");
    let held = must(change(queue, None), "mq_getattr").held;
    expect(held, 4, "mq_curmsgs");
    expect(receive(queue), got("", 32767), "the highest");
    expect(receive(queue), got("first", 9), "the older of two");
    expect(receive(queue), got("second", 9), "the younger of two");
    expect(receive(queue), got("low", 0), "the lowest");
    expect(receive(queue), Err(EAGAIN), "an empty queue");

    let wrong = send_by(queue, b"", 32768, None);
    expect(wrong, Err(EINVAL), "a priority there is not");
    let long = send_by(queue, &[0; 17], 0, None);
    expect(long, Err(EMSGSIZE), "a long message");
    let args = [queue as u64, 8, 8, 0, 0];
    expect(call(Sys::mq_timedsend, args), Err(EFAULT), "no data");
    let mut short = [0u8; 15];
    let args = [queue as u64, short.as_mut_ptr() as u64, 15, 0, 0];
    let received = call(Sys::mq_timedreceive, args);
    expect(received, Err(EMSGSIZE), "a short buffer");

    let sender = must(open(WRONLY | NONBLOCK), "O_WRONLY");
    let receiver = must(open(RDONLY | NONBLOCK), "O_RDONLY");
    expect(receive(sender), Err(EBADF), "receiving to send");
    let sent = send_by(receiver, b"", 0, None);
    expect(sent, Err(EBADF), "sending to receive");
    send(sender, "over", 1);
    expect(receive(receiver), got("over", 1), "from one to the other");
    expect(receive(0), Err(EBADF), "no queue");
    close(sender);
    close(receiver);
    remove(queue);
}

/// The wall clock and `after` it.
fn wall(after: Duration) -> Option<[i64; 2]> {
    let now = SystemTime::now().duration_since(UNIX_EPOCH);
    let time = now.unwrap_or_default() + after;
    Some([time.as_secs() as i64, time.subsec_nanos().into()])
}

fn waiting() {
    let queue = create(1);
    set_blocking(queue);
    let past = Some([1, 0]);
    expect(receive_by(queue, past), Err(ETIMEDOUT), "a time long ago");
    let soon = wall(Duration::from_millis(2));
    expect(receive_by(queue, soon), Err(ETIMEDOUT), "a time that comes");
    for wrong in [[-1, 0], [0, 1_000_000_000]] {
        let received = receive_by(queue, Some(wrong));
        expect(received, Err(EINVAL), "a time there is not");
    }

    let receiver = sys::spawn(|| {
        expect(receive(queue), got("one", 1), "a wait for a message");
        expect(receive(queue), got("two", 2), "another");
        0
    });
    until_asleep(receiver);
    send(queue, "one", 1);
    send(queue, "two", 2);
    expect_success(receiver, "the receiver");

    send(queue, "full", 0);
    expect(send_by(queue, b"", 0, past), Err(ETIMEDOUT), "no room");
    let sender = sys::spawn(|| {
        send(queue, "late", 5);
        0
    });
    until_asleep(sender);
    expect(receive(queue), got("full", 0), "the message in the way");
    expect_success(sender, "the sender");
    expect(receive(queue), got("late", 5), "the message that waited");

    for (flags, want) in [(0, Err(EINTR)), (SA_RESTART, got("again", 0))] {
        let caught = sys::spawn(|| {
            catch(SIGUSR1, flags);
            expect(receive(queue), want, "a wait a signal comes into");
            0
        });
        interrupt(caught, SIGUSR1);
        if flags == SA_RESTART {
            send(queue, "again", 0);
        }
        expect_success(caught, "the interrupted receiver");
    }
    remove(queue);
}

fn readiness() {
    let queue = create(1);
    // SAFETY: a plain system call.
    let epoll = unsafe { epoll_create1(0) };
    epoll_add(epoll, queue, EPOLLIN | EPOLLOUT, 7);
    expect(epoll_events(epoll, 0), vec![(EPOLLOUT, 7)], "an empty one");
    send(queue, "x", 0);
    expect(epoll_events(epoll, 0), vec![(EPOLLIN, 7)], "a full one");
    expect(receive(queue), got("x", 0), "the message");

    let watcher = sys::spawn(|| {
        // SAFETY: a plain system call.
        let epoll = unsafe { epoll_create1(0) };
        epoll_add(epoll, queue, EPOLLIN, 1);
        expect(epoll_events(epoll, 20_000), vec![(EPOLLIN, 1)], "a wait");
        0
    });
    until_asleep(watcher);
    send(queue, "y", 0);
    expect_success(watcher, "the watcher");
    close(epoll);
    remove(queue);
}

/// `struct sigevent`.
#[repr(C)]
#[derive(Clone, Copy)]
struct Event {
    value: u64,
    signal: i32,
    kind: i32,
    function: Option<extern "C" fn(u64)>,
    attributes: u64,
    pad: [u64; 4],
}

const SIGNAL: i32 = 0;
const NONE: i32 = 1;
const THREAD: i32 = 2;

fn event(kind: i32, signal: i32) -> Event {
    Event {
        value: 0x1234_5678_9abc,
        signal,
        kind,
        function: None,
        attributes: 0,
        pad: [0; 4],
    }
}

fn notify(queue: i32, event: Option<Event>) -> Result<u64, i32> {
    let event = event.as_ref().map_or(0, |event| &raw const *event as u64);
    call(Sys::mq_notify, [queue as u64, event])
}

fn notification() {
    signals::block(&[SIGUSR1]);
    let queue = create(4);
    let signal = Some(event(SIGNAL, SIGUSR1));
    must(notify(queue, signal), "mq_notify");
    expect(notify(queue, signal), Err(EBUSY), "to ask again");
    expect_success(
        sys::spawn(|| {
            expect(notify(queue, signal), Err(EBUSY), "another process");
            must(notify(queue, None), "another taking nothing back");
            send(queue, "news", 0);
            i32::from(std::process::id() == 0)
        }),
        "the sender",
    );
    let taken = signals::take(SIGUSR1);
    expect(taken.code, SI_MESGQ, "si_code");
    expect(taken.value, 0x1234_5678_9abc, "si_value");
    expect(taken.second, 0, "si_uid");
    if taken.first <= 1 || taken.first == std::process::id() as i32 {
        fail(format!("si_pid is {}", taken.first));
    }

    // Once told, a process has to ask again, and only a message in an empty
    // queue is news.
    must(notify(queue, signal), "mq_notify after one");
    send(queue, "no news", 0);
    expect(
        signals::pending(SIGUSR1),
        false,
        "a queue that was not empty",
    );
    while receive(queue).is_ok() {}
    send(queue, "news", 0);
    expect(signals::pending(SIGUSR1), true, "news");
    signals::take(SIGUSR1);
    expect(receive(queue), got("news", 0), "the news");

    // A receiver who waits gets the message instead.
    must(notify(queue, signal), "mq_notify before a wait");
    let receiver = sys::spawn(|| {
        set_blocking(queue);
        expect(receive(queue), got("taken", 0), "the waiting receiver");
        0
    });
    until_asleep(receiver);
    send(queue, "taken", 0);
    expect_success(receiver, "the receiver");
    expect(
        signals::pending(SIGUSR1),
        false,
        "a message someone waited for",
    );

    must(notify(queue, None), "taking it back");
    must(notify(queue, Some(event(NONE, 0))), "SIGEV_NONE");
    // Closing any descriptor of the queue takes it back too.
    close(must(open(RDONLY), "another descriptor"));
    must(notify(queue, signal), "after a close");
    must(notify(queue, None), "taking it back again");
    for wrong in [event(SIGNAL, 65), event(9, 0)] {
        expect(notify(queue, Some(wrong)), Err(EINVAL), "a wrong event");
    }
    expect(notify(0, signal), Err(EBADF), "mq_notify of no queue");
    remove(queue);
}

/// The program that asked is told, and not another one that its process runs.
fn notification_after_exec() {
    const F_SETFD: u64 = 2;
    let queue = create(1);
    let child = sys::spawn(|| {
        must(notify(queue, Some(event(SIGNAL, SIGUSR1))), "mq_notify");
        // Closing the queue would take it back.
        must(call(Sys::fcntl, [queue as u64, F_SETFD, 0]), "F_SETFD");
        let (program, argument) = (text("/proc/self/exe"), text(WAIT));
        let argv = [at(&program), at(&argument), 0];
        let envp = [0u64];
        let args = [at(&program), argv.as_ptr() as u64, envp.as_ptr() as u64];
        call(Sys::execve, args).unwrap_err()
    });
    until("the program running", || {
        fs::read_to_string(format!("/proc/{child}/cmdline"))
            .is_ok_and(|line| line.ends_with(&format!("{WAIT}\0")))
    });
    send(queue, "x", 0);
    // Of two signals that wait, the one with the lower number comes first.
    // SAFETY: a plain system call.
    unsafe { sys::kill(child, SIGTERM) };
    let ended_by = sys::term_signal(sys::wait(child));
    expect(ended_by, Some(SIGTERM), "what ended the program");
    remove(queue);
}

static CALLED_WITH: AtomicU64 = AtomicU64::new(0);

/// The C library starts a thread for each message it is told of.
fn notification_by_thread() {
    extern "C" {
        fn mq_notify(queue: c_int, event: *const c_void) -> c_int;
    }
    extern "C" fn called(value: u64) {
        CALLED_WITH.store(value, Ordering::Release);
    }
    let queue = create(1);
    let event = Event {
        function: Some(called),
        ..event(THREAD, 0)
    };
    // SAFETY: the event is a `struct sigevent`, which the call only reads.
    let asked = unsafe { mq_notify(queue, (&raw const event).cast()) };
    if asked != 0 {
        let err = io::Error::last_os_error();
        fail(format!("mq_notify of the C library: {err}"));
    }
    send(queue, "x", 0);
    until("the thread of the C library", || {
        CALLED_WITH.load(Ordering::Acquire) == event.value
    });
    remove(queue);
}

fn filesystem() {
    let dir = format!("/tmp/mqueue-{}", std::process::id());
    let made = fs::create_dir(&dir);
    made.unwrap_or_else(|err| fail(format!("{dir}: {err}")));
    let (kind, target) = (text("mqueue"), text(&dir));
    let args = [at(&kind), at(&target), at(&kind), 0, 0];
    must(call(Sys::mount, args), "mount of mqueue");
    let about = fs::metadata(&dir).unwrap_or_else(|err| fail(err));
    expect(about.permissions().mode(), 0o41777, "the directory's mode");

    let queue = create(4);
    let path = format!("{dir}/{NAME}");
    let about = fs::metadata(&path).unwrap_or_else(|err| fail(err));
    let seen = (about.permissions().mode(), about.len(), about.nlink());
    expect(seen, (0o100600, 80, 1), "the queue as a file");
    let read = || fs::read_to_string(&path).unwrap_or_else(|err| fail(err));
    let empty = "QSIZE:0          NOTIFY:0     SIGNO:0     NOTIFY_PID:0     \n";
    expect(read().as_str(), empty, "an empty queue");
    send(queue, "abcde", 0);
    send(queue, "fgh", 2);
    must(notify(queue, Some(event(SIGNAL, SIGUSR1))), "mq_notify");
    let pid = std::process::id();
    let told = format!("QSIZE:8          NOTIFY:0     SIGNO:10    NOTIFY_PID:{pid:<6}\n");
    expect(read(), told, "a queue somebody watches");

    // A descriptor of the file is one of the queue.
    let mut file = fs::File::open(&path).unwrap_or_else(|err| fail(err));
    let mut start = [0; 8];
    let read = file.read_exact(&mut start);
    read.unwrap_or_else(|err| fail(err));
    expect(&start, b"QSIZE:8 ", "the start of the file");
    let fd = std::os::fd::IntoRawFd::into_raw_fd(file);
    expect(receive(fd), got("fgh", 2), "a message through the file");
    // SAFETY: the descriptor has no other owner.
    drop(unsafe { fs::File::from_raw_fd(fd) });

    let listed: Vec<_> = fs::read_dir(&dir)
        .unwrap_or_else(|err| fail(err))
        .filter_map(|entry| entry.ok()?.file_name().into_string().ok())
        .collect();
    expect(listed.iter().any(|name| name == NAME), true, "the listing");
    let removed = fs::remove_file(&path);
    removed.unwrap_or_else(|err| fail(err));
    expect(open(RDWR), Err(ENOENT), "a queue whose file is gone");
    close(queue);

    // Any new file there is a queue.
    fs::File::create(&path).unwrap_or_else(|err| fail(err));
    let queue = must(open(RDWR), "a queue made as a file");
    expect(change(queue, None), Ok(attr(10, 8192)), "its room");
    remove(queue);
    expect(fs::exists(&path).unwrap_or(true), false, "its file");
    must(call(Sys::umount2, [at(&target), 0]), "umount");
    let _ = fs::remove_dir(&dir);
}

fn permissions() {
    let queue = create(1);
    let user = || become_user(USER, GROUP, &[GROUP]);
    isolated(|| {
        user();
        expect(open(RDONLY), Err(EACCES), "another's queue");
        // EACCES is what the C library says; the kernel says EPERM.
        expect(unlink(NAME).is_err(), true, "mq_unlink of it");
        let own = "epitaph-own";
        let own_queue = open_with(own, RDWR | CREAT, 0, None);
        let own_queue = must(own_queue, "a queue without permissions");
        send(own_queue, "mine", 0);
        let reopened = open_with(own, RDONLY, 0, None);
        expect(reopened, Err(EACCES), "opening it again");
        must(unlink(own), "mq_unlink of an own queue");
        for (messages, size) in [(11, 1), (1, 8193)] {
            let room = Some(attr(messages, size));
            let opened = open_with(own, RDWR | CREAT, 0o600, room);
            expect(opened, Err(EINVAL), "more room than the limits");
        }
    });
    close(queue);
    must(unlink(NAME), "mq_unlink");
}

fn limits() {
    isolated(|| {
        let limit = [0u64; 2];
        must(
            call(Sys::prlimit64, [0, 7, limit.as_ptr() as u64, 0]),
            "no descriptors",
        );
        expect(open(RDWR | CREAT), Err(EMFILE), "no room for a descriptor");
    });
    expect(open(RDONLY), Err(ENOENT), "no queue left by a failed open");
    with_limit("fs/mqueue/queues_max", "1", || {
        let queue = create(1);
        isolated(|| {
            become_user(USER, GROUP, &[GROUP]);
            expect(
                open_with("another", RDWR | CREAT, 0o600, None),
                Err(ENOSPC),
                "a full namespace",
            );
        });
        remove(queue);
    });
    const RLIMIT_MSGQUEUE: u64 = 12;
    let bytes = |limit: u64| {
        let limit = [limit, limit];
        let args = [0, RLIMIT_MSGQUEUE, limit.as_ptr() as u64, 0];
        must(call(Sys::prlimit64, args), "prlimit64");
    };
    isolated(|| {
        // Another user, whose count starts at zero.
        become_user(USER + 7, GROUP, &[GROUP]);
        let open = || open_with(NAME, RDWR | CREAT, 0o600, Some(attr(2, 16)));
        // Two messages with their two priorities.
        bytes(2 * (16 + 48 + 48) - 1);
        expect(open(), Err(EMFILE), "a byte too few");
    });
    isolated(|| {
        become_user(USER + 7, GROUP, &[GROUP]);
        bytes(2 * (16 + 48 + 48));
        remove(must(
            open_with(NAME, RDWR | CREAT, 0o600, Some(attr(2, 16))),
            "a queue that just fits",
        ));
        let queue = open_with(NAME, RDWR | CREAT, 0o600, Some(attr(2, 16)));
        remove(must(queue, "another after the first is gone"));
    });

    let room = || {
        isolated(|| {
            become_user(USER, GROUP, &[GROUP]);
            let over = open_with(NAME, RDWR | CREAT, 0o600, Some(attr(4, 1)));
            expect(over, Err(EINVAL), "more messages than msg_max");
            let queue = must(open_with(NAME, RDWR | CREAT, 0o600, None), "mq_open");
            expect(change(queue, None), Ok(attr(3, 8192)), "the room");
            remove(queue);
        });
    };
    with_limit("fs/mqueue/msg_max", "3", room);
    with_limit("fs/mqueue/msg_default", "2", || {
        with_limit("fs/mqueue/msgsize_default", "256", || {
            let queue = must(open_with(NAME, RDWR | CREAT, 0o600, None), "mq_open");
            expect(change(queue, None), Ok(attr(2, 256)), "the new usual room");
            remove(queue);
        });
    });
    with_limit("fs/mqueue/queues_max", "0", || {
        isolated(|| {
            become_user(USER, GROUP, &[GROUP]);
            let opened = open_with(NAME, RDWR | CREAT, 0o600, None);
            expect(opened, Err(ENOSPC), "more than queues_max");
        });
        remove(create(1));
    });
    let wrong = fs::write("/proc/sys/fs/mqueue/msgsize_max", "127");
    let errno = wrong.err().and_then(|err| err.raw_os_error());
    expect(errno, Some(EINVAL), "a limit that is too low");
}

fn main() {
    if std::env::args().nth(1).as_deref() == Some(WAIT) {
        loop {
            // SAFETY: a plain system call.
            unsafe { sys::pause() };
        }
    }
    if open(RDWR) == Err(ENOSYS) {
        skip("the kernel has no POSIX message queues");
    }
    names_and_rooms();
    messages();
    isolated(waiting);
    readiness();
    isolated(notification);
    notification_after_exec();
    notification_by_thread();
    filesystem();
    permissions();
    limits();
}
