//! Has programs go on under one kernel after another with what says who may do
//! what: the keys that they keep for a session, a user, a process and a thread,
//! and the calls that `seccomp` lets them make. Each looks itself whether it
//! still gets what it may have and nothing else. The first process looks whether
//! the kernel says the same of all of them, and starts the next one.

use std::fs;
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{channel, Sender};
use std::thread;
use std::time::{Duration, Instant};

use cases::filter::*;
use cases::identity::{become_user, become_user_with, expect, isolated, must, CAP_KILL};
use cases::keys::*;
use cases::raw::*;
use cases::supervise::close;
use cases::sys;
use cases::trace::{self, filter_of, ptrace, Metadata, ATTACH, DETACH, SECCOMP_GET_METADATA};
use disk::next::{self, say, Next};
use disk::stay::{self, compare, mount, Child, NODEV, NOEXEC, NOSUID};

/// How many kernels they go on under.
const KERNELS: u32 = 6;
const SOMEBODY: u32 = 1000;
const ANOTHER: u32 = 1001;
/// All that whoever has a key in a keyring may do, and nobody else anything.
const POSSESSOR_ALONE: u64 = 0x3f00_0000;
const SESSION_NAME: &str = "work";

fn main() -> ! {
    let next = Next::on_disk();
    stay::begin();
    let bare = NOSUID | NODEV | NOEXEC;
    mount("devtmpfs", "/dev", "devtmpfs", NOSUID, "");
    mount("proc", "/proc", "proc", bare, "");
    is_refused_with_a_supervisor(&next);
    let children = children();
    for number in 1..=KERNELS {
        next.load(number);
        let before = describe(&children);
        expect(next::reboot(), Ok(0), "starting the next kernel");
        next::look_at_count(number);
        compare(&before, &describe(&children));
        children.iter().for_each(Child::look);
        say(&format!("keys and limits are kept under kernel {number}"));
    }
    children.into_iter().for_each(Child::end);
    say(&format!(
        "programs kept their keys and limits under {KERNELS} kernels"
    ));
    loop {
        thread::park();
    }
}

/// What the kernel says of the limits of all children, of all keys, and of who
/// has them, once those of processes that have ended are gone.
fn describe(children: &[Child]) -> Vec<(String, String)> {
    let read = |path: &str| (path.to_string(), must(fs::read_to_string(path), path));
    let filters = children.iter().map(|child| {
        (
            format!("the filters of the one {}", child.name),
            filters(child),
        )
    });
    let filters: Vec<_> = filters.collect();
    let all = || ["/proc/keys", "/proc/key-users"].map(read).to_vec();
    let mut last = all();
    loop {
        thread::sleep(Duration::from_millis(50));
        let now = all();
        if now == last {
            return [filters, now].concat();
        }
        last = now;
    }
}

/// All filters of the first thread of `child`, with their flags.
fn filters(child: &Child) -> String {
    let pid = child.pid;
    must(ptrace(ATTACH, pid, 0, 0), "PTRACE_ATTACH");
    must(trace::wait_status(pid, 0), "its stop");
    let mut all = String::new();
    for index in 0.. {
        let len = match filter_of(pid, index, None) {
            Ok(len) => len as usize,
            // It has no more, or never had one.
            Err(ENOENT | EINVAL) => break,
            Err(why) => cases::fail(format!("PTRACE_SECCOMP_GET_FILTER: {why}")),
        };
        let mut ops = vec![Op::default(); len];
        must(filter_of(pid, index, Some(&mut ops)), "a filter");
        let mut metadata = Metadata { index, flags: 0 };
        let size = size_of::<Metadata>() as u64;
        let at = &raw mut metadata as u64;
        must(ptrace(SECCOMP_GET_METADATA, pid, size, at), "its flags");
        all += &format!("{} {ops:?}\n", std::hint::black_box(&metadata).flags);
    }
    must(ptrace(DETACH, pid, 0, 0), "PTRACE_DETACH");
    all
}

/// The listener stays behind with whoever waits for its answers.
fn is_refused_with_a_supervisor(next: &Next) {
    let child = Child::new("with a supervisor", || {
        let ops = only(Sys::getpgid, USER_NOTIF);
        let listener = must(add_filter(NEW_LISTENER, &ops), "a listener");
        move || {
            let name = must(
                fs::read_link(format!("/proc/self/fd/{listener}")),
                "its name",
            );
            expect(name.to_str(), Some("anon_inode:seccomp notify"), "its name");
        }
    });
    next.load(1);
    expect(next::reboot(), Err(EBUSY), "a supervisor");
    child.look();
    child.end();
}

fn children() -> Vec<Child> {
    let (told, tells) = must(UnixStream::pair(), "a pair");
    vec![
        Child::new("with a session that has a name", || {
            in_session(tells.into())
        }),
        Child::new("that joined it", || joined(told)),
        Child::new("with keyrings of a user", of_a_user),
        Child::new("with keyrings of its own", of_its_own),
        Child::new("with keys that nobody can use", useless),
        Child::new("with a key for some seconds", for_a_while),
        Child::new("with keyrings in keyrings", nested),
        Child::new("with more and more filters", filtered),
        Child::new("whose threads have the same filters", together),
        Child::new("that never stops asking", insists),
        Child::new("whose child may only read and write", strict),
        Child::new("that nobody answers", unanswered),
    ]
}

/// Makes a session as `runc` does, and changes its key whenever it looks.
fn in_session(tells: OwnedFd) -> impl FnMut() {
    let ring = must(join(SESSION_NAME), "joining a session");
    must(ctl(SETPERM, [ring.into(), 0x3f1b_0000, 0, 0]), "setperm");
    let key = must(add("user", "token", "secret 0", SESSION), "add_key");
    drop(tells);
    let mut round = 0;
    move || {
        expect(one(GET_KEYRING_ID, SESSION), Ok(ring), "the session");
        expect(join(SESSION_NAME), Ok(0), "joining it again");
        expect(data(key), Ok(format!("secret {round}")), "its key");
        round += 1;
        let secret = format!("secret {round}");
        expect(add("user", "token", &secret, SESSION), Ok(key), "a new one");
        // Who is not in the session has no part of it, and what a program starts
        // has.
        isolated(|| {
            expect(request("user", "token", 0), Ok(key), "a child's");
            become_user(SOMEBODY, SOMEBODY, &[]);
            expect(data(key), Ok(secret), "through the session");
            must(one(JOIN_SESSION, 0), "a new session");
            expect(data(key), Err(EACCES), "another user's key");
        });
    }
}

/// Finds the session by its name, and the same key in it.
fn joined(mut made: UnixStream) -> impl FnMut() {
    // Once there is something to join.
    must(made.read_to_end(&mut Vec::new()), "waiting for the session");
    let ring = must(join(SESSION_NAME), "joining a session");
    let key = must(request("user", "token", 0), "request_key");
    move || {
        expect(one(GET_KEYRING_ID, SESSION), Ok(ring), "the session");
        expect(request("user", "token", 0), Ok(key), "the key in it");
        let secret = must(data(key), "the key");
        expect(secret.starts_with("secret "), true, &secret);
    }
}

/// Is this user from here on, and may still tell the first process that all is
/// well.
fn become_for_good(user: u32) {
    become_user_with(user, user, &[], 1 << CAP_KILL);
}

/// Has the keyrings that all sessions of a user have together.
fn of_a_user() -> impl FnMut() {
    become_for_good(SOMEBODY);
    let user = must(one(GET_KEYRING_ID, USER), "a user's");
    let session = must(one(GET_KEYRING_ID, USER_SESSION), "a session's");
    let key = must(add("user", "mail", "open", user), "add_key");
    move || {
        for (id, ring) in [(USER, user), (USER_SESSION, session)] {
            expect(one(GET_KEYRING_ID, id), Ok(ring), "a user's keyring");
        }
        expect(listed(session), vec![user], "what is in the session's");
        expect(listed(user), vec![key], "what is in the user's");
        // One without a session gets that, and finds what the user has.
        expect(request("user", "mail", 0), Ok(key), "the user's key");
        // It counts for the user as long as it is there.
        let more = must(add("user", "more", "bytes", user), "another key");
        expect(listed(user).len(), 2, "how many there are");
        must(two(UNLINK, more, user), "unlink");
        isolated(|| expect(data(key).as_deref(), Ok("open"), "a child's"));
    }
}

/// Keyrings of the process and of two threads, which nobody else has.
fn of_its_own() -> impl FnMut() {
    let in_process = must(add("user", "process", "p", PROCESS), "add_key");
    let asks = beside(in_process);
    let own = must(add("user", "thread", "first", THREAD), "add_key");
    must(one(SET_REQKEY_KEYRING, 3), "where requests go");
    move || {
        expect(
            request("user", "process", 0),
            Ok(in_process),
            "the process's",
        );
        expect(request("user", "thread", 0), Ok(own), "the thread's");
        expect(data(own).as_deref(), Ok("first"), "its payload");
        expect(one(SET_REQKEY_KEYRING, -1), Ok(3), "where requests go");
        let (answer, answered) = channel();
        must(asks.send(answer), "asking the other thread");
        must(answered.recv(), "its answer");
        isolated(|| {
            for name in ["process", "thread"] {
                expect(request("user", name, 0), Err(ENOKEY), "a child's");
            }
        });
    }
}

/// Another thread, which looks at its keys when it is asked.
fn beside(in_process: i32) -> Sender<Sender<()>> {
    let (asks, asked) = channel::<Sender<()>>();
    let (begins, begun) = channel();
    thread::spawn(move || {
        let own = must(add("user", "thread", "second", THREAD), "add_key");
        must(begins.send(()), "telling the first thread");
        for answer in asked {
            expect(
                request("user", "process", 0),
                Ok(in_process),
                "the process's",
            );
            expect(request("user", "thread", 0), Ok(own), "the thread's");
            expect(data(own).as_deref(), Ok("second"), "its payload");
            must(answer.send(()), "an answer");
        }
    });
    must(begun.recv(), "the other thread");
    asks
}

/// Keys that are there and say why they are of no use.
fn useless() -> impl FnMut() {
    become_for_good(ANOTHER);
    must(one(JOIN_SESSION, 0), "a session");
    let revoked = must(add("user", "revoked", "x", SESSION), "add_key");
    must(one(REVOKE, revoked), "revoke");
    let logon = must(add("logon", "disk:a", "x", SESSION), "add_key");
    expect(
        request_anew("user", "nobody", SESSION),
        Err(ENOENT),
        "one that nobody makes",
    );
    let closed = must(add("keyring", "closed", "", SESSION), "a keyring");
    must(ctl(RESTRICT, [closed.into(), 0, 0, 0]), "restrict");
    let given = must(add("user", "given", "x", SESSION), "add_key");
    must(two(SETPERM, given, 0x0100_0000), "setperm");
    // The negative one says so for a minute.
    let until = Instant::now() + Duration::from_secs(50);
    move || {
        expect(data(revoked), Err(EKEYREVOKED), "a revoked key");
        expect(data(logon), Err(EOPNOTSUPP), "one for the kernel");
        expect(request("logon", "disk:a", 0), Ok(logon), "finding it");
        if Instant::now() < until {
            expect(request("user", "nobody", 0), Err(ENOKEY), "a negative key");
            let known = must(fs::read_to_string("/proc/keys"), "/proc/keys");
            let is_there = known.lines().any(|line| line.contains("user      nobody"));
            expect(is_there, true, "the negative key");
        }
        expect(
            add("user", "k", "x", closed),
            Err(EPERM),
            "a closed keyring",
        );
        expect(data(given), Err(EACCES), "a key that one may only see");
    }
}

/// A key that expires while kernels change.
fn for_a_while() -> impl FnMut() {
    const SECONDS: u64 = 8;
    must(one(JOIN_SESSION, 0), "a session");
    let short = must(add("user", "short", "x", SESSION), "add_key");
    let long = must(add("user", "long", "x", SESSION), "add_key");
    must(
        ctl(SET_TIMEOUT, [short.into(), SECONDS as i64, 0, 0]),
        "a timeout",
    );
    must(
        ctl(SET_TIMEOUT, [long.into(), 86_400 * 30, 0, 0]),
        "a timeout",
    );
    // What is left of it does not stand in the table that others compare.
    must(
        ctl(SETPERM, [short.into(), POSSESSOR_ALONE as i64, 0, 0]),
        "setperm",
    );
    let since = Instant::now();
    move || {
        let before = since.elapsed();
        let found = data(short);
        let after = since.elapsed();
        // The kernel counts whole seconds.
        if after < Duration::from_secs(SECONDS - 1) {
            expect(found.as_deref(), Ok("x"), "a key with time left");
        } else if before > Duration::from_secs(SECONDS + 1) {
            expect(found, Err(EKEYEXPIRED), "a key without");
        }
        expect(data(long).as_deref(), Ok("x"), "a key for a month");
    }
}

/// Keyrings six deep, and a key that is in two of them.
fn nested() -> impl FnMut() {
    const DEEP: usize = 6;
    must(one(JOIN_SESSION, 0), "a session");
    let first = must(one(GET_KEYRING_ID, SESSION), "the session");
    let mut rings = vec![first];
    for depth in 0..DEEP {
        let outer = rings[depth];
        let ring = add("keyring", &format!("deep {depth}"), "", outer);
        rings.push(must(ring, "a keyring"));
    }
    let deepest = rings[DEEP];
    let key = must(add("user", "buried", "x", deepest), "add_key");
    must(two(LINK, key, rings[2]), "link");
    move || {
        expect(request("user", "buried", 0), Ok(key), "the key");
        expect(listed(deepest), vec![key], "the deepest");
        expect(listed(rings[2]), vec![rings[3], key], "the other");
        expect(two(LINK, first, deepest), Err(EDEADLK), "a circle");
        // It is the same key in both.
        must(two(UNLINK, key, rings[2]), "unlink");
        expect(
            request("user", "buried", 0),
            Ok(key),
            "the key that is left",
        );
        must(two(LINK, key, rings[2]), "link");
    }
}

/// The call that filters refuse, each with another error.
fn refused() -> Result<u64, i32> {
    call(Sys::getpgid, [0])
}

fn refuse(flags: u64, error: i32) -> Result<u64, i32> {
    add_filter(flags, &only(Sys::getpgid, ERRNO | error as u32))
}

/// The answer of the newest filter counts, so they have to stay in order.
fn filtered() -> impl FnMut() {
    become_for_good(SOMEBODY);
    no_new_privs();
    let mut error = 90;
    must(refuse(FLAG_LOG, error), "a filter");
    move || {
        expect(refused(), Err(error), "the newest filter");
        isolated(|| expect(refused(), Err(error), "a child's"));
        error += 1;
        must(refuse(0, error), "one more filter");
        expect(refused(), Err(error), "one more filter");
    }
}

/// One thread gives another its new filter, which it may for as long as they
/// have the same ones.
fn together() -> impl FnMut() {
    no_new_privs();
    let mut error = 90;
    must(refuse(0, error), "a filter");
    let (asks, asked) = channel::<Sender<Result<u64, i32>>>();
    thread::spawn(move || {
        for answer in asked {
            must(answer.send(refused()), "an answer");
        }
    });
    move || {
        error += 1;
        expect(refuse(TSYNC, error), Ok(0), "a filter for all threads");
        expect(refused(), Err(error), "the filter of the first thread");
        let (answer, answered) = channel();
        must(asks.send(answer), "asking the other thread");
        let found = must(answered.recv(), "its answer");
        expect(found, Err(error), "the filter of the other thread");
    }
}

/// A thread makes a call that it may not make all the time, also while kernels
/// change.
fn insists() -> impl FnMut() {
    static TRIES: AtomicU64 = AtomicU64::new(0);
    static GOT_IT: AtomicBool = AtomicBool::new(false);
    no_new_privs();
    must(refuse(0, 99), "a filter");
    thread::spawn(|| loop {
        if refused() != Err(99) {
            GOT_IT.store(true, Ordering::Relaxed);
        }
        TRIES.fetch_add(1, Ordering::Relaxed);
    });
    || {
        let before = TRIES.load(Ordering::Relaxed);
        while TRIES.load(Ordering::Relaxed) < before + 100 {
            thread::yield_now();
        }
        let got_it = GOT_IT.load(Ordering::Relaxed);
        expect(got_it, false, "whether it got through");
    }
}

/// Has a child in strict mode, which gives back each byte, and at last does
/// what it may not do.
fn strict() -> impl FnMut() {
    const PR_SET_SECCOMP: u64 = 22;
    const SECCOMP_MODE_STRICT: u64 = 1;
    const BREAK_IT: u8 = 255;
    let (mut own, others) = must(UnixStream::pair(), "a pair");
    let child = sys::spawn(|| {
        let mode = [PR_SET_SECCOMP, SECCOMP_MODE_STRICT];
        must(call(Sys::prctl, mode), "strict mode");
        let mut byte = 0u8;
        let args = [others.as_raw_fd() as u64, &raw mut byte as u64, 1];
        loop {
            let _ = call(Sys::read, args);
            if std::hint::black_box(byte) == BREAK_IT {
                let _ = refused();
            }
            let _ = call(Sys::write, args);
        }
    });
    let mut round = 0;
    move || {
        let mut byte = [0];
        must(own.write_all(&[round]), "asking it");
        must(own.read_exact(&mut byte), "its answer");
        expect(byte, [round], "its answer");
        if u32::from(round) == KERNELS {
            must(own.write_all(&[BREAK_IT]), "asking for more");
            let end = sys::term_signal(sys::wait(child));
            expect(end, Some(sys::SIGKILL), "its end");
        }
        round += 1;
    }
}

/// Nobody has the listener of its filters open any more, so that the call
/// fails, and another filter may have one.
fn unanswered() -> impl FnMut() {
    no_new_privs();
    let ops = only(Sys::getpgid, USER_NOTIF);
    let leave_alone = move || {
        let listener = must(add_filter(NEW_LISTENER, &ops), "a listener");
        close(listener as i32);
    };
    leave_alone();
    move || {
        expect(refused(), Err(ENOSYS), "a call that nobody answers");
        leave_alone();
    }
}
