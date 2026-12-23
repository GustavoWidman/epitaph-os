//! Attributes, access control lists, locks and `ioctl` on files that a
//! program serves, what the kernel does itself when the server knows nothing
//! of them, and requests of io_uring.

use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::os::fd::AsRawFd;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};

use cases::access_lists::{self, ACCESS};
use cases::identity::{become_user, expect, isolated, GROUP, USER};
use cases::namespaces::{inside, must};
use cases::overlays::{attribute, set_attribute};
use cases::raw::*;
use cases::served::{done, honest, Answer, Hook, Server, Setup, S_IFREG};
use cases::supervise::shared;
use cases::uring::{Op, Ring, Sqe};
use fuse::proto::*;

const HERE: &str = "/tmp/fuse_requests";
const F_GETLK: u64 = 5;
const F_SETLK: u64 = 6;
const F_SETLKW: u64 = 7;
const F_RDLCK: i16 = 0;
const F_WRLCK: i16 = 1;
const F_UNLCK: i16 = 2;
const LOCK_EX: u64 = 2;
const LOCK_NB: u64 = 4;
/// `_IOWR('E', 1, u64)`
const ECHO: u64 = 0xc008_4501;
/// `_IO('E', 2)`
const PLAIN: u64 = 0x4502;
const FIGETBSZ: u64 = 2;

fn error<T>(result: std::io::Result<T>) -> Option<i32> {
    result.err().and_then(|err| err.raw_os_error())
}

fn start(flags: u64, options: &str) -> Server {
    let setup = Setup {
        flags: Setup::default().flags | flags,
        options: options.into(),
        minor: MINOR,
        ..Setup::default()
    };
    let server = Server::start(HERE, setup, honest());
    server.tree().put("file", S_IFREG | 0o600, b"text");
    server
}

fn open(server: &Server) -> File {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(server.at("file"));
    must(file, "open")
}

fn attributes(flags: u64) {
    let server = start(flags, "");
    let file = server.at("file");
    must(set_attribute(&file, "user.one", b"1"), "setxattr");
    must(set_attribute(&file, "user.two", b"22"), "setxattr");
    expect(attribute(&file, "user.two"), Ok(b"22".to_vec()), "getxattr");
    must(set_attribute(&file, "own", b"3"), "a name of no namespace");
    expect(attribute(&file, "own"), Ok(b"3".to_vec()), "its value");
    let own = text("own");
    let removed = call(Sys::removexattr, [at(&text(&file)), at(&own)]);
    must(removed, "removexattr of it");
    expect(
        attribute(&file, "user.three"),
        Err(ENODATA),
        "an attribute that is not there",
    );
    let (path, name) = (text(&file), text("user.two"));
    let get = |room: &mut [u8]| {
        let args = [
            at(&path),
            at(&name),
            room.as_mut_ptr() as u64,
            room.len() as u64,
        ];
        call(Sys::getxattr, args)
    };
    expect(get(&mut []), Ok(2), "the size of an attribute");
    expect(get(&mut [0]), Err(ERANGE), "too little room");
    let mut names = [0u8; 100];
    let args = [at(&path), names.as_mut_ptr() as u64, 100];
    let len = must(call(Sys::listxattr, args), "listxattr") as usize;
    let listed: BTreeSet<_> = names[..len].split(|&byte| byte == 0).collect();
    let want: BTreeSet<&[u8]> = [&b"user.one"[..], b"user.two", b""].into();
    expect(listed, want, "the names of the attributes");
    let value = b"x";
    let set = |how: u64| {
        call(
            Sys::setxattr,
            [at(&path), at(&name), value.as_ptr() as u64, 1, how],
        )
    };
    expect(set(1), Err(EEXIST), "XATTR_CREATE");
    must(set(2), "XATTR_REPLACE");
    must(
        call(Sys::removexattr, [at(&path), at(&name)]),
        "removexattr",
    );
    expect(
        attribute(&file, "user.two"),
        Err(ENODATA),
        "a removed attribute",
    );
    server.end();

    let server = start(flags, "");
    server.set_hook(Box::new(|call, _| {
        let is_it = call.is(Opcode::Getxattr) || call.is(Opcode::Setxattr);
        is_it.then_some(Answer::Fail(ENOSYS))
    }));
    server.forget_calls();
    for _ in 0..2 {
        expect(
            attribute(&file, "user.one"),
            Err(EOPNOTSUPP),
            "a server without attributes",
        );
        expect(
            set_attribute(&file, "user.one", b"1").err(),
            Some(EOPNOTSUPP),
            "setxattr",
        );
    }
    let asked = server.count(Opcode::Setxattr);
    expect(asked, 1, "questions that the server does not know");
    server.end();
}

/// Access control lists count where the server says that it keeps them.
fn lists() {
    let server = start(flags::POSIX_ACL, "allow_other");
    let file = server.at("file");
    let try_open = || {
        let got = shared::<1>();
        isolated(|| {
            become_user(USER, GROUP, &[]);
            let code = error(File::open(&file)).unwrap_or(0);
            got[0].store(code as u64, Ordering::Relaxed);
        });
        got[0].load(Ordering::Relaxed) as i32
    };
    expect(try_open(), EACCES, "a file of root");
    const NAMED_USER: u16 = 2;
    let list = access_lists::list(0o600, &[(NAMED_USER, 6, USER)], 6);
    must(access_lists::set(&file, ACCESS, &list), "a list");
    expect(
        server.tree().at("file").xattrs.contains_key(ACCESS),
        true,
        "the server has it",
    );
    expect(access_lists::get(&file, ACCESS), Ok(list), "the list");
    // The bits of the group say what a list may allow, and the server's part
    // is to have them do so.
    server.tree().at("file").mode = S_IFREG | 0o660;
    expect(try_open(), 0, "a file whose list names the user");
    server.end();
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Flock {
    kind: i16,
    whence: i16,
    start: i64,
    len: i64,
    pid: i32,
}

fn lock(file: &File, command: u64, kind: i16, start: i64, len: i64) -> Result<Flock, i32> {
    let mut lock = Flock {
        kind,
        whence: 0,
        start,
        len,
        pid: 0,
    };
    call(
        Sys::fcntl,
        [file.as_raw_fd() as u64, command, &raw mut lock as u64],
    )?;
    Ok(lock)
}

/// A server that keeps the locks hears of each, and says what is in the way.
fn kept_locks() {
    let server = start(flags::POSIX_LOCKS | flags::FLOCK_LOCKS, "");
    let taken: Arc<Mutex<Vec<(Opcode, LkIn)>>> = Arc::default();
    let log = taken.clone();
    let hook: Hook = Box::new(move |call, _| {
        let ops = [Opcode::Getlk, Opcode::Setlk, Opcode::Setlkw];
        let op = ops.into_iter().find(|&op| call.is(op))?;
        let how: LkIn = call.head();
        log.lock().ok()?.push((op, how));
        let answer = match op {
            Opcode::Getlk => done(&LkOut {
                lock: FileLock {
                    start: 10,
                    end: 19,
                    kind: F_WRLCK as u32,
                    pid: call.header.pid,
                },
            }),
            _ if how.lock.start == 1000 => Answer::Fail(EAGAIN),
            _ => Answer::Ok(Vec::new()),
        };
        Some(answer)
    });
    server.set_hook(hook);
    let last = || {
        let taken = must(taken.lock().map_err(|_| "poisoned"), "the log");
        taken
            .last()
            .cloned()
            .unwrap_or_else(|| cases::fail("no lock at the server"))
    };
    let file = open(&server);
    must(lock(&file, F_SETLK, F_WRLCK, 5, 10), "F_SETLK");
    let (op, how) = last();
    let pid = std::process::id();
    let want = FileLock {
        start: 5,
        end: 14,
        kind: F_WRLCK as u32,
        pid,
    };
    expect(
        (op, how.lock, how.flags),
        (Opcode::Setlk, want, 0),
        "what F_SETLK asks",
    );
    expect(how.owner != 0, true, "the owner of a lock");
    let owner = how.owner;
    must(lock(&file, F_SETLKW, F_RDLCK, 0, 0), "F_SETLKW");
    let (op, how) = last();
    expect(
        (op, how.lock.end),
        (Opcode::Setlkw, i64::MAX as u64),
        "a lock to the end",
    );
    expect(
        lock(&file, F_SETLK, F_WRLCK, 1000, 1),
        Err(EAGAIN),
        "one that is taken",
    );
    let found = must(lock(&file, F_GETLK, F_WRLCK, 0, 0), "F_GETLK");
    let got = (found.kind, found.start, found.len, found.pid);
    expect(got, (F_WRLCK, 10, 10, pid as i32), "what is in the way");
    must(lock(&file, F_SETLK, F_UNLCK, 5, 10), "an unlock");
    expect(last().1.lock.kind, F_UNLCK as u32, "what an unlock asks");

    let fd = file.as_raw_fd() as u64;
    must(flock(fd, LOCK_EX | LOCK_NB), "flock");
    let (op, how) = last();
    expect(
        (op, how.flags & LK_FLOCK),
        (Opcode::Setlk, LK_FLOCK),
        "what flock asks",
    );
    let of_file = how.owner;
    drop(file);
    let flush: FlushIn = server.wait_for(Opcode::Flush, 1).head();
    expect(flush.lock_owner, owner, "whose locks a close ends");
    let release: ReleaseIn = server.wait_for(Opcode::Release, 1).head();
    let is_unlock = release.release_flags & RELEASE_FLOCK_UNLOCK != 0;
    expect(
        (is_unlock, release.lock_owner),
        (true, of_file),
        "the end of a flock",
    );
    server.end();
}

fn flock(fd: u64, how: u64) -> Result<u64, i32> {
    call(Sys::flock, [fd, how])
}

/// Without the server the kernel keeps them itself.
fn own_locks() {
    let server = start(0, "");
    let file = open(&server);
    must(lock(&file, F_SETLK, F_WRLCK, 0, 10), "F_SETLK");
    must(flock(file.as_raw_fd() as u64, LOCK_EX), "flock");
    isolated(|| {
        let other = open(&server);
        expect(
            lock(&other, F_SETLK, F_WRLCK, 5, 10),
            Err(EAGAIN),
            "a lock in the way",
        );
        must(lock(&other, F_SETLK, F_WRLCK, 10, 10), "one beside it");
        let taken = flock(other.as_raw_fd() as u64, LOCK_EX | LOCK_NB);
        expect(taken, Err(EAGAIN), "a second flock");
    });
    let asked = [Opcode::Setlk, Opcode::Setlkw, Opcode::Getlk].map(|op| server.count(op));
    expect(asked, [0; 3], "locks that the server hears of");
    drop(file);
    server.end();
}

/// The server gets the number, the argument and the bytes that the number
/// says it reads, and gives as many as it says it writes.
fn controlled() {
    let server = start(0, "");
    server.set_hook(Box::new(|call, _| {
        call.is(Opcode::Ioctl).then(|| {
            let how: IoctlIn = call.head();
            let mut out = IoctlOut {
                result: 5,
                ..IoctlOut::default()
            }
            .to_bytes();
            match u64::from(how.cmd) {
                ECHO => {
                    let input = u64::read(&call.body[IoctlIn::SIZE..]);
                    out.extend((input.unwrap_or(0) + 1).to_ne_bytes());
                    Answer::Ok(out)
                }
                PLAIN if how.in_size + how.out_size == 0 => {
                    out[..4].copy_from_slice(&(how.arg as i32).to_ne_bytes());
                    Answer::Ok(out)
                }
                _ => Answer::Fail(ENOSYS),
            }
        })
    }));
    let file = open(&server);
    let fd = file.as_raw_fd() as u64;
    let mut value = 41u64;
    expect(
        call(Sys::ioctl, [fd, ECHO, &raw mut value as u64]),
        Ok(5),
        "ioctl",
    );
    expect(value, 42, "what it wrote");
    expect(
        call(Sys::ioctl, [fd, PLAIN, 77]),
        Ok(77),
        "ioctl with a number",
    );
    expect(
        call(Sys::ioctl, [fd, PLAIN + 1, 0]),
        Err(ENOTTY),
        "one that nobody knows",
    );
    expect(
        call(Sys::ioctl, [fd, PLAIN, 78]),
        Ok(78),
        "ioctl after that",
    );
    let mut size = 0i32;
    must(
        call(Sys::ioctl, [fd, FIGETBSZ, &raw mut size as u64]),
        "FIGETBSZ",
    );
    expect(size, 4096, "the size of a block, which the kernel knows");
    drop(file);
    server.end();
}

/// A request to a server that takes its time holds up nobody who submits.
fn submitted() {
    let server = start(0, "");
    let file = open(&server);
    let ring = Ring::new(8);
    server.set_hook(Box::new(|call, _| {
        call.is(Opcode::Read).then_some(Answer::None)
    }));
    let mut room = [0u8; 4];
    let read = Sqe::new(Op::READ, 1).on(&file).into(&mut room).off(0);
    ring.start(&[read, Sqe::nop(2)]);
    expect(ring.results(1), vec![(2, 0)], "what does not wait");
    let late = server.wait_for(Opcode::Read, 1);
    must(server.reply_after_all(&late), "an answer");
    expect(ring.results(1), vec![(1, 4)], "a read");
    expect(&room, b"text", "what it read");
    let write = Sqe::new(Op::WRITE, 3).on(&file).from(b"new").off(1);
    expect(ring.run(write), 3, "a write");
    expect(
        server.tree().at("file").data.clone(),
        b"tnew".to_vec(),
        "what it wrote",
    );
    expect(ring.run(Sqe::new(Op::FSYNC, 4).on(&file)), 0, "fsync");
    drop((ring, file));
    server.end_when_free();
}

fn copied() {
    let server = start(0, "");
    server.tree().at("file").data = (0..100_000u32).map(|i| i as u8).collect();
    must(fs::copy(server.at("file"), server.at("copy")), "a copy");
    let same = {
        let mut tree = server.tree();
        tree.at("copy").data.clone() == tree.at("file").data
    };
    expect(same, true, "a copy without help of the server");
    let file = open(&server);
    let seek = |to: u64, how: u64| call(Sys::lseek, [file.as_raw_fd() as u64, to, how]);
    expect(seek(5, 3), Ok(5), "SEEK_DATA");
    expect(seek(5, 4), Ok(100_000), "SEEK_HOLE");
    expect(seek(100_000, 3), Err(ENXIO), "SEEK_DATA at the end");
    drop(file);
    server.end();
}

fn main() {
    inside(0, || {
        attributes(0);
        attributes(flags::SETXATTR_EXT);
        lists();
        kept_locks();
        own_locks();
        controlled();
        submitted();
        copied();
    });
}
