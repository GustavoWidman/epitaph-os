//! Core dumps that go to a server on a Unix socket, as `core_pattern` asks
//! for with an `@`: whose socket it is, what the server learns and gets, and
//! what it may answer when the pattern has two of them.

use std::ffi::c_int;
use std::fs;
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::thread;
use std::time::Duration;

use cases::corefile::*;
use cases::identity::{expect, must};
use cases::memory::{Region, MAP_PRIVATE};
use cases::raw::{call, Sys, EINVAL};
use cases::sys;
use cases::trace::kill;

const PIPE_LIMIT: &str = "/proc/sys/kernel/core_pipe_limit";
const SOCKET: &str = "/tmp/core-socket";
const LINK: &str = "/tmp/core-socket-link";
/// More than a socket holds.
const PAGES: usize = 200;

const KERNEL: u64 = 1;
const USERSPACE: u64 = 2;
const REJECT: u64 = 4;
const WAIT: u64 = 8;
const NOBODY_KNOWS: u64 = 1 << 63;

/// More bytes than any kernel takes as an answer.
const FAR_TOO_LARGE: u32 = 1024;

const REQACK: u32 = 0;
const MINSIZE: u32 = 1;
const MAXSIZE: u32 = 2;
const UNSUPPORTED: u32 = 3;
const CONFLICTING: u32 = 4;

/// A process that has core dumps of no size as files.
fn abort() -> sys::Pid {
    sys::spawn(|| {
        limit(0);
        let memory = Region::anonymous(PAGES, MAP_PRIVATE);
        memory.number();
        end_by(SIGABRT)
    })
}

fn option(socket: &UnixStream, name: u64) -> [u32; 3] {
    const SOL_SOCKET: u64 = 1;
    let (mut value, mut len) = ([0u32; 3], 12u32);
    let (value_at, len_at) = (value.as_mut_ptr() as u64, &raw mut len as u64);
    let fd = socket.as_raw_fd() as u64;
    must(
        call(Sys::getsockopt, [fd, SOL_SOCKET, name, value_at, len_at]),
        "getsockopt",
    );
    value
}

/// What the server learns of the process from its end of the connection.
fn knows(socket: &UnixStream, pid: sys::Pid) {
    const SO_PEERCRED: u64 = 17;
    const SO_PEERPIDFD: u64 = 77;
    const PIDFD_GET_INFO: u64 = 0xc058_ff0b;
    const COREDUMP: u64 = 16 | 64 | 128;
    expect(option(socket, SO_PEERCRED), [pid as u32, 0, 0], "the peer");
    let pidfd = option(socket, SO_PEERPIDFD)[0];
    // SAFETY: the call made the descriptor.
    let pidfd = unsafe { OwnedFd::from_raw_fd(pidfd as i32) };
    let mut info = [0u64; 11];
    info[0] = COREDUMP;
    let args = [
        pidfd.as_raw_fd() as u64,
        PIDFD_GET_INFO,
        info.as_mut_ptr() as u64,
    ];
    must(call(Sys::ioctl, args), "PIDFD_GET_INFO");
    expect(info[0] & COREDUMP, COREDUMP, "what it has of a core dump");
    // It dumped core, as its user, for the signal, which kill sent.
    expect(
        (info[8], info[9] as u32),
        (1 | 4 | (SIGABRT as u64) << 32, 0),
        "the core dump",
    );
}

fn takes_core(socket: &mut UnixStream, pid: sys::Pid) {
    let mut data = Vec::new();
    socket.read_to_end(&mut data).unwrap();
    let core = CoreFile::parse(data);
    expect(core.note(NT_PRSTATUS).tid(), pid, "the process");
    let ends = core
        .segments
        .iter()
        .map(|segment| segment.offset + segment.in_file);
    expect(core.data.len() as u64, ends.max().unwrap(), "the size");
}

/// Whether `pid` is still there a moment later.
fn stays(pid: sys::Pid) -> bool {
    thread::sleep(Duration::from_millis(20));
    let mut status = 0;
    // SAFETY: the status is a local.
    unsafe { sys::waitpid(pid, &raw mut status, sys::WNOHANG) == 0 }
}

/// Core dumps that the kernel writes without a question.
fn takes(listener: &UnixListener) {
    set(PATTERN, &format!("@{SOCKET}"));
    for waits in [false, true] {
        set(PIPE_LIMIT, if waits { "1" } else { "0" });
        // More at once than the limit, which is about programs.
        let pids = [abort(), abort()];
        let mut sockets = pids.map(|_| listener.accept().unwrap().0);
        for socket in &mut sockets {
            let pid = option(socket, 17)[0] as i32;
            knows(socket, pid);
            takes_core(socket, pid);
        }
        if waits {
            expect(pids.map(stays), [true; 2], "processes wait");
        }
        drop(sockets);
        for pid in pids {
            expect(sys::wait(pid), SIGABRT | DUMPED, "a core dump to a server");
        }
    }
    set(PIPE_LIMIT, "0");
    // A server that takes no more than the start of it.
    let pid = abort();
    let (mut socket, _) = listener.accept().unwrap();
    socket.read_exact(&mut [0; 64]).unwrap();
    drop(socket);
    expect(sys::wait(pid), SIGABRT | DUMPED, "part of a core dump");
}

fn ack(size: u32, spare: u32, mask: u64) -> Vec<u8> {
    let mut bytes = [size.to_ne_bytes(), spare.to_ne_bytes()].concat();
    bytes.extend(mask.to_ne_bytes());
    bytes.resize(bytes.len().max(size as usize), 0);
    bytes
}

/// Reads the question of a process that dumps core and answers it. Returns
/// what the kernel makes of it.
fn answer(socket: &mut UnixStream, ack: &[u8]) -> u32 {
    let mut sizes = [0; 8];
    socket.read_exact(&mut sizes).unwrap();
    let sizes = [0, 4].map(|at| u32::from_ne_bytes(sizes[at..][..4].try_into().unwrap()));
    // Linux says more since 7.4, which a server may leave aside.
    let are_right = sizes.iter().all(|size| (16..FAR_TOO_LARGE).contains(size));
    expect(are_right, true, &format!("sizes of {sizes:?}"));
    let mut request = vec![0; sizes[0] as usize - 8];
    socket.read_exact(&mut request).unwrap();
    let mask = u64::from_ne_bytes(request[..8].try_into().unwrap());
    let all = KERNEL | USERSPACE | REJECT | WAIT;
    expect(mask & (all | NOBODY_KNOWS), all, "what it can do");
    socket.write_all(ack).unwrap();
    let mut mark = [0; 4];
    socket.read_exact(&mut mark).unwrap();
    u32::from_ne_bytes(mark)
}

/// Core dumps about which the server is asked.
fn asks(listener: &UnixListener) {
    set(PATTERN, &format!("@@{SOCKET}"));
    for mask in [KERNEL, USERSPACE, REJECT] {
        for waits in [0, WAIT] {
            // What the server says goes before it.
            set(PIPE_LIMIT, if waits == 0 { "1" } else { "0" });
            let pid = abort();
            let (mut socket, _) = listener.accept().unwrap();
            let mark = answer(&mut socket, &ack(16, 0, mask | waits));
            expect(mark, REQACK, "an answer");
            knows(&socket, pid);
            match mask {
                KERNEL => takes_core(&mut socket, pid),
                _ => expect(socket.read(&mut [0]).unwrap(), 0, "no core dump"),
            }
            let is_dumped = mask != REJECT;
            if waits != 0 && is_dumped {
                expect(stays(pid), true, "the process waits");
                drop(socket);
                expect(sys::wait(pid), SIGABRT | DUMPED, "one that waited");
            } else {
                let status = SIGABRT | if is_dumped { DUMPED } else { 0 };
                expect(sys::wait(pid), status, "one that did not wait");
            }
        }
    }
    set(PIPE_LIMIT, "0");
    for (bad, want) in [
        (ack(0, 0, KERNEL), MINSIZE),
        (ack(15, 0, KERNEL), MINSIZE),
        (ack(FAR_TOO_LARGE, 0, KERNEL), MAXSIZE),
        (ack(16, 0, NOBODY_KNOWS | KERNEL), UNSUPPORTED),
        (ack(16, 1, KERNEL), UNSUPPORTED),
        (ack(16, 1, KERNEL | REJECT), CONFLICTING),
        (ack(16, 0, WAIT), CONFLICTING),
        (ack(16, 0, 0), CONFLICTING),
    ] {
        let pid = abort();
        let (mut socket, _) = listener.accept().unwrap();
        let mark = answer(&mut socket, &bad);
        expect(mark, want, &format!("what becomes of {bad:?}"));
        expect(sys::wait(pid), SIGABRT, "a bad answer");
    }
    // No answer, and part of one.
    for part in [0, 3, 8] {
        let pid = abort();
        let (mut socket, _) = listener.accept().unwrap();
        socket.read_exact(&mut [0; 16]).unwrap();
        socket.write_all(&ack(16, 0, KERNEL)[..part]).unwrap();
        drop(socket);
        expect(sys::wait(pid), SIGABRT, "a server that went away");
    }
    let pid = abort();
    let (mut socket, _) = listener.accept().unwrap();
    socket.read_exact(&mut [0; 16]).unwrap();
    must(kill(pid, sys::SIGTERM), "SIGTERM");
    expect(stays(pid), true, "the process waits for an answer");
    must(kill(pid, sys::SIGKILL), "SIGKILL");
    expect(
        sys::wait(pid),
        sys::SIGKILL,
        "one that waited for an answer",
    );
}

/// Nothing of where the process is or who it is keeps it from the server.
fn reaches(listener: &UnixListener) {
    const CLONE_NEWNS: u64 = 0x2_0000;
    const CLONE_NEWNET: u64 = 0x4000_0000;
    set(PATTERN, &format!("@{SOCKET}"));
    let pid = sys::spawn(|| {
        must(call(Sys::unshare, [CLONE_NEWNS | CLONE_NEWNET]), "unshare");
        let root = cases::raw::text("/proc");
        must(call(Sys::chroot, [cases::raw::at(&root)]), "chroot");
        cases::identity::become_user(1000, 1000, &[]);
        // Another user does not make it one that nobody looks into.
        must(call(Sys::prctl, [4, 1, 0, 0, 0]), "PR_SET_DUMPABLE");
        end_by(SIGABRT)
    });
    let (mut socket, _) = listener.accept().unwrap();
    expect(option(&socket, 17), [pid as u32, 1000, 1000], "the peer");
    takes_core(&mut socket, pid);
    expect(sys::wait(pid), SIGABRT | DUMPED, "a confined process");
    let pid = sys::spawn(|| {
        must(call(Sys::prctl, [4, 0, 0, 0, 0]), "PR_SET_DUMPABLE");
        end_by(SIGABRT)
    });
    expect(sys::wait(pid), SIGABRT, "one that is not to dump core");
}

/// Servers that are not there.
fn misses() {
    let ends = |pattern: &str| -> c_int {
        set(PATTERN, pattern);
        sys::wait(abort())
    };
    for path in [LINK, "/tmp/no-such-socket", "/tmp", "/tmp/core socket"] {
        expect(ends(&format!("@{path}")), SIGABRT, path);
        expect(ends(&format!("@@{path}")), SIGABRT, path);
    }
}

/// What may be in `core_pattern`.
fn patterns() {
    let modes = fs::read_to_string("/proc/sys/kernel/core_modes").unwrap();
    expect(modes.as_str(), "file\npipe\nsocket\n", "core_modes");
    set(PATTERN, "core.%p");
    let long = |len: usize| format!("@/{}", "x".repeat(len - 1));
    let refuses = |pattern: &str| {
        let err = fs::write(PATTERN, pattern).expect_err(pattern);
        expect(err.raw_os_error(), Some(EINVAL), pattern);
        expect(get(PATTERN).as_str(), "core.%p", "the pattern");
    };
    let bad = ["@", "@@", "@x", "@@x", "@@@/x", "@/../x", "@/x/.."];
    bad.into_iter().for_each(refuses);
    refuses(&long(108));
    let child = sys::spawn(|| {
        must(call(Sys::unshare, [0x2_0000]), "CLONE_NEWNS");
        refuses("@/x");
        set(PATTERN, "core.%p");
        0
    });
    expect(sys::wait(child), 0, "another tree of files");
    for good in [&long(107), "@@/..x/%p y", "../core"] {
        set(PATTERN, good);
        expect(get(PATTERN).as_str(), good, "the pattern");
    }
}

fn main() {
    let pattern = get(PATTERN);
    let limit = get(PIPE_LIMIT);
    let clean = || {
        let _ = fs::remove_file(SOCKET);
        let _ = fs::remove_file(LINK);
    };
    clean();
    patterns();
    let listener = UnixListener::bind(SOCKET).unwrap();
    std::os::unix::fs::symlink(SOCKET, LINK).unwrap();
    takes(&listener);
    asks(&listener);
    reaches(&listener);
    misses();
    drop(listener);
    set(PATTERN, &format!("@{SOCKET}"));
    expect(sys::wait(abort()), SIGABRT, "a server that is gone");
    set(PATTERN, &pattern);
    set(PIPE_LIMIT, &limit);
    clean();
}
