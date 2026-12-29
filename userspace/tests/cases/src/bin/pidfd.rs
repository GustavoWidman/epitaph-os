//! Pidfds: `poll` sees the exit and the reaping of what one names, it never
//! comes to name a process that got the same pid, signals go through it
//! under the rules of `kill`, and every call that gives or takes one agrees
//! on what it is.

use std::fs;
use std::os::fd::{AsRawFd, BorrowedFd};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::mpsc;
use std::time::Duration;

use cases::ev;
use cases::handles::Handle;
use cases::identity::{become_user, expect, isolated, must};
use cases::raw::*;
use cases::supervise::*;
use cases::sys::{self, spawn};
use cases::trace::own_tid;

const ENDED: u32 = POLLIN | POLLRDNORM;
const SOL_SOCKET: u64 = 1;
const SO_PEERPIDFD: u64 = 77;
const SI_QUEUE: i32 = -1;

fn information() {
    const EXIT: u64 = 8;
    const SUPPORTED: u64 = 32;
    let (child, hold) = held(37);
    let fd = open(child);
    let ask = |size, address| {
        call(
            Sys::ioctl,
            [fd as u64, 0xc000_ff0bu64 | (size << 16), address],
        )
    };
    let mut info = [0u64; 11];
    let ptr = info.as_mut_ptr() as u64;
    expect(ask(80u64, 0), Err(EINVAL), "null information");
    expect(ask(56u64, ptr), Err(ENOTTY), "short information");
    info[0] = EXIT | SUPPORTED | (1 << 60);
    info[10] = 42;
    expect(ask(88u64, ptr), Ok(0), "extended information");
    assert_eq!(info[0], 7 | SUPPORTED);
    assert_ne!(info[1], 0);
    assert_eq!(info[2], child as u64 * 0x1_0000_0001);
    assert_eq!(info[3], u64::from(std::process::id()));
    assert_eq!(&info[4..8], &[0; 4]);
    assert_eq!(info[8..10], [0; 2]);
    assert_eq!(info[10] & 47, 47);
    assert_eq!(info[10] & 255, 255);
    for size in [64u64, 71, 72, 80, 88] {
        info[0] = 16;
        expect(ask(size, ptr), Ok(0), "dumpability");
        assert_eq!(info[0], if size < 72 { 7 } else { 23 });
        if size >= 72 {
            assert_eq!(info[8], 4);
        }
    }
    info[0] = SUPPORTED;
    info[10] = 42;
    expect(ask(80u64, ptr), Ok(0), "without the supported mask");
    assert_eq!((info[0], info[10]), (7, 42));
    close(hold);
    expect(poll(fd, POLLIN, PATIENCE), POLLIN, "zombie");
    info[0] = EXIT;
    expect(ask(64u64, ptr), Ok(0), "first ABI version");
    assert_eq!(info[0] & EXIT, 0);
    assert_eq!(info[7] >> 32, 0);
    sys::wait(child);
    info[0] = 0;
    expect(ask(80u64, ptr), Err(ESRCH), "reaped without exit request");
    info[0] = EXIT;
    expect(ask(80u64, ptr), Ok(0), "exit after reap");
    assert_eq!(info[0], 4 | EXIT);
    assert_eq!(info[7] >> 32, 37 << 8);
    close(fd);
}

fn clone_options() {
    const AUTOREAP: u64 = 1 << 34;
    const NNP: u64 = 1 << 35;
    const AUTOKILL: u64 = 1 << 36;
    let mut args = CloneArgs {
        flags: NNP,
        ..CloneArgs::fork()
    };
    let child = clone3(&args, || call(Sys::prctl, [39, 0, 0, 0, 0]).unwrap() as i32).unwrap();
    assert_eq!(sys::wait(child), 1 << 8);
    args.flags = 1 << 37;
    let child = clone3(&args, || i32::from(fs::exists("/proc").unwrap())).unwrap();
    assert_eq!(sys::wait(child), 0);
    args.flags = AUTOREAP;
    assert_eq!(clone3(&args, || 0), Err(EINVAL));
    args.exit_signal = 0;
    args.flags |= AUTOKILL;
    assert_eq!(clone3(&args, || 0), Err(EINVAL));
    let mut fd = -1i32;
    args.flags |= CLONE_PIDFD | NNP;
    args.pidfd = &raw mut fd as u64;
    let (read, write) = sys::pipe_pair();
    let child = clone3(&args, || {
        close(write);
        let _ = sys::read_to_end(read);
        0
    })
    .unwrap();
    close(read);
    let observer = open(child);
    close(fd);
    until("reaped on the last close", || {
        ready(observer, POLLIN) & POLLHUP != 0
    });
    let mut info = [0u64; 11];
    info[0] = 8;
    call(
        Sys::ioctl,
        [observer as u64, 0xc058_ff0b, info.as_mut_ptr() as u64],
    )
    .unwrap();
    assert_eq!(info[7] >> 32, sys::SIGKILL as u64);
    close(observer);
    close(write);
}

fn main() {
    clone_options();
    information();
    exits();
    isolated(process_signals);
    threads();
    reuse();
    waiting();
    signals();
    busy();
    descriptors();
    handles();
    cloning();
    peers();
}

fn open(pid: sys::Pid) -> i32 {
    must(pidfd_open(pid, 0), "pidfd_open")
}

/// A child that ends with `code` once the returned descriptor closes.
fn held(code: i32) -> (sys::Pid, i32) {
    let (read, write) = sys::pipe_pair();
    let child = spawn(|| {
        close(write);
        let _ = sys::read_to_end(read);
        code
    });
    close(read);
    (child, write)
}

fn exits() {
    let (child, hold) = held(5);
    let pidfd = open(child);
    let epoll = ev::must(unsafe { ev::epoll_create1(0) } as isize, "epoll_create1") as i32;
    ev::epoll_add(epoll, pidfd, ev::EPOLLIN, 7);
    expect(ready(pidfd, POLLIN), 0, "a running process");
    expect(ev::epoll_events(epoll, 0), vec![], "epoll before the exit");
    expect(fdinfo_pid(pidfd), child, "Pid of a running process");
    close(hold);
    expect(poll(pidfd, ENDED, PATIENCE), ENDED, "a zombie");
    expect(
        ev::epoll_events(epoll, 5000),
        vec![(1, 7)],
        "epoll at the exit",
    );
    expect(fdinfo_pid(pidfd), child, "Pid of a zombie");
    expect(pidfd_kill(pidfd, 0), Ok(0), "signal 0 to a zombie");
    sys::wait(child);
    let gone = ENDED | POLLHUP;
    expect(ready(pidfd, ENDED), gone, "a reaped process");
    expect(fdinfo_pid(pidfd), -1, "Pid of a reaped process");
    expect(
        pidfd_kill(pidfd, 0),
        Err(ESRCH),
        "signal 0 after the reaping",
    );
    expect(pidfd_open(child, 0), Err(ESRCH), "pidfd_open of nobody");
    close(epoll);
    close(pidfd);

    expect(pidfd_open(child, 1), Err(EINVAL), "an unknown flag");
    expect(pidfd_open(0, 0), Err(EINVAL), "pid 0");
    expect(pidfd_open(-1, 0), Err(EINVAL), "pid -1");
}

fn process_signals() {
    cases::signals::block(&[sys::SIGUSR1]);
    let (say, hear) = mpsc::channel();
    let (stop, stopped) = mpsc::channel::<()>();
    let thread = std::thread::spawn(move || {
        let _ = say.send(must(call(Sys::gettid, []), "gettid"));
        let _ = stopped.recv();
    });
    let tid = must(hear.recv(), "thread id");
    let mut info = [0i32; 32];
    info[2] = SI_QUEUE;
    info[6] = 123;
    let signal = sys::SIGUSR1 as u64;
    let args = [tid, signal, info.as_ptr() as u64];
    expect(call(Sys::rt_sigqueueinfo, args), Ok(0), "queue to a thread");
    expect(
        cases::signals::take(sys::SIGUSR1).value,
        123,
        "queued for the process",
    );
    expect(call(Sys::kill, [tid, signal]), Ok(0), "kill a thread");
    expect(
        cases::signals::take(sys::SIGUSR1).code,
        sys::SI_USER,
        "kill to the process",
    );
    drop(stop);
    thread.join().unwrap();
}

/// The mask and the exit code of `PIDFD_GET_INFO` that asks for `wanted`.
fn exit_info(fd: i32, wanted: u64) -> Result<(u64, u64), i32> {
    let mut info = [0u64; 11];
    info[0] = wanted;
    let args = [fd as u64, 0xc058_ff0b, info.as_mut_ptr() as u64];
    call(Sys::ioctl, args)?;
    Ok((info[0], info[7] >> 32))
}

fn threads() {
    let (say, hear) = mpsc::channel();
    let (stop, stopped) = mpsc::channel::<()>();
    let thread = std::thread::spawn(move || {
        let _ = say.send(call(Sys::gettid, []).unwrap_or(0) as sys::Pid);
        let _ = stopped.recv();
    });
    let tid = hear.recv().unwrap_or(0);
    expect(pidfd_open(tid, 0), Err(ENOENT), "a thread without the flag");
    let pidfd = must(pidfd_open(tid, PIDFD_THREAD), "PIDFD_THREAD");
    expect(fdinfo_pid(pidfd), tid, "Pid of a thread");
    expect(ready(pidfd, POLLIN), 0, "a running thread");
    expect(pidfd_kill(pidfd, 0), Ok(0), "signal 0 to a thread");
    drop(stop);
    let _ = thread.join();
    // It has ended before it is gone.
    expect(poll(pidfd, 0, PATIENCE), POLLHUP, "a thread that is gone");
    expect(ready(pidfd, ENDED), ENDED | POLLHUP, "an ended thread");
    expect(
        pidfd_kill(pidfd, 0),
        Err(ESRCH),
        "signal to an ended thread",
    );
    expect(fdinfo_pid(pidfd), -1, "Pid of an ended thread");
    expect(exit_info(pidfd, 0), Err(ESRCH), "an ended thread's owner");
    expect(exit_info(pidfd, 8), Ok((4 | 8, 0)), "how a thread ended");
    close(pidfd);

    let child = spawn(|| {
        let (say, hear) = mpsc::channel();
        std::thread::spawn(move || {
            let _ = say.send(must(pidfd_open(own_tid(), PIDFD_THREAD), "PIDFD_THREAD"));
            let _ = call(Sys::exit, [5]);
        });
        let pidfd = hear.recv().unwrap_or(-1);
        expect(poll(pidfd, 0, PATIENCE), POLLHUP, "a thread that exits");
        expect(exit_info(pidfd, 8), Ok((4 | 8, 5 << 8)), "its exit code");
        0
    });
    expect(sys::exit_code(sys::wait(child)), Some(0), "the child");

    // The first thread may go before the others; the process has not ended.
    let child = spawn(|| {
        std::thread::spawn(|| {
            std::thread::sleep(Duration::from_millis(150));
            // SAFETY: ends the process.
            unsafe { sys::_exit(3) }
        });
        let _ = call(Sys::exit, [0]);
        1
    });
    let process = open(child);
    let first = must(pidfd_open(child, PIDFD_THREAD), "the first thread");
    expect(
        poll(process, POLLIN, Duration::from_millis(50)),
        0,
        "a process whose first thread has gone",
    );
    expect(ready(first, POLLIN), 0, "that first thread");
    expect(poll(process, POLLIN, PATIENCE), POLLIN, "the last thread");
    expect(ready(first, POLLIN), POLLIN, "the first thread, with it");
    expect(sys::exit_code(sys::wait(child)), Some(3), "the exit code");
    close(process);
    close(first);
}

/// A pid that comes to name another process leaves the pidfd of the first
/// one alone.
fn reuse() {
    let first = spawn(|| 0);
    let pidfd = open(first);
    let dir = must(
        fs::File::open(format!("/proc/{first}")).map_err(|err| err.raw_os_error().unwrap_or(0)),
        "open /proc/<pid>",
    );
    sys::wait(first);
    let ids = [first];
    let args = CloneArgs {
        set_tid: ids.as_ptr() as u64,
        set_tid_size: 1,
        ..CloneArgs::fork()
    };
    let second = must(
        clone3(&args, || loop {
            // SAFETY: plain libc call.
            unsafe { sys::pause() };
        }),
        "clone3 with set_tid",
    );
    expect(second, first, "the pid set_tid asked for");
    expect(
        clone3(&args, || 0),
        Err(EEXIST),
        "set_tid of a running process",
    );
    expect(
        pidfd_kill(pidfd, sys::SIGKILL),
        Err(ESRCH),
        "the old pidfd, with the pid in use again",
    );
    expect(
        pidfd_kill(dir.as_raw_fd(), sys::SIGKILL),
        Err(ESRCH),
        "the old /proc directory",
    );
    expect(ready(pidfd, POLLIN), POLLIN | POLLHUP, "the old pidfd");
    expect(fdinfo_pid(pidfd), -1, "Pid of the old pidfd");
    let fresh = open(second);
    expect(ready(fresh, POLLIN), 0, "a pidfd for the second process");
    expect(pidfd_kill(fresh, sys::SIGTERM), Ok(0), "kill the second");
    expect(
        sys::term_signal(sys::wait(second)),
        Some(sys::SIGTERM),
        "the second process",
    );
    close(fresh);
    close(pidfd);

    let bad = |ids: &[i32], size: u64| {
        let args = CloneArgs {
            set_tid: ids.as_ptr() as u64,
            set_tid_size: size,
            ..CloneArgs::fork()
        };
        clone3(&args, || 0)
    };
    expect(bad(&[0], 1), Err(EINVAL), "set_tid 0");
    expect(bad(&[first, first], 2), Err(EINVAL), "two namespaces");
    expect(bad(&[first], 0), Err(EINVAL), "set_tid without a size");
    isolated(|| {
        become_user(1000, 1000, &[]);
        expect(bad(&[first], 1), Err(EPERM), "set_tid as a user");
    });
}

fn waitid(id: u64, options: u64) -> (Result<u64, i32>, [i32; 4]) {
    let mut info = [0i32; 32];
    let args = [P_PIDFD, id, info.as_mut_ptr() as u64, options, 0];
    let result = call(Sys::waitid, args);
    (result, [info[0], info[2], info[4], info[6]])
}

fn waiting() {
    let (child, hold) = held(9);
    let other = spawn(|| 1);
    let nonblocking = must(pidfd_open(child, PIDFD_NONBLOCK), "PIDFD_NONBLOCK");
    let pidfd = open(child);
    let none = [0; 4];
    expect(
        waitid(nonblocking as u64, WEXITED),
        (Err(EAGAIN), none),
        "a nonblocking wait",
    );
    expect(
        waitid(pidfd as u64, WEXITED | sys::WNOHANG as u64),
        (Ok(0), none),
        "WNOHANG",
    );
    close(hold);
    // `CLD_EXITED`, the pid and the code, and never those of the other child.
    let ended = [sys::SIGCHLD, sys::CLD_EXITED, child, 9];
    expect(waitid(pidfd as u64, WEXITED), (Ok(0), ended), "waitid");
    expect(
        waitid(pidfd as u64, WEXITED),
        (Err(sys::ECHILD), none),
        "a second waitid",
    );
    expect(waitid(0, WEXITED).0, Err(EBADF), "waitid on no pidfd");
    expect(waitid(999, WEXITED).0, Err(EBADF), "waitid on nothing");
    expect(sys::exit_code(sys::wait(other)), Some(1), "the other child");
    let own = open(std::process::id() as i32);
    expect(
        waitid(own as u64, WEXITED).0,
        Err(sys::ECHILD),
        "waitid for oneself",
    );
    for fd in [nonblocking, pidfd, own] {
        close(fd);
    }
}

/// A handle is the number that tells a process or a thread from all others, and
/// opens another pidfd of it for as long as it can be seen.
fn handles() {
    const EMPTY_PATH: u64 = 0x1000;
    const ONLY_TELLS: u64 = 0x200;
    const PIDFS_ROOT: u64 = -10002i64 as u64;
    const NUMBER: i32 = 0xfe;
    const O_TRUNC: u64 = 0x200;
    const O_APPEND: u64 = 0x400;
    let number_of = |fd: i32| {
        // SAFETY: the descriptor is open for as long as this looks at it.
        let file = unsafe { BorrowedFd::borrow_raw(fd) };
        let file = fs::File::from(file.try_clone_to_owned().expect("dup"));
        file.metadata().map(|meta| meta.ino()).expect("fstat")
    };
    let handle_of = |fd: i32, flags: u64| {
        Handle::of_at(fd as u64, "", EMPTY_PATH | flags).map(|(handle, _)| handle)
    };
    let (child, hold) = held(3);
    let pidfd = open(child);
    let handle = must(handle_of(pidfd, 0), "the handle of a pidfd");
    let said = (handle.kind, handle.len, handle.bytes[..8].to_vec());
    let number = number_of(pidfd).to_ne_bytes().to_vec();
    expect(said, (NUMBER, 8, number), "a handle");
    expect(handle_of(pidfd, ONLY_TELLS), Ok(handle), "AT_HANDLE_FID");

    for (on, what) in [(PIDFS_ROOT, "the root"), (pidfd as u64, "a pidfd")] {
        let other = must(handle.open_at(on), what);
        expect(fdinfo_pid(other.as_raw_fd()), child, what);
        expect(number_of(other.as_raw_fd()), number_of(pidfd), what);
    }
    let refused = |flags: u64| handle.open_with(PIDFS_ROOT, flags).map(drop);
    expect(refused(O_APPEND), Err(EINVAL), "O_APPEND");
    expect(refused(O_TRUNC), Err(EINVAL), "O_TRUNC");
    let mut wrong = handle;
    wrong.kind = 1;
    let opened = wrong.open_at(PIDFS_ROOT).map(drop);
    expect(opened, Err(ESTALE), "a handle of another type");
    wrong = handle;
    wrong.bytes[6] ^= 0x55;
    let opened = wrong.open_at(PIDFS_ROOT).map(drop);
    expect(opened, Err(ESTALE), "a number that nothing has");

    // It takes no privileges.
    isolated(|| {
        become_user(1000, 1000, &[]);
        let opened = handle.open_at(PIDFS_ROOT).map(drop);
        expect(opened, Ok(()), "the handle of another user's process");
    });

    close(hold);
    expect(poll(pidfd, ENDED, PATIENCE), ENDED, "the end");
    let opened = handle.open_at(PIDFS_ROOT).map(drop);
    expect(opened, Ok(()), "the handle of a zombie");
    sys::wait(child);
    let opened = handle.open_at(PIDFS_ROOT).map(drop);
    expect(opened, Err(ESTALE), "the handle of a process that is gone");
    close(pidfd);

    let (read, write) = sys::pipe_pair();
    expect(handle_of(read, 0), Err(EOPNOTSUPP), "the handle of a pipe");
    close(read);
    close(write);
}

/// A process that never enters the kernel hears a signal too, though it has
/// its CPU to itself and nothing else comes up there.
fn busy() {
    let [counter] = shared::<1>();
    let child = spawn(|| count(counter));
    until_counted("a busy process", counter);
    // Long enough for whatever else ran there to be done.
    std::thread::sleep(Duration::from_millis(50));
    let pidfd = open(child);
    must(pidfd_kill(pidfd, sys::SIGKILL), "pidfd_send_signal");
    expect(poll(pidfd, ENDED, PATIENCE), ENDED, "a killed busy process");
    sys::wait(child);
    close(pidfd);
}

fn signals() {
    let child = sleeper();
    let pidfd = open(child);
    let send = |signal: i32, info: u64, flags: u64| {
        let args = [pidfd as u64, signal as u64, info, flags];
        call(Sys::pidfd_send_signal, args)
    };
    expect(send(65, 0, 0), Err(EINVAL), "signal 65");
    expect(send(0, 0, 3), Err(EINVAL), "two scopes");
    expect(send(0, 0, 8), Err(EINVAL), "an unknown scope");
    expect(send(0, 0, 1), Ok(0), "the thread scope");
    expect(send(0, 0, 4), Err(ESRCH), "a group nobody leads");

    let mut info = [0i32; 32];
    info[0] = sys::SIGUSR1;
    let address = info.as_ptr() as u64;
    expect(
        send(sys::SIGTERM, address, 0),
        Err(EINVAL),
        "another signal in the info",
    );
    expect(
        send(sys::SIGUSR1, address, 0),
        Err(EPERM),
        "claiming to be kill",
    );
    expect(
        send(sys::SIGUSR1, 8, 0),
        Err(EFAULT),
        "info nobody can read",
    );

    isolated(|| {
        become_user(1000, 1000, &[]);
        expect(pidfd_kill(pidfd, 0), Err(EPERM), "another user's process");
        expect(
            pidfd_kill(pidfd, sys::SIGKILL),
            Err(EPERM),
            "killing another user's process",
        );
        let own = sleeper();
        let pidfd = open(own);
        expect(pidfd_kill(pidfd, sys::SIGKILL), Ok(0), "one's own process");
        expect(
            sys::term_signal(sys::wait(own)),
            Some(sys::SIGKILL),
            "the killed process",
        );
    });

    info[2] = SI_QUEUE;
    expect(
        send(sys::SIGUSR1, info.as_ptr() as u64, 0),
        Ok(0),
        "queued info",
    );
    expect(
        sys::term_signal(sys::wait(child)),
        Some(sys::SIGUSR1),
        "how the child ended",
    );
    close(pidfd);

    expect(pidfd_kill(0, 0), Err(EBADF), "no pidfd");
    let proc = fs::File::open("/proc").map(|dir| pidfd_kill(dir.as_raw_fd(), 0));
    expect(proc.ok(), Some(Err(EBADF)), "/proc itself");
    let own = fs::File::open("/proc/self").map(|dir| pidfd_kill(dir.as_raw_fd(), 0));
    expect(own.ok(), Some(Ok(0)), "a /proc/<pid> directory");
}

/// `pidfd_getfd`, and what others may take with it.
fn descriptors() {
    let (read, write) = sys::pipe_pair();
    let child = sleeper();
    close(write);
    let pidfd = open(child);
    let mut stats = [0u64; 15];
    must(
        call(Sys::fstatfs, [pidfd as u64, stats.as_mut_ptr() as u64]),
        "fstatfs",
    );
    expect(stats[0], 0x5049_4446, "the type of its filesystem");
    let take = |fd: i32, flags: u64| call(Sys::pidfd_getfd, [pidfd as u64, fd as u64, flags]);
    expect(take(999, 0), Err(EBADF), "a descriptor that is not open");
    expect(take(0, 1), Err(EINVAL), "flags");
    let taken = must(take(write, 0), "pidfd_getfd") as i32;
    expect(
        call(Sys::fcntl, [taken as u64, 1, 0]),
        Ok(1),
        "FD_CLOEXEC of the copy",
    );
    put_down(child);
    expect(
        sys::write_all(taken, b"taken").is_ok(),
        true,
        "write to the copy",
    );
    close(taken);
    expect(
        sys::read_to_end(read).ok().as_deref(),
        Some(&b"taken"[..]),
        "what went through the copy",
    );
    expect(take(0, 0), Err(ESRCH), "a process that has gone");
    close(pidfd);
    close(read);

    let child = sleeper();
    let pidfd = open(child);
    isolated(|| {
        become_user(1000, 1000, &[]);
        let args = [pidfd as u64, 0, 0];
        expect(call(Sys::pidfd_getfd, args), Err(EPERM), "another user's");
    });
    put_down(child);
    close(pidfd);
}

fn cloning() {
    const CLONE_DETACHED: u64 = 0x40_0000;
    let mut pidfd = -1i32;
    let address = &mut pidfd as *mut i32 as u64;
    let child = must(
        clone3(
            &CloneArgs {
                flags: CLONE_PIDFD,
                pidfd: address,
                ..CloneArgs::fork()
            },
            // The child's table was copied before the descriptor was made.
            || {
                let links = fs::read_dir("/proc/self/fd")
                    .into_iter()
                    .flatten()
                    .flatten();
                let held = links
                    .filter_map(|entry| fs::read_link(entry.path()).ok())
                    .any(|link| link.as_os_str() == "anon_inode:[pidfd]");
                i32::from(held)
            },
        ),
        "CLONE_PIDFD",
    );
    expect(fdinfo_pid(pidfd), child, "the pidfd of clone3");
    let args = [pidfd as u64, 1, 0];
    expect(call(Sys::fcntl, args), Ok(1), "its FD_CLOEXEC");
    expect(poll(pidfd, POLLIN, PATIENCE), POLLIN, "its exit");
    expect(sys::exit_code(sys::wait(child)), Some(0), "the child");
    close(pidfd);

    let signal = sys::SIGCHLD as u64;
    let clone = |flags: u64, address: u64| {
        let result = call(Sys::clone, [flags | signal, 0, address, 0, 0]);
        if result == Ok(0) {
            // SAFETY: ends the child at once.
            unsafe { sys::_exit(4) }
        }
        result.map(|pid| pid as i32)
    };
    let child = must(clone(CLONE_PIDFD, address), "clone with CLONE_PIDFD");
    // SAFETY: the kernel wrote the descriptor there.
    let pidfd = unsafe { std::ptr::read_volatile(&pidfd) };
    expect(fdinfo_pid(pidfd), child, "the pidfd of clone");
    expect(sys::exit_code(sys::wait(child)), Some(4), "that child");
    close(pidfd);
    expect(
        clone(CLONE_PIDFD | CLONE_PARENT_SETTID, address),
        Err(EINVAL),
        "one address for two things",
    );
    expect(
        clone(CLONE_PIDFD | CLONE_DETACHED, address),
        Err(EINVAL),
        "CLONE_DETACHED",
    );
    let lowest = spawn(|| 0);
    let before = open(lowest);
    expect(clone(CLONE_PIDFD, 8), Err(EFAULT), "nowhere to write it");
    let after = open(lowest);
    expect(after, before + 1, "a failed clone keeps no descriptor");
    expect(sys::exit_code(sys::wait(lowest)), Some(0), "no other child");
    close(before);
    close(after);
}

/// `SO_PEERPIDFD` names whoever was there when the connection was made.
fn peers() {
    let peer = |socket: &UnixStream| {
        let (mut fd, mut length) = (-1i32, 4u32);
        let args = [
            socket.as_raw_fd() as u64,
            SOL_SOCKET,
            SO_PEERPIDFD,
            &mut fd as *mut i32 as u64,
            &mut length as *mut u32 as u64,
        ];
        call(Sys::getsockopt, args).map(|_| fd)
    };
    let path = "/tmp/pidfd-peer";
    let _ = fs::remove_file(path);
    let listener = UnixListener::bind(path)
        .unwrap_or_else(|err| cases::fail(format!("cannot listen at {path}: {err}")));
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o777));
    let child = spawn(|| {
        let Ok(socket) = UnixStream::connect(path) else {
            return 1;
        };
        let server = must(peer(&socket), "the listener's pidfd");
        expect(
            fdinfo_pid(server),
            // SAFETY: plain libc call.
            unsafe { sys::getppid() },
            "who listens",
        );
        0
    });
    let Ok((socket, _)) = listener.accept() else {
        cases::fail("accept failed");
    };
    expect(sys::exit_code(sys::wait(child)), Some(0), "the client");
    let pidfd = must(peer(&socket), "the client's pidfd");
    expect(
        ready(pidfd, POLLIN),
        POLLIN | POLLHUP,
        "a client that has gone",
    );
    close(pidfd);
    let alone = must(call(Sys::socket, [1, 1, 0]), "socket");
    // SAFETY: the descriptor is the new socket's.
    let alone = unsafe { <UnixStream as std::os::fd::FromRawFd>::from_raw_fd(alone as i32) };
    expect(peer(&alone), Err(ENODATA), "a socket with no peer");
    let _ = fs::remove_file(path);
}
