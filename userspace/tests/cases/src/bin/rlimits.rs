// standalone: Executes a copy of itself.
//! Resource limits that hold a process back: descriptors, threads of a
//! user, the size of a file and core dumps. And who may change whose.

use std::ffi::c_int;
use std::fs;

use cases::identity::*;
use cases::namespaces::{map_to_root, CLONE_NEWUSER};
use cases::raw::{at, call, text, Sys, CWD, EACCES, EAGAIN, EINVAL, EMFILE, EPERM, ESRCH};
use cases::{fail, sys};

const CPU: u64 = 0;
const FSIZE: u64 = 1;
const CORE: u64 = 4;
const NPROC: u64 = 6;
const NOFILE: u64 = 7;
const INFINITY: u64 = u64::MAX;

const EFBIG: i32 = 27;
const SIGABRT: i32 = 6;
const SIGXFSZ: i32 = 25;
const SIGCHLD: u64 = 17;
const PR_SET_DUMPABLE: u64 = 4;

fn set(pid: i32, resource: u64, soft: u64, hard: u64) -> Result<u64, i32> {
    let limit = [soft, hard];
    let args = [pid as u64, resource, limit.as_ptr() as u64, 0];
    call(Sys::prlimit64, args)
}

fn get(pid: i32, resource: u64) -> Result<(u64, u64), i32> {
    let mut limit = [0u64; 2];
    let args = [pid as u64, resource, 0, limit.as_mut_ptr() as u64];
    call(Sys::prlimit64, args)?;
    Ok((limit[0], limit[1]))
}

/// A child that waits to be killed.
fn idle() -> sys::Pid {
    sys::spawn(|| loop {
        // SAFETY: waiting for the signal that ends this process.
        unsafe { sys::pause() };
    })
}

fn end(child: sys::Pid) {
    must(call(Sys::kill, [child as u64, 9]), "kill");
    sys::wait(child);
}

fn changes() {
    isolated(|| {
        must(set(0, CPU, 50, 100), "prlimit");
        expect(get(0, CPU), Ok((50, 100)), "the limit set");
        expect(
            set(0, CPU, 2, 1),
            Err(EINVAL),
            "a soft limit above the hard",
        );
        expect(set(0, 16, 1, 1), Err(EINVAL), "no such resource");
        expect(set(0, NOFILE, 1, INFINITY), Err(EPERM), "past nr_open");
        expect(get(i32::MAX, CPU), Err(ESRCH), "no such process");
        let child = idle();
        expect(get(child, CPU), Ok((50, 100)), "an inherited limit");
        must(set(child, CPU, 60, 200), "raising a child's limit");
        expect(get(child, CPU), Ok((60, 200)), "the child's limit");
        expect(get(0, CPU), Ok((50, 100)), "the parent's own");
        end(child);

        become_user(1000, 1000, &[]);
        must(set(0, CPU, 100, 100), "up to the hard limit");
        must(set(0, CPU, 10, 80), "lowering the hard limit");
        expect(set(0, CPU, 10, 81), Err(EPERM), "raising it again");
        let child = idle();
        must(set(child, CPU, 5, 5), "an own child's limit");
        end(child);
        // SAFETY: plain call.
        let parent = unsafe { sys::getppid() };
        expect(get(parent, CPU), Err(EPERM), "another user's limit");
    });
}

fn descriptors() {
    isolated(|| {
        must(set(0, NOFILE, 20, 20), "prlimit");
        let null = text("/dev/null");
        let mut last = 0;
        let failed = loop {
            match call(Sys::openat, [CWD, at(&null), 0]) {
                Ok(fd) => last = fd,
                Err(errno) => break errno,
            }
        };
        expect((failed, last), (EMFILE, 19), "the descriptors opened");
    });
}

/// Forks a child that ends at once, and leaves it to be reaped.
fn fork() -> Result<u64, i32> {
    let child = call(Sys::clone, [SIGCHLD, 0, 0, 0, 0])?;
    if child == 0 {
        // SAFETY: ends the child, which shares nothing.
        unsafe { sys::_exit(0) };
    }
    Ok(child)
}

/// Each case has a user of its own, so that no other process counts.
fn processes() {
    isolated(|| {
        must(set(0, NPROC, 3, 3), "prlimit");
        must(fork(), "a fork of root past the limit");
        must(fork(), "a fork of root past the limit");
        must(fork(), "a fork of root past the limit");
        become_user(2001, 2001, &[]);
        let first = must(fork(), "the second process");
        let second = must(fork(), "the third process");
        expect(fork(), Err(EAGAIN), "the fourth process");
        let thread = std::thread::Builder::new().spawn(|| {});
        let refused = thread.err().and_then(|err| err.raw_os_error());
        expect(refused, Some(EAGAIN), "a thread past the limit");
        // A process counts until its parent has waited for it.
        sys::wait(first as i32);
        let third = must(fork(), "a fork after one is gone");
        sys::wait(second as i32);
        sys::wait(third as i32);
    });
    // Changing to a user with too many processes works, and the program
    // the process then starts does not.
    isolated(|| {
        let busy = sys::spawn(|| {
            become_user(2002, 2002, &[]);
            loop {
                // SAFETY: waiting for the signal that ends this process.
                unsafe { sys::pause() };
            }
        });
        let of_user = |pid: i32| {
            let status = fs::read_to_string(format!("/proc/{pid}/status"));
            status.is_ok_and(|status| status.contains("Uid:\t2002\t2002\t2002"))
        };
        while !of_user(busy) {
            std::thread::yield_now();
        }
        install("/tmp/rlimits-program", 0, 0, 0o755);
        let over = run("/tmp/rlimits-program", || {
            must(set(0, NPROC, 0, 0), "prlimit");
            become_user(2002, 2002, &[]);
        });
        expect(over.err(), Some(EAGAIN), "execve over the limit");
        let within = run("/tmp/rlimits-program", || {
            must(set(0, NPROC, 1, 1), "prlimit");
            become_user(2002, 2002, &[]);
        });
        must(within.map(drop), "execve within the limit");
        end(busy);
    });
}

fn file_size() {
    const FILE: &str = "/tmp/rlimits-file";
    extern "C" {
        fn signal(signal: c_int, handler: usize) -> usize;
        fn ftruncate(fd: c_int, size: i64) -> c_int;
        fn pwrite(fd: c_int, buf: *const u8, count: usize, offset: i64) -> isize;
    }
    const SIG_IGN: usize = 1;
    let open = || {
        let file = text(FILE);
        must(call(Sys::openat, [CWD, at(&file), 0o1102, 0o600]), "open") as c_int
    };
    let data = [7u8; 100];
    // SAFETY: the buffer holds the bytes written.
    let write = |fd: c_int| unsafe { sys::write(fd, data.as_ptr().cast(), data.len()) };
    isolated(|| {
        must(set(0, FSIZE, 150, 150), "prlimit");
        // SAFETY: ignoring a signal.
        unsafe { signal(SIGXFSZ, SIG_IGN) };
        let fd = open();
        expect(write(fd), 100, "a write within the limit");
        expect(write(fd), 50, "a write across the limit");
        expect((write(fd), sys::errno()), (-1, EFBIG), "a write past it");
        // SAFETY: the buffer holds the bytes written.
        let beyond = unsafe { pwrite(fd, data.as_ptr(), 1, 150) };
        expect((beyond, sys::errno()), (-1, EFBIG), "a pwrite past it");
        // SAFETY: plain calls on an open descriptor.
        unsafe {
            expect(ftruncate(fd, 151), -1, "growing the file past it");
            expect(sys::errno(), EFBIG, "the error");
            expect(ftruncate(fd, 10), 0, "cutting the file");
            expect(ftruncate(fd, 150), 0, "growing the file up to it");
        }
        // Only files have a size.
        let (read, pipe) = sys::pipe_pair();
        expect(write(pipe), 100, "a write to a pipe");
        // SAFETY: nothing else uses the descriptors.
        unsafe { sys::close(read) };
    });
    let child = sys::spawn(|| {
        must(set(0, FSIZE, 0, 0), "prlimit");
        let fd = open();
        write(fd) as c_int
    });
    let status = sys::wait(child);
    expect(sys::term_signal(status), Some(SIGXFSZ), "the writer's end");
    let _ = fs::remove_file(FILE);
}

/// The status says whether a core file was written, which a limit of 0
/// rules out.
fn core_dumps() {
    let child = sys::spawn(|| {
        must(set(0, CORE, 0, 0), "prlimit");
        // SAFETY: ends this process.
        unsafe { sys::kill(sys::getpid(), SIGABRT) };
        loop {
            // SAFETY: waiting for the signal to come.
            unsafe { sys::pause() };
        }
    });
    let status = sys::wait(child);
    if status & 0xff != SIGABRT {
        fail(format!("abort without core dumps gave status {status:#x}"));
    }
}

fn descriptor_ceiling() {
    let path = "/proc/sys/fs/nr_open";
    let old = must(fs::read_to_string(path), "nr_open");
    for value in ["63", "2147483585"] {
        assert_eq!(
            fs::write(path, value).unwrap_err().raw_os_error(),
            Some(EINVAL)
        );
    }
    must(fs::write(path, "2147483584"), "largest nr_open");
    isolated(|| {
        must(call(Sys::dup3, [2, 65, 0]), "dup3");
        let mut args = cases::supervise::CloneArgs::fork();
        args.flags = 0x400;
        let child = must(
            cases::supervise::clone3(&args, || {
                must(fs::write(path, "64"), "smallest nr_open");
                expect(
                    set(0, NOFILE, 64, 65),
                    Err(EPERM),
                    "a hard limit above nr_open",
                );
                expect(
                    call(Sys::unshare, [0x400]),
                    Err(EMFILE),
                    "a shared table too large to copy",
                );
                0
            }),
            "clone",
        );
        expect(sys::wait(child), 0, "child");
    });
    must(fs::write(path, old), "restore nr_open");
}

/// How many threads there may be in all holds root back, too. Only the
/// machine's own root sets it, not that of another user namespace.
fn threads_of_everyone() {
    const MOST: &str = "/proc/sys/kernel/threads-max";
    let set = |most: &str| fs::write(MOST, most).map_err(|err| err.raw_os_error().unwrap_or(0));
    let before = must(fs::read_to_string(MOST), "reading threads-max");
    expect(set("0"), Err(EINVAL), "no threads");
    expect(set("1073741824"), Err(EINVAL), "more threads than numbers");
    let refused = sys::spawn(|| {
        become_user(USER, GROUP, &[]);
        expect(set(&before), Err(EACCES), "threads-max as a user");
        must(call(Sys::prctl, [PR_SET_DUMPABLE, 1, 0, 0, 0]), "dumpable");
        must(call(Sys::unshare, [CLONE_NEWUSER]), "unshare");
        map_to_root(USER, GROUP);
        expect(set(&before), Err(EACCES), "threads-max as its root");
        0
    });
    expect(sys::wait(refused), 0, "a user");
    must(set("1"), "setting threads-max");
    let made = call(Sys::clone, [SIGCHLD, 0, 0, 0, 0]);
    if made == Ok(0) {
        must(call(Sys::exit_group, [0]), "exit_group");
    }
    must(set(&before), "setting it back");
    expect(made, Err(EAGAIN), "one thread too many");
    sys::wait(sys::spawn(|| 0));
}

fn main() {
    report_if_asked();
    descriptor_ceiling();
    changes();
    descriptors();
    processes();
    threads_of_everyone();
    file_size();
    core_dumps();
    let _ = fs::remove_file("/tmp/rlimits-program");
}
