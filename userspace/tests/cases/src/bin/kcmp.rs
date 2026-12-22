//! `kcmp`, which tells what two processes share, and `personality`.

use std::fs::File;
use std::os::fd::AsRawFd;

use cases::identity::{become_user, expect, isolated, must};
use cases::namespaces::turns;
use cases::raw::{call, Sys, EBADF, EINVAL, EPERM, ESRCH};
use cases::supervise::{end_with_parent, pause, put_down};
use cases::{cpu, fail, sys};

const FILE: u64 = 0;
const VM: u64 = 1;
const FILES: u64 = 2;
const FS: u64 = 3;
const SIGHAND: u64 = 4;
const SYSVSEM: u64 = 6;

const NO_RANDOMIZE: u64 = 0x004_0000;
const ASK: u64 = 0xffff_ffff;

fn compare(pids: [i32; 2], kind: u64, fds: [i32; 2]) -> Result<u64, i32> {
    let [first, second] = pids.map(|pid| pid as u64);
    let [fd1, fd2] = fds.map(|fd| fd as u64);
    call(Sys::kcmp, [first, second, kind, fd1, fd2])
}

fn comparisons() {
    let own = std::process::id() as i32;
    let open = || File::open("/dev/null").unwrap_or_else(|err| fail(format!("{err}")));
    let (file, other) = (open(), open());
    let copy = file
        .try_clone()
        .unwrap_or_else(|err| fail(format!("{err}")));
    let [file, copy, other] = [&file, &copy, &other].map(|file| file.as_raw_fd());
    let child = sys::spawn(|| {
        end_with_parent();
        cpu::spin(1);
        loop {
            // SAFETY: waits for the signal that ends the child.
            unsafe { sys::pause() };
        }
    });

    expect(
        compare([own; 2], FILE, [file, copy]),
        Ok(0),
        "two names of a file",
    );
    expect(
        compare([own, child], FILE, [file; 2]),
        Ok(0),
        "a child's descriptor",
    );
    let order = [[file, other], [other, file]].map(|fds| compare([own; 2], FILE, fds));
    if order != [Ok(1), Ok(2)] && order != [Ok(2), Ok(1)] {
        fail(format!("two files compare as {order:?}"));
    }
    expect(
        compare([own; 2], FILE, [file, 1000]),
        Err(EBADF),
        "no such descriptor",
    );
    for kind in [VM, FILES, FS, SIGHAND] {
        expect(
            compare([own; 2], kind, [0; 2]),
            Ok(0),
            "a process and itself",
        );
        match compare([own, child], kind, [0; 2]) {
            Ok(1 | 2) => {}
            same => fail(format!("{kind} of a child compares as {same:?}")),
        }
    }
    expect(
        compare([own, child], SYSVSEM, [0; 2]),
        Ok(0),
        "no semaphores",
    );
    expect(compare([own; 2], 100, [0; 2]), Err(EINVAL), "no such kind");
    expect(
        compare([own, 1 << 22], VM, [0; 2]),
        Err(ESRCH),
        "no such process",
    );
    isolated(|| {
        become_user(1234, 1234, &[]);
        expect(compare([own; 2], VM, [0; 2]), Err(EPERM), "another user's");
    });
    must(call(Sys::kill, [child as u64, 9]), "kill");
    sys::wait(child);
}

/// A call that names a process goes by the caller's real ids, not by those
/// it opens files with.
fn real_ids() {
    const PR_SET_DUMPABLE: u64 = 4;
    let (mine, theirs) = turns();
    let child = sys::spawn(|| {
        end_with_parent();
        become_user(1000, 1000, &[]);
        must(call(Sys::prctl, [PR_SET_DUMPABLE, 1]), "PR_SET_DUMPABLE");
        theirs.give();
        pause()
    });
    mine.take();
    for (real, effective, allowed) in [(1000, 1001, true), (1001, 1000, false)] {
        isolated(|| {
            must(call(Sys::setgroups, [0, 0]), "setgroups");
            must(call(Sys::setresgid, [1000; 3]), "setresgid");
            let ids = [real, effective, effective];
            must(call(Sys::setresuid, ids), "setresuid");
            let wanted = if allowed { Ok(0) } else { Err(EPERM) };
            let what = format!("as {real}, with files as {effective}");
            expect(compare([child; 2], VM, [0; 2]), wanted, &what);
            let node = [1u64];
            let (pid, at) = (child as u64, node.as_ptr() as u64);
            let migrated = call(Sys::migrate_pages, [pid, 2, at, at]);
            expect(migrated, wanted, &format!("migrate_pages {what}"));
            let moved = call(Sys::move_pages, [pid, 0, 0, 0, 0, 0]);
            expect(moved, wanted, &format!("move_pages {what}"));
        });
    }
    put_down(child);
}

fn personalities() {
    let personality = |persona: u64| call(Sys::personality, [persona]);
    expect(personality(ASK), Ok(0), "what it is at first");
    expect(personality(NO_RANDOMIZE), Ok(0), "what it was");
    expect(personality(ASK), Ok(NO_RANDOMIZE), "what was set");
    isolated(|| expect(personality(ASK), Ok(NO_RANDOMIZE), "a child's"));
    expect(personality(0), Ok(NO_RANDOMIZE), "what it was");
    let name = |field: usize| {
        let mut name = [[0u8; 65]; 6];
        must(call(Sys::uname, [name.as_mut_ptr() as u64]), "uname");
        String::from_utf8_lossy(&name[field])
            .trim_end_matches(char::from(0))
            .to_owned()
    };
    let release = || name(2);
    let machine = || name(4);
    const STICKY_TIMEOUTS: u64 = 0x4000000;
    // Both wait out a timeout, and say what they leave of it.
    let pselect = || {
        let mut timeout = [0u64, 100_000];
        let args = [0, 0, 0, 0, timeout.as_mut_ptr() as u64, 0];
        expect(call(Sys::pselect6, args), Ok(0), "pselect");
        timeout
    };
    let ppoll = || {
        let mut timeout = [0u64, 100_000];
        let args = [0, 0, timeout.as_mut_ptr() as u64, 0, 0];
        expect(call(Sys::ppoll, args), Ok(0), "ppoll");
        timeout
    };
    expect(
        [pselect(), ppoll()],
        [[0, 0]; 2],
        "what is left of timeouts",
    );
    expect(personality(STICKY_TIMEOUTS), Ok(0), "sticky timeouts");
    expect(
        [pselect(), ppoll()],
        [[0, 100_000]; 2],
        "sticky timeouts left",
    );
    std::thread::spawn(move || {
        expect(personality(0), Ok(STICKY_TIMEOUTS), "inherited by a thread");
    })
    .join()
    .unwrap();
    expect(
        personality(0),
        Ok(STICKY_TIMEOUTS),
        "the caller keeps its own flags",
    );
    let normal = release();
    let minor = normal.split('.').nth(1).unwrap().parse::<u32>().unwrap();
    let suffix = normal.trim_start_matches(|c: char| c.is_ascii_digit() || c == '.');
    const UNAME26: u64 = 0x20000;
    expect(personality(0x4580_0042), Ok(0), "other flags and domain");
    expect(personality(UNAME26), Ok(0x4580_0042), "all bits survive");
    assert_eq!(release(), format!("2.6.{}{suffix}", 60 + minor));
    expect(personality(0), Ok(UNAME26), "clear flags");
    assert_eq!(release(), normal);
    expect(personality(ASK), Ok(0), "what is left");

    // The domain of 32-bit programs, which an aarch64 processor may not run.
    const LINUX32: u64 = 8;
    let (own, narrow) = match cfg!(target_arch = "x86_64") {
        true => ("x86_64", "i686"),
        false => ("aarch64", "armv8l"),
    };
    assert_eq!(machine(), own);
    if cfg!(target_arch = "aarch64") && personality(LINUX32) == Err(EINVAL) {
        expect(
            personality(LINUX32 | NO_RANDOMIZE),
            Err(EINVAL),
            "with a flag",
        );
        expect(personality(ASK), Ok(0), "what a refusal leaves");
        return;
    }
    must(personality(LINUX32 | NO_RANDOMIZE), "32-bit programs");
    assert_eq!(machine(), narrow);
    isolated(|| assert_eq!(machine(), narrow));
    must(personality(LINUX32 + 1), "another domain");
    assert_eq!(machine(), own);
    must(personality(0), "clear the domain");
}

fn io_contexts() {
    const IO: u64 = 5;
    const CLONE_IO: u64 = 0x8000_0000;
    let set = |priority| must(call(Sys::ioprio_set, [1, 0, priority]), "ioprio_set");
    let get = || must(call(Sys::ioprio_get, [1, 0]), "ioprio_get");
    let parent = std::process::id() as i32;
    for shared in [false, true] {
        set(0x4003);
        let mut args = cases::supervise::CloneArgs::fork();
        if shared {
            args.flags = CLONE_IO;
        }
        let child = must(
            cases::supervise::clone3(&args, || {
                let me = std::process::id() as i32;
                let order = must(compare([parent, me], IO, [0; 2]), "KCMP_IO");
                assert_eq!(order == 0, shared);
                assert_eq!(get(), 0x4003);
                set(0x4005);
                0
            }),
            "clone3",
        );
        expect(sys::wait(child), 0, "I/O child");
        assert_eq!(get(), if shared { 0x4005 } else { 0x4003 });
    }
}

fn main() {
    isolated(io_contexts);
    isolated(comparisons);
    real_ids();
    isolated(personalities);
}
