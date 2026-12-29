//! Locks on the files of an NFS server, which two machines have between them:
//! what one of them has locked the other cannot have, who waits gets it, a
//! program that ends lets go of its own, and what was written under a lock is
//! what the next one with the lock reads. The server is Linux on a machine
//! beside, with locks of its own.

use std::ffi::c_int;
use std::fs::{self, File};
use std::os::fd::AsRawFd;
use std::os::unix::fs::FileExt;
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use cases::fail;
use cases::ipc::{catch, expect_success, until_asleep};
use cases::locks::{
    flock, in_the_way, record, Flock, F_GETLK, F_OFD_GETLK, F_OFD_SETLK, F_RDLCK, F_SETLK,
    F_SETLKW, F_UNLCK, F_WRLCK, LOCK_EX, LOCK_NB, LOCK_SH, LOCK_UN,
};
use cases::namespaces::{must, umount, with_sys};
use cases::nfs_beside::{serve, serves, try_mount, Beside, AT};
use cases::nfs_use::same;
use cases::raw::{call, Sys, EINTR};
use cases::supervise::{alive, pause, until};
use cases::sys;
use cases::turns::is_epitaph;

const EBADF: i32 = 9;
const EAGAIN: i32 = 11;
const PAGE: usize = 4096;
/// All of a file.
const ALL: (i64, i64) = (0, 0);
/// Attributes hold for longer than the test runs, so what is new is seen for the
/// sake of a lock.
const OPTIONS: &str = "vers=4.2,actimeo=600";
/// How long somebody waits at most for a lock that is free.
const SOON: Duration = Duration::from_secs(5);

fn main() {
    if serves() {
        return serve();
    }
    let mut beside = Beside::find();
    must(fs::create_dir_all(AT), AT);
    beside.order("for name in a b c d e; do printf %0100d 0 > $name; done");
    options(&mut beside);
    must(try_mount("/", OPTIONS, 0), "mount");
    keeps_the_kernel();
    ranges(&mut beside);
    whole_files(&mut beside);
    waits(&mut beside);
    ends(&mut beside);
    closed(&mut beside);
    changes(&mut beside);
    one_page(&mut beside);
    must(umount(AT, 0), "umount");
}

fn open(name: &str) -> File {
    let path = format!("{AT}/{name}");
    must(File::options().read(true).write(true).open(&path), &path)
}

/// Fails the test unless a program at the server can have such a lock, or cannot.
fn there(beside: &mut Beside, lock: &str, can: bool) {
    let answer = beside.order(&format!("try {lock}"));
    let wanted = if can { 0 } else { EAGAIN };
    assert_eq!(answer, wanted.to_string(), "{lock} at the server");
}

/// Has a program at the server take a lock.
fn take_there(beside: &mut Beside, lock: &str) {
    assert_eq!(beside.order(&format!("lock {lock}")), "0", "{lock}");
}

/// Which locks the options leave to the server. Those that stay here work among
/// the programs of this machine.
fn options(beside: &mut Beside) {
    // What is given, what is shown, and whether `flock` and `fcntl` stay here.
    let cases = [
        ("", "none", false, false),
        ("local_lock=none", "none", false, false),
        ("local_lock=flock", "flock", true, false),
        ("local_lock=posix", "posix", false, true),
        ("local_lock=all", "all", true, true),
    ];
    // Linux takes the option for these versions as well, and does nothing.
    let count = if is_epitaph() { cases.len() } else { 2 };
    for (given, shown, own_flock, own_fcntl) in cases.into_iter().take(count) {
        must(try_mount("/", &format!("vers=4.2,{given}"), 0), given);
        let mounts = must(fs::read_to_string("/proc/mounts"), "/proc/mounts");
        let shown = format!("local_lock={shown}");
        assert!(mounts.contains(&shown), "{given}: {mounts}");
        take_there(beside, "ex 0 0 a");
        let (file, other) = (open("a"), open("a"));
        let error = |is_own| if is_own { 0 } else { EAGAIN };
        let outcome = (
            flock(&file, LOCK_EX | LOCK_NB),
            record(&file, F_OFD_SETLK, F_WRLCK, ALL),
        );
        assert_eq!(outcome, (error(own_flock), error(own_fcntl)), "{given}");
        // Where nobody has it, the two openings find each other's.
        beside.order("let go");
        assert_eq!(record(&file, F_OFD_SETLK, F_UNLCK, ALL), 0, "{given}");
        for operation in [LOCK_EX, LOCK_UN] {
            assert_eq!(flock(&file, operation), 0, "{given}");
            let is_free = operation == LOCK_UN;
            let error = if is_free { 0 } else { EAGAIN };
            assert_eq!(flock(&other, LOCK_SH | LOCK_NB), error, "{given}");
        }
        assert_eq!(flock(&other, LOCK_UN), 0, "{given}");
        assert_eq!(record(&file, F_OFD_SETLK, F_WRLCK, (3, 4)), 0, "{given}");
        let error = record(&other, F_OFD_SETLK, F_RDLCK, (6, 1));
        assert_eq!(error, EAGAIN, "{given}");
        let found = in_the_way(&other, F_OFD_GETLK, ALL);
        assert_eq!((found.kind, found.start, found.len), (F_WRLCK, 3, 4));
        there(beside, "sh 3 1 a", own_fcntl);
        drop((file, other));
        must(umount(AT, 0), "umount");
    }
}

/// The next kernel cannot have the mount, and whoever asks is told why.
fn keeps_the_kernel() {
    if !is_epitaph() {
        return;
    }
    let path = "/sys/kernel/epitaph_handover";
    with_sys(|| {
        let reasons = must(fs::read_to_string(path), path);
        let why = "is an NFS mount, whose server knows this kernel by its session";
        assert!(reasons.contains(why), "{reasons}");
    });
}

/// Locks of parts of a file, which split, meet and change their kind.
fn ranges(beside: &mut Beside) {
    let file = open("a");
    let set = |kind, range| record(&file, F_SETLK, kind, range);
    take_there(beside, "ex 0 10 a");
    assert_eq!(set(F_RDLCK, (9, 1)), EAGAIN);
    assert_eq!(set(F_WRLCK, (10, 90)), 0);
    there(beside, "sh 10 1 a", false);
    there(beside, "ex 100 0 a", true);
    // A hole in it, and a part that others may read.
    assert_eq!(set(F_UNLCK, (40, 20)), 0);
    there(beside, "ex 40 20 a", true);
    there(beside, "sh 39 1 a", false);
    there(beside, "sh 60 1 a", false);
    assert_eq!(set(F_RDLCK, (60, 10)), 0);
    there(beside, "sh 60 10 a", true);
    there(beside, "ex 69 1 a", false);
    there(beside, "sh 70 1 a", false);
    // All of it at once, up to the end that a file can have.
    beside.order("let go");
    assert_eq!(set(F_WRLCK, ALL), 0);
    there(beside, "sh 45 1 a", false);
    there(beside, "sh 9223372036854775806 1 a", false);
    assert_eq!(set(F_UNLCK, ALL), 0);
    there(beside, "ex 0 0 a", true);

    // Readers have it together.
    take_there(beside, "sh 5 7 a");
    assert_eq!(set(F_RDLCK, ALL), 0);
    assert_eq!(set(F_WRLCK, (11, 1)), EAGAIN);
    let found = in_the_way(&file, F_GETLK, ALL);
    let Flock {
        kind, start, len, ..
    } = found;
    assert_eq!((kind, start, len), (F_RDLCK, 5, 7), "{found:?}");
    assert_eq!(in_the_way(&file, F_GETLK, (12, 0)).kind, F_UNLCK);
    // Nobody here knows which process that is.
    assert_eq!(set(F_UNLCK, ALL), 0);
    let of_other = in_the_way(&file, F_OFD_GETLK, ALL);
    assert_eq!((found.pid, of_other.pid), (0, -1));
    beside.order("let go");
    assert_eq!(in_the_way(&file, F_GETLK, ALL).kind, F_UNLCK);
}

/// To the server a `flock` is a lock on all of the file, so it needs a file that
/// is open for that, and those of `fcntl` are in its way.
fn whole_files(beside: &mut Beside) {
    let file = open("b");
    assert_eq!(flock(&file, LOCK_SH | LOCK_NB), 0);
    there(beside, "sh 0 0 b", true);
    there(beside, "ex 7 1 b", false);
    assert_eq!(flock(&file, LOCK_EX | LOCK_NB), 0);
    there(beside, "sh 7 1 b", false);
    assert_eq!(record(&open("b"), F_OFD_SETLK, F_WRLCK, (7, 1)), EAGAIN);
    assert_eq!(flock(&file, LOCK_UN), 0);
    there(beside, "ex 0 0 b", true);
    take_there(beside, "ex 7 1 b");
    assert_eq!(flock(&file, LOCK_SH | LOCK_NB), EAGAIN);
    beside.order("let go");

    let path = format!("{AT}/b");
    let reads = must(File::open(&path), &path);
    let writes = must(File::options().write(true).open(&path), &path);
    assert_eq!(flock(&reads, LOCK_EX | LOCK_NB), EBADF);
    assert_eq!(flock(&reads, LOCK_SH | LOCK_NB), 0);
    assert_eq!(flock(&reads, LOCK_UN), 0);
    assert_eq!(flock(&writes, LOCK_SH | LOCK_NB), EBADF);
    assert_eq!(flock(&writes, LOCK_EX | LOCK_NB), 0);
}

/// Who waits for a lock of the other machine gets it once it is free, or a
/// signal.
fn waits(beside: &mut Beside) {
    take_there(beside, "ex 0 0 c");
    // Children have it from their start.
    catch(sys::SIGUSR1, 0);
    for by_flock in [false, true] {
        let child = sys::spawn(|| {
            let file = open("c");
            let error = match by_flock {
                true => flock(&file, LOCK_EX),
                false => record(&file, F_SETLKW, F_WRLCK, ALL),
            };
            assert_eq!(error, EINTR);
            0
        });
        // One that comes before it waits is for nothing.
        until("a signal ending the wait", || {
            must(call(Sys::kill, [child as u64, sys::SIGUSR1 as u64]), "kill");
            !alive(child)
        });
        expect_success(child, "one with a signal");
    }
    let waiters = [false, true].map(|by_flock| {
        let child = sys::spawn(|| {
            let file = open("c");
            let error = match by_flock {
                true => flock(&file, LOCK_EX),
                false => record(&file, F_SETLKW, F_WRLCK, (2, 3)),
            };
            assert_eq!(error, 0);
            0
        });
        until_asleep(child);
        child
    });
    let start = Instant::now();
    beside.order("let go");
    for waiter in waiters {
        expect_success(waiter, "one who waits");
    }
    let took = start.elapsed();
    println!("two waiters after {took:?}");
    assert!(took < SOON, "two waiters took {took:?}");
    is_free(beside, "c");
}

/// A child that has a lock on all of `d`, and what it does then.
fn with_lock(work: impl FnOnce(File) -> c_int) -> sys::Pid {
    sys::spawn(|| {
        let file = open("d");
        // The look for it at the server is in the way for a moment.
        assert_eq!(record(&file, F_SETLKW, F_WRLCK, ALL), 0);
        work(file)
    })
}

/// A lock ends with the owner, as it does on every filesystem.
fn ends(beside: &mut Beside) {
    // Locks of `fcntl` with the first descriptor of the file that is closed.
    let file = open("d");
    assert_eq!(record(&file, F_SETLK, F_WRLCK, ALL), 0);
    there(beside, "sh 0 0 d", false);
    drop(open("d"));
    is_free(beside, "d");
    // Those of `flock` with the last one.
    assert_eq!(flock(&file, LOCK_EX | LOCK_NB), 0);
    let copy = must(file.try_clone(), "dup");
    drop(file);
    there(beside, "sh 0 0 d", false);
    drop(copy);
    is_free(beside, "d");

    // One that ends with its file open has let go once its parent hears of it.
    let child = with_lock(|file| {
        std::mem::forget(file);
        0
    });
    expect_success(child, "one with a lock");
    is_free(beside, "d");
    let child = with_lock(|_file| pause());
    until("a child with a lock", || {
        beside.order("try sh 0 0 d") != "0"
    });
    must(call(Sys::kill, [child as u64, 9]), "kill");
    assert_eq!(sys::term_signal(sys::wait(child)), Some(9));
    is_free(beside, "d");
}

/// A thread closes the file while another waits for a lock of it, who then has
/// none. Nothing of that stays open at the server.
fn closed(beside: &mut Beside) {
    take_there(beside, "ex 0 0 d");
    let file = open("d");
    let (says, hears) = mpsc::channel();
    let fd = file.as_raw_fd() as u64;
    let error = thread::scope(|scope| {
        let waiter = scope.spawn(|| {
            must(says.send(must(call(Sys::gettid, []), "gettid")), "send");
            record(&file, F_SETLKW, F_WRLCK, ALL)
        });
        until_asleep(must(hears.recv(), "a thread") as sys::Pid);
        must(call(Sys::close, [fd]), "close");
        beside.order("let go");
        waiter.join().expect("the thread")
    });
    std::mem::forget(file);
    assert_eq!(error, EBADF);
    is_free(beside, "d");
    until("the server hearing of the close", || {
        beside.order("opened").is_empty()
    });
}

/// Waits until all of the file `name` can be had at the server, which hears of an
/// owner who is gone soon after.
fn is_free(beside: &mut Beside, name: &str) {
    let start = Instant::now();
    while beside.order(&format!("try ex 0 0 {name}")) != "0" {
        if start.elapsed() > SOON {
            fail("a lock of nobody");
        }
    }
    println!("free after {:?}", start.elapsed());
}

/// What was written under a lock is there for the next who has it, though
/// neither asks for it to be safe.
fn changes(beside: &mut Beside) {
    let file = open("e");
    let mut bytes = [0; 4];
    must(file.read_exact_at(&mut bytes, 0), "read");
    for lock in [record_all, flock_all] {
        for turn in 0..3 {
            assert_eq!(lock(&file, true), 0);
            must(file.read_exact_at(&mut bytes, 0), "read");
            let number: u32 = String::from_utf8_lossy(&bytes).parse().expect("a number");
            let next = format!("{:04}", number + 1);
            must(file.write_all_at(next.as_bytes(), 0), "write");
            assert_eq!(lock(&file, false), 0);
            let script = format!(
                "[ $(head -c 4 e) = {next} ] && printf {:04} | dd of=e conv=notrunc status=none",
                number + 2,
            );
            beside.order(&script);
            println!("turn {turn}: {next}");
        }
    }
    assert_eq!(beside.order("head -c 4 e"), "0012");
}

fn record_all(file: &File, takes: bool) -> i32 {
    let kind = if takes { F_WRLCK } else { F_UNLCK };
    record(file, F_SETLKW, kind, ALL)
}

fn flock_all(file: &File, takes: bool) -> i32 {
    flock(file, if takes { LOCK_EX } else { LOCK_UN })
}

/// Two machines write different bytes of one page, each under a lock of its own
/// bytes, and the server's machine writes to the next page as well. It does
/// between a read and a write of this one, so both changes are one to who
/// compares what the server says of the file before and after.
fn one_page(beside: &mut Beside) {
    beside.order("printf %08192d 0 > f");
    let file = open("f");
    let set = |kind, range| record(&file, F_SETLKW, kind, range);
    let mut pages = [0; 2 * PAGE];
    for turn in 0..3 {
        let letter = b'a' + turn;
        assert_eq!(set(F_WRLCK, (0, 10)), 0);
        must(file.read_exact_at(&mut pages, 0), "read");
        let theirs = letter.to_ascii_uppercase();
        for at in [10, PAGE] {
            beside.order(&format!(
                "printf %010d 0 | tr 0 {} | dd of=f seek={at} bs=1 conv=notrunc status=none",
                char::from(theirs),
            ));
        }
        must(file.write_all_at(&[letter; 10], 0), "write");
        assert_eq!(set(F_UNLCK, (0, 10)), 0);
        assert_eq!(set(F_RDLCK, (10, 0)), 0);
        must(file.read_exact_at(&mut pages, 0), "read");
        let wanted = [[letter; 10], [theirs; 10]].concat();
        same("the page under a lock", &pages[..20], &wanted);
        same("the next page", &pages[PAGE..][..10], &[theirs; 10]);
        assert_eq!(set(F_UNLCK, ALL), 0);
        let is = beside.order("head -c 20 f");
        same("the page at the server", is.as_bytes(), &wanted);
    }
}
