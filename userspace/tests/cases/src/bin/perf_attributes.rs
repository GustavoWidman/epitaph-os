//! What `perf_event_open` takes and refuses, whose events a program may have,
//! and what an exec with new rights does to them.

use std::fs;

use cases::identity::{expect, install, isolated, must};
use cases::namespaces::with_sys;
use cases::perf::{
    Attr, Event, Fresh, DUMMY, ENABLE, ENABLE_ON_EXEC, EXCLUDE_KERNEL, INHERIT, INHERIT_THREAD,
    NONE, OF_GROUP, PAGE_FAULTS, PINNED, REMOVE_ON_EXEC, TASK_CLOCK,
};
use cases::raw::{
    at, call, text, Sys, E2BIG, EACCES, EBADF, EFAULT, EINVAL, ENOENT, ENOSPC, ENOTTY, ESRCH,
};
use cases::{fail, sys};

const NO_GROUP: u64 = 1;
const CLOEXEC: u64 = 8;
const PARANOID: &str = "/proc/sys/kernel/perf_event_paranoid";
const TYPE: &str = "/sys/bus/event_source/devices/software/type";
const PROGRAM: &str = "/tmp/perf-set-uid";
const PAGES: usize = 2000;

fn error(attr: &Attr) -> i32 {
    attr.open(0, NONE, NONE, 0).err().unwrap_or(0)
}

fn structures() {
    let good = Attr::software(DUMMY, 0);
    expect(error(&good), 0, "a plain event");
    for size in [0, 64, 72, 80, 96, 104, 112, 120, 128, 136] {
        expect(
            error(&Attr { size, ..good }),
            0,
            "a size of an older version",
        );
    }
    for size in [1, 63, 4097] {
        let attr = Attr { size, ..good };
        expect(error(&attr), E2BIG, "a size of no version");
        // The kernel wrote the size that it knows.
        check_size(&attr);
    }
    #[repr(C)]
    struct Longer(Attr, [u64; 40]);
    let mut longer = Longer(good, [0; 40]);
    longer.0.size = size_of::<Longer>() as u32;
    let open = |longer: &Longer| {
        let args = [&raw const *longer as u64, 0, NONE as u64, NONE as u64, 0];
        call(Sys::perf_event_open, args).map(|fd| drop(Event(fd as i32)))
    };
    expect(open(&longer), Ok(()), "a longer version with nothing in it");
    longer.1[39] = 1;
    expect(open(&longer), Err(E2BIG), "a longer version with something");
    check_size(&longer.0);

    let with = |flags| error(&Attr { flags, ..good });
    expect(with(1 << 63), EINVAL, "a flag that nobody knows");
    expect(with(INHERIT_THREAD), EINVAL, "threads without inheriting");
    expect(with(INHERIT_THREAD | INHERIT), 0, "threads that inherit");
    let both = REMOVE_ON_EXEC | ENABLE_ON_EXEC;
    expect(with(both), EINVAL, "an exec that starts and ends it");
    let sample_type = 1 << 40;
    expect(
        error(&Attr {
            sample_type,
            ..good
        }),
        EINVAL,
        "a sample type",
    );
    expect(error(&good.reads(1 << 40)), EINVAL, "a read format");
    let config = 1000;
    expect(error(&Attr { config, ..good }), ENOENT, "no such counter");
    let kind = 0xffff;
    expect(error(&Attr { kind, ..good }), ENOENT, "no such type");
    let bad = call(Sys::perf_event_open, [8, 0, NONE as u64, NONE as u64, 0]);
    expect(bad, Err(EFAULT), "a structure that is not there");
}

fn check_size(attr: &Attr) {
    // SAFETY: a plain read of a field that the kernel may have written.
    let size = unsafe { (&raw const attr.size).read_volatile() };
    if size < 136 || size % 8 != 0 {
        fail(format!("the kernel says that it knows {size} bytes"));
    }
}

fn arguments() {
    let good = Attr::software(DUMMY, 0);
    let open = |pid, cpu, group, flags| {
        let opened = good.open(pid, cpu, group, flags);
        opened.map(drop).err().unwrap_or(0)
    };
    expect(open(0, NONE, NONE, 1 << 10), EINVAL, "a flag of the call");
    expect(open(NONE, NONE, NONE, 0), EINVAL, "neither thread nor CPU");
    expect(open(0, 100_000, NONE, 0), EINVAL, "a CPU that is not there");
    expect(open(0, -2, NONE, 0), EINVAL, "a negative CPU");
    expect(open(i32::MAX, NONE, NONE, 0), ESRCH, "no such thread");
    expect(open(0, NONE, 1000, 0), EBADF, "a group that is not open");
    let null = fs::File::open("/dev/null").unwrap();
    let null = std::os::fd::AsRawFd::as_raw_fd(&null);
    expect(open(0, NONE, null, 0), EBADF, "a group that is no event");

    let first = good.open_own();
    expect(open(0, NONE, first.0, 0), 0, "a second in a group");
    expect(
        open(0, 0, first.0, 0),
        EINVAL,
        "one for a CPU in a group for all",
    );
    expect(open(0, 0, first.0, NO_GROUP), 0, "one that is in no group");
    let grouped = |flags| Attr { flags, ..good }.open(0, NONE, first.0, 0);
    let refused = |flags| grouped(flags).map(drop).err();
    expect(refused(PINNED), Some(EINVAL), "one that wants to be first");
    expect(
        refused(INHERIT),
        Some(EINVAL),
        "one that inherits with one that does not",
    );
    let second = must(grouped(0), "a second");
    let third = good.open(0, NONE, second.0, 0).map(drop);
    expect(third, Err(EINVAL), "a group in a group");

    // The descriptor.
    const F_GETFD: u64 = 1;
    let kept = must(call(Sys::fcntl, [first.0 as u64, F_GETFD]), "F_GETFD");
    let closed = must(good.open(0, NONE, NONE, CLOEXEC), "one that closes");
    let closes = must(call(Sys::fcntl, [closed.0 as u64, F_GETFD]), "F_GETFD");
    expect((kept, closes), (0, 1), "close-on-exec");
    let name = fs::read_link(format!("/proc/self/fd/{}", first.0)).unwrap();
    expect(name.to_str(), Some("anon_inode:[perf_event]"), "its name");
    let mut word = 0u64;
    let short = call(Sys::read, [first.0 as u64, &raw mut word as u64, 8]);
    expect(short, Err(ENOSPC), "a read with too little room");
    let written = call(Sys::write, [first.0 as u64, &raw const word as u64, 8]);
    expect(written, Err(EINVAL), "a write");
    expect(first.try_control(0x1234, 0), Err(ENOTTY), "no such ioctl");
    let group = Attr::software(DUMMY, 0).reads(OF_GROUP).open_own();
    expect(group.words(), vec![1, 0], "a group of one");

    with_sys(|| {
        let kind = must(fs::read_to_string(TYPE), TYPE);
        expect(kind.trim(), "1", "the type in sysfs");
    });
}

fn set_paranoid(level: i32) {
    must(fs::write(PARANOID, level.to_string()), PARANOID);
}

fn become_user(uid: u64) {
    must(call(Sys::setgroups, [0, 0]), "setgroups");
    must(call(Sys::setresgid, [uid; 3]), "setresgid");
    must(call(Sys::setresuid, [uid; 3]), "setresuid");
}

/// What a user without rights may open, by `kernel.perf_event_paranoid`.
fn rights() {
    let before = must(fs::read_to_string(PARANOID), PARANOID);
    let own = must(call(Sys::getpid, []), "getpid") as i32;
    for level in [2, 1, 0, -1] {
        set_paranoid(level);
        isolated(|| {
            become_user(1000);
            let open = |flags, pid, cpu| {
                let opened = Attr::software(DUMMY, flags).open(pid, cpu, NONE, 0);
                opened.map(drop).err().unwrap_or(0)
            };
            let unless = |refused: bool| if refused { EACCES } else { 0 };
            let what = |what: &str| format!("{what} at level {level}");
            expect(open(EXCLUDE_KERNEL, 0, NONE), 0, &what("its own program"));
            expect(open(0, 0, NONE), unless(level > 1), &what("the kernel"));
            let cpu = open(EXCLUDE_KERNEL, NONE, 0);
            expect(cpu, unless(level > 0), &what("a CPU"));
            // This one is root's.
            expect(open(EXCLUDE_KERNEL, own, NONE), EACCES, &what("another"));
        });
    }
    set_paranoid(2);
    expect(error(&Attr::software(DUMMY, 0)), 0, "root at any level");
    must(fs::write(PARANOID, before), PARANOID);
}

/// An event that a user has of a thread sees nothing of a program that runs as
/// somebody else.
fn gained() {
    // A program with many tests in it knows by its name which one it is.
    let name = std::env::args().next().unwrap();
    let faults = |mode| {
        install(PROGRAM, 0, 0, mode);
        let (read, write) = sys::pipe_pair();
        isolated(|| {
            become_user(1000);
            // SAFETY: the descriptors are the child's own.
            unsafe { sys::close(read) };
            let attr = Attr::software(PAGE_FAULTS, EXCLUDE_KERNEL | INHERIT);
            let event = attr.open_own();
            let child = sys::spawn(|| {
                let (program, name, argument) = (text(PROGRAM), text(&name), text("touch"));
                let argv = [at(&name), at(&argument), 0];
                let args = [at(&program), argv.as_ptr() as u64, 0];
                call(Sys::execve, args).unwrap_err()
            });
            expect(sys::wait(child), 0, "the program");
            must(
                sys::write_all(write, &event.value().to_ne_bytes()),
                "a pipe",
            );
        });
        let mut count = [0; 8];
        // SAFETY: the buffer has the room.
        unsafe { sys::read(read, count.as_mut_ptr().cast(), 8) };
        // SAFETY: both are open.
        unsafe { (sys::close(read), sys::close(write)) };
        u64::from_ne_bytes(count)
    };
    let (plain, set_uid) = (faults(0o755), faults(0o4755));
    let _ = fs::remove_file(PROGRAM);
    if plain < PAGES as u64 || set_uid >= PAGES as u64 {
        fail(format!(
            "{plain} faults of a program, {set_uid} of a set-uid one"
        ));
    }
}

/// `prctl` turns off and on what the thread opened, whoever it is for.
fn opened() {
    const PR_TASK_PERF_EVENTS_DISABLE: u64 = 31;
    const PR_TASK_PERF_EVENTS_ENABLE: u64 = 32;
    let event = Attr::software(TASK_CLOCK, 0).open_own();
    must(call(Sys::prctl, [PR_TASK_PERF_EVENTS_DISABLE]), "prctl");
    let count = event.count();
    expect(event.count(), count, "an event that is off");
    must(call(Sys::prctl, [PR_TASK_PERF_EVENTS_ENABLE]), "prctl");
    Fresh::new(1).touch();
    if event.count() == count {
        fail("an event that is on again stands still");
    }
    event.control(ENABLE, 0);
}

fn main() {
    if std::env::args().nth(1).as_deref() == Some("touch") {
        Fresh::new(PAGES).touch();
        return;
    }
    structures();
    arguments();
    opened();
    rights();
    gained();
}
