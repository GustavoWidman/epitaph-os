//! The `memory` controller: what a group uses is counted, and one at its
//! limit gives memory back, slows down, or loses a process of its own and
//! nobody else's.

use std::fs;
use std::io::{Read, Seek, Write};
use std::os::fd::FromRawFd;
use std::time::{Duration, Instant};

use cases::groups::{map, spawn_in, touch, Group};
use cases::identity::{expect, must};
use cases::raw::{at, call, text, Sys, EAGAIN, EINVAL};
use cases::supervise::{close, end_with_parent, pause, pidfd_open, poll, until, PATIENCE, POLLIN};
use cases::{fail, sys};

const M: u64 = 1 << 20;
/// What counts of a group's memory may be off by: what the kernel keeps of
/// a process, and what a CPU has charged ahead.
const SLACK: u64 = 3 * M;

fn main() {
    limits();
    counts();
    stays_where_it_was_used();
    kills_inside();
    kills_below();
    kills_for_shared_memory();
    kills_in_a_system_call();
    kills_as_a_whole();
    lowered();
    slows_down();
    peaks();
}

/// A child in `group` that uses `bytes` and stays.
fn holder(group: &Group, bytes: u64) -> sys::Pid {
    let (ready, done) = sys::pipe_pair();
    let child = spawn_in(group, move || {
        end_with_parent();
        touch(bytes);
        close(done);
        pause()
    });
    close(done);
    let _ = sys::read_to_end(ready);
    close(ready);
    child
}

/// Fails unless `file` of `group` says `bytes`, or a bit more.
fn about(group: &Group, file: &str, key: &str, bytes: u64) {
    let got = group.number(file, key);
    if !(bytes..bytes + SLACK).contains(&got) {
        fail(format!("{file} {key}says {got} and not about {bytes}"));
    }
}

fn event(group: &Group, key: &str) -> u64 {
    group.number("memory.events", &format!("{key} "))
}

fn killed(child: sys::Pid, what: &str) {
    expect(sys::term_signal(sys::wait(child)), Some(9), what);
}

fn alive(child: sys::Pid) -> bool {
    let fd = must(pidfd_open(child, 0), "pidfd_open");
    let ended = poll(fd, POLLIN, Duration::ZERO) != 0;
    close(fd);
    !ended
}

/// What the files that take a size make of it.
fn limits() {
    let group = Group::new("limits", "+memory");
    for file in ["memory.max", "memory.high"] {
        expect(group.read(file), "max\n".into(), file);
        for (given, says) in [
            ("1048576", "1048576\n"),
            ("16M\n", "16777216\n"),
            ("0x10000k", "67108864\n"),
            ("1g", "1073741824\n"),
            ("8191", "4096\n"),
            ("max", "max\n"),
        ] {
            group.set(file, given);
            expect(group.read(file), says.into(), &format!("{given} in {file}"));
        }
        for bad in ["-1", "1MB", "lots"] {
            expect(
                group.write(file, bad),
                Err(EINVAL),
                &format!("{bad} in {file}"),
            );
        }
    }
    expect(group.read("memory.oom.group"), "0\n".into(), "oom.group");
    expect(group.write("memory.oom.group", 2), Err(EINVAL), "oom.group");
    expect(group.write("memory.reclaim", "max"), Err(EINVAL), "reclaim");
    let nothing = group.write("memory.reclaim", "32M");
    expect(nothing, Err(EAGAIN), "reclaim of an empty group");
    for key in ["low", "high", "max", "oom", "oom_kill", "oom_group_kill"] {
        expect(event(&group, key), 0, key);
    }
}

/// An empty file in memory.
fn memfd() -> fs::File {
    let name = text("memory");
    let fd = must(call(Sys::memfd_create, [at(&name), 0]), "memfd_create");
    // SAFETY: the call made the descriptor.
    unsafe { fs::File::from_raw_fd(fd as i32) }
}

fn fill(mut file: &fs::File, bytes: u64) -> std::io::Result<()> {
    let piece = [1; 64 << 10];
    (0..bytes / piece.len() as u64).try_for_each(|_| file.write_all(&piece))
}

fn counts() {
    let top = Group::new("counts", "+memory");
    top.set("cgroup.subtree_control", "+memory");
    let group = top.below("group");
    let private = holder(&group, 8 * M);
    let shared = spawn_in(&group, || {
        end_with_parent();
        let file = memfd();
        match fill(&file, 4 * M) {
            Ok(()) => pause(),
            Err(_) => 1,
        }
    });
    until("a file in memory", || {
        (4 * M..6 * M).contains(&group.number("memory.stat", "shmem "))
    });
    for group in [&top, &group] {
        about(group, "memory.current", "", 12 * M);
        about(group, "memory.stat", "anon ", 8 * M);
        about(group, "memory.stat", "shmem ", 4 * M);
        about(group, "memory.stat", "file ", 4 * M);
        let faults = group.number("memory.stat", "pgfault ");
        expect(faults >= 8 * M / 4096, true, &format!("{faults} faults"));
        let peak = group.number("memory.peak", "");
        expect(peak >= 12 * M, true, &format!("a peak of {peak}"));
    }
    for child in [private, shared] {
        cases::supervise::put_down(child);
    }
    until("everything is free", || {
        group.number("memory.current", "") < SLACK && group.number("memory.stat", "anon ") < M
    });
    let peak = top.number("memory.peak", "");
    expect(peak >= 12 * M, true, &format!("then a peak of {peak}"));
}

/// Memory is the group's that used it first, wherever its processes go,
/// and counts for those above once the group is gone.
fn stays_where_it_was_used() {
    let top = Group::new("stays", "+memory");
    top.set("cgroup.subtree_control", "+memory");
    let (from, to) = (top.below("from"), top.below("to"));
    let (go, gone) = sys::pipe_pair();
    let child = spawn_in(&from, || {
        end_with_parent();
        close(gone);
        touch(6 * M);
        let _ = sys::read_to_end(go);
        touch(4 * M);
        pause()
    });
    close(go);
    until("memory in the first", || {
        from.number("memory.stat", "anon ") >= 6 * M
    });
    to.set("cgroup.procs", child);
    close(gone);
    until("memory in the second", || {
        to.number("memory.stat", "anon ") >= 4 * M
    });
    about(&from, "memory.stat", "anon ", 6 * M);
    about(&to, "memory.stat", "anon ", 4 * M);
    from.remove();
    about(&top, "memory.stat", "anon ", 10 * M);
    cases::supervise::put_down(child);
    until("the rest is free", || {
        top.number("memory.stat", "anon ") < M && top.number("memory.current", "") < SLACK
    });
}

/// The largest process of a group ends at the limit, and nobody else.
fn kills_inside() {
    let top = Group::new("kills", "+memory");
    top.set("cgroup.subtree_control", "+memory");
    let (tight, other) = (top.below("tight"), top.below("other"));
    tight.set("memory.max", 16 * M);
    let small = holder(&tight, M);
    let outside = holder(&other, 24 * M);
    let large = spawn_in(&tight, || {
        touch(32 * M);
        0
    });
    killed(large, "past the limit");
    expect(tight.number("memory.peak", ""), 16 * M, "the peak");
    expect(event(&tight, "max") > 0, true, "the limit was in the way");
    for (group, file, kills) in [
        (&tight, "memory.events", 1),
        (&tight, "memory.events.local", 1),
        (&top, "memory.events", 1),
        (&top, "memory.events.local", 0),
        (&other, "memory.events", 0),
    ] {
        let got = [group.number(file, "oom "), group.number(file, "oom_kill ")];
        expect(got, [kills; 2], &group.at(file));
    }
    expect([small, outside].map(alive), [true; 2], "the others");
    until("the group has room again", || {
        tight.number("memory.current", "") < 8 * M
    });
    let fits = spawn_in(&tight, || {
        touch(8 * M);
        0
    });
    expect(sys::exit_code(sys::wait(fits)), Some(0), "one that fits");
    for child in [small, outside] {
        cases::supervise::put_down(child);
    }
}

/// The limit of a group holds for those below it together.
fn kills_below() {
    let top = Group::new("above", "+memory");
    top.set("cgroup.subtree_control", "+memory");
    top.set("memory.max", 16 * M);
    let (a, b) = (top.below("a"), top.below("b"));
    let first = holder(&a, 10 * M);
    let second = spawn_in(&b, || {
        touch(9 * M);
        pause()
    });
    // It is the larger of the two that ends. Linux may go on to the other
    // while the memory of the first is on its way back.
    killed(first, "the larger below a limit");
    let kills = [&top, &a].map(|group| group.number("memory.events.local", "oom_kill "));
    expect(kills, [0, 1], "where a process was killed");
    let out = [&a, &b].map(|group| event(group, "oom"));
    expect(event(&top, "oom") > 0, true, "where memory ran out");
    expect(out, [0; 2], "where it did not");
    cases::supervise::put_down(second);
}

fn kills_for_shared_memory() {
    let group = Group::new("shared", "+memory");
    group.set("memory.max", 16 * M);
    let writer = spawn_in(&group, || {
        let filled = fill(&memfd(), 32 * M);
        i32::from(filled.is_err())
    });
    killed(writer, "a file in memory past the limit");
    expect(event(&group, "oom_kill"), 1, "oom_kill");
}

/// The limit holds for memory that a system call fills, too.
fn kills_in_a_system_call() {
    let group = Group::new("call", "+memory");
    group.set("memory.max", 16 * M);
    let reader = spawn_in(&group, || {
        let start = map(64 * M);
        let zeros = fs::File::open("/dev/zero").expect("/dev/zero");
        // SAFETY: the mapping is that long, and nothing else uses it.
        let buf = unsafe { std::slice::from_raw_parts_mut(start as *mut u8, 64 * M as usize) };
        let _ = (&zeros).read_exact(buf);
        0
    });
    killed(reader, "a read past the limit");
    let peak = group.number("memory.peak", "");
    expect(peak < 24 * M, true, &format!("a peak of {peak}"));
    expect(event(&group, "oom_kill"), 1, "oom_kill");
}

fn kills_as_a_whole() {
    let top = Group::new("whole", "+memory");
    top.set("cgroup.subtree_control", "+memory");
    let (group, other) = (top.below("group"), top.below("other"));
    group.set("memory.max", 16 * M);
    group.set("memory.oom.group", 1);
    let outside = holder(&other, M);
    let small = [(); 2].map(|()| holder(&group, M));
    let large = spawn_in(&group, || {
        touch(32 * M);
        0
    });
    killed(large, "the largest");
    for child in small {
        killed(child, "one that goes with it");
    }
    expect(event(&group, "oom_group_kill"), 1, "oom_group_kill");
    // Linux may count the largest again as one of the group.
    let kills = event(&group, "oom_kill");
    expect((3..=4).contains(&kills), true, &format!("oom_kill {kills}"));
    expect(alive(outside), true, "one outside");
    cases::supervise::put_down(outside);
}

/// A limit below what is in use ends processes.
fn lowered() {
    let group = Group::new("lowered", "+memory");
    let child = holder(&group, 12 * M);
    group.set("memory.max", 8 * M);
    killed(child, "past the new limit");
    expect(event(&group, "oom_kill"), 1, "oom_kill");
    until("the group keeps its limit", || {
        group.number("memory.current", "") <= 8 * M
    });
}

/// Past `memory.high` a group goes on, slowly.
fn slows_down() {
    let group = Group::new("slow", "+memory");
    let took = |group: &Group| {
        let start = Instant::now();
        let child = spawn_in(group, || {
            touch(8 * M + M / 8 * 3);
            0
        });
        expect(sys::exit_code(sys::wait(child)), Some(0), "the process");
        start.elapsed()
    };
    let free = took(&group);
    group.set("memory.high", 8 * M);
    let slowed = took(&group);
    expect(
        slowed > free + Duration::from_millis(50) && slowed < PATIENCE,
        true,
        &format!("{slowed:?} past memory.high, {free:?} without"),
    );
    expect(event(&group, "high") > 0, true, "high");
    expect([event(&group, "max"), event(&group, "oom")], [0; 2], "max");
}

/// A write to `memory.peak` starts it afresh for who reads it through the
/// same descriptor.
fn peaks() {
    let group = Group::new("peaks", "+memory");
    let open = || {
        fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(group.at("memory.peak"))
            .unwrap_or_else(|err| fail(format!("memory.peak: {err}")))
    };
    let say = |mut file: &fs::File| -> u64 {
        let mut text = String::new();
        let read = file.rewind().and_then(|()| file.read_to_string(&mut text));
        match (read, text.trim().parse()) {
            (Ok(_), Ok(bytes)) => bytes,
            (read, _) => fail(format!("memory.peak says {text:?}, {read:?}")),
        }
    };
    let run = |bytes: u64| {
        let child = holder(&group, bytes);
        cases::supervise::put_down(child);
        until("it is free", || group.number("memory.current", "") < SLACK);
    };
    let (one, two) = (open(), open());
    run(12 * M);
    must((&one).write(b"x").map_err(|_| 0), "write memory.peak");
    run(8 * M);
    must((&two).write(b"x").map_err(|_| 0), "write memory.peak");
    run(4 * M);
    let within = |got: u64, want: u64| (want..want + SLACK).contains(&got);
    let got = [say(&one), say(&two), group.number("memory.peak", "")];
    // Linux forgets the first one's when the second starts afresh.
    let first = within(got[0], 8 * M) || within(got[0], 4 * M);
    if !(first && within(got[1], 4 * M) && within(got[2], 12 * M)) {
        fail(format!("peaks of {got:?} for 8, 4 and 12 MiB"));
    }
}
