//! The `cpuset` controller: which CPUs a group has of those above it, what
//! its files take and say, and that its threads, whether they run, sleep or
//! are being made, are on no other CPU, while what they asked for with
//! `sched_setaffinity` is kept for when the group gets it.

use std::fs;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{chown, MetadataExt};
use std::sync::atomic::Ordering;
use std::thread;
use std::time::Duration;

use cases::cpu::{self, Mask};
use cases::groups::{hog, spawn_in, used, Group};
use cases::identity::{become_user, expect, isolated, must};
use cases::raw::*;
use cases::supervise::*;
use cases::sys::{self, Pid};
use cases::turns::is_epitaph;
use cases::uring::{enter, register, set_up, setup, sq, Params, Ring, Sqe};

const ERANGE: i32 = 34;
const EOVERFLOW: i32 = 75;
const USER: u32 = 1000;

fn main() {
    files();
    lists();
    if cpu::need(1).len() == 1 {
        return;
    }
    shares();
    exclusive();
    partitions();
    follows();
    wishes();
    births();
    storm();
    switched();
    rights();
    rings();
}

/// The CPUs `pid` may run on, as its `status` lists them.
fn allowed(pid: Pid) -> String {
    let path = format!("/proc/{pid}/status");
    let status = must(fs::read_to_string(&path), &path);
    let line = status
        .lines()
        .find_map(|line| line.strip_prefix("Cpus_allowed_list:\t"));
    must(line.ok_or("no such line"), "Cpus_allowed_list").into()
}

/// The CPU `pid` runs on, or ran on last.
fn runs_on(pid: Pid) -> usize {
    let path = format!("/proc/{pid}/stat");
    let stat = must(fs::read_to_string(&path), &path);
    // The name, in brackets, is the second field.
    let fields = stat.rsplit(") ").next().unwrap_or_default();
    let cpu = fields.split(' ').nth(36).and_then(|cpu| cpu.parse().ok());
    must(cpu.ok_or("no such field"), "the CPU in stat")
}

/// The mask of `cpus` for `pid`, or for the caller if that is 0.
fn ask(pid: Pid, cpus: &[usize]) -> Result<(), i32> {
    let mask = cpu::mask_of(cpus);
    let args = [pid as u64, size_of::<Mask>() as u64, mask.as_ptr() as u64];
    call(Sys::sched_setaffinity, args).map(|_| ())
}

fn cpus_of(group: &Group) -> String {
    group.read("cpuset.cpus.effective").trim_end().into()
}

fn files() {
    let root = Group::root();
    let every = root.read("cpuset.cpus.effective");
    let last = cpu::usable().len() - 1;
    let want = match last {
        0 => "0\n".into(),
        last => format!("0-{last}\n"),
    };
    expect(&every, &want, "the CPUs of the root");
    expect(
        root.read("cpuset.mems.effective"),
        "0\n".into(),
        "its nodes",
    );
    let named = |file: &str| {
        let text = root.read(file);
        text.split_whitespace().any(|name| name == "cpuset")
    };
    expect(named("cgroup.controllers"), true, "cpuset in the root");
    let without = Group::new("without", "");
    expect(without.try_read("cpuset.cpus"), Err(ENOENT), "cpuset.cpus");
    drop(without);

    let group = Group::new("files", "+cpuset");
    expect(
        named("cgroup.subtree_control"),
        true,
        "cpuset for those below",
    );
    for (file, mode, text) in [
        ("cpuset.cpus", 0o644, "\n"),
        ("cpuset.cpus.effective", 0o444, every.as_str()),
        ("cpuset.cpus.exclusive", 0o644, "\n"),
        ("cpuset.cpus.exclusive.effective", 0o444, "\n"),
        ("cpuset.cpus.partition", 0o644, "member\n"),
        ("cpuset.mems", 0o644, "\n"),
        ("cpuset.mems.effective", 0o444, "0\n"),
    ] {
        let metadata = must(fs::metadata(group.at(file)), file);
        expect(metadata.mode() & 0o7777, mode, file);
        expect(group.read(file).as_str(), text, file);
        if !matches!(file, "cpuset.cpus.effective" | "cpuset.mems.effective") {
            expect(
                root.try_read(file),
                Err(ENOENT),
                &format!("{file} in the root"),
            );
        }
    }

    // Linux has the two files of cgroup v1 only if it is built for that.
    let table = must(fs::read_to_string("/proc/cgroups"), "/proc/cgroups");
    let listed = table.lines().any(|line| line.starts_with("cpuset\t"));
    let own = fs::read_to_string("/proc/self/cpuset").ok();
    expect(listed, own.is_some(), "cpuset in /proc/cgroups");
    if let Some(own) = own {
        expect(own.as_str(), "/\n", "the group of a process in the root");
        let inner = group.below("inner");
        let child = spawn_in(&inner, pause);
        let path = format!("/proc/{child}/cpuset");
        let shown = must(fs::read_to_string(&path), &path);
        // The inner group has no CPUs of its own.
        expect(shown.as_str(), "/files\n", "the group whose CPUs it has");
        put_down(child);
    }
}

/// What a list may look like.
fn lists() {
    let group = Group::new("lists", "+cpuset");
    let past = cpu::usable().len();
    for (text, want) in [
        ("0", Ok("0\n")),
        ("0-0,0", Ok("0\n")),
        (" 0 ", Ok("0\n")),
        ("0-0:1/2", Ok("0\n")),
        ("x", Err(EINVAL)),
        ("-1", Err(EINVAL)),
        ("0-", Err(EINVAL)),
        ("0:1/2", Err(EINVAL)),
        ("0-0:2/1", Err(EINVAL)),
        ("4294967296", Err(EOVERFLOW)),
        ("9999", Err(ERANGE)),
        ("\n", Ok("\n")),
    ] {
        let what = format!("cpuset.cpus after writing {text:?}");
        expect(group.write("cpuset.cpus", text), want.map(|_| ()), &what);
        if let Ok(shown) = want {
            expect(group.read("cpuset.cpus").as_str(), shown, &what);
        }
    }
    let refused = group.write("cpuset.cpus", past);
    expect(refused.is_err(), true, "a CPU that is not there");
    group.set("cpuset.mems", 0);
    expect(group.read("cpuset.mems").as_str(), "0\n", "cpuset.mems");
    expect(group.write("cpuset.mems", 1).is_err(), true, "another node");
    for file in ["cpuset.cpus.effective", "cpuset.mems.effective"] {
        expect(group.write(file, 0), Err(EINVAL), file);
    }
    // A group with somebody in it may ask for nothing again.
    let every = cpus_of(&Group::root());
    group.set("cpuset.cpus", 0);
    let child = spawn_in(&group, pause);
    group.set("cpuset.cpus", "\n");
    group.set("cpuset.mems", "\n");
    expect(allowed(child), every, "no CPU asked for");
    put_down(child);
}

/// A group has those of the CPUs it asks for that the one above has, or all
/// of the one above if there is none.
fn shares() {
    let every = cpus_of(&Group::root());
    let top = Group::new("shares", "+cpuset");
    top.set("cgroup.subtree_control", "+cpuset");
    let (one, other) = (top.below("one"), top.below("other"));
    one.set("cgroup.subtree_control", "+cpuset");
    let deep = one.below("deep");
    let sees = |what: &str, wants: [&str; 4]| {
        for (group, want) in [&top, &one, &deep, &other].into_iter().zip(wants) {
            let what = format!("{what}: {}", group.at(""));
            expect(cpus_of(group).as_str(), want, &what);
        }
    };
    sees("nothing asked for", [&every; 4]);
    one.set("cpuset.cpus", 1);
    sees("one asks for CPU 1", [&every, "1", "1", &every]);
    deep.set("cpuset.cpus", 0);
    sees("the one below for CPU 0", [&every, "1", "1", &every]);
    top.set("cpuset.cpus", 0);
    sees("the one above has CPU 0", ["0"; 4]);
    expect(one.read("cpuset.cpus").as_str(), "1\n", "what it asks for");
    top.set("cpuset.cpus", "0-1");
    sees("it has both", ["0-1", "1", "1", "0-1"]);
    one.set("cpuset.cpus", "0,1");
    sees("one asks for both", ["0-1", "0-1", "0", "0-1"]);
    top.set("cpuset.cpus", "\n");
    one.set("cpuset.cpus", "\n");
    sees("one gives them back", [&every, &every, "0", &every]);
}

/// No two groups next to each other have the same CPU for their own.
fn exclusive() {
    let top = Group::new("exclusive", "+cpuset");
    top.set("cgroup.subtree_control", "+cpuset");
    let (one, other) = (top.below("one"), top.below("other"));
    let file = "cpuset.cpus.exclusive";
    top.set(file, "0-1");
    one.set(file, 0);
    expect(one.read(file).as_str(), "0\n", file);
    expect(
        other.write(file, "0-1"),
        Err(EINVAL),
        "a CPU of the other's",
    );
    other.set(file, 1);
    for (group, want) in [(&top, "0-1\n"), (&one, "0\n"), (&other, "1\n")] {
        let what = "cpuset.cpus.exclusive.effective";
        expect(group.read(what).as_str(), want, what);
    }
    other.set(file, "\n");
    other.set("cpuset.cpus", 1);
    expect(
        one.write(file, "0-1"),
        Err(EINVAL),
        "all that the other asks for",
    );
    // They are not all that it asks for.
    other.set("cpuset.cpus", 0);
    expect(cpus_of(&other).as_str(), "0", "a CPU that is another's own");
}

/// A group that cannot be a partition says so when it is read.
fn partitions() {
    let file = "cpuset.cpus.partition";
    let top = Group::new("partitions", "+cpuset");
    top.set("cgroup.subtree_control", "+cpuset");
    let inner = top.below("inner");
    expect(top.write(file, "something"), Err(EINVAL), file);
    for kind in ["root", "isolated"] {
        inner.set(file, kind);
        let said = inner.read(file);
        let invalid = said.starts_with(&format!("{kind} invalid (")) && said.ends_with(")\n");
        expect(invalid, true, &format!("no {kind}, but {said:?}"));
        inner.set(file, "member");
        expect(inner.read(file).as_str(), "member\n", file);
    }
}

/// Those who run and those who sleep leave the CPUs that a group loses, and
/// so does whoever comes into the group.
fn follows() {
    let every = cpus_of(&Group::root());
    let top = Group::new("follows", "+cpuset");
    top.set("cgroup.subtree_control", "+cpuset");
    let (inner, beside) = (top.below("inner"), top.below("beside"));
    beside.set("cpuset.cpus", 1);
    let (busy, idle) = (hog(&inner, false), spawn_in(&inner, pause));
    let sees = |cpus: &str| {
        for child in [busy, idle] {
            let what = format!("the CPUs of {child}");
            expect(allowed(child).as_str(), cpus, &what);
        }
    };
    sees(&every);
    for group in [&top, &inner] {
        for round in 0..10 {
            let cpu = round % 2;
            group.set("cpuset.cpus", cpu);
            sees(&cpu.to_string());
            until("the busy one moves", || runs_on(busy) == cpu);
        }
        top.set("cpuset.cpus", "0-1");
    }
    inner.set("cpuset.cpus", 0);
    for (group, cpu) in [(&beside, 1), (&inner, 0)] {
        for child in [busy, idle] {
            group.set("cgroup.procs", child);
        }
        sees(&cpu.to_string());
        until("the busy one is there", || runs_on(busy) == cpu);
    }
    let root = Group::root();
    for child in [busy, idle] {
        root.set("cgroup.procs", child);
    }
    sees(&every);
    put_down(busy);
    put_down(idle);

    // Every thread of a process, and those that they make.
    inner.set("cpuset.cpus", 1);
    let child = spawn_in(&beside, || {
        inner.set("cgroup.procs", 0);
        inner.set("cpuset.cpus", 0);
        let on_first = || cpu::usable() == [0] && cpu::current() == 0;
        let all = thread::scope(|scope| {
            let threads = [(); 4].map(|()| {
                scope.spawn(|| on_first() && thread::spawn(on_first).join().unwrap_or(false))
            });
            threads.map(|thread| thread.join().unwrap_or(false))
        });
        i32::from(all != [true; 4] || !on_first())
    });
    expect(sys::wait(child), 0, "threads on the CPU of their group");
    let sleeping = spawn_in(&beside, || {
        let threads = [(); 3].map(|()| thread::spawn(pause));
        for thread in threads {
            let _ = thread.join();
        }
        0
    });
    let tasks = format!("/proc/{sleeping}/task");
    let threads = || -> Vec<Pid> {
        let entries = must(fs::read_dir(&tasks), &tasks);
        entries
            .filter_map(|entry| entry.ok()?.file_name().to_str()?.parse().ok())
            .collect()
    };
    until("four threads", || threads().len() == 4);
    inner.set("cgroup.procs", sleeping);
    for thread in threads() {
        expect(allowed(thread).as_str(), "0", "a thread that was moved");
    }
    put_down(sleeping);
}

/// `sched_setaffinity` takes CPUs of the group only, and is not forgotten.
fn wishes() {
    let every = cpus_of(&Group::root());
    let group = Group::new("wishes", "+cpuset");
    let child = spawn_in(&group, pause);
    must(ask(child, &[1]), "ask for CPU 1");
    expect(allowed(child).as_str(), "1", "one of the group's");
    group.set("cpuset.cpus", 0);
    expect(allowed(child).as_str(), "0", "the group loses it");
    expect(ask(child, &[1]), Err(EINVAL), "ask for another's CPU");
    group.set("cpuset.cpus", "0-1");
    expect(allowed(child).as_str(), "1", "the group has it again");
    group.set("cpuset.cpus", 0);
    must(
        ask(child, &[0, 1]),
        "ask for one of the group's and another",
    );
    expect(allowed(child).as_str(), "0", "what there is of these");
    group.set("cpuset.cpus", 1);
    expect(allowed(child).as_str(), "1", "the other");
    group.set("cpuset.cpus", 0);
    Group::root().set("cgroup.procs", child);
    expect(allowed(child).as_str(), "0-1", "both, elsewhere");
    must(ask(child, &cpu::usable()), "ask for all");
    expect(allowed(child), every, "all");
    group.set("cgroup.procs", child);
    expect(allowed(child).as_str(), "0", "in the group again");
    put_down(child);

    // A child asks for what its parent asked for.
    let parent = spawn_in(&group, || {
        // CPU 0 is all there is to have.
        let _ = ask(0, &[0, 1]);
        group.set("cpuset.cpus", 1);
        let child = sleeper();
        let within = allowed(child) == "1";
        Group::root().set("cgroup.procs", child);
        let outside = allowed(child) == "0-1";
        put_down(child);
        i32::from(!within || !outside)
    });
    expect(sys::wait(parent), 0, "what a child asks for");
}

/// A child is on the CPUs of the group that it is born into.
fn births() {
    let group = Group::new("births", "+cpuset");
    group.set("cpuset.cpus", 1);
    let directory = group.open();
    let args = CloneArgs {
        flags: CLONE_INTO_CGROUP,
        cgroup: directory.as_raw_fd() as u64,
        ..CloneArgs::fork()
    };
    let there = || i32::from(cpu::usable() != [1] || cpu::current() != 1);
    for _ in 0..20 {
        let child = must(clone3(&args, there), "clone3 into the group");
        expect(sys::wait(child), 0, "a child on the CPU of its group");
    }
    let out = spawn_in(&group, || {
        let root = Group::root().open();
        let args = CloneArgs {
            cgroup: root.as_raw_fd() as u64,
            ..args
        };
        let child = must(clone3(&args, pause), "clone3 into the root");
        let free = allowed(child) == cpus_of(&Group::root());
        put_down(child);
        i32::from(!free)
    });
    expect(sys::wait(out), 0, "a child in the root of one in a group");
}

/// Forks while the CPUs change: whoever is there in the end has the last
/// ones.
fn storm() {
    const PARENTS: usize = 3;
    const CHILDREN: usize = 25;
    let group = Group::new("storm", "+cpuset");
    let elsewhere = Group::new("elsewhere", "+cpuset");
    elsewhere.set("cpuset.cpus", 0);
    let directory = group.open();
    let into = CloneArgs {
        flags: CLONE_INTO_CGROUP,
        cgroup: directory.as_raw_fd() as u64,
        ..CloneArgs::fork()
    };
    for round in 0..4 {
        let forks = || {
            for _ in 0..CHILDREN {
                // Half of the rounds fork from another group into this one.
                let args = [CloneArgs::fork(), into][round % 2];
                must(clone3(&args, pause), "clone3");
            }
            pause()
        };
        let parents = [(); PARENTS].map(|()| match round % 2 {
            0 => spawn_in(&group, forks),
            _ => spawn_in(&elsewhere, forks),
        });
        let all = PARENTS * (CHILDREN + 1 - round % 2);
        let mut cpu = 0;
        until("everybody is there", || {
            cpu = 1 - cpu;
            group.set("cpuset.cpus", cpu);
            group.processes().len() == all
        });
        for child in group.processes() {
            let what = format!("the CPUs of {child} after the last change");
            expect(allowed(child), cpu.to_string(), &what);
        }
        group.set("cgroup.kill", 1);
        elsewhere.set("cgroup.kill", 1);
        for parent in parents {
            sys::wait(parent);
        }
        until("the group is empty", || group.processes().is_empty());
    }
}

/// Groups without the controller have the CPUs of the one above.
fn switched() {
    let every = cpus_of(&Group::root());
    let top = Group::new("switched", "+cpuset");
    top.set("cgroup.subtree_control", "+cpuset");
    let inner = top.below("inner");
    inner.set("cpuset.cpus", 0);
    let child = spawn_in(&inner, pause);
    expect(allowed(child).as_str(), "0", "with the controller");
    top.set("cgroup.subtree_control", "-cpuset");
    expect(allowed(child), every.clone(), "without");
    expect(inner.try_read("cpuset.cpus"), Err(ENOENT), "its file");
    top.set("cpuset.cpus", 1);
    expect(allowed(child).as_str(), "1", "the CPUs of the one above");
    top.set("cgroup.subtree_control", "+cpuset");
    expect(inner.read("cpuset.cpus").as_str(), "\n", "with it again");
    expect(allowed(child).as_str(), "1", "nothing asked for");
    put_down(child);
}

/// Who moves a process to other CPUs has to be allowed to schedule it.
fn rights() {
    let top = Group::new("rights", "+cpuset");
    top.set("cgroup.subtree_control", "+cpuset");
    let (one, other) = (top.below("one"), top.below("other"));
    for group in [&top, &one, &other] {
        let file = group.at("cgroup.procs");
        must(chown(&file, Some(USER), Some(USER)), &file);
    }
    let child = spawn_in(&one, pause);
    let moves = |to: &Group, want: Result<(), i32>, what: &str| {
        isolated(|| {
            become_user(USER, USER, &[]);
            expect(to.write("cgroup.procs", child), want, what);
        });
    };
    moves(&other, Ok(()), "a user moves a process of root's");
    one.set("cpuset.cpus", 0);
    moves(&one, Err(EPERM), "to other CPUs");
    expect(other.processes(), vec![child], "where it stays");
    one.set("cpuset.cpus", "\n");
    moves(&one, Ok(()), "to the same CPUs");
    put_down(child);
}

/// The CPU of the poller of the ring that `pid` has, if it has one yet.
fn polls_on(pid: Pid) -> Option<usize> {
    let dir = format!("/proc/{pid}/fdinfo");
    let mut files = must(fs::read_dir(&dir), &dir).flatten();
    files.find_map(|file| {
        let info = fs::read_to_string(file.path()).ok()?;
        let cpu = info
            .lines()
            .find_map(|l| l.strip_prefix("SqThreadCpu:\t"))?;
        cpu.parse().ok()
    })
}

/// The threads that work for a ring are on the CPUs of the group.
fn rings() {
    let group = Group::new("rings", "+cpuset");
    group.set("cpuset.cpus", 0);
    let child = spawn_in(&group, || {
        let polled = |cpu| Params {
            sq_thread_cpu: cpu,
            ..Params::flags(setup::SQPOLL | setup::SQ_AFF)
        };
        let outside = set_up(8, &mut polled(1)).err();
        expect(outside, Some(EINVAL), "a poller on another's CPU");
        must(Ring::create(8, polled(0)), "a poller on the group's");
        let ring = Ring::new(4);
        for (cpus, want) in [(0b10u64, Err(EINVAL)), (0b11, Err(EINVAL)), (0b01, Ok(0))] {
            let set = ring.register(register::IOWQ_AFF, &raw const cpus as u64, 8);
            expect(set, want, &format!("workers on the CPUs {cpus:#b}"));
        }
        0
    });
    expect(sys::wait(child), 0, "rings in a group");

    // A poller notes its CPU each time it wakes, so this one sleeps at once.
    group.set("cpuset.cpus", "0-1");
    let [served] = shared();
    let child = spawn_in(&group, || {
        end_with_parent();
        let params = Params {
            sq_thread_cpu: 1,
            sq_thread_idle: 1,
            ..Params::flags(setup::SQPOLL | setup::SQ_AFF)
        };
        let ring = must(Ring::create(8, params), "a poller that sleeps");
        loop {
            ring.push(Sqe::nop(0));
            must(ring.enter(0, 0, enter::SQ_WAKEUP), "wake the poller");
            ring.wait();
            served.fetch_add(1, Ordering::Relaxed);
            thread::sleep(Duration::from_millis(5));
        }
    });
    // On Linux a poller goes to the CPU it was made for when it starts, also
    // if the group has lost that one since. The ring names the CPU before.
    if !is_epitaph() {
        until_counted("the poller starts", served);
    }
    until("the poller is on CPU 1", || polls_on(child) == Some(1));
    for cpu in [0, 1] {
        group.set("cpuset.cpus", cpu);
        until(&format!("the poller moves to CPU {cpu}"), || {
            polls_on(child) == Some(cpu)
        });
    }
    group.set("cgroup.kill", 1);
    sys::wait(child);

    // A poller that never sleeps and a thread that computes, both on a CPU
    // of their own, have to share one when the group has no other.
    group.set("cpuset.cpus", "0-1");
    let child = spawn_in(&group, || {
        end_with_parent();
        let params = Params {
            sq_thread_cpu: 1,
            sq_thread_idle: 60_000,
            ..Params::flags(setup::SQPOLL | setup::SQ_AFF)
        };
        let ring = must(Ring::create(8, params), "a poller on CPU 1");
        ring.push(Sqe::nop(0));
        if ring.flags() & sq::NEED_WAKEUP != 0 {
            must(ring.enter(0, 0, enter::SQ_WAKEUP), "wake the poller");
        }
        if !is_epitaph() {
            // This poller has to have started as well.
            ring.wait();
        }
        cpu::pin(0);
        loop {
            cpu::spin(1 << 20);
        }
    });
    let time = Duration::from_millis(200);
    let share = |time| used([&group], time)[0];
    until("the poller polls", || {
        share(Duration::from_millis(5)) > Duration::from_millis(1)
    });
    for cpu in [0, 1] {
        group.set("cpuset.cpus", cpu);
        // They may be a tick late to leave.
        thread::sleep(Duration::from_millis(20));
        let used = share(time);
        let what = format!("{used:?} of CPU {cpu} in {time:?}");
        expect(used < time * 3 / 2 || cases::shared_host(), true, &what);
    }
    group.set("cgroup.kill", 1);
    sys::wait(child);
}
