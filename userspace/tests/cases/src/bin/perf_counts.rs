//! What the events of the kernel's own counters count: faults, switches, moves
//! between CPUs and time, for a thread, its children, a program and a CPU.

use std::io::{Read, Write};
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use cases::identity::{expect, must};
use cases::perf::{
    Attr, Event, Fresh, CPU_CLOCK, DISABLE, DISABLED, ENABLE, ENABLE_ON_EXEC, EXCLUDE_KERNEL,
    INHERIT, INHERIT_THREAD, MAJOR_FAULTS, MIGRATIONS, MINOR_FAULTS, NONE, OF_GROUP, PAGE_FAULTS,
    REMOVE_ON_EXEC, RESET, SWITCHES, TASK_CLOCK, TIMES, WHOLE_GROUP, WITH_ID,
};
use cases::raw::{call, Sys};
use cases::{cpu, fail, sys};

const PAGES: usize = 200;

fn check(holds: bool, what: &str, seen: impl std::fmt::Debug) {
    if !holds {
        fail(format!("{what}: {seen:?}"));
    }
}

/// `count` is as many as `least`, and a few more at most.
fn check_near(count: u64, least: usize, what: &str) {
    let least = least as u64;
    check((least..least + 60).contains(&count), what, (count, least));
}

fn spin(length: Duration) {
    let start = Instant::now();
    while start.elapsed() < length {
        std::hint::spin_loop();
    }
}

fn faults() {
    let all = Attr::software(PAGE_FAULTS, 0).open_own();
    let minor = Attr::software(MINOR_FAULTS, 0).open_own();
    let major = Attr::software(MAJOR_FAULTS, 0).open_own();
    let user = Attr::software(PAGE_FAULTS, EXCLUDE_KERNEL).open_own();
    Fresh::new(PAGES).touch();
    check_near(all.value(), PAGES, "faults");
    check_near(minor.value(), PAGES, "faults without a read");
    check_near(user.value(), PAGES, "faults of the program");
    expect(major.value(), 0, "faults with a read");

    all.control(DISABLE, 0);
    let before = all.count();
    Fresh::new(PAGES).touch();
    expect(all.count(), before, "an event that is off");
    all.control(RESET, 0);
    expect(all.value(), 0, "an event after a reset");
    all.control(ENABLE, 0);
    Fresh::new(PAGES).touch();
    check_near(all.value(), PAGES, "faults after it is on again");
    check(
        all.count().enabled > before.enabled,
        "a reset keeps the times",
        before,
    );
}

fn switches() {
    const SLEEPS: usize = 20;
    let all = Attr::software(SWITCHES, 0).open_own();
    // The kernel switches, not the program.
    let user = Attr::software(SWITCHES, EXCLUDE_KERNEL).open_own();
    for _ in 0..SLEEPS {
        thread::sleep(Duration::from_millis(1));
    }
    check(all.value() >= SLEEPS as u64, "switches", all.count());
    expect(user.value(), 0, "switches of the program itself");
}

fn migrations(cpus: &[usize]) {
    const MOVES: usize = 10;
    cpu::pin(cpus[0]);
    let event = Attr::software(MIGRATIONS, 0).open_own();
    for round in 0..MOVES {
        cpu::pin(cpus[(round + 1) % 2]);
    }
    expect(event.value(), MOVES as u64, "moves between CPUs");
    must(cpu::set_affinity(&cpu::mask_of(cpus)), "every CPU again");
}

fn times(cpus: &[usize]) {
    let start = Instant::now();
    let clock = Attr::software(TASK_CLOCK, 0).open_own();
    spin(Duration::from_millis(20));
    let count = clock.count();
    let passed = start.elapsed().as_nanos() as u64;
    check(
        count.value > 0 && count.value <= passed,
        "time",
        (count, passed),
    );
    expect(count.enabled, count.running, "an event that always counts");
    let apart = count.value.abs_diff(count.running);
    check(apart < 5_000_000, "the clock and the time it ran", count);

    // Asleep it does not go on.
    let before = clock.value();
    thread::sleep(Duration::from_millis(100));
    let slept = clock.value() - before;
    check(
        slept < 50_000_000,
        "the time of a thread that sleeps",
        slept,
    );

    // An event for a CPU where the thread is not.
    cpu::pin(cpus[0]);
    let attr = Attr::software(TASK_CLOCK, 0);
    let away = must(attr.open(0, cpus[1] as i32, NONE, 0), "an event for a CPU");
    spin(Duration::from_millis(5));
    let count = away.count();
    check(
        count.enabled > 0 && (count.value, count.running) == (0, 0),
        "an event for another CPU",
        count,
    );
    cpu::pin(cpus[1]);
    spin(Duration::from_millis(5));
    let count = away.count();
    check(
        count.running > 0 && count.running < count.enabled,
        "an event for a CPU that the thread came to",
        count,
    );
    must(cpu::set_affinity(&cpu::mask_of(cpus)), "every CPU again");
}

fn groups() {
    let format = TIMES | WITH_ID | OF_GROUP;
    let first = Attr::software(PAGE_FAULTS, DISABLED)
        .reads(format)
        .open_own();
    let attr = Attr::software(MINOR_FAULTS, 0).reads(TIMES);
    let second = must(attr.open(0, NONE, first.0, 0), "the second of a group");
    Fresh::new(PAGES).touch();
    expect(second.count().value, 0, "one whose first is off");
    expect(
        second.count().enabled,
        0,
        "the time of one whose first is off",
    );

    first.control(ENABLE, 0);
    Fresh::new(PAGES).touch();
    first.control(DISABLE, 0);
    let words = first.words();
    let [2, enabled, running, faults, id, minor, other] = words[..] else {
        fail(format!("a group gave {words:?}"))
    };
    expect([id, other], [first.id(), second.id()], "the ids of a group");
    check(enabled > 0 && enabled == running, "its times", &words);
    check_near(faults, PAGES, "the first of a group");
    expect(minor, faults, "both of a group");

    first.control(RESET, WHOLE_GROUP);
    expect(second.value(), 0, "a reset of the whole group");
    second.control(DISABLE, 0);
    first.control(ENABLE, WHOLE_GROUP);
    Fresh::new(PAGES).touch();
    check_near(second.value(), PAGES, "the group turned on");
    first.control(DISABLE, WHOLE_GROUP);
    second.control(ENABLE, 0);
    let before = second.value();
    drop(first);
    // Linux lets it count from the next switch to the thread on.
    thread::sleep(Duration::from_millis(1));
    Fresh::new(PAGES).touch();
    check_near(second.value() - before, PAGES, "one whose first is gone");
}

/// Runs `body` in a child, and waits for its end.
fn in_child(body: impl FnOnce()) {
    let child = sys::spawn(|| {
        body();
        0
    });
    expect(sys::wait(child), 0, "a child");
}

fn inherited() {
    let own = Attr::software(PAGE_FAULTS, 0).open_own();
    let all = Attr::software(PAGE_FAULTS, INHERIT).open_own();
    let threads = Attr::software(PAGE_FAULTS, INHERIT | INHERIT_THREAD).open_own();
    let before = [&own, &all, &threads].map(Event::value);
    let since = |event: usize| [&own, &all, &threads][event].value() - before[event];
    let touch = || Fresh::new(10 * PAGES).touch();
    in_child(|| in_child(touch));
    let many = 10 * PAGES as u64;
    check(since(0) < many, "what a child does without it", since(0));
    check(since(1) >= many, "what a grandchild does", since(1));
    check(since(2) < many, "a child for threads alone", since(2));
    let workers: Vec<_> = (0..4).map(|_| thread::spawn(touch)).collect();
    // One that runs while it is read, and one that has ended.
    workers
        .into_iter()
        .for_each(|worker| worker.join().unwrap());
    check(since(0) < many, "what a thread does without it", since(0));
    check(since(1) >= 5 * many, "what threads do", since(1));
    check(since(2) >= 4 * many, "threads alone", since(2));

    // Off for one is off for all, while they run.
    static GOES_ON: AtomicBool = AtomicBool::new(true);
    let clock = Attr::software(TASK_CLOCK, INHERIT).open_own();
    let worker = thread::spawn(|| {
        while GOES_ON.load(Ordering::Relaxed) {
            std::hint::spin_loop();
        }
    });
    let start = clock.value();
    while clock.value() < start + 5_000_000 {
        thread::sleep(Duration::from_millis(1));
    }
    clock.control(DISABLE, 0);
    let stopped = clock.count();
    thread::sleep(Duration::from_millis(10));
    expect(clock.count(), stopped, "an event that is off for all");
    // Closed while others have it.
    drop(clock);
    GOES_ON.store(false, Ordering::Relaxed);
    worker.join().unwrap();
}

/// An event for a thread that runs meanwhile.
fn of_another() {
    static TID: AtomicI32 = AtomicI32::new(0);
    static GOES_ON: AtomicBool = AtomicBool::new(true);
    let worker = thread::spawn(|| {
        TID.store(
            must(call(Sys::gettid, []), "gettid") as i32,
            Ordering::Relaxed,
        );
        while GOES_ON.load(Ordering::Relaxed) {
            std::hint::spin_loop();
        }
    });
    while TID.load(Ordering::Relaxed) == 0 {
        thread::yield_now();
    }
    let tid = TID.load(Ordering::Relaxed);
    let clock = Attr::software(TASK_CLOCK, 0);
    let event = must(clock.open(tid, NONE, NONE, 0), "an event of a thread");
    while event.value() < 5_000_000 {
        thread::sleep(Duration::from_millis(1));
    }
    GOES_ON.store(false, Ordering::Relaxed);
    worker.join().unwrap();
    // It ends a moment after the word that says so.
    let mut last = event.count();
    loop {
        thread::sleep(Duration::from_millis(5));
        let now = event.count();
        if now == last {
            break;
        }
        last = now;
    }
    let late = clock.open(tid, NONE, NONE, 0).map(|event| event.count());
    expect(
        late,
        Err(cases::raw::ESRCH),
        "an event of a thread that is gone",
    );
}

/// What a program does as `perf stat` starts it.
fn of_a_program() {
    // A program with many tests in it knows by its name which one it is.
    let name = std::env::args_os().next().unwrap();
    let mut child = Command::new("/proc/self/exe");
    child
        .arg0(name)
        .arg("touch")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped());
    // The child waits after its fork until there are events for it.
    let (read, write) = sys::pipe_pair();
    // SAFETY: a read of a pipe is all that it does.
    unsafe {
        child.pre_exec(move || {
            sys::close(write);
            sys::read(read, [0u8].as_mut_ptr().cast(), 1);
            Ok(())
        });
    }
    let (send, receive) = std::sync::mpsc::channel();
    let starter = thread::spawn(move || send.send(child.spawn().unwrap()).unwrap());
    // `spawn` returns only once the program runs, so its child is found by
    // whose it is.
    let own = must(call(Sys::getpid, []), "getpid");
    let pid = loop {
        let children = (0..).zip(must(std::fs::read_dir("/proc"), "/proc"));
        let mut pids = children.filter_map(|(_, entry)| {
            let name = entry.ok()?.file_name();
            let pid: i32 = name.to_str()?.parse().ok()?;
            let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
            let after = stat.rsplit(')').next()?;
            let parent = after.split_whitespace().nth(1)?;
            (parent == own.to_string()).then_some(pid)
        });
        if let Some(pid) = pids.next() {
            break pid;
        }
        thread::sleep(Duration::from_millis(1));
    };
    let open = |flags| {
        let attr = Attr::software(PAGE_FAULTS, flags);
        must(attr.open(pid, NONE, NONE, 0), "an event of a child")
    };
    let program = open(DISABLED | ENABLE_ON_EXEC | INHERIT);
    let before = open(REMOVE_ON_EXEC);
    expect(program.value(), 0, "an event that waits for the program");
    // SAFETY: both ends are this process's own.
    unsafe {
        sys::write(write, [0u8].as_ptr().cast(), 1);
        sys::close(write);
        sys::close(read);
    }
    let mut child = receive.recv().unwrap();
    starter.join().unwrap();
    let mut done = [0];
    child
        .stdout
        .as_mut()
        .unwrap()
        .read_exact(&mut done)
        .unwrap();
    let so_far = program.value();
    check(so_far >= PAGES as u64, "a program that runs", so_far);
    drop(child.stdin.take());
    expect(child.wait().unwrap().success(), true, "the program");
    check(program.value() >= so_far, "a program that is over", so_far);
    check(
        before.value() < PAGES as u64,
        "an event that ends with the exec",
        before.count(),
    );
}

fn of_a_cpu(cpus: &[usize]) {
    let on = cpus[1] as i32;
    let open = |config| must(Attr::software(config, 0).open(NONE, on, NONE, 0), "a CPU");
    let (clock, switches, faults) = (open(CPU_CLOCK), open(SWITCHES), open(PAGE_FAULTS));
    cpu::pin(cpus[0]);
    let start = Instant::now();
    let before = clock.count();
    thread::sleep(Duration::from_millis(30));
    // It goes on whether the CPU has something to do or not.
    let passed = clock.count().running - before.running;
    check(
        passed >= 30_000_000 && passed <= start.elapsed().as_nanos() as u64 + 5_000_000,
        "the clock of a CPU",
        passed,
    );
    cpu::pin(cpus[1]);
    for _ in 0..10 {
        thread::sleep(Duration::from_millis(1));
    }
    Fresh::new(PAGES).touch();
    check(
        switches.value() >= 10,
        "the switches of a CPU",
        switches.count(),
    );
    check(faults.value() >= PAGES as u64, "its faults", faults.count());
    must(cpu::set_affinity(&cpu::mask_of(cpus)), "every CPU again");
}

fn main() {
    if std::env::args().nth(1).as_deref() == Some("touch") {
        Fresh::new(PAGES).touch();
        let mut out = std::io::stdout();
        out.write_all(b".").and_then(|()| out.flush()).unwrap();
        // Until the other end is closed.
        let _ = std::io::stdin().read(&mut [0]);
        return;
    }
    let cpus = cpu::need(2);
    faults();
    switches();
    migrations(&cpus);
    times(&cpus);
    groups();
    inherited();
    of_another();
    of_a_program();
    of_a_cpu(&cpus);
}
