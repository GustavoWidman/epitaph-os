//! `timer_create` and its relatives: every way to tell of a timer, the
//! clocks, overruns, signals that are ignored or belong to a timer that has
//! been set again, what `fork` and `execve` leave, how many there may be, and
//! what is left of one whose process ends.

use std::sync::atomic::{AtomicU32, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use cases::identity::{become_user, expect, isolated, must, GROUP, USER};
use cases::namespaces::{unshare, CLONE_NEWPID};
use cases::raw::{at, call, text, Sys, EAGAIN, EFAULT, EINVAL, EOPNOTSUPP};
use cases::signals::{block, pending, take, take_within, SI_TIMER};
use cases::{fail, sys};

const REALTIME: i32 = 0;
const MONOTONIC: i32 = 1;
const PROCESS_CPU: i32 = 2;
const THREAD_CPU: i32 = 3;
const MONOTONIC_RAW: i32 = 4;
const BOOTTIME: i32 = 7;

const SIGEV_SIGNAL: i32 = 0;
const SIGEV_NONE: i32 = 1;
const SIGEV_THREAD_ID: i32 = 4;
const ABSTIME: u64 = 1;

const SIGALRM: i32 = 14;
const RT: i32 = 40;
const OTHER_RT: i32 = 41;

const MS: i64 = 1_000_000;

/// The kernel's `struct sigevent`.
#[repr(C)]
struct Event {
    value: u64,
    signal: i32,
    notify: i32,
    thread: i32,
    rest: [i32; 11],
}

/// The interval, then the value.
type Setting = [i64; 4];

fn create_with(clock: i32, notify: i32, signal: i32, thread: i32, value: u64) -> Result<i32, i32> {
    let event = Event {
        value,
        signal,
        notify,
        thread,
        rest: [0; 11],
    };
    let mut id = -1i32;
    let args = [clock as u64, &raw const event as u64, &raw mut id as u64];
    call(Sys::timer_create, args).map(|_| id)
}

fn create(clock: i32, signal: i32, value: u64) -> i32 {
    must(
        create_with(clock, SIGEV_SIGNAL, signal, 0, value),
        "timer_create",
    )
}

fn set(id: i32, flags: u64, value: i64, interval: i64) -> Result<Setting, i32> {
    let split = |nanos: i64| [nanos / 1_000_000_000, nanos % 1_000_000_000];
    let ([a, b], [c, d]) = (split(interval), split(value));
    let new = [a, b, c, d];
    let mut old: Setting = [-1; 4];
    let args = [
        id as u64,
        flags,
        new.as_ptr() as u64,
        old.as_mut_ptr() as u64,
    ];
    call(Sys::timer_settime, args).map(|_| old)
}

fn start(id: i32, value: i64, interval: i64) {
    must(set(id, 0, value, interval), "timer_settime");
}

fn get(id: i32) -> Setting {
    let mut setting: Setting = [-1; 4];
    let args = [id as u64, setting.as_mut_ptr() as u64];
    must(call(Sys::timer_gettime, args), "timer_gettime");
    setting
}

fn overrun(id: i32) -> Result<u64, i32> {
    call(Sys::timer_getoverrun, [id as u64])
}

fn delete(id: i32) {
    must(call(Sys::timer_delete, [id as u64]), "timer_delete");
}

fn now(clock: i32) -> i64 {
    let mut time = [0i64; 2];
    let args = [clock as u64, time.as_mut_ptr() as u64];
    must(call(Sys::clock_gettime, args), "clock_gettime");
    time[0] * 1_000_000_000 + time[1]
}

/// Waits for `signal` to be pending without taking it.
fn wait_pending(signal: i32) {
    let start = Instant::now();
    while !pending(signal) {
        if start.elapsed() > Duration::from_secs(20) {
            fail(format!("signal {signal} is not pending"));
        }
        thread::sleep(Duration::from_millis(1));
    }
}

fn single_shots() {
    for clock in [REALTIME, MONOTONIC, BOOTTIME] {
        let id = create(clock, RT, 0x1234_5678_9abc);
        expect(get(id), [0; 4], "a timer that was never set");
        let begin = now(MONOTONIC);
        start(id, 5 * MS, 0);
        let taken = take(RT);
        expect(
            now(MONOTONIC) - begin >= 5 * MS,
            true,
            "a timer that came late enough",
        );
        expect(
            (taken.code, taken.first, taken.second, taken.value),
            (SI_TIMER, id, 0, 0x1234_5678_9abc),
            "the siginfo",
        );
        expect(get(id), [0; 4], "a timer that ran out");
        expect(overrun(id), Ok(0), "its overruns");

        start(id, 3_600_000 * MS, 0);
        let old = must(set(id, 0, 0, 7), "timer_settime");
        expect(
            (3590..3600).contains(&old[2]),
            true,
            "the time that was left",
        );
        expect(get(id), [0; 4], "a timer that was stopped");

        // A time that has passed is now.
        must(set(id, ABSTIME, 1, 0), "timer_settime");
        take(RT);
        must(set(id, ABSTIME, now(clock) + 2 * MS, 0), "timer_settime");
        take(RT);
        delete(id);
    }

    let mut id = -1i32;
    let args = [MONOTONIC as u64, 0, &raw mut id as u64];
    must(call(Sys::timer_create, args), "timer_create");
    start(id, MS, 0);
    let taken = take(SIGALRM);
    expect(
        (taken.code, taken.first, taken.value),
        (SI_TIMER, id, id as u64),
        "the alarm of a timer without an event",
    );
    delete(id);
}

fn overruns() {
    let id = create(MONOTONIC, RT, 7);
    start(id, MS, MS);
    wait_pending(RT);
    let begin = now(MONOTONIC);
    while now(MONOTONIC) - begin < 10 * MS {
        thread::sleep(Duration::from_millis(2));
    }
    let left = get(id);
    expect(
        left[..3] == [0, MS, 0] && (1..=MS).contains(&left[3]),
        true,
        "the next period",
    );
    let taken = take(RT);
    expect(
        (10..20_000).contains(&taken.second),
        true,
        "ten overruns or more",
    );
    expect(overrun(id), Ok(taken.second as u64), "timer_getoverrun");
    take(RT);

    // A signal that the old setting sent does not come any more.
    wait_pending(RT);
    start(id, 0, 0);
    expect(
        take_within(RT, Duration::ZERO),
        None,
        "a signal of a stopped timer",
    );
    start(id, 1, 0);
    wait_pending(RT);
    delete(id);
    expect(
        take_within(RT, Duration::ZERO),
        None,
        "a signal of a deleted timer",
    );

    // Two timers with one ordinary signal each get theirs.
    let timers = [create(MONOTONIC, SIGALRM, 1), create(MONOTONIC, SIGALRM, 2)];
    timers.iter().for_each(|&id| start(id, 1, 0));
    let mut values = [take(SIGALRM).value, take(SIGALRM).value];
    values.sort();
    expect(values, [1, 2], "the signals of two timers");
    timers.into_iter().for_each(delete);
}

static HANDLED: AtomicU32 = AtomicU32::new(0);

extern "C" fn count(_: i32) {
    HANDLED.fetch_add(1, Ordering::SeqCst);
}

/// A repeating timer whose signal is ignored goes on once it is not.
fn ignored() {
    sys::set_handler(OTHER_RT, sys::SIG_IGN, 0);
    let id = create(MONOTONIC, OTHER_RT, 0);
    start(id, MS, MS);
    thread::sleep(Duration::from_millis(5));
    expect(pending(OTHER_RT), false, "an ignored signal is pending");
    sys::set_handler(OTHER_RT, count as *const () as usize, sys::SA_RESTART);
    let begin = Instant::now();
    while HANDLED.load(Ordering::SeqCst) < 3 {
        if begin.elapsed() > Duration::from_secs(20) {
            fail("the timer did not go on");
        }
        thread::sleep(Duration::from_millis(1));
    }
    delete(id);
    sys::set_handler(OTHER_RT, sys::SIG_DFL, 0);
}

fn unheard() {
    let id = must(create_with(MONOTONIC, SIGEV_NONE, 0, 0, 0), "SIGEV_NONE");
    start(id, 1, 0);
    thread::sleep(Duration::from_millis(1));
    expect(get(id), [0; 4], "a timer that tells nobody");
    start(id, MS, 50 * MS);
    thread::sleep(Duration::from_millis(3));
    let left = get(id);
    expect(
        left[..3] == [0, 50 * MS, 0] && left[3] > 0,
        true,
        "its next period",
    );
    expect(overrun(id), Ok(0), "its overruns");
    delete(id);
}

fn to_a_thread() {
    let main = must(call(Sys::gettid, []), "gettid") as i32;
    thread::spawn(move || {
        let own = must(call(Sys::gettid, []), "gettid") as i32;
        let id = must(
            create_with(MONOTONIC, SIGEV_THREAD_ID, RT, own, 9),
            "SIGEV_THREAD_ID",
        );
        start(id, MS, 0);
        expect(take(RT).value, 9, "the thread's signal");
        delete(id);
        let id = must(
            create_with(MONOTONIC, SIGEV_THREAD_ID, RT, main, 10),
            "SIGEV_THREAD_ID",
        );
        start(id, 1, 0);
        expect(
            take_within(RT, Duration::from_millis(3)),
            None,
            "another thread's signal",
        );
        id
    })
    .join()
    .map(|id| {
        expect(take(RT).value, 10, "the first thread's signal");
        delete(id);
    })
    .unwrap_or_else(|_| fail("the thread panicked"));
    expect(
        create_with(MONOTONIC, SIGEV_THREAD_ID, RT, 1, 0),
        Err(EINVAL),
        "a thread of another process",
    );
}

/// Timers on CPU time run out while the program runs, not while it sleeps.
fn cpu_time() {
    for clock in [PROCESS_CPU, THREAD_CPU] {
        let id = create(clock, RT, clock as u64);
        let begin = now(clock);
        start(id, 15 * MS, 0);
        thread::sleep(Duration::from_millis(30));
        expect(take_within(RT, Duration::ZERO), None, "a timer that slept");
        let limit = Instant::now() + Duration::from_secs(20);
        while !pending(RT) {
            if Instant::now() > limit {
                fail(format!("clock {clock} never ran out"));
            }
        }
        expect(now(clock) - begin >= 15 * MS, true, "CPU time spent");
        expect(take(RT).value, clock as u64, "the CPU timer's signal");
        must(set(id, ABSTIME, begin, 0), "timer_settime");
        take(RT);
        start(id, 1_000_000 * MS, 0);
        expect((990..=1000).contains(&get(id)[2]), true, "what is left");
        delete(id);
    }
}

fn fork_and_exec() {
    let id = create(MONOTONIC, RT, 0);
    start(id, 1_000_000 * MS, 0);
    isolated(|| {
        let mut setting = [0i64; 4];
        let args = [id as u64, setting.as_mut_ptr() as u64];
        expect(
            call(Sys::timer_gettime, args),
            Err(EINVAL),
            "a child's timer",
        );
    });
    delete(id);

    let child = sys::spawn(|| {
        start(create(MONOTONIC, RT, 0), 1_000_000 * MS, 0);
        let (program, shell) = (text("/bin/busybox"), text("sh"));
        let script = "timers=$(cat /proc/$$/timers) && [ -z \"$timers\" ] && exit 3";
        let (option, script) = (text("-c"), text(script));
        let argv = [at(&shell), at(&option), at(&script), 0];
        let envp = [0u64];
        let args = [at(&program), argv.as_ptr() as u64, envp.as_ptr() as u64];
        must(call(Sys::execve, args), "execve");
        0
    });
    let status = sys::exit_code(sys::wait(child));
    expect(
        status,
        Some(3),
        "a program without the timers of the one before",
    );
}

fn listing() {
    let id = must(
        create_with(REALTIME, SIGEV_SIGNAL, RT, 0, 0xabc),
        "timer_create",
    );
    let shown = std::fs::read_to_string("/proc/self/timers")
        .unwrap_or_else(|err| fail(format!("cannot read /proc/self/timers: {err}")));
    let pid = std::process::id();
    let want =
        format!("ID: {id}\nsignal: {RT}/0000000000000abc\nnotify: signal/pid.{pid}\nClockID: 0\n");
    expect(shown, want, "/proc/self/timers");
    delete(id);
}

fn refusals() {
    expect(
        create_with(MONOTONIC, SIGEV_SIGNAL, 0, 0, 0),
        Err(EINVAL),
        "signal 0",
    );
    expect(
        create_with(MONOTONIC, SIGEV_SIGNAL, 65, 0, 0),
        Err(EINVAL),
        "signal 65",
    );
    expect(
        create_with(MONOTONIC, 3, RT, 0, 0),
        Err(EINVAL),
        "an unknown kind",
    );
    expect(
        create_with(99, SIGEV_SIGNAL, RT, 0, 0),
        Err(EINVAL),
        "an unknown clock",
    );
    expect(
        create_with(MONOTONIC_RAW, SIGEV_SIGNAL, RT, 0, 0),
        Err(EOPNOTSUPP),
        "a clock without timers",
    );
    expect(
        call(Sys::timer_create, [MONOTONIC as u64, 0, 8]),
        Err(EFAULT),
        "nowhere to write the id",
    );
    let id = create(MONOTONIC, RT, 0);
    expect(
        call(Sys::timer_settime, [id as u64, 0, 0, 0]),
        Err(EINVAL),
        "no setting",
    );
    expect(set(id, 0, -1, 0), Err(EINVAL), "a time before now");
    expect(
        call(Sys::timer_settime, [id as u64, 0, 8, 0]),
        Err(EFAULT),
        "a bad setting",
    );
    delete(id);
    expect(
        call(Sys::timer_delete, [id as u64]),
        Err(EINVAL),
        "a timer deleted twice",
    );
    expect(set(id, 0, 1, 0), Err(EINVAL), "a deleted timer");
    expect(overrun(id), Err(EINVAL), "overruns of a deleted timer");
}

/// `RLIMIT_SIGPENDING` bounds how many timers a user has.
fn limit() {
    const RLIMIT_SIGPENDING: u64 = 11;
    isolated(|| {
        let limit = [3u64, 3];
        let args = [0, RLIMIT_SIGPENDING, limit.as_ptr() as u64, 0];
        must(call(Sys::prlimit64, args), "prlimit64");
        become_user(USER + 17, GROUP, &[]);
        let ids = [0, 1, 2].map(|_| create(MONOTONIC, RT, 0));
        let more = || create_with(MONOTONIC, SIGEV_SIGNAL, RT, 0, 0);
        expect(more(), Err(EAGAIN), "a timer past the limit");
        delete(ids[1]);
        must(more(), "a timer in place of another");
    });
}

const SIGKILL: i32 = 9;

/// A repeating timer whose signal ends the process, and goes on to run out
/// while that ends.
fn to_the_end() {
    let ended_by = |signal: i32, interval: i64| {
        let child = sys::spawn(|| {
            start(create(MONOTONIC, signal, 0), MS, interval);
            thread::sleep(Duration::from_secs(20));
            0
        });
        sys::term_signal(sys::wait(child))
    };
    expect(ended_by(SIGKILL, MS), Some(SIGKILL), "a timer's SIGKILL");
    for _ in 0..20 {
        let ended = ended_by(OTHER_RT, 1_000);
        expect(ended, Some(OTHER_RT), "a timer's signal without a handler");
    }

    let child = sys::spawn(|| {
        let main = must(call(Sys::gettid, []), "gettid") as i32;
        let sibling = thread::spawn(move || {
            let id = create_with(MONOTONIC, SIGEV_THREAD_ID, SIGKILL, main, 0);
            start(must(id, "a timer for a sibling"), MS, MS);
            thread::sleep(Duration::from_secs(20));
        });
        let _ = sibling.join();
        0
    });
    let ended = sys::term_signal(sys::wait(child));
    expect(ended, Some(SIGKILL), "a timer's SIGKILL to a sibling");
}

/// A process with a repeating timer is killed at any point of its period.
fn killed_at_any_time() {
    let rounds = if cases::emulated() { 50 } else { 300 };
    for round in 0..rounds {
        let (ready, tell) = sys::pipe_pair();
        let child = sys::spawn(|| {
            sys::set_handler(OTHER_RT, count as *const () as usize, sys::SA_RESTART);
            start(create(MONOTONIC, OTHER_RT, 0), MS, MS);
            let _ = sys::write_all(tell, b".");
            loop {
                thread::sleep(Duration::from_secs(1));
            }
        });
        let mut byte = 0u8;
        // SAFETY: `byte` has room for the one read, and the child is this
        // process's own to kill.
        unsafe {
            sys::read(ready, (&raw mut byte).cast(), 1);
            thread::sleep(Duration::from_micros(900 + round % 20 * 10));
            sys::kill(child, SIGKILL);
            sys::close(ready);
            sys::close(tell);
        }
        let ended = sys::term_signal(sys::wait(child));
        expect(ended, Some(SIGKILL), "the end of a process with a timer");
    }
}

/// The first process of a namespace is spared its own SIGKILL.
fn spared() {
    isolated(|| {
        must(unshare(CLONE_NEWPID), "unshare");
        isolated(|| {
            let id = create(MONOTONIC, SIGKILL, 0);
            start(id, MS, MS);
            thread::sleep(Duration::from_millis(5));
            delete(id);
        });
    });
}

fn main() {
    block(&[SIGALRM, RT]);
    single_shots();
    overruns();
    ignored();
    unheard();
    to_a_thread();
    cpu_time();
    fork_and_exec();
    listing();
    refusals();
    limit();
    to_the_end();
    killed_at_any_time();
    spared();
}
