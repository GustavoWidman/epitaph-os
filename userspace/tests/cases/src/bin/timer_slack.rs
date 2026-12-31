//! A sleep may end as much later than asked as the thread's timer slack says,
//! and does so with whatever else the CPU wakes for by then. Who may see and
//! change the slack of another process is the matter of `/proc`.

use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::sync::Barrier;
use std::thread;
use std::time::{Duration, Instant};

use cases::cpu::{pin, usable};
use cases::ev;
use cases::identity::{become_user, expect, isolated, must, Done, GROUP, USER};
use cases::raw::{call, Sys, EAGAIN, EINVAL, EPERM, ERANGE, ETIMEDOUT};
use cases::sched::{set, FIFO, OTHER};
use cases::supervise::{end_with_parent, pause, put_down};
use cases::{fail, sys};

const PR_SET_TIMERSLACK: u64 = 29;
const PR_GET_TIMERSLACK: u64 = 30;
const MINE: &str = "/proc/self/timerslack_ns";
const NAP: Duration = Duration::from_micros(20);

/// Waits for the time in the `timespec` at an address.
type Wait = fn(u64) -> Done;

/// The calls that wait for a time, and what each answers once it is there.
const CALLS: [(&str, Wait, Done); 5] = [
    ("nanosleep", |time| call(Sys::nanosleep, [time, 0]), Ok(0)),
    ("futex", futex, Err(ETIMEDOUT)),
    ("ppoll", |time| call(Sys::ppoll, [0, 0, time, 0, 8]), Ok(0)),
    ("epoll_pwait2", epoll, Ok(0)),
    ("rt_sigtimedwait", signal, Err(EAGAIN)),
];

fn futex(time: u64) -> Done {
    const FUTEX_WAIT_PRIVATE: u64 = 128;
    let word = 0u32;
    let at = &word as *const u32 as u64;
    call(Sys::futex, [at, FUTEX_WAIT_PRIVATE, 0, time])
}

fn epoll(time: u64) -> Done {
    // SAFETY: plain calls, and nothing else has this descriptor.
    let epoll = unsafe { ev::epoll_create1(ev::O_CLOEXEC) };
    let mut events = [0u64; 2];
    let at = events.as_mut_ptr() as u64;
    let result = call(Sys::epoll_pwait2, [epoll as u64, at, 1, time, 0, 8]);
    // SAFETY: as above.
    unsafe { ev::close(epoll) };
    result
}

fn signal(time: u64) -> Done {
    const SIGUSR2: u64 = 1 << 11;
    let set = SIGUSR2;
    let at = &set as *const u64 as u64;
    call(Sys::rt_sigtimedwait, [at, 0, time, 8])
}

fn slack() -> Result<u64, i32> {
    call(Sys::prctl, [PR_GET_TIMERSLACK])
}

fn set_slack(slack: Duration) {
    let slack = slack.as_nanos() as u64;
    must(call(Sys::prctl, [PR_SET_TIMERSLACK, slack]), "the slack");
}

/// How much longer than `time` each of `count` waits took, the shortest first.
fn excess(count: usize, time: Duration, mut wait: impl FnMut()) -> Vec<Duration> {
    let mut all: Vec<_> = (0..count)
        .map(|_| {
            let start = Instant::now();
            wait();
            let took = start.elapsed();
            took.checked_sub(time)
                .unwrap_or_else(|| fail(format!("a wait of {time:?} took {took:?}")))
        })
        .collect();
    all.sort();
    all
}

fn waits(count: usize, time: Duration, at: usize) -> Vec<Duration> {
    let (name, wait, answer) = CALLS[at];
    excess(count, time, || {
        // `ppoll` writes there what is left.
        let mut spec = [time.as_secs(), time.subsec_nanos().into()];
        expect(wait(spec.as_mut_ptr() as u64), answer, name);
    })
}

/// Whether most of `count` waits of `time` are late by about `slack`. Other
/// interrupts may end them earlier for a while, such as those of a console
/// that has much to write, or the ticks of a CPU that other tests keep busy.
fn are_late(count: usize, time: Duration, at: usize, slack: Duration) -> bool {
    (0..100).any(|_| {
        let median = waits(count, time, at)[count / 2];
        median >= slack * 9 / 10 || {
            thread::sleep(Duration::from_millis(50));
            false
        }
    })
}

/// Alone on its CPU, a wait takes the slack as well.
fn takes_the_slack() {
    let slack = Duration::from_millis(2);
    for (at, (name, ..)) in CALLS.iter().enumerate() {
        set_slack(slack);
        if !are_late(21, NAP, at, slack) {
            fail(format!("{name} does not take a slack of {slack:?}"));
        }
        set_slack(Duration::from_nanos(1));
        let least = waits(21, NAP, at)[0];
        if least >= slack * 9 / 10 {
            fail(format!("{name}: always {least:?} late without a slack"));
        }
    }
}

/// A timer has no slack, only the sleep of who waits for it.
fn timers_have_none() {
    set_slack(Duration::from_millis(100));
    let time = Duration::from_millis(1);
    let timer = must(call(Sys::timerfd_create, [1, 0]), "timerfd_create");
    let least = excess(5, time, || {
        let spec = [0, 0, 0, time.as_nanos() as u64];
        let at = spec.as_ptr() as u64;
        must(call(Sys::timerfd_settime, [timer, 0, at, 0]), "the timer");
        ev::read_bytes(timer as i32, &mut [0; 8]);
    })[0];
    if least >= Duration::from_millis(90) {
        fail(format!("a timer is {least:?} late"));
    }
}

/// A thread with much slack wakes with one that has none.
///
/// A CPU looks at its sleepers in the order of the latest end of each, and
/// stops at the first that is not due. A third one, whose end lies between
/// that of the neighbour and the latest of the thread with slack, thus keeps
/// that one asleep until its own end. The next round begins there, and one
/// that sleeps for a second at a time is then not back before the round is
/// over, as long as the slack is well below a second. So one round of several
/// is enough.
fn wakes_with_others() {
    const ROUNDS: usize = 6;
    let slack = Duration::from_millis(300);
    let cpu = usable()[0];
    let start = Barrier::new(2);
    let least = thread::scope(|scope| {
        scope.spawn(|| {
            pin(cpu);
            set_slack(Duration::from_nanos(1));
            for _ in 0..ROUNDS {
                start.wait();
                thread::sleep(Duration::from_millis(30));
            }
        });
        let late = scope.spawn(|| {
            pin(cpu);
            set_slack(slack);
            let time = Duration::from_millis(10);
            excess(ROUNDS, time, || {
                start.wait();
                thread::sleep(time);
            })[0]
        });
        late.join().unwrap_or_else(|_| fail("a sleeper"))
    });
    if least >= slack * 9 / 10 {
        fail(format!("{least:?} late beside one that woke before"));
    }
}

/// A long wait for files may be late by a thousandth, or by five if the
/// thread is nice.
fn follows_the_time() {
    let time = Duration::from_millis(100);
    let late = |want: Duration, at: usize, who: &str| {
        if !are_late(5, time, at, want) {
            fail(format!("{}: {who} is not {want:?} late", CALLS[at].0));
        }
    };
    set_slack(Duration::from_nanos(1));
    late(time / 1000, 2, "a thread");
    isolated(|| {
        must(call(Sys::setpriority, [0, 0, 5]), "setpriority");
        late(time / 200, 2, "a nice thread");
        late(time / 200, 3, "a nice thread");
    });
}

/// A real-time thread has none, and gets what it began with back.
fn realtime_has_none() {
    let long = Duration::from_millis(2);
    set_slack(long);
    must(set(0, FIFO, 1), "sched_setscheduler");
    let least = waits(21, NAP, 0)[0];
    if least >= long * 9 / 10 {
        fail(format!("a real-time thread always wakes {least:?} late"));
    }
    must(fs::write(MINE, "70000"), "a real-time thread's");
    expect(shown(), Ok(0), "that of a real-time thread");
    isolated(|| {
        must(set(0, OTHER, 0), "sched_setscheduler");
        expect(slack(), Ok(0), "that of a real-time thread's child");
    });
    must(set(0, OTHER, 0), "sched_setscheduler");
    expect(shown(), Ok(50_000), "that of an ordinary one again");
}

fn number(path: &str) -> io::Result<u64> {
    let text = fs::read_to_string(path)?;
    let number = text.strip_suffix('\n').and_then(|text| text.parse().ok());
    Ok(number.unwrap_or_else(|| fail(format!("{path} reads {text:?}"))))
}

fn code(error: io::Error) -> i32 {
    error.raw_os_error().unwrap_or(0)
}

fn shown() -> Result<u64, i32> {
    number(MINE).map_err(code)
}

fn write(path: &str, text: &str) -> Result<(), i32> {
    fs::write(path, text).map_err(code)
}

fn file() {
    let mode = must(fs::metadata(MINE), "the file").permissions().mode();
    expect(mode & 0o7777, 0o666, "its mode");
    expect(shown(), Ok(50_000), "the slack to start with");
    expect(write(MINE, "70000\n"), Ok(()), "a slack");
    expect(slack(), Ok(70_000), "the one that was written");
    expect(write(MINE, "0"), Ok(()), "none");
    expect(shown(), Ok(50_000), "the first again");
    for (text, error) in [
        ("", None),
        ("x", Some(EINVAL)),
        ("-1", Some(EINVAL)),
        ("1 2", Some(EINVAL)),
        ("18446744073709551616", Some(ERANGE)),
    ] {
        expect(write(MINE, text).err(), error, text);
    }
    expect(write(MINE, "18446744073709551615"), Ok(()), "the most");
    expect(shown(), Ok(u64::MAX), "the most");
    expect(write(MINE, "0"), Ok(()), "none");
    let thread = format!("/proc/self/task/{}/timerslack_ns", std::process::id());
    expect(fs::metadata(thread).is_err(), true, "that of a thread");
}

fn rights() {
    let child = sys::spawn(|| {
        end_with_parent();
        pause()
    });
    let other = format!("/proc/{child}/timerslack_ns");
    expect(write(&other, "60000"), Ok(()), "root writes another's");
    expect(number(&other).map_err(code), Ok(60_000), "root reads it");
    isolated(|| {
        become_user(USER, GROUP, &[]);
        expect(write(&other, "1"), Err(EPERM), "a user writes root's");
        expect(number(&other).map_err(code), Err(EPERM), "and reads it");
        expect(write(MINE, "80000"), Ok(()), "a user writes their own");
        expect(shown(), Ok(80_000), "and reads it");
        // The file is about the first thread, which only itself is.
        let second = thread::spawn(shown).join();
        expect(second.ok(), Some(Err(EPERM)), "another thread reads it");
    });
    expect(
        number(&other).map_err(code),
        Ok(60_000),
        "root's is as it was",
    );
    put_down(child);
}

fn main() {
    file();
    rights();
    let tests: [fn(); 5] = [
        takes_the_slack,
        timers_have_none,
        wakes_with_others,
        follows_the_time,
        realtime_has_none,
    ];
    tests.into_iter().for_each(isolated);
}
