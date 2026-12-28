//! `ITIMER_REAL`: one `SIGALRM`, then one every interval once the last was
//! taken, what `getitimer` says is left, and whose timer it is: not a child's, but still the
//! program's that `execve` puts in its place.

use std::ffi::c_int;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use cases::identity::{expect, isolated, must};
use cases::raw::{at, call, text, Sys, EINVAL};
use cases::{fail, sys};

const REAL: u64 = 0;
const SIGALRM: c_int = 14;

static ALARMS: AtomicU32 = AtomicU32::new(0);

extern "C" fn count(_: c_int) {
    ALARMS.fetch_add(1, Ordering::SeqCst);
}

/// Seconds and microseconds of the interval, then of the value.
type Setting = [i64; 4];

fn set(setting: Setting) -> Result<Setting, i32> {
    let mut old: Setting = [-1; 4];
    let args = [REAL, setting.as_ptr() as u64, old.as_mut_ptr() as u64];
    call(Sys::setitimer, args).map(|_| old)
}

fn get() -> Setting {
    let mut setting: Setting = [-1; 4];
    must(
        call(Sys::getitimer, [REAL, setting.as_mut_ptr() as u64]),
        "getitimer",
    );
    setting
}

fn block_alarms(blocked: bool) {
    const SIG_BLOCK: u64 = 0;
    const SIG_UNBLOCK: u64 = 1;
    let how = if blocked { SIG_BLOCK } else { SIG_UNBLOCK };
    let set = 1u64 << (SIGALRM - 1);
    must(
        call(Sys::rt_sigprocmask, [how, &raw const set as u64, 0, 8]),
        "rt_sigprocmask",
    );
}

fn wait_for(alarms: u32) {
    let start = Instant::now();
    while ALARMS.load(Ordering::SeqCst) < alarms {
        if start.elapsed() > Duration::from_secs(5) {
            fail(format!("no alarm {alarms} in 5 s"));
        }
        std::thread::sleep(Duration::from_millis(1));
    }
}

fn main() {
    sys::set_handler(SIGALRM, count as *const () as usize, sys::SA_RESTART);
    let start = Instant::now();
    expect(set([0, 0, 0, 30_000]), Ok([0; 4]), "the first setting");
    wait_for(1);
    let early = start.elapsed() < Duration::from_millis(30);
    expect(early, false, "an early alarm");
    expect(get(), [0; 4], "a timer that has run");

    must(set([0, 5_000, 0, 5_000]), "setitimer");
    wait_for(4);
    let old = must(set([0; 4]), "setitimer");
    expect(old[..2] == [0, 5_000], true, "the interval it had");
    let seen = ALARMS.load(Ordering::SeqCst);
    std::thread::sleep(Duration::from_millis(30));
    expect(
        ALARMS.load(Ordering::SeqCst),
        seen,
        "alarms once taken back",
    );

    must(set([3, 0, 0, 0]), "setitimer");
    expect(get(), [0; 4], "the interval of a timer that is off");

    // It stands still while the program does not take its signal.
    block_alarms(true);
    must(set([0, 1_000, 0, 1_000]), "setitimer");
    std::thread::sleep(Duration::from_millis(30));
    expect(get(), [0, 1_000, 0, 0], "a timer whose signal waits");
    expect(ALARMS.load(Ordering::SeqCst), seen, "blocked alarms");
    block_alarms(false);
    wait_for(seen + 3);
    must(set([0; 4]), "setitimer");

    must(set([7, 0, 100, 0]), "setitimer");
    let left = get();
    expect(
        left[..2] == [7, 0] && (90..=100).contains(&left[2]),
        true,
        "what is left",
    );
    isolated(|| expect(get(), [0; 4], "a child's timer"));
    expect(
        set([0, 0, 0, 1_000_000]),
        Err(EINVAL),
        "a million microseconds",
    );
    expect(set([0, 0, -1, 0]), Err(EINVAL), "a time before now");
    expect(get()[0], 7, "the timer after a refused setting");

    // The signal ends a program that says nothing about it.
    let child = sys::spawn(|| {
        must(set([0, 0, 0, 20_000]), "setitimer");
        let (program, seconds) = (text("/bin/sleep"), text("5"));
        let argv = [at(&program), at(&seconds), 0];
        let envp = [0u64];
        let args = [at(&program), argv.as_ptr() as u64, envp.as_ptr() as u64];
        must(call(Sys::execve, args), "execve");
        0
    });
    expect(sys::term_signal(sys::wait(child)), Some(SIGALRM), "sleep");
}
