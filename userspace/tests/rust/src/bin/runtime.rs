use std::env;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use epitaph::{Error, Queue};

#[cfg(any(
    target_os = "linux",
    not(all(
        target_os = "epitaph",
        unix,
        target_env = "musl",
        target_feature = "crt-static"
    ))
))]
compile_error!("expected static Epitaph musl");

static DROPPED: AtomicBool = AtomicBool::new(false);
struct Guard;

impl Drop for Guard {
    fn drop(&mut self) {
        DROPPED.store(true, Ordering::Release);
    }
}

thread_local! { static GUARD: Guard = const { Guard }; }

fn main() {
    assert_eq!(env::consts::OS, "epitaph");
    if env::var("CHILD").as_deref() == Ok("panic") {
        panic!("child failure");
    }

    let start = Instant::now();
    let delay = Duration::from_millis(10);
    thread::spawn(move || {
        GUARD.with(|_| thread::sleep(delay));
        std::fs::write("/tmp/message", "hello").unwrap();
    })
    .join()
    .unwrap();
    assert!(DROPPED.load(Ordering::Acquire));
    assert!(start.elapsed() >= delay);
    assert!(SystemTime::now() > SystemTime::UNIX_EPOCH);
    assert_eq!(std::fs::read("/tmp/message").unwrap(), b"hello");

    // The target's note is enough for Epitaph's own calls. Linux has none.
    const ENOSYS: Error = Error(38);
    let version = std::fs::read_to_string("/proc/version").unwrap();
    let queue = Queue::new(1 << 20);
    if version.contains("epitaph") {
        queue.expect("a queue");
    } else {
        assert_eq!(queue.unwrap_err(), ENOSYS);
    }

    let child = Command::new(env::current_exe().unwrap())
        .env("CHILD", "panic")
        .env("RUST_BACKTRACE", "1")
        .output()
        .unwrap();
    let trace = String::from_utf8(child.stderr).unwrap();
    assert_eq!(child.status.code(), Some(101), "{trace}");
    for expected in ["child failure", "stack backtrace:"] {
        assert!(trace.contains(expected), "{trace}");
    }
    // Line tables alone name a function without its crate.
    let mut frames = trace.lines().filter_map(|line| line.split_once(": "));
    let is_main = |(_, name): (&str, &str)| matches!(name, "main" | "runtime::main");
    assert!(frames.any(is_main), "{trace}");
}
