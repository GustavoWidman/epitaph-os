//! In-kernel behaviour tests, built with the `ktest` feature. The init
//! thread runs them as the suite `ktest`: every test of every module in
//! `SUITES`, in order, each reported as `<module>::<test>` through the result
//! protocol in `docs/testing.md`. The machine powers off after the last one.
//! A panic or a fatal exception fails the running test, aborts the suite and
//! powers off too. The console test waits for input and comes last. `tests=` on
//! the command line picks some of them.

mod cgroup;
mod console;
mod disks;
mod dma;
mod exec;
mod file_map;
mod mm;
mod net;
mod process;
mod random;
mod sched;
mod smp;
mod storage;
mod uaccess;
mod user_mm;

use alloc::vec::Vec;
use core::{
    fmt::{self, Display, Write},
    sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
};

use crate::{block, cmdline, console::print_unlocked, kprintln, power, profile, time};

type TestResult = Result<(), &'static str>;
type Test = (&'static str, fn() -> TestResult);

const SUITES: &[(&str, &[Test])] = &[
    ("mm", mm::TESTS),
    ("user_mm", user_mm::TESTS),
    ("uaccess", uaccess::TESTS),
    ("file_map", file_map::TESTS),
    ("exec", exec::TESTS),
    ("process", process::TESTS),
    ("cgroup", cgroup::TESTS),
    ("random", random::TESTS),
    ("sched", sched::TESTS),
    ("smp", smp::TESTS),
    ("storage", storage::TESTS),
    ("disks", disks::TESTS),
    ("dma", dma::TESTS),
    ("net", net::TESTS),
    ("console", console::TESTS),
];

/// Set while the suite runs, for a panic or a fatal exception to report
/// into.
static RUNNING: AtomicBool = AtomicBool::new(false);
/// The running test, counted from 1 in `tests()` order, or 0 between tests.
static CURRENT: AtomicUsize = AtomicUsize::new(0);
/// When the running test started, in `time::now()` nanoseconds.
static CURRENT_SINCE: AtomicU64 = AtomicU64::new(0);

/// Whether the command line has the machine wait for the exceptions that
/// xtask causes through the gdbstub, in place of running the tests.
pub(crate) fn probes() -> bool {
    cmdline::options().any(|option| option == "probe")
}

pub(crate) fn run() -> ! {
    block::watchdog::settle();
    let start = time::now().as_nanos();
    record(format_args!("suite ktest start"));
    RUNNING.store(true, Ordering::Release);
    let (mut passed, mut failed) = (0, 0);
    for (index, (name, test)) in tests().enumerate() {
        if !wanted(&name) {
            continue;
        }
        record(format_args!("test {name} start"));
        let since = time::now().as_nanos();
        CURRENT_SINCE.store(since, Ordering::Relaxed);
        CURRENT.store(index + 1, Ordering::Release);
        profile::start();
        let result = test();
        CURRENT.store(0, Ordering::Release);
        let ms = millis_since(since);
        profile::stop();
        match result {
            Ok(()) => {
                passed += 1;
                record(format_args!("test {name} pass ms={ms}"));
            }
            Err(reason) => {
                failed += 1;
                record(format_args!(
                    "test {name} fail ms={ms} reason={}",
                    OneLine(reason)
                ));
            }
        }
    }
    RUNNING.store(false, Ordering::Release);
    record(format_args!(
        "suite ktest end pass={passed} fail={failed} skip=0 ms={}",
        millis_since(start)
    ));
    power::power_off()
}

/// The panic path: fails the running test with the panic, aborts the suite
/// and powers off.
pub(crate) fn abort_on_panic(panic: &dyn Display) -> ! {
    abort("panic", &|| {
        print_unlocked(format_args!("panic: {}", OneLine(panic)))
    })
}

/// The fatal exception path: like `abort_on_panic`, with the reason that
/// `write_report` writes to the console without a line break.
pub(crate) fn abort_on_exception(write_report: &dyn Fn()) -> ! {
    abort("exception", write_report)
}

/// Runs with the console held. Clearing `RUNNING` first keeps a fault in here
/// from reporting twice.
fn abort(cause: &str, write_reason: &dyn Fn()) -> ! {
    if RUNNING.swap(false, Ordering::AcqRel) {
        let current = CURRENT.load(Ordering::Acquire).checked_sub(1);
        match current.and_then(|index| tests().nth(index)) {
            Some((name, _)) => {
                let ms = millis_since(CURRENT_SINCE.load(Ordering::Relaxed));
                print_unlocked(format_args!("{RECORD}test {name} fail ms={ms} reason="));
                write_reason();
                print_unlocked(format_args!(
                    "\n{RECORD}suite ktest abort reason={cause} in {name}\n"
                ));
            }
            None => {
                print_unlocked(format_args!("{RECORD}suite ktest abort reason="));
                write_reason();
                print_unlocked(format_args!("\n"));
            }
        }
    }
    power::power_off()
}

fn tests() -> impl Iterator<Item = (Name, fn() -> TestResult)> {
    SUITES.iter().flat_map(|&(suite, tests)| {
        tests
            .iter()
            .map(move |&(test, run)| (Name { suite, test }, run))
    })
}

/// Whether the command line asks for a test: with `tests=`, only for those
/// whose name has the `::` segments of one of its filters, which commas
/// separate, in a row.
fn wanted(name: &Name) -> bool {
    let options = core::str::from_utf8(cmdline::get()).unwrap_or_default();
    let filters = options
        .split_whitespace()
        .find_map(|option| option.strip_prefix("tests="));
    let name = ["ktest", name.suite, name.test];
    filters.is_none_or(|filters| {
        filters.split(',').any(|filter| {
            let segments: Vec<&str> = filter.split("::").collect();
            name.windows(segments.len()).any(|part| part == segments)
        })
    })
}

struct Name {
    suite: &'static str,
    test: &'static str,
}

impl Display for Name {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}::{}", self.suite, self.test)
    }
}

/// The ASCII record separator and `EPT `, which start a protocol record.
const RECORD: &str = "\x1eEPT ";

fn record(args: fmt::Arguments<'_>) {
    kprintln!("{RECORD}{args}");
}

fn millis_since(nanos: u64) -> u64 {
    time::now().as_nanos().saturating_sub(nanos) / 1_000_000
}

/// Text with its line breaks turned into spaces, since a reason runs to the
/// end of its record's line.
struct OneLine<T>(T);

impl<T: Display> Display for OneLine<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        struct Spaces<'a, 'b>(&'a mut fmt::Formatter<'b>);

        impl Write for Spaces<'_, '_> {
            fn write_str(&mut self, text: &str) -> fmt::Result {
                text.chars().try_for_each(|c| {
                    self.0
                        .write_char(if matches!(c, '\n' | '\r') { ' ' } else { c })
                })
            }
        }

        write!(Spaces(f), "{}", self.0)
    }
}

fn check(condition: bool, reason: &'static str) -> TestResult {
    if condition {
        Ok(())
    } else {
        Err(reason)
    }
}
