//! In-kernel behaviour tests, built with the `ktest` feature. The init
//! thread runs them as the suite `ktest`: every test of every module in
//! `SUITES`, in order, each reported as `<module>::<test>` through the result
//! protocol in `docs/testing.md`. The machine powers off after the last one.
//! A panic or a fatal exception fails the running test, aborts the suite and
//! powers off too. The console test waits for input and comes last. `tests=` on
//! the command line picks some of them.

mod cairn;
mod cgroup;
mod console;
mod disks;
mod dma;
mod exec;
mod file_map;
mod filled;
mod firmware;
mod going;
#[cfg(target_arch = "x86_64")]
mod kvm;
mod last_pages;
mod locks;
mod mapper;
mod memory;
mod mm;
mod nested;
pub(crate) mod net;
mod process;
mod programs;
mod random;
mod rests;
mod root;
pub(crate) mod sched;
mod smp;
pub(crate) mod storage;
mod text;
mod threads;
mod trial;
mod uaccess;
mod unix;
mod user_mm;
mod walk;

use alloc::vec::Vec;
use core::{
    fmt::{self, Display, Write},
    sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    time::Duration,
};

use crate::{
    block, cmdline,
    console::print_unlocked,
    fs::{fuse, nfsd},
    irq, kprintln,
    mm::{frame, PhysAddr, PAGE_SIZE},
    netdev::{intel, virtio_net},
    percpu, power, profile,
    terminal::hvc,
    time::{self, skip},
    usb,
};

pub(crate) type TestResult = Result<(), &'static str>;
pub(crate) type Test = (&'static str, fn() -> TestResult);

const SUITES: &[(&str, &[Test])] = &[
    ("mm", mm::TESTS),
    ("filled", filled::TESTS),
    ("last_pages", last_pages::TESTS),
    ("locks", locks::TESTS),
    ("user_mm", user_mm::TESTS),
    ("nested", nested::TESTS),
    #[cfg(target_arch = "x86_64")]
    ("kvm", kvm::TESTS),
    ("uaccess", uaccess::TESTS),
    ("file_map", file_map::TESTS),
    ("going", going::TESTS),
    ("walk", walk::TESTS),
    ("exec", exec::TESTS),
    ("process", process::TESTS),
    ("threads", threads::TESTS),
    ("programs", programs::TESTS),
    ("rests", rests::TESTS),
    ("cgroup", cgroup::TESTS),
    ("random", random::TESTS),
    ("root", root::TESTS),
    ("sched", sched::TESTS),
    ("smp", smp::TESTS),
    ("trial", trial::TESTS),
    ("storage", storage::TESTS),
    ("text", text::TESTS),
    ("mapper", mapper::TESTS),
    ("cairn", cairn::TESTS),
    ("ahci", block::ahci::test::TESTS),
    ("disks", disks::TESTS),
    ("virtio_blk", block::virtio_blk::test::TESTS),
    ("dma", dma::TESTS),
    ("firmware", firmware::TESTS),
    ("net", net::TESTS),
    ("virtio_net", virtio_net::test::TESTS),
    ("intel", intel::test::TESTS),
    ("unix", unix::TESTS),
    ("irq", irq::test::TESTS),
    ("usb", usb::TESTS),
    ("hvc", hvc::test::TESTS),
    ("fuse", fuse::test::TESTS),
    ("nfsd", nfsd::test::TESTS),
    ("console", console::TESTS),
    #[cfg(target_arch = "aarch64")]
    ("aarch64", crate::arch::aarch64::test::TESTS),
];

/// Set while the suite runs, for a panic or a fatal exception to report
/// into.
static RUNNING: AtomicBool = AtomicBool::new(false);
/// The running test, counted from 1 in `tests()` order, or 0 between tests.
static CURRENT: AtomicUsize = AtomicUsize::new(0);
/// When the running test started, in nanoseconds of `time::raw()`.
static CURRENT_SINCE: AtomicU64 = AtomicU64::new(0);

/// Whether the command line has the machine wait for the exceptions that
/// xtask causes through the gdbstub, in place of running the tests.
pub(crate) fn probes() -> bool {
    cmdline::options().any(|option| option == "probe")
}

/// Has the boot fail once it comes to `stage` if `fail_at=` names it, or hang
/// if `hang_at=` does.
pub(crate) fn reach(stage: &str) {
    if cmdline::value("fail_at") == Some(stage) {
        crate::fail(format_args!("the command line asks for it at {stage}"));
    }
    while cmdline::value("hang_at") == Some(stage) {
        core::hint::spin_loop();
    }
}

pub(crate) fn run() -> ! {
    match cmdline::value("hang_at") {
        Some("locks") => smp::hang(),
        Some("cpus") => smp::hang_unseen(),
        _ => {}
    }
    block::watchdog::settle();
    usb::beginning::wait();
    intel::settle();
    let start = time::raw();
    record(format_args!("suite ktest start"));
    RUNNING.store(true, Ordering::Release);
    let (mut passed, mut failed) = (0, 0);
    for (index, (name, test)) in tests().enumerate() {
        if !wanted(&name) {
            continue;
        }
        record(format_args!("test {name} start"));
        let since = time::raw();
        CURRENT_SINCE.store(time::nanos(since), Ordering::Relaxed);
        CURRENT.store(index + 1, Ordering::Release);
        profile::start();
        let left_out = skip::left_out();
        let result = test();
        CURRENT.store(0, Ordering::Release);
        let ms = millis_since(since);
        let skipped = (skip::left_out() - left_out).as_millis();
        profile::stop();
        match result {
            Ok(()) => {
                passed += 1;
                record(format_args!("test {name} pass ms={ms} skipped={skipped}"));
            }
            Err(reason) => {
                failed += 1;
                record(format_args!(
                    "test {name} fail ms={ms} skipped={skipped} reason={}",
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
    crate::mm::stack::tell_of_interrupts();
    power::power_off()
}

/// The end of a kernel that stopped for `cause`: fails the running test with
/// `reason`, aborts the suite and powers off. The caller holds the console.
pub(crate) fn abort(cause: &str, reason: &dyn Display) -> ! {
    // Cleared first, so that a fault in here does not report twice.
    if RUNNING.swap(false, Ordering::AcqRel) {
        let reason = OneLine(reason);
        let current = CURRENT.load(Ordering::Acquire).checked_sub(1);
        match current.and_then(|index| tests().nth(index)) {
            Some((name, _)) => {
                let since = CURRENT_SINCE.load(Ordering::Relaxed);
                let ms = millis_since(Duration::from_nanos(since));
                print_unlocked(format_args!(
                    "{RECORD}test {name} fail ms={ms} reason={reason}\n\
                     {RECORD}suite ktest abort reason={cause} in {name}\n"
                ));
            }
            None => print_unlocked(format_args!("{RECORD}suite ktest abort reason={reason}\n")),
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
/// separate, in a row. The last `tests=` counts, as for any option.
fn wanted(name: &Name) -> bool {
    let options = core::str::from_utf8(cmdline::get()).unwrap_or_default();
    let filters = options
        .split_whitespace()
        .filter_map(|option| option.strip_prefix("tests="))
        .next_back();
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

/// How often a test repeats what threads do beside each other, of the `usual`
/// times. Kernel code is not preempted. On one CPU the threads take turns only
/// where they wait or give it away, and nearly every round goes like the one
/// before.
pub(crate) fn rounds_of_race(usual: usize) -> usize {
    match percpu::online().len() {
        1 => usual.div_ceil(8),
        _ => usual,
    }
}

/// Most of the free memory, in blocks, for a test that then takes what is left
/// frame by frame until there is no more. The kernel is as short of memory as if
/// all had gone that way, but does not take as long to get there.
pub(crate) struct MostMemory(Vec<PhysAddr>);

impl MostMemory {
    const ORDER: usize = 8;

    /// Leaves far more than there is when the kernel begins to reclaim.
    pub(crate) fn take() -> Self {
        let least = frame::stats().total_bytes as usize / PAGE_SIZE / 16;
        let mut blocks = Vec::new();
        while frame::free_pages() > least {
            let Some(block) = frame::alloc_frames(Self::ORDER) else {
                break;
            };
            blocks.push(block);
        }
        Self(blocks)
    }
}

impl Drop for MostMemory {
    fn drop(&mut self) {
        for block in self.0.drain(..) {
            frame::free_frames(block, Self::ORDER);
        }
    }
}

/// The milliseconds since `start` by [`time::raw`], as a test may have the
/// other clocks skip some.
fn millis_since(start: Duration) -> u64 {
    time::raw().saturating_sub(start).as_millis() as u64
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

pub(crate) fn check(condition: bool, reason: &'static str) -> TestResult {
    if condition {
        Ok(())
    } else {
        Err(reason)
    }
}
