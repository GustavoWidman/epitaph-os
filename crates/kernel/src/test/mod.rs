//! In-kernel behaviour tests, built with the `ktest` feature and checked by
//! `cargo xtask test` through the serial console. They run in order on the
//! init thread, and each reports `Epitaph ktest <name> passed` or
//! `failed: <reason>`. The console test waits for input and comes last.

mod console;
mod exec;
mod mm;
mod sched;
mod user_mm;

use crate::kprintln;

type TestResult = Result<(), &'static str>;
type Test = (&'static str, fn() -> TestResult);

const TESTS: &[Test] = &[
    ("mm", mm::run),
    ("user_mm", user_mm::run),
    ("exec", exec::run),
    ("sched", sched::run),
    ("console", console::run),
];

pub(crate) fn run() {
    for &(name, test) in TESTS {
        match test() {
            Ok(()) => kprintln!("Epitaph ktest {name} passed"),
            Err(reason) => kprintln!("Epitaph ktest {name} failed: {reason}"),
        }
    }
}

fn check(condition: bool, reason: &'static str) -> TestResult {
    if condition {
        Ok(())
    } else {
        Err(reason)
    }
}
