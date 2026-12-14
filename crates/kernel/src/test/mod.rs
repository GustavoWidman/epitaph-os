//! In-kernel behaviour tests, built with the `ktest` feature. The init
//! thread runs them as the suite `ktest`: every test of every module in
//! `SUITES`, in order, each reported as `<module>::<test>` through the result
//! protocol in `docs/testing.md`. The machine powers off after the last one.
//! The console test waits for input and comes last.

mod console;
mod exec;
mod mm;
mod sched;
mod user_mm;

use core::fmt::{self, Display, Write};

use crate::{kprintln, power, time};

type TestResult = Result<(), &'static str>;
type Test = (&'static str, fn() -> TestResult);

const SUITES: &[(&str, &[Test])] = &[
    ("mm", mm::TESTS),
    ("user_mm", user_mm::TESTS),
    ("exec", exec::TESTS),
    ("sched", sched::TESTS),
    ("console", console::TESTS),
];

pub(crate) fn run() -> ! {
    let start = time::now().as_nanos();
    record(format_args!("suite ktest start"));
    let (mut passed, mut failed) = (0, 0);
    for (name, test) in tests() {
        record(format_args!("test {name} start"));
        let since = time::now().as_nanos();
        let result = test();
        let ms = millis_since(since);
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
    record(format_args!(
        "suite ktest end pass={passed} fail={failed} skip=0 ms={}",
        millis_since(start)
    ));
    power::power_off()
}

fn tests() -> impl Iterator<Item = (Name, fn() -> TestResult)> {
    SUITES.iter().flat_map(|&(suite, tests)| {
        tests
            .iter()
            .map(move |&(test, run)| (Name { suite, test }, run))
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
