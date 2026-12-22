//! Calls to the firmware's runtime services, which `xtask` always has.

use efi::{variable::Variable, Guid, Status};

use super::{check, Test, TestResult};
use crate::{
    firmware::{self, mend, run},
    time,
};

pub(super) const TESTS: &[Test] = &[("clock", clock), ("variables", variables), ("fault", fault)];

/// The firmware's clock agrees with the one that the kernel read at boot.
fn clock() -> TestResult {
    let shown = firmware::time().map_err(|_| "the firmware has no time")?;
    let shown = shown.unix_seconds().ok_or("a time that is none")?;
    let ours = time::realtime().as_secs();
    check(shown.abs_diff(ours) <= 5, "the two clocks differ")
}

/// Every variable that the firmware names can be read.
fn variables() -> TestResult {
    let mut variable = Variable {
        name: [0].into(),
        vendor: Guid::default(),
    };
    let mut count = 0;
    loop {
        match firmware::next_variable(&mut variable) {
            Ok(()) => count += 1,
            Err(Status::NOT_FOUND) => break,
            Err(_) => return Err("the names end with an error"),
        }
        let size = firmware::variable_size(&variable).map_err(|_| "a size that is not told")?;
        let (_, data) = firmware::variable(&variable).map_err(|_| "a variable without data")?;
        check(data.len() == size, "a size that is not that of the data")?;
    }
    check(count > 0, "no variables at all")
}

/// A service that raises an exception ends with an error, and none is called
/// after it. The kernel goes on.
fn fault() -> TestResult {
    let result = run(0x10);
    let next = firmware::time();
    mend();
    check(result == Err(Status::ABORTED), "a failure without an error")?;
    check(
        next == Err(Status::ABORTED),
        "a service called after a failure",
    )?;
    check(firmware::time().is_ok(), "no calls after a repair")
}
