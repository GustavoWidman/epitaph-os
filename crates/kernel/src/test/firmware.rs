//! Calls to the firmware's runtime services, which `xtask` always has.

use core::time::Duration;

use efi::{variable::Variable, Guid, Status};

use super::{check, Test, TestResult};
use crate::{
    arch::{Arch, Cpu, CurrentArch},
    console,
    firmware::{self, crash, mend, run, run_last},
    log, sched, time,
};

pub(super) const TESTS: &[Test] = &[
    ("clock", clock),
    ("variables", variables),
    ("fault", fault),
    ("hang", hang),
    ("last_lines", last_lines),
];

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

/// A service that never returns ends at the deadline of the last calls, with
/// none after it. Interrupts come again afterwards.
fn hang() -> TestResult {
    extern "C" fn hangs() {
        loop {
            core::hint::spin_loop();
        }
    }
    const PATIENCE: Duration = Duration::from_millis(50);
    // The report goes past what still waits for the port.
    while console::port::is_sending() {
        sched::sleep(Duration::from_millis(1));
    }
    let start = time::now();
    let result = run_last(hangs as *const () as u64, PATIENCE);
    let took = time::now().saturating_duration_since(start);
    let next = run_last(hangs as *const () as u64, PATIENCE);
    mend();
    check(result == Status::ABORTED, "a hang without an error")?;
    check(took >= PATIENCE, "a service had less than its time")?;
    check(next == Status::ABORTED, "a service called after a hang")?;
    check(firmware::time().is_ok(), "no calls after a repair")?;
    sched::sleep(Duration::from_millis(1));
    Ok(())
}

/// What a kernel that fails leaves is there for the next one, newest first,
/// until somebody removes it.
fn last_lines() -> TestResult {
    crash::wait_until_ready();
    let before = crash::left().len();
    for number in 0..100 {
        log!(Debug, "ktest: line {number} before a failure");
    }
    let enabled = CurrentArch::cpu().disable_interrupts();
    let kept = crash::keep_within(Duration::from_secs(60));
    CurrentArch::cpu().restore_interrupts(enabled);
    check(kept == Ok(()), "the firmware keeps no lines")?;
    let mut left = crash::left();
    left.sort_unstable_by_key(|it| it.record.id());
    let newest = left.first().ok_or("no records")?;
    let text = newest.read().map_err(|_| "a record without text")?;
    let text = text.map_err(|_| "a record that is compressed")?;
    let text = core::str::from_utf8(&text).map_err(|_| "a record of other bytes")?;
    let is_right = text.starts_with("Panic#1 Part1\n<")
        && text.ends_with("] ktest: line 99 before a failure\n");
    check(is_right, "other lines than the last")?;
    check(left.len() == before + 8, "another number of parts")?;
    for record in &left {
        record.remove().map_err(|_| "a record that stays")?;
    }
    check(crash::left().is_empty(), "a record after its removal")
}
