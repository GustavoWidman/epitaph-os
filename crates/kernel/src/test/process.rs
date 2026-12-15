use super::{check, Test, TestResult};
use crate::process::pid::{self, FIRST_REUSED, PID_MAX};

pub(super) const TESTS: &[Test] = &[("pid_reuse", pid_reuse)];

/// Ids start over past the highest and skip every one still in use, given
/// out in turn or asked for.
fn pid_reuse() -> TestResult {
    let start = pid::set_next(PID_MAX - 1);
    let allocate = || pid::allocate().map_err(|_| "no id is free");
    let last = allocate()?;
    let kept = pid::claim(FIRST_REUSED + 1).map_err(|_| "a free id cannot be claimed")?;
    let first = allocate()?;
    let second = allocate()?;
    check(last.get() == PID_MAX - 1, "the last id is not the highest")?;
    check(first.get() == FIRST_REUSED, "ids do not start over")?;
    check(
        second.get() == kept.get() + 1,
        "an id in use was given out, or a free one skipped",
    )?;
    check(
        pid::claim(second.get()).is_err(),
        "an id in use was claimed",
    )?;
    drop(second);
    let ahead = pid::claim(FIRST_REUSED + 5).map_err(|_| "a free id cannot be claimed")?;
    for expected in [3, 4, 6] {
        let next = allocate()?.get();
        check(
            next == FIRST_REUSED + expected,
            "an id claimed ahead was given out",
        )?;
    }
    drop(ahead);
    pid::set_next(start);
    Ok(())
}
