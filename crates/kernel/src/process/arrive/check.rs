//! Whether this kernel can make what a record has, asked by the kernel that
//! leaves it. The next one has no way back, so whatever it refuses has to be
//! refused while the programs can still go on.
//!
//! [`Record::check`] sees whether a record fits together, on both sides. What a
//! number in it stands for is known to whoever makes something of it, in one
//! function for both. The calls here have it make that and throw it away.
//!
//! The programs rest meanwhile. So each part is looked at once, and what takes
//! memory can fail.

use handover::{
    parts::{CallFilter, Credentials, Gone, Process, Space, Thread},
    section::Section,
    Error, Record,
};

use super::{choice, process, thread, Made};
use crate::{pidfd, process::seccomp, sched::reschedule_if_needed};

/// Fails unless each value in `record`, which fits together, is one that this
/// kernel has something for.
pub fn check(record: &Record) -> Result<(), Error> {
    each(&record.credentials, Credentials::NAME, |left| {
        thread::securebits(left).map(drop)
    })?;
    each(&record.spaces, Space::NAME, |left| choice(left).map(drop))?;
    each(&record.processes, Process::NAME, process::check)?;
    each(&record.threads, Thread::NAME, thread::check)?;
    each(&record.gone, Gone::NAME, pidfd::record::check)?;
    each(
        &record.call_filters,
        CallFilter::NAME,
        seccomp::record::check,
    )
}

fn each<T>(all: &[T], part: &'static str, check: impl Fn(&T) -> Made<()>) -> Result<(), Error> {
    for left in all {
        check(left).map_err(|why| Error { part, why })?;
        reschedule_if_needed();
    }
    Ok(())
}
