//! What the next kernel would have nothing for is found by the one that leaves it.

use alloc::vec;

use handover::{
    parts::{CallFilter, CallsOf, Credentials, Gone, Process, Space, Thread},
    section::Section,
    Bytes, Record,
};

use super::{
    check_values, copy_of,
    process::{left_by_one, make_family},
    Program,
};
use crate::{
    log,
    test::{check, TestResult},
};

/// A part of a record, and a value for it that no kernel has.
type Value = (&'static str, fn(&mut Record));

const VALUES: &[Value] = &[
    (Credentials::NAME, |record| {
        record.credentials[0].securebits = 1 << 31
    }),
    (Space::NAME, |record| record.spaces[0].dumpable = 7),
    (Process::NAME, |record| {
        record.processes[0].oom_score_adj[1] = -1001
    }),
    (Thread::NAME, |record| record.threads[0].policy = 77),
    (Gone::NAME, |record| {
        let mut ended = record
            .gone
            .iter_mut()
            .filter_map(|gone| gone.process.as_mut());
        ended.next().expect("a process").status = 0x7e
    }),
    (CallFilter::NAME, |record| {
        record.call_filters.push(CallFilter {
            number: 1,
            knows: CallsOf::X86_64,
            logs: false,
            program: Bytes(vec![0; 8]),
        })
    }),
];

/// The next kernel has no way back when it finds one of these, so the last one has
/// to find it.
pub fn leaves_no_value_that_nobody_has() -> TestResult {
    let program = Program::new()?;
    let holding = left_by_one(&program)?;
    let mut record = copy_of(holding.record());
    make_family(&mut record)?;
    check_values(&record).map_err(|error| {
        log!(Error, "ktest: {error}");
        "it refuses what each kernel has"
    })?;
    VALUES
        .iter()
        .enumerate()
        .try_for_each(|(at, (part, change))| {
            let mut record = copy_of(&record);
            change(&mut record);
            let found = check_values(&record).err().map(|error| error.part);
            if found != Some(part) {
                log!(Error, "ktest: value {at}, of {part}, is found in {found:?}");
            }
            check(found == Some(part), "it leaves what no kernel has")
        })
}
