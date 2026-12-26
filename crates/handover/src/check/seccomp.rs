//! Whether each thread has filters that a program could have given it.

use super::{each, exists, find, rising, Checked};
use crate::{
    parts::{CallFilter, CallLimit, CallLimits, FILTER_COST, INSTRUCTION_BYTES, LONGEST_FILTER},
    parts::{Thread, MOST_INSTRUCTIONS},
    Error, Record,
};

pub fn check(record: &Record) -> Result<(), Error> {
    rising(&record.call_filters, |filter| filter.number)?;
    each(&record.call_filters, check_filter)?;
    rising(&record.limits, |limits| limits.number)?;
    each(&record.limits, |limits| check_limits(record, limits))
}

/// Whether the limits of `thread` are there.
pub fn check_thread(record: &Record, thread: &Thread) -> Checked {
    match thread.limits {
        0 => Ok(()),
        number => exists(&record.limits, |at| at.number, number, "no such limits"),
    }
}

/// Whoever makes it looks at the instructions.
fn check_filter(filter: &CallFilter) -> Checked {
    let len = filter.program.0.len();
    let is_whole = len.is_multiple_of(INSTRUCTION_BYTES);
    match is_whole && (1..=LONGEST_FILTER).contains(&(len / INSTRUCTION_BYTES)) {
        true => Ok(()),
        false => Err("no such length"),
    }
}

fn check_limits(record: &Record, limits: &CallLimits) -> Checked {
    let CallLimit::Filters(filters) = &limits.limit else {
        return Ok(());
    };
    let mut cost = 0;
    for &number in filters {
        let filter = find(&record.call_filters, |at| at.number, number);
        let filter = filter.ok_or("no such filter")?;
        cost += filter.program.0.len() / INSTRUCTION_BYTES + FILTER_COST;
    }
    match cost {
        0 => Err("filters without any"),
        cost if cost > MOST_INSTRUCTIONS + FILTER_COST => Err("too many instructions"),
        _ => Ok(()),
    }
}
