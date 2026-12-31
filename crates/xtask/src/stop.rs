//! What a kernel says when a panic or an exception stops it.

use std::path::Path;

use crate::names::Names;

/// The line with the calls behind a panic or an exception.
pub(crate) const STOPPED: &str = "Epitaph stopped";
/// The most of those calls that the summary shows.
const SUMMARY_CALLS: usize = 12;
/// What the kernel says of a failure before that line.
const FAILURES: [&str; 2] = ["Epitaph panic: ", "Epitaph exception kind="];

/// What is made of a machine.
pub(crate) struct Description {
    /// A few lines.
    pub(crate) summary: String,
    pub(crate) report: String,
}

/// Describes the panic or the exception that stopped the kernel, if
/// `console` shows one.
pub(crate) fn describe_stop(console: &str, kernel: &Path) -> Option<Description> {
    let places = stop(console)?;
    let names = Names::find(kernel, places.iter().copied().collect());
    let mut report = String::new();
    names.write(&mut report, &places);
    let mut summary = String::new();
    names.write(&mut summary, &places[..places.len().min(SUMMARY_CALLS)]);
    Some(Description { summary, report })
}

/// Whether the kernel stopped for good at the end of `console`: it says more
/// if the machine is to reset. A program may print the same lines, but hardly
/// both of them and then nothing more.
pub(crate) fn stands_still(console: &str) -> bool {
    let Some((before, after)) = console.rsplit_once(STOPPED) else {
        return false;
    };
    let failed = before.trim_end().lines().next_back();
    let failed = failed.is_some_and(|line| FAILURES.iter().any(|kind| line.contains(kind)));
    // The names of the calls are all that comes behind them.
    let mut others = after.trim_end().lines().skip(1);
    failed && after.ends_with('\n') && others.all(|line| line.starts_with("    "))
}

/// The first whole line of `console` that reports a panic or an exception,
/// from the kernel's word for it on.
pub(crate) fn failure(console: &str) -> Option<&str> {
    let (whole, _) = console.rsplit_once('\n')?;
    whole.lines().find_map(|line| {
        let at = FAILURES.iter().filter_map(|kind| line.find(kind)).min()?;
        Some(line[at..].trim_end())
    })
}

/// The places on the line about the kernel's stop: the instruction that
/// failed, if it names one, and an address in each call.
fn stop(console: &str) -> Option<Vec<u64>> {
    let line = console[console.find(STOPPED)? + STOPPED.len()..]
        .lines()
        .next()?;
    let (at, calls) = line.split_once(" in ").unwrap_or((line, ""));
    let at = at.trim().strip_prefix("at ").and_then(address);
    Some(at.into_iter().chain(places(calls)).collect())
}

/// An address in each call that the return addresses in `calls` follow. A 0
/// among them follows no call.
pub(crate) fn places(calls: &str) -> impl Iterator<Item = u64> + '_ {
    calls
        .split_whitespace()
        .filter_map(address)
        .filter_map(|call| call.checked_sub(1))
}

fn address(text: &str) -> Option<u64> {
    u64::from_str_radix(text.strip_prefix("0x")?, 16).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_where_the_kernel_stopped() {
        assert_eq!(
            stop("Epitaph exception kind=page_fault ip=0xff10\r\nEpitaph stopped at 0xff10 in 0xff20 0xff30\r\n"),
            Some(vec![0xff10, 0xff1f, 0xff2f])
        );
        assert_eq!(
            stop("Epitaph panic: no at lib.rs:3\nEpitaph stopped in 0xff20\n"),
            Some(vec![0xff1f])
        );
        assert_eq!(stop("Epitaph stopped at 0xff10\n"), Some(vec![0xff10]));
        assert_eq!(stop("Epitaph stopped in 0x0 0xff20\n"), Some(vec![0xff1f]));
        assert_eq!(stop("/ # "), None);
    }

    #[test]
    fn finds_the_whole_line_of_a_failure() {
        assert_eq!(
            failure("boot\r\nEpitaph exception kind=page_fault ip=0xff10\r\nEpitaph stopped"),
            Some("Epitaph exception kind=page_fault ip=0xff10")
        );
        assert_eq!(
            failure("boot\r\nEpitaph exception kind=page_fault ip=0xff"),
            None
        );
        assert_eq!(
            failure("/ # Epitaph panic: no at lib.rs:3\n"),
            Some("Epitaph panic: no at lib.rs:3")
        );
        assert_eq!(failure("Epitaph kernel entered\r\n"), None);
    }

    #[test]
    fn knows_a_machine_that_stands_still() {
        let stopped = "/ # Epitaph panic: no at lib.rs:3\r\nEpitaph stopped in 0xff20 0xff30\r\n";
        assert!(stands_still(stopped));
        assert!(stands_still(&format!(
            "{stopped}    kernel::a::b\r\n    c\r\n"
        )));
        assert!(!stands_still(stopped.trim_end()));
        assert!(!stands_still(&format!(
            "{stopped}Epitaph resets in 3 s\r\n"
        )));
        assert!(!stands_still("$ cat log\r\nEpitaph stopped in 0xff20\r\n"));
    }
}
