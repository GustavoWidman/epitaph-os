//! Results: the expected-failure list, one line per test, the summary, the
//! kernel comparison and the JSON file.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use super::catalog::Kernel;
use super::handover::{self, Changes};
use crate::platform::Target;
use crate::utils::workspace_root;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Status {
    Pass,
    Fail,
    Skip,
}

/// A result as a boot reports it.
pub(crate) struct Raw {
    pub(crate) name: String,
    pub(crate) status: Status,
    pub(crate) duration: Option<Duration>,
    pub(crate) reason: Option<String>,
    /// The last lines on the console while a test ran that failed.
    pub(crate) said: Vec<String>,
    /// Only of a test under which kernels were to change.
    pub(crate) changes: Option<Changes>,
}

impl Raw {
    pub(crate) fn pass(name: String, duration: Duration) -> Self {
        Self {
            name,
            status: Status::Pass,
            duration: Some(duration),
            reason: None,
            said: Vec::new(),
            changes: None,
        }
    }

    pub(crate) fn fail(name: String, duration: Option<Duration>, reason: String) -> Self {
        Self {
            name,
            status: Status::Fail,
            duration,
            reason: Some(reason),
            said: Vec::new(),
            changes: None,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Outcome {
    Pass,
    Fail,
    Skip,
    XFail,
    XPass,
    /// Failed on Linux, and passed in a second boot.
    Flaky,
    /// Passed, but no other kernel could take over while it ran.
    Refused,
    /// Passed, and was over before another kernel could.
    Short,
}

impl Outcome {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Fail => "FAIL",
            Self::Skip => "skip",
            Self::XFail => "xfail",
            Self::XPass => "XPASS",
            Self::Flaky => "flaky",
            Self::Refused => "refused",
            Self::Short => "short",
        }
    }

    pub(crate) fn failed(self) -> bool {
        matches!(self, Self::Fail | Self::XPass)
    }
}

/// A result with where it ran and what it means against the list.
pub(crate) struct Entry {
    pub(crate) kernel: Kernel,
    pub(crate) target: Target,
    pub(crate) cpus: u32,
    pub(crate) raw: Raw,
    pub(crate) outcome: Outcome,
    pub(crate) log: PathBuf,
    /// The end of the log, for a boot that went wrong.
    pub(crate) tail: Option<String>,
}

/// Marks the failures among `entries` whose tests pass in `second`, another
/// boot of the same machine.
pub(crate) fn forgive(entries: &mut [Entry], second: &[Entry]) {
    let passes = |name: &str| {
        second
            .iter()
            .any(|entry| entry.raw.name == name && entry.outcome == Outcome::Pass)
    };
    for entry in entries {
        if entry.outcome == Outcome::Fail && passes(&entry.raw.name) {
            entry.outcome = Outcome::Flaky;
        }
    }
}

/// `tests/expected-failures`: `<kernel> <arch or *> <test>` per line.
pub(crate) struct ExpectedFailures(Vec<(Kernel, Option<Target>, String)>);

impl ExpectedFailures {
    pub(crate) fn path() -> PathBuf {
        workspace_root().join("tests").join("expected-failures")
    }

    pub(crate) fn load() -> Result<Self, String> {
        let path = Self::path();
        let text = fs::read_to_string(&path)
            .map_err(|err| format!("failed to read {}: {err}", path.display()))?;
        let mut entries = Vec::new();
        for (index, line) in text.lines().enumerate() {
            let line = line.split('#').next().unwrap_or_default().trim();
            if line.is_empty() {
                continue;
            }
            let error = || {
                format!(
                    "{}:{}: expected `<kernel> <arch|*> <test>`",
                    path.display(),
                    index + 1
                )
            };
            let fields: Vec<&str> = line.split_whitespace().collect();
            let [kernel, arch, name] = fields[..] else {
                return Err(error());
            };
            let kernel = Kernel::parse(kernel).ok_or_else(error)?;
            let target = match arch {
                "*" => None,
                "x86_64" => Some(Target::X86_64),
                "aarch64" => Some(Target::Aarch64),
                _ => return Err(error()),
            };
            entries.push((kernel, target, name.to_string()));
        }
        Ok(Self(entries))
    }

    pub(crate) fn outcome(&self, kernel: Kernel, target: Target, raw: &Raw) -> Outcome {
        let listed = self
            .0
            .iter()
            .any(|(k, t, name)| *k == kernel && t.is_none_or(|t| t == target) && *name == raw.name);
        match (raw.status, listed) {
            (Status::Skip, _) => Outcome::Skip,
            (Status::Pass, false) => Outcome::Pass,
            (Status::Pass, true) => Outcome::XPass,
            (Status::Fail, false) => Outcome::Fail,
            (Status::Fail, true) => Outcome::XFail,
        }
    }
}

const NAME_WIDTH: usize = 36;

pub(crate) fn line(entry: &Entry) -> String {
    let mut line = format!(
        "{:<7} {:<7} {:<7} {:<5} {:<NAME_WIDTH$} {:>8}",
        entry.outcome.as_str(),
        entry.kernel.as_str(),
        entry.target.as_str(),
        smp(entry.cpus),
        entry.raw.name,
        entry
            .raw
            .duration
            .map(|duration| format!("{} ms", duration.as_millis()))
            .unwrap_or_default(),
    );
    match (entry.outcome, &entry.raw.reason) {
        (Outcome::XPass, _) => line.push_str("  passes: delete it from tests/expected-failures"),
        (_, Some(reason)) => {
            let _ = write!(line, "  {reason}");
        }
        _ => {}
    }
    line.trim_end().to_string()
}

pub(crate) fn summary(entries: &[Entry], elapsed: Duration, boots: usize) -> String {
    let mut out = String::new();
    let mut list = |heading: &str, listed: fn(Outcome) -> bool| {
        let listed: Vec<&Entry> = entries.iter().filter(|e| listed(e.outcome)).collect();
        if !listed.is_empty() {
            let _ = writeln!(out, "\n{heading}:");
        }
        for entry in listed {
            let _ = writeln!(out, "  {}", line(entry));
            let _ = writeln!(out, "      log: {}", relative(&entry.log));
            let said = entry.raw.said.iter().map(String::as_str);
            let tail = entry.tail.iter().flat_map(|tail| tail.lines());
            for line in said.chain(tail) {
                let _ = writeln!(out, "      | {line}");
            }
        }
    };
    list("passed on Linux the second time", |outcome| {
        outcome == Outcome::Flaky
    });
    list("failures", Outcome::failed);
    out.push_str(&comparison(entries));
    out.push_str(&handover::table(entries));
    let count = |outcome| entries.iter().filter(|e| e.outcome == outcome).count();
    let _ = write!(
        out,
        "\n{} passed, {} flaky, {} failed, {} skipped, {} xfail, {} xpass; {boots} boots in {:.1} s",
        count(Outcome::Pass),
        count(Outcome::Flaky),
        count(Outcome::Fail),
        count(Outcome::Skip),
        count(Outcome::XFail),
        count(Outcome::XPass),
        elapsed.as_secs_f64(),
    );
    if entries.iter().any(|entry| entry.raw.changes.is_some()) {
        let _ = write!(
            out,
            "\n{} passed without another kernel, as none could take over, and {} were over before one could",
            count(Outcome::Refused),
            count(Outcome::Short),
        );
    }
    out
}

/// `smp4` for a machine with four CPUs.
fn smp(cpus: u32) -> String {
    format!("smp{cpus}")
}

/// The tests that ran on more than one kernel, each kernel and CPU count in
/// a column.
fn comparison(entries: &[Entry]) -> String {
    type Column = (Kernel, Reverse<u32>);
    let mut columns: BTreeSet<Column> = BTreeSet::new();
    let mut rows: BTreeMap<(&str, Target), BTreeMap<Column, Outcome>> = BTreeMap::new();
    for entry in entries {
        let column = (entry.kernel, Reverse(entry.cpus));
        columns.insert(column);
        rows.entry((&entry.raw.name, entry.target))
            .or_default()
            .insert(column, entry.outcome);
    }
    rows.retain(|_, cells| {
        let mut kernels = cells.keys().map(|(kernel, _)| kernel);
        let first = kernels.next();
        kernels.any(|kernel| Some(kernel) != first)
    });
    if rows.is_empty() {
        return String::new();
    }
    let label = |(kernel, Reverse(cpus)): &Column| format!("{} {}", kernel.as_str(), smp(*cpus));
    let row = |name: &str, target: &str, cells: Vec<String>| {
        let mut row = format!("{name:<NAME_WIDTH$} {target:<7}");
        for cell in cells {
            let _ = write!(row, "  {cell:<12}");
        }
        format!("{}\n", row.trim_end())
    };
    let mut out = String::from("\n");
    out.push_str(&row(
        "linux vs epitaph",
        "arch",
        columns.iter().map(label).collect(),
    ));
    for ((name, target), cells) in rows {
        let cells = columns
            .iter()
            .map(|column| cells.get(column).map_or("-", |o| o.as_str()).to_string())
            .collect();
        out.push_str(&row(name, target.as_str(), cells));
    }
    out
}

pub(crate) fn write_json(entries: &[Entry], path: &Path) -> Result<(), String> {
    let mut out = String::from("[\n");
    for (index, entry) in entries.iter().enumerate() {
        let duration = entry
            .raw
            .duration
            .map_or("null".to_string(), |d| d.as_millis().to_string());
        let reason = entry
            .raw
            .reason
            .as_deref()
            .map_or("null".to_string(), json_string);
        let _ = write!(
            out,
            "  {{\"kernel\": {}, \"arch\": {}, \"cpus\": {}, \"name\": {}, \"outcome\": {}, \"duration_ms\": {duration}, \"reason\": {reason}, \"log\": {}}}",
            json_string(entry.kernel.as_str()),
            json_string(entry.target.as_str()),
            entry.cpus,
            json_string(&entry.raw.name),
            json_string(&entry.outcome.as_str().to_lowercase()),
            json_string(&relative(&entry.log)),
        );
        out.push_str(if index + 1 < entries.len() {
            ",\n"
        } else {
            "\n"
        });
    }
    out.push_str("]\n");
    if let Some(parent) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        fs::create_dir_all(parent)
            .map_err(|err| format!("failed to create {}: {err}", parent.display()))?;
    }
    fs::write(path, out).map_err(|err| format!("failed to write {}: {err}", path.display()))
}

pub(crate) fn json_string(text: &str) -> String {
    let mut out = String::from("\"");
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            c if u32::from(c) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

pub(super) fn relative(path: &Path) -> String {
    let root = workspace_root();
    let root = root.canonicalize().unwrap_or(root);
    path.strip_prefix(&root)
        .unwrap_or(path)
        .display()
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_strings_escape_control_characters() {
        assert_eq!(json_string("a\"b\\c\nd\x1e"), "\"a\\\"b\\\\c\\nd\\u001e\"");
    }

    #[test]
    fn listed_tests_flip_their_outcome() {
        let list = ExpectedFailures(vec![(Kernel::Epitaph, None, "user::a".into())]);
        let raw = |status| Raw {
            name: "user::a".into(),
            status,
            duration: None,
            reason: None,
            said: Vec::new(),
            changes: None,
        };
        let outcome = |kernel, status| list.outcome(kernel, Target::X86_64, &raw(status));
        assert!(outcome(Kernel::Epitaph, Status::Fail) == Outcome::XFail);
        assert!(outcome(Kernel::Epitaph, Status::Pass) == Outcome::XPass);
        assert!(outcome(Kernel::Linux, Status::Fail) == Outcome::Fail);
    }

    #[test]
    fn a_failure_that_passes_the_second_time_is_flaky() {
        let boot = |results: &[(&str, Outcome)]| -> Vec<Entry> {
            let entry = |&(name, outcome): &(&str, Outcome)| Entry {
                kernel: Kernel::Linux,
                target: Target::X86_64,
                cpus: 4,
                raw: Raw::pass(name.into(), Duration::ZERO),
                outcome,
                log: PathBuf::new(),
                tail: None,
            };
            results.iter().map(entry).collect()
        };
        let (pass, fail) = (Outcome::Pass, Outcome::Fail);
        let mut first = boot(&[("a", pass), ("b", fail), ("c", fail), ("d", fail)]);
        forgive(&mut first, &boot(&[("a", fail), ("b", pass), ("c", fail)]));
        let outcomes: Vec<&str> = first.iter().map(|entry| entry.outcome.as_str()).collect();
        assert_eq!(outcomes, ["pass", "flaky", "FAIL", "FAIL"]);
    }

    #[test]
    fn the_summary_has_what_a_failed_test_said() {
        let entry = |name: &str, status, outcome| Entry {
            kernel: Kernel::Epitaph,
            target: Target::X86_64,
            cpus: 1,
            raw: Raw {
                name: name.into(),
                status,
                duration: None,
                reason: None,
                said: vec![format!("why {name}")],
                changes: None,
            },
            outcome,
            log: PathBuf::new(),
            tail: None,
        };
        let entries = [
            entry("ktest::a", Status::Pass, Outcome::Pass),
            entry("ktest::b", Status::Fail, Outcome::Fail),
        ];
        let summary = summary(&entries, Duration::ZERO, 1);
        assert!(summary.contains("\n      | why ktest::b\n"));
        assert!(!summary.contains("why ktest::a"));
    }

    #[test]
    fn the_comparison_has_a_column_per_kernel_and_cpu_count() {
        let entry = |kernel, cpus, name: &str, outcome| Entry {
            kernel,
            target: Target::X86_64,
            cpus,
            raw: Raw::pass(name.into(), Duration::ZERO),
            outcome,
            log: PathBuf::new(),
            tail: None,
        };
        let table = comparison(&[
            entry(Kernel::Linux, 4, "user::a", Outcome::Pass),
            entry(Kernel::Epitaph, 4, "user::a", Outcome::XFail),
            entry(Kernel::Epitaph, 1, "user::a", Outcome::Pass),
            entry(Kernel::Epitaph, 4, "ktest::b", Outcome::Pass),
            entry(Kernel::Epitaph, 1, "ktest::b", Outcome::Pass),
        ]);
        let lines: Vec<Vec<&str>> = table
            .lines()
            .skip(1)
            .map(|line| line.split_whitespace().collect())
            .collect();
        assert_eq!(
            lines,
            [
                vec![
                    "linux", "vs", "epitaph", "arch", "linux", "smp4", "epitaph", "smp4",
                    "epitaph", "smp1"
                ],
                vec!["user::a", "x86_64", "pass", "xfail", "pass"],
            ]
        );
    }
}
