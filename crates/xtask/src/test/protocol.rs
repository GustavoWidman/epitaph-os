//! The result protocol of `docs/testing.md`: line records that start with
//! `\x1eEPT `, and the state of one suite as its records arrive.

use std::collections::VecDeque;
use std::time::Duration;

use super::handover::Changes;
use super::report::{Raw, Status};

const PREFIX: &str = "\x1eEPT ";
/// How many lines of a failed test its result has.
const SAID_LINES: usize = 20;

#[derive(Debug, PartialEq)]
pub(crate) enum Record {
    SuiteStart(String),
    SuiteEnd {
        suite: String,
        pass: u64,
        fail: u64,
        skip: u64,
    },
    /// Ends the boot's suite whichever one it names: what aborts before the
    /// runner starts cannot know.
    SuiteAbort {
        reason: String,
    },
    TestStart(String),
    TestEnd {
        name: String,
        status: Status,
        ms: Option<u64>,
        reason: Option<String>,
        /// What it has if other kernels were to take over meanwhile.
        changes: Option<Changes>,
    },
}

/// The record in `line`, if it holds one.
pub(crate) fn parse(line: &str) -> Option<Result<Record, String>> {
    let body = &line[line.find(PREFIX)? + PREFIX.len()..];
    Some(parse_body(body).ok_or_else(|| format!("malformed record: {body}")))
}

fn parse_body(body: &str) -> Option<Record> {
    let (fields, reason) = match body.find(" reason=") {
        Some(at) => (&body[..at], Some(body[at + " reason=".len()..].to_string())),
        None => (body, None),
    };
    let mut words = fields.split(' ');
    let (kind, name, event) = (words.next()?, words.next()?.to_string(), words.next()?);
    let field = |key: &str| -> Option<u64> {
        fields
            .split(' ')
            .filter_map(|word| word.split_once('='))
            .find(|(k, _)| *k == key)
            .and_then(|(_, value)| value.parse().ok())
    };
    let status = match event {
        "pass" => Some(Status::Pass),
        "fail" => Some(Status::Fail),
        "skip" => Some(Status::Skip),
        _ => None,
    };
    Some(match (kind, event, status) {
        ("suite", "start", _) => Record::SuiteStart(name),
        ("suite", "end", _) => Record::SuiteEnd {
            suite: name,
            pass: field("pass")?,
            fail: field("fail")?,
            skip: field("skip")?,
        },
        ("suite", "abort", _) => Record::SuiteAbort {
            reason: reason.unwrap_or_default(),
        },
        ("test", "start", _) => Record::TestStart(name),
        ("test", _, Some(status)) => Record::TestEnd {
            name,
            status,
            ms: field("ms"),
            changes: field("kernels")
                .zip(field("refused"))
                .map(|(kernels, refused)| Changes {
                    kernels,
                    refused,
                    why: reason.clone().filter(|_| status == Status::Pass),
                }),
            reason,
        },
        _ => return None,
    })
}

/// One suite's progress through its records.
pub(crate) struct Suite {
    name: &'static str,
    started: bool,
    end: Option<End>,
    running: Option<String>,
    /// The last lines since that one started.
    said: VecDeque<String>,
    results: Vec<Raw>,
    /// Records that break the protocol; any fails the boot.
    pub(crate) errors: Vec<String>,
}

pub(crate) enum End {
    Ended,
    Aborted(String),
}

impl Suite {
    pub(crate) fn new(name: &'static str) -> Self {
        Self {
            name,
            started: false,
            end: None,
            running: None,
            said: VecDeque::new(),
            results: Vec::new(),
            errors: Vec::new(),
        }
    }

    /// Started and not yet ended: records are due.
    pub(crate) fn in_progress(&self) -> bool {
        self.started && self.end.is_none()
    }

    pub(crate) fn end(&self) -> Option<&End> {
        self.end.as_ref()
    }

    /// Takes note of a line that is no record.
    pub(crate) fn hear(&mut self, line: &str) {
        let line = line.trim_end();
        if self.running.is_none() || line.is_empty() {
            return;
        }
        if self.said.len() == SAID_LINES {
            self.said.pop_front();
        }
        self.said.push_back(line.to_string());
    }

    pub(crate) fn apply(&mut self, record: Record) {
        match record {
            Record::SuiteStart(name) if name == self.name && !self.started => self.started = true,
            Record::SuiteEnd {
                suite,
                pass,
                fail,
                skip,
            } if suite == self.name && self.started && self.end.is_none() => {
                let count = |status| self.results.iter().filter(|r| r.status == status).count();
                let counted = (
                    count(Status::Pass) as u64,
                    count(Status::Fail) as u64,
                    count(Status::Skip) as u64,
                );
                if counted != (pass, fail, skip) {
                    self.errors.push(format!(
                        "suite end says pass={pass} fail={fail} skip={skip}, the records say pass={} fail={} skip={}",
                        counted.0, counted.1, counted.2
                    ));
                }
                self.end = Some(End::Ended);
            }
            // What goes wrong between the end and the power-off comes after
            // the end.
            Record::SuiteAbort { reason } if !matches!(self.end, Some(End::Aborted(_))) => {
                if let Some(name) = self.running.take() {
                    self.push_failed(name, format!("suite aborted: {reason}"));
                }
                self.end = Some(End::Aborted(reason));
            }
            // A console that is hung up, as a getty does when it starts, can
            // lose the record that the suite starts.
            Record::TestStart(name) if self.end.is_none() => {
                self.started = true;
                self.running = Some(name);
                self.said.clear();
            }
            Record::TestEnd {
                name,
                status,
                ms,
                reason,
                changes,
            } if self.started && self.end.is_none() => {
                let said = match self.running.as_deref() == Some(name.as_str()) {
                    true => {
                        self.running = None;
                        std::mem::take(&mut self.said)
                    }
                    false => VecDeque::new(),
                };
                self.push(name, status, ms, reason, changes);
                if let (Status::Fail, Some(result)) = (status, self.results.last_mut()) {
                    result.said = said.into();
                }
            }
            record => self.errors.push(format!(
                "unexpected record in suite {}: {record:?}",
                self.name
            )),
        }
    }

    fn push_failed(&mut self, name: String, reason: String) {
        self.push(name, Status::Fail, None, Some(reason), None);
    }

    fn push(
        &mut self,
        name: String,
        status: Status,
        ms: Option<u64>,
        reason: Option<String>,
        changes: Option<Changes>,
    ) {
        self.results.push(Raw {
            name: format!("{}::{name}", self.name),
            status,
            duration: ms.map(Duration::from_millis),
            reason,
            said: Vec::new(),
            changes,
        });
    }

    /// The results, with a test still running failed by `ended`, the reason
    /// the boot stopped.
    pub(crate) fn finish(mut self, ended: &str) -> Vec<Raw> {
        if let Some(name) = self.running.take() {
            self.push_failed(name, format!("did not finish: {ended}"));
        }
        self.results
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_records_after_other_output() {
        assert_eq!(
            parse("[  1.2] noise\x1eEPT test mm::heap_churn pass ms=31"),
            Some(Ok(Record::TestEnd {
                name: "mm::heap_churn".into(),
                status: Status::Pass,
                ms: Some(31),
                reason: None,
                changes: None,
            }))
        );
        assert_eq!(
            parse("\x1eEPT test a fail ms=2 future=1 reason=took 3 s, wanted 2"),
            Some(Ok(Record::TestEnd {
                name: "a".into(),
                status: Status::Fail,
                ms: Some(2),
                reason: Some("took 3 s, wanted 2".into()),
                changes: None,
            }))
        );
        let Some(Ok(Record::TestEnd { changes, .. })) =
            parse("\x1eEPT test a pass ms=2 kernels=0 refused=3 reason=it is traced")
        else {
            panic!("no record");
        };
        let why = Some("it is traced".to_string());
        assert_eq!(
            changes,
            Some(Changes {
                kernels: 0,
                refused: 3,
                why
            })
        );
        assert_eq!(parse("Epitaph kernel entered"), None);
        assert!(matches!(parse("\x1eEPT test a"), Some(Err(_))));
    }

    #[test]
    fn abort_fails_the_running_test() {
        let mut suite = Suite::new("ktest");
        for line in [
            "\x1eEPT suite ktest start",
            "\x1eEPT test a start",
            "\x1eEPT test a pass ms=1",
            "\x1eEPT test b start",
            "\x1eEPT suite ktest abort reason=panic in b",
        ] {
            suite.apply(parse(line).unwrap().unwrap());
        }
        assert!(suite.errors.is_empty());
        assert!(matches!(suite.end(), Some(End::Aborted(_))));
        let results = suite.finish("powered off");
        assert_eq!(results.len(), 2);
        assert_eq!(results[1].name, "ktest::b");
        assert_eq!(results[1].status, Status::Fail);
        assert_eq!(
            results[1].reason.as_deref(),
            Some("suite aborted: panic in b")
        );
    }

    #[test]
    fn a_failed_test_has_its_last_lines() {
        let mut log = vec![
            "before all".to_string(),
            "\x1eEPT suite ktest start".into(),
            "\x1eEPT test good start".into(),
            "of a good one".into(),
            "\x1eEPT test good pass ms=1".into(),
            "between two".into(),
            "\x1eEPT test short start".into(),
            "a queue of others than those that wait\r".into(),
            "\r".into(),
            "\x1eEPT test short fail ms=0 reason=leaving it failed".into(),
            "\x1eEPT test long start".into(),
        ];
        log.extend((0..50).map(|number| format!("line {number}")));
        log.push("\x1eEPT test long fail ms=0 reason=no".into());
        let mut suite = Suite::new("ktest");
        for line in &log {
            match parse(line) {
                Some(record) => suite.apply(record.unwrap()),
                None => suite.hear(line),
            }
        }
        assert!(suite.errors.is_empty());
        let results = suite.finish("powered off");
        let [good, short, long] = &results[..] else {
            panic!("not three results");
        };
        assert!(good.said.is_empty());
        assert_eq!(short.said, ["a queue of others than those that wait"]);
        assert_eq!(long.said.len(), SAID_LINES);
        assert_eq!(long.said.last().map(String::as_str), Some("line 49"));
    }

    #[test]
    fn a_suite_that_ended_may_still_abort() {
        let mut suite = Suite::new("disk");
        for line in [
            "\x1eEPT suite disk start",
            "\x1eEPT test a pass ms=1",
            "\x1eEPT suite disk end pass=1 fail=0 skip=0 ms=3",
            "\x1eEPT suite disk abort reason=the root is busy",
        ] {
            suite.apply(parse(line).unwrap().unwrap());
        }
        assert!(suite.errors.is_empty());
        assert!(matches!(suite.end(), Some(End::Aborted(why)) if why == "the root is busy"));
        let results = suite.finish("suite aborted");
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].status, Status::Pass);
    }

    #[test]
    fn a_test_starts_a_suite_that_did_not_say_so() {
        let mut suite = Suite::new("nixos");
        for line in [
            "\x1eEPT test a start",
            "\x1eEPT test a pass ms=1",
            "\x1eEPT suite nixos end pass=1 fail=0 skip=0 ms=3",
        ] {
            suite.apply(parse(line).unwrap().unwrap());
        }
        assert!(suite.errors.is_empty());
        assert!(matches!(suite.end(), Some(End::Ended)));
        assert_eq!(suite.finish("powered off").len(), 1);
    }

    #[test]
    fn wrong_counts_are_an_error() {
        let mut suite = Suite::new("user");
        for line in [
            "\x1eEPT suite user start",
            "\x1eEPT test a fail ms=1 reason=no",
            "\x1eEPT suite user end pass=1 fail=0 skip=0 ms=3",
        ] {
            suite.apply(parse(line).unwrap().unwrap());
        }
        assert_eq!(suite.errors.len(), 1);
    }
}
