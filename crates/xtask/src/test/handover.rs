//! `cargo xtask test --handover`: what it means that a test passed while other
//! kernels were to take over, or that it failed, by
//! `userspace/tests/handover.toml`, the list of what stands in the way of a
//! kernel so far.
//!
//! The runner calls `reboot` while a test runs, as docs/boot.md has it, so that
//! the test goes on under another kernel. Before each test it removes what the
//! tests before left behind. `/kernel` and `/other-kernel` in the initramfs are
//! two builds that take turns. The first try comes at a random moment within 30 ms
//! of the start of the test, and two more follow, each within 30 ms of the last.
//! The name of the test and `--seed` give the moments, so the number that a run
//! printed repeats them, also for one test alone. A test that passes before the
//! first try starts again, up to five times, each time with half as long until
//! the try.
//!
//! A test that passes is `pass` if it went on under another kernel at least once,
//! `refused` if none could take over for a reason that the list has, and `short`
//! if it was over before the first try each time. It fails if none could take over
//! for another reason. A reason is what the kernel logs as it refuses, about
//! something that was not there before the test started. A change that lets
//! programs go on with something deletes its line from the list, and from then on
//! a test that is refused for it fails.
//!
//! A test that fails is `xfail` if `may_fail` in the list has it, as it asks for
//! more than a program can rely on across a change. Only the boots `user`, `rust`
//! and `nix` take part.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::path::PathBuf;

use super::report::{Entry, Outcome, Raw, Status};
use crate::utils::workspace_root;

/// What a test saw of kernels that were to take over while it ran.
#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) struct Changes {
    /// How many it went on under.
    pub(crate) kernels: u64,
    /// How often the kernel refused.
    pub(crate) refused: u64,
    /// Why, if no other kernel took over.
    pub(crate) why: Option<String>,
}

/// What `userspace/tests/handover.toml` lists.
pub(crate) struct Refusals {
    /// The reasons for which no kernel may take over yet, as [`class`] has
    /// them. One that ends in `*` stands for all that begin so.
    refused: BTreeSet<String>,
    /// The tests that may fail once another kernel took over or was refused.
    may_fail: BTreeSet<String>,
}

impl Refusals {
    fn path() -> PathBuf {
        workspace_root().join("userspace/tests/handover.toml")
    }

    pub(super) fn load() -> Result<Self, String> {
        let path = Self::path();
        let text = fs::read_to_string(&path)
            .map_err(|err| format!("failed to read {}: {err}", path.display()))?;
        Self::parse(&text).map_err(|line| {
            format!(
                "{}:{line}: expected `refused = [`, then a line `\"reason\",` for each, once, and `]`, and the same with `may_fail` and tests",
                path.display()
            )
        })
    }

    /// Fails with the number of a line that is wrong.
    fn parse(text: &str) -> Result<Self, usize> {
        let mut lines = (1..).zip(text.lines().map(str::trim));
        let mut last = 0;
        let mut next = || {
            let is_any = |(_, line): &(usize, &str)| !line.is_empty() && !line.starts_with('#');
            let found = lines.find(is_any);
            last = found.map_or(last + 1, |(number, _)| number);
            (last, found.map_or("", |(_, line)| line))
        };
        let mut list = |start: &str| {
            let (number, line) = next();
            if line != start {
                return Err(number);
            }
            let mut listed = BTreeSet::new();
            loop {
                let (number, line) = next();
                if line == "]" {
                    return Ok(listed);
                }
                let entry = line.strip_prefix('"').and_then(|it| it.strip_suffix("\","));
                let entry = entry.filter(|it| !it.is_empty() && !it.contains(['"', '\\']));
                if !listed.insert(entry.ok_or(number)?.to_string()) {
                    return Err(number);
                }
            }
        };
        Ok(Self {
            refused: list("refused = [")?,
            may_fail: list("may_fail = [")?,
        })
    }

    fn has(&self, class: &str) -> bool {
        self.refused
            .iter()
            .any(|reason| match reason.strip_suffix('*') {
                Some(start) => class.starts_with(start),
                None => reason == class,
            })
    }

    /// What `raw` counts as, which is `outcome` without other kernels. The
    /// reason of one that passed is then what to read of it.
    pub(super) fn judge(&self, outcome: Outcome, raw: &mut Raw) -> Outcome {
        let Some(changes) = &raw.changes else {
            return outcome;
        };
        match outcome {
            Outcome::Pass => {}
            Outcome::Fail
                if changes.kernels + changes.refused > 0 && self.may_fail.contains(&raw.name) =>
            {
                return Outcome::XFail;
            }
            _ => return outcome,
        }
        let why = changes.why.as_deref().unwrap_or_default();
        let (outcome, reason) = match (changes.kernels, changes.refused) {
            (0, 0) => (
                Outcome::Short,
                "it ends before another kernel can take over".into(),
            ),
            (0, _) if self.has(&class(why)) => (Outcome::Refused, why.to_string()),
            (0, _) => (
                Outcome::Fail,
                format!(
                    "refused, and \"{}\" is not in handover.toml: {why}",
                    class(why)
                ),
            ),
            (kernels, _) => (Outcome::Pass, format!("went on under {kernels}")),
        };
        raw.reason = Some(reason);
        outcome
    }
}

/// The reasons why no other kernel took over, each with the tests that it
/// kept, most first.
pub(super) fn table(entries: &[Entry]) -> String {
    let mut reasons: BTreeMap<String, BTreeSet<&str>> = BTreeMap::new();
    for entry in entries {
        let Some(changes) = &entry.raw.changes else {
            continue;
        };
        if entry.raw.status == Status::Pass && changes.kernels == 0 && changes.refused > 0 {
            let why = class(changes.why.as_deref().unwrap_or_default());
            reasons.entry(why).or_default().insert(&entry.raw.name);
        }
    }
    if reasons.is_empty() {
        return String::new();
    }
    let mut reasons: Vec<_> = reasons.into_iter().collect();
    reasons.sort_by_key(|(_, tests)| std::cmp::Reverse(tests.len()));
    let mut out = String::from("\ntests  what no kernel can take yet\n");
    for (why, tests) in reasons {
        let first = tests.first().expect("each reason has a test");
        let _ = writeln!(out, "{:>5}  {why} ({first})", tests.len());
    }
    out
}

/// A reason without what differs from one test or run to the next: numbers,
/// the names of files, directories and interfaces, and whether a file is open
/// or on its way through a socket.
fn class(why: &str) -> String {
    const OTHERS: &str = "not its own: ";
    const INTERFACE: &str = "the network interface ";
    if let Some(why) = why.strip_prefix(OTHERS) {
        return format!("{OTHERS}{}", class(why));
    }
    if let Some((who, why)) = why
        .strip_prefix("left by ")
        .and_then(|why| why.split_once(": "))
    {
        return format!("left by {who}: {}", class(why));
    }
    // `/tmp/a, of type tmpfs, is ...`
    if let Some((_, mount)) = why
        .split_once(", of type ")
        .filter(|_| why.starts_with('/'))
    {
        return format!("a mount of type {mount}");
    }
    for what in ["its root directory ", "its working directory "] {
        let place = why
            .strip_prefix(what)
            .and_then(|why| why.split_once(" is on "));
        if let Some((_, on)) = place {
            return format!("{what}is on {on}");
        }
    }
    if let Some((before, after)) = why.split_once(INTERFACE) {
        let end = after.find([' ', ':']).unwrap_or(after.len());
        return format!(
            "{before}{INTERFACE}{}",
            without_numbers(&after[end..]).trim_start()
        );
    }
    let file = why.strip_prefix("a file on its way through ");
    let why = match file
        .unwrap_or(why)
        .strip_prefix("descriptor ")
        .and_then(|it| it.split_once(' '))
    {
        Some((_, what)) => what,
        None => why,
    };
    let Some(path) = why.strip_prefix("leads to /") else {
        return without_numbers(why);
    };
    // `/tmp/a, on a filesystem that ...`
    match path.rsplit_once(", ") {
        Some((_, why)) => format!("leads to a file, {why}"),
        None => format!("leads to {}", place(path)),
    }
}

/// Where the file at `/path` is, or its name if that is the same for all.
fn place(path: &str) -> String {
    match path.split_once('/') {
        Some(("dev", _)) => format!("/{}", path.trim_end_matches(|c: char| c.is_ascii_digit())),
        Some((top, _)) => format!("a file in /{top}"),
        None if path.starts_with("memfd:") => "a memfd".into(),
        None => "a file in /".into(),
    }
}

/// `text` with `N` for each number, address and range of addresses: as a word,
/// at the end of one, or in brackets.
fn without_numbers(text: &str) -> String {
    let is_digit = |c: char| c.is_ascii_digit();
    let is_hex = |part: &str| part.chars().all(|c| c.is_ascii_hexdigit());
    let words = text.split(' ').map(|word| match word.split_once(":[") {
        Some((kind, number)) if number.starts_with(is_digit) => {
            format!("{kind}:[N{}", number.trim_start_matches(is_digit))
        }
        _ if word.starts_with(is_digit) => "N".into(),
        _ => match word.split_once('-') {
            Some((start, end)) if is_hex(start) && is_hex(end) => "N".into(),
            _ => word.trim_end_matches(is_digit).into(),
        },
    });
    words.collect::<Vec<_>>().join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn passed(name: &str, kernels: u64, refused: u64, why: &str) -> Raw {
        let mut raw = Raw::pass(name.into(), std::time::Duration::ZERO);
        raw.changes = Some(Changes {
            kernels,
            refused,
            why: (!why.is_empty()).then(|| why.to_string()),
        });
        raw
    }

    #[test]
    fn the_list_has_each_reason_once() {
        let parse = |lines: &str| Refusals::parse(&format!("# a\n\nrefused = [\n{lines}"));
        let both = parse("  \"a b\",\n  # c\n  \"b\",\n]\nmay_fail = [\n\"user::a\",\n]\n");
        let both = both.ok().unwrap();
        assert_eq!((both.refused.len(), both.may_fail.len()), (2, 1));
        assert_eq!(parse("\"a\",\n]\n\"b\",\n]").err(), Some(6));
        assert_eq!(Refusals::parse("\"a\",\n]").err(), Some(1));
        assert_eq!(parse("\"a\",\n").err(), Some(5));
        for wrong in ["\"a\"", "a,", "\"\",", "\"a\\n\",", "\"a\", \"b\","] {
            assert_eq!(parse(&format!("{wrong}\n]")).err(), Some(4), "{wrong}");
        }
        assert_eq!(parse("\"a\",\n\"a\",\n]").err(), Some(5));
        Refusals::load().unwrap();
    }

    #[test]
    fn a_refusal_counts_by_the_list() {
        let list = Refusals::parse(
            "refused = [\n\"it uses io_uring\",\n\"leads to a file in /tmp\",\n\"there are *\",\n]\n\
             may_fail = [\n\"user::b\",\n]",
        );
        let list = list.ok().unwrap();
        let judge = |kernels, refused, why| {
            let mut raw = passed("user::a", kernels, refused, why);
            (
                list.judge(Outcome::Pass, &mut raw).as_str(),
                raw.reason.unwrap(),
            )
        };
        let ring = "it uses io_uring";
        assert_eq!(judge(0, 1, ring), ("refused", ring.into()));
        assert_eq!(judge(0, 1, "there are BPF programs").0, "refused");
        assert_eq!(judge(0, 3, "descriptor 4 leads to /tmp/x").0, "refused");
        // Another place, and another owner.
        assert_eq!(judge(0, 3, "descriptor 4 leads to /etc/x").0, "FAIL");
        assert_eq!(
            judge(0, 3, "not its own: descriptor 4 leads to /tmp/x").0,
            "FAIL"
        );
        assert_eq!(judge(0, 1, "it is traced").0, "FAIL");
        assert_eq!(judge(0, 1, "").0, "FAIL");
        assert_eq!(judge(2, 1, ""), ("pass", "went on under 2".into()));
        assert_eq!(judge(0, 0, "").0, "short");
        let mut raw = passed("boot::user", 0, 0, "");
        raw.changes = None;
        assert!(list.judge(Outcome::Pass, &mut raw) == Outcome::Pass && raw.reason.is_none());
    }

    #[test]
    fn some_tests_may_fail_under_another_kernel() {
        let list = Refusals::parse("refused = [\n]\nmay_fail = [\n\"user::a\",\n]");
        let list = list.ok().unwrap();
        let judge = |name: &str, kernels, refused| {
            let mut raw = passed(name, kernels, refused, "");
            list.judge(Outcome::Fail, &mut raw).as_str()
        };
        assert_eq!(judge("user::a", 1, 0), "xfail");
        assert_eq!(judge("user::a", 0, 1), "xfail");
        assert_eq!(judge("user::a", 0, 0), "FAIL");
        assert_eq!(judge("user::b", 1, 1), "FAIL");
        let mut raw = passed("user::a", 1, 0, "");
        assert!(list.judge(Outcome::Pass, &mut raw) == Outcome::Pass);
    }

    #[test]
    fn equal_reasons_are_one() {
        for (why, wanted) in [
            (
                "descriptor 5 leads to /tmp/a b/c1",
                "leads to a file in /tmp",
            ),
            (
                "descriptor 5 leads to /tmp/a, b/c1, on a tree of mounts",
                "leads to a file, on a tree of mounts",
            ),
            (
                "descriptor 5 leads to /proc/7/maps, half read",
                "leads to a file, half read",
            ),
            ("descriptor 5 leads to /dev/null", "leads to /dev/null"),
            ("descriptor 5 leads to /dev/pts/12", "leads to /dev/pts/"),
            (
                "descriptor 5 leads to /memfd:x (deleted)",
                "leads to a memfd",
            ),
            (
                "descriptor 5 leads to socket:[27], a packet socket",
                "leads to socket:[N], a packet socket",
            ),
            ("descriptor 5 leads to net:[27]", "leads to net:[N]"),
            (
                "descriptor 5 leads to anon_inode:[io_uring]",
                "leads to anon_inode:[io_uring]",
            ),
            (
                "a file on its way through descriptor 5 leads to /tmp/a",
                "leads to a file in /tmp",
            ),
            (
                "not its own: descriptor 1 leads to /tmp/a",
                "not its own: leads to a file in /tmp",
            ),
            (
                "left by a: the network interface veth0 is no card",
                "left by a: the network interface is no card",
            ),
            (
                "/tmp/a 1, of type ext4, is a disk",
                "a mount of type ext4, is a disk",
            ),
            (
                "its working directory /a is on a disk",
                "its working directory is on a disk",
            ),
            (
                "the network interface veth1 is no card",
                "the network interface is no card",
            ),
            (
                "disks: loop0 is made of a file",
                "disks: loop is made of a file",
            ),
            ("7f00a0-7f00b0 is mapped as shared", "N is mapped as shared"),
            ("c0de0-c0df0 is mapped as shared", "N is mapped as shared"),
            ("it uses io_uring", "it uses io_uring"),
        ] {
            assert_eq!(class(why), wanted);
        }
    }
}
