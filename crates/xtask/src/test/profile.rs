//! `--profile`: where a test's time went, from the lines a kernel built with
//! its `profile` feature prints at the end of each test.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::path::Path;

use super::build::kernel_path;
use super::catalog::Boot;
use super::names::Names;
use super::protocol::{self, Record};

/// What starts each line of a profile on the console.
const PREFIX: &str = "\x1eEPP ";

/// The most rows of each table that are printed.
const FUNCTIONS: usize = 30;
const PLACES: usize = 15;
const WORK: usize = 20;

/// How often something happened and how long that took, in nanoseconds.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
struct Spent {
    count: u64,
    nanos: u64,
}

/// One place CPUs were sampled at.
#[derive(Debug, PartialEq)]
struct Sample {
    ticks: u64,
    task: String,
    /// The system call the task was in, `page-fault` or `other`.
    work: String,
    /// The code the CPU was at; none in user mode.
    code: Option<Code>,
}

#[derive(Debug, PartialEq)]
struct Code {
    /// The link register, or 0.
    link: u64,
    pc: u64,
    /// The return addresses on the stack, innermost first.
    returns: Vec<u64>,
}

#[derive(Debug, Default, PartialEq)]
struct Profile {
    test: String,
    cpus: u64,
    nanos: u64,
    period: u64,
    interrupts: Spent,
    lost: u64,
    work: BTreeMap<String, Spent>,
    samples: Vec<Sample>,
}

/// The profiles in the console log of a boot of the suite `suite`.
fn parse(log: &str) -> Vec<Profile> {
    let mut profiles = Vec::new();
    let (mut suite, mut test) = (String::new(), String::new());
    let mut open: Option<Profile> = None;
    for line in log.lines() {
        match protocol::parse(line) {
            Some(Ok(Record::SuiteStart(name))) => suite = name,
            Some(Ok(Record::TestStart(name))) => test = format!("{suite}::{name}"),
            _ => {}
        }
        let Some(at) = line.find(PREFIX) else {
            continue;
        };
        let words: Vec<&str> = line[at + PREFIX.len()..].split_ascii_whitespace().collect();
        match words.as_slice() {
            ["start", fields @ ..] => {
                let field = |key: &str| {
                    let value = fields.iter().find_map(|field| field.strip_prefix(key));
                    value.and_then(|value| value.parse().ok()).unwrap_or(0)
                };
                open = Some(Profile {
                    test: test.clone(),
                    cpus: field("cpus="),
                    nanos: field("ns="),
                    period: field("period="),
                    ..Profile::default()
                });
            }
            ["end"] => profiles.extend(open.take()),
            words => {
                // A line that something else on the console cut into is
                // left out.
                if let Some(profile) = &mut open {
                    let _ = profile.add(words);
                }
            }
        }
    }
    profiles
}

impl Profile {
    fn add(&mut self, words: &[&str]) -> Option<()> {
        let number = |word: &str| word.parse::<u64>().ok();
        let address = |word: &&str| u64::from_str_radix(word, 16).ok();
        match words {
            ["interrupts", count, nanos] => {
                self.interrupts.count += number(count)?;
                self.interrupts.nanos += number(nanos)?;
            }
            ["lost", ticks] => self.lost += number(ticks)?,
            ["work", name, count, nanos] => {
                let (count, nanos) = (number(count)?, number(nanos)?);
                let spent = self.work.entry(name.to_string()).or_default();
                spent.count += count;
                spent.nanos += nanos;
            }
            ["sample", ticks, task, work, place @ ..] => {
                let code = match place {
                    ["user"] => None,
                    [link, pc, returns @ ..] => Some(Code {
                        link: address(link)?,
                        pc: address(pc)?,
                        returns: returns.iter().map(address).collect::<Option<_>>()?,
                    }),
                    _ => return None,
                };
                self.samples.push(Sample {
                    ticks: number(ticks)?,
                    task: task.to_string(),
                    work: work.to_string(),
                    code,
                });
            }
            _ => return None,
        }
        Some(())
    }

    /// Nanoseconds of CPU time that the samples `of` picks stand for.
    fn time(&self, of: impl Fn(&Sample) -> bool) -> u64 {
        let ticks: u64 = self.samples.iter().filter(|s| of(s)).map(|s| s.ticks).sum();
        ticks * self.period
    }

    /// The report that is printed.
    fn report(&self, kernel: &Kernel) -> String {
        let user = self.time(|sample| sample.code.is_none());
        let in_kernel = self.time(|sample| sample.code.is_some());
        let busy = user + in_kernel + self.interrupts.nanos;
        let share = |nanos: u64, of: u64| 100.0 * nanos as f64 / of.max(1) as f64;
        let mut out = format!(
            "{}: {:.1} ms on {} CPUs, busy {:.0}%: user {:.1}%, kernel {:.1}%, {} interrupts {:.1}%\n",
            self.test,
            millis(self.nanos),
            self.cpus,
            share(busy, self.nanos * self.cpus),
            share(user, busy),
            share(in_kernel, busy),
            self.interrupts.count,
            share(self.interrupts.nanos, busy),
        );
        if self.lost != 0 {
            let lost = millis(self.lost * self.period);
            let _ = writeln!(out, "  {lost:.1} ms more at places there was no room for");
        }

        let mut tasks: BTreeMap<&str, [u64; 2]> = BTreeMap::new();
        let mut work: BTreeMap<&str, u64> = BTreeMap::new();
        // Self and total time of each function, and the time at each line.
        let mut functions: BTreeMap<&str, [u64; 2]> = BTreeMap::new();
        let mut places: BTreeMap<&str, u64> = BTreeMap::new();
        for sample in &self.samples {
            let nanos = sample.ticks * self.period;
            let task = tasks.entry(&sample.task).or_default();
            let Some(code) = &sample.code else {
                task[0] += nanos;
                continue;
            };
            task[1] += nanos;
            *work.entry(&sample.work).or_default() += nanos;
            let calls = kernel.calls(code);
            *places.entry(kernel.names.place(calls[0])).or_default() += nanos;
            let called: Vec<&str> = calls.iter().map(|&at| kernel.names.function(at)).collect();
            functions.entry(called[0]).or_default()[0] += nanos;
            for function in called.into_iter().collect::<BTreeSet<_>>() {
                functions.entry(function).or_default()[1] += nanos;
            }
        }

        let _ = writeln!(out, "\n  {:>9} {:>9}  task", "user ms", "kernel ms");
        for (task, [user, in_kernel]) in most(tasks, |[user, kernel]| user + kernel, WORK) {
            let (user, in_kernel) = (millis(user), millis(in_kernel));
            let _ = writeln!(out, "  {user:>9.1} {in_kernel:>9.1}  {task}");
        }

        let _ = writeln!(
            out,
            "\n  {:>9} {:>9} {:>10}  work",
            "kernel ms", "count", "us each"
        );
        let kinds: BTreeSet<&str> = work
            .keys()
            .copied()
            .chain(self.work.keys().map(String::as_str))
            .collect();
        let rows = kinds.into_iter().map(|kind| {
            let spent = self.work.get(kind).copied().unwrap_or_default();
            (kind, (work.get(kind).copied().unwrap_or(0), spent))
        });
        for (
            kind,
            (
                nanos,
                Spent {
                    count,
                    nanos: whole,
                },
            ),
        ) in most(rows, |(nanos, spent)| (nanos, spent.nanos), WORK)
        {
            let each = whole as f64 / 1000.0 / count.max(1) as f64;
            let _ = writeln!(
                out,
                "  {:>9.1} {count:>9} {each:>10.2}  {kind}",
                millis(nanos)
            );
        }

        let percent = |nanos| share(nanos, in_kernel);
        let _ = writeln!(out, "\n  {:>6} {:>6}  kernel function", "self", "total");
        for (name, [own, total]) in most(functions, |[own, total]| (own, total), FUNCTIONS) {
            let (own, total) = (percent(own), percent(total));
            let _ = writeln!(out, "  {own:>5.1}% {total:>5.1}%  {name}");
        }
        let _ = writeln!(out, "\n  {:>6}  kernel line", "self");
        for (place, nanos) in most(places, |nanos| nanos, PLACES) {
            let _ = writeln!(out, "  {:>5.1}%  {place}", percent(nanos));
        }
        out
    }

    /// One line for each stack, outermost call first, with the microseconds
    /// spent there: what flame graph viewers read.
    fn folded(&self, kernel: &Kernel) -> String {
        let mut stacks: BTreeMap<String, u64> = BTreeMap::new();
        for sample in &self.samples {
            let mut stack = sample.task.clone();
            match &sample.code {
                None => stack.push_str(";user"),
                Some(code) => {
                    let _ = write!(stack, ";[{}]", sample.work);
                    for &call in kernel.calls(code).iter().rev() {
                        for name in kernel.names.functions(call) {
                            let _ = write!(stack, ";{name}");
                        }
                    }
                }
            }
            *stacks.entry(stack).or_default() += sample.ticks * self.period;
        }
        if self.interrupts.nanos != 0 {
            stacks.insert("interrupts".to_string(), self.interrupts.nanos);
        }
        stacks
            .into_iter()
            .map(|(stack, nanos)| format!("{stack} {}\n", nanos / 1000))
            .collect()
    }
}

fn millis(nanos: u64) -> f64 {
    nanos as f64 / 1e6
}

/// The `count` rows with the largest `key`, largest first.
fn most<K, V: Copy, O: PartialOrd>(
    rows: impl IntoIterator<Item = (K, V)>,
    key: impl Fn(V) -> O,
    count: usize,
) -> Vec<(K, V)> {
    let mut rows: Vec<(K, V)> = rows.into_iter().collect();
    rows.sort_by(|a, b| key(b.1).partial_cmp(&key(a.1)).expect("no key is NaN"));
    rows.truncate(count);
    rows
}

/// The kernel whose code the samples lie in.
struct Kernel {
    names: Names,
}

impl Kernel {
    /// An address in each call the CPU was in, innermost first. The caller
    /// of a function that keeps no frame is in the link register alone; any
    /// other function leaves there where it called something last, or still
    /// what its frame says.
    fn calls(&self, code: &Code) -> Vec<u64> {
        let link = (code.link != 0 && code.returns.first() != Some(&code.link))
            .then(|| code.link - 1)
            .filter(|&link| self.names.function(link) != self.names.function(code.pc));
        let returns = code.returns.iter().map(|back| back - 1);
        [code.pc].into_iter().chain(link).chain(returns).collect()
    }
}

/// Takes the profiles out of the log of `boot`, writes each to a file that
/// flame graph viewers read, in `dir`, and returns the reports on them.
pub(super) fn take(boot: &Boot, log: &Path, dir: &Path) -> Result<Vec<String>, String> {
    let failed = |path: &Path, err| format!("failed to write {}: {err}", path.display());
    let text = fs::read(log).map_err(|err| format!("failed to read {}: {err}", log.display()))?;
    let text = String::from_utf8_lossy(&text);
    let profiles = parse(&text);
    let rest: Vec<&str> = text.lines().filter(|line| !line.contains(PREFIX)).collect();
    fs::write(log, rest.join("\n") + "\n").map_err(|err| failed(log, err))?;

    let addresses: BTreeSet<u64> = profiles
        .iter()
        .flat_map(|profile| &profile.samples)
        .filter_map(|sample| sample.code.as_ref())
        .flat_map(|code| {
            let returns = code.returns.iter().chain([&code.link]);
            let returns = returns.filter(|&&back| back != 0).map(|back| back - 1);
            [code.pc].into_iter().chain(returns)
        })
        .collect();
    let kernel = Kernel {
        names: Names::find(&kernel_path(boot.target, boot.kind), addresses),
    };
    profiles
        .iter()
        .map(|profile| {
            let name = format!("{}-{}", boot.id(), profile.test.replace("::", "-"));
            let path = dir.join(name).with_extension("folded");
            fs::write(&path, profile.folded(&kernel)).map_err(|err| failed(&path, err))?;
            let report = profile.report(&kernel);
            Ok(format!("{report}\n  stacks: {}\n", path.display()))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const LOG: &str = "\x1eEPT suite user start
\x1eEPT test bench start
\x1eEPP start cpus=2 ns=4000000 period=1000
\x1eEPP interrupts 3 2000
\x1eEPP work read 5 10000
\x1eEPP sample 4 sh read 0 100 201
\x1eEPP sample 3 sh other user
\x1eEPP interrupts 1 1000
\x1eEPP work read 1 2000
\x1eEPP sample 2 sh read 301 100 201
\x1eEPP sample 1 sh re
\x1eEPP sample 1 ls page-fault 111 110 201
\x1eEPP end
\x1eEPT test bench pass ms=4
";

    fn kernel() -> Kernel {
        let names = [
            (0x100, "copy at crates/kernel/src/lib.rs:1:1"),
            (0x110, "copy at crates/kernel/src/lib.rs:2:1"),
            (0x200, "call at crates/kernel/src/lib.rs:3:1"),
            (0x300, "read at crates/kernel/src/lib.rs:4:1"),
        ];
        Kernel {
            names: names
                .map(|(address, name)| (address, vec![name.to_string()]))
                .into(),
        }
    }

    #[test]
    fn adds_up_what_the_cpus_saw() {
        let [profile] = &parse(LOG)[..] else {
            panic!("the log holds one profile");
        };
        assert_eq!(profile.test, "user::bench");
        assert_eq!((profile.cpus, profile.nanos), (2, 4_000_000));
        let spent = |count, nanos| Spent { count, nanos };
        assert_eq!(profile.interrupts, spent(4, 3000));
        assert_eq!(profile.work["read"], spent(6, 12_000));
        assert_eq!(profile.samples.len(), 4);
        assert_eq!(profile.time(|sample| sample.code.is_none()), 3000);
    }

    #[test]
    fn folds_stacks_outermost_first() {
        let folded = parse(LOG)[0].folded(&kernel());
        assert_eq!(
            folded,
            "interrupts 3\n\
             ls;[page-fault];call;copy 1\n\
             sh;[read];call;copy 4\n\
             sh;[read];call;read;copy 2\n\
             sh;user 3\n"
        );
    }

    #[test]
    fn counts_a_function_once_for_each_stack() {
        let report = parse(LOG)[0].report(&kernel());
        assert!(report.contains("100.0% 100.0%  copy\n"), "{report}");
        assert!(report.contains("  0.0%  28.6%  read\n"), "{report}");
        assert!(
            report.contains(" 85.7%  copy at crates/kernel/src/lib.rs:1:1\n"),
            "{report}"
        );
    }
}
