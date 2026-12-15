//! What `journalctl` is asked.

use crate::config::exec::priority;
use crate::journal::{Filter, Journal, Output};
use crate::name::Name;

/// Which entries to print, how, and whether to go on with new ones.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Reading {
    pub filter: Filter,
    pub output: Output,
    /// Only the last of them.
    pub lines: Option<usize>,
    pub follow: bool,
    pub reverse: bool,
}

/// Lines shown when only the last ones are asked for.
const LAST: usize = 10;

impl Reading {
    /// Reads the arguments, without the program's name. `Ok(None)` is a
    /// request about the files of a journal on disk, which needs no answer.
    pub fn parse(arguments: &[String]) -> Result<Option<Reading>, String> {
        let mut reading = Reading::default();
        let mut rest = arguments.iter().peekable();
        while let Some(argument) = rest.next() {
            // `-ufoo` is `-u foo`, and `-fu foo` is `-f -u foo`.
            let mut flags: Vec<(String, Option<String>)> = Vec::new();
            if let Some(long) = argument.strip_prefix("--") {
                flags.push(match long.split_once('=') {
                    Some((name, value)) => (format!("--{name}"), Some(value.to_string())),
                    None => (argument.clone(), None),
                });
            } else if let Some(short) = argument.strip_prefix('-') {
                for (at, flag) in short.char_indices() {
                    let after = &short[at + flag.len_utf8()..];
                    if "upotnb".contains(flag) && !after.is_empty() {
                        flags.push((format!("-{flag}"), Some(after.to_string())));
                        break;
                    }
                    flags.push((format!("-{flag}"), None));
                }
            } else {
                return Err(format!("matches are not supported: {argument}"));
            }
            for (flag, value) in flags {
                let given = value.is_some();
                // What an option with an optional value would take.
                let next = rest.peek().map_or("", |next| next.as_str()).to_string();
                let mut value = || {
                    value
                        .clone()
                        .or_else(|| rest.next().cloned())
                        .ok_or_else(|| format!("{flag} needs a value"))
                };
                match flag.as_str() {
                    "-u" | "--unit" => {
                        let unit = value()?;
                        let known = unit.contains(['*', '?', '[']) || Name::parse(&unit).is_some();
                        reading.filter.units.push(match known {
                            true => unit,
                            false => format!("{unit}.service"),
                        });
                    }
                    "-t" | "--identifier" => reading.filter.identifiers.push(value()?),
                    "-p" | "--priority" => {
                        reading.filter.priorities = Some(priorities(&value()?)?);
                    }
                    "-o" | "--output" => {
                        let name = value()?;
                        reading.output =
                            Output::parse(&name).ok_or(format!("Unknown output '{name}'."))?;
                    }
                    "-n" | "--lines" => {
                        // The number is optional.
                        let next = next == "all" || next.parse::<usize>().is_ok();
                        reading.lines = match given || next {
                            false => Some(LAST),
                            true => match value()? {
                                text if text == "all" => None,
                                text => Some(
                                    text.trim_start_matches('+')
                                        .parse()
                                        .map_err(|_| format!("Failed to parse lines '{text}'"))?,
                                ),
                            },
                        };
                    }
                    "-b" | "--boot" => {
                        if given || next.parse::<i64>().is_ok() {
                            let boot = value()?;
                            if boot != "0" {
                                return Err(format!("No journal of boot {boot} is kept."));
                            }
                        }
                    }
                    "-k" | "--dmesg" => reading.filter.kernel = true,
                    "-f" | "--follow" => {
                        reading.follow = true;
                        reading.lines = reading.lines.or(Some(LAST));
                    }
                    "-r" | "--reverse" => reading.reverse = true,
                    "--flush" | "--sync" | "--rotate" | "--relinquish-var" => return Ok(None),
                    // These ask for what is done anyway.
                    "-e" | "--pager-end" | "-x" | "--catalog" | "-q" | "--quiet" | "-a"
                    | "--all" | "-l" | "--full" | "-m" | "--merge" | "--no-pager" | "--system"
                    | "--no-hostname" | "--no-tail" => {}
                    _ => return Err(format!("unrecognized option '{flag}'")),
                }
            }
        }
        Ok(Some(reading))
    }

    /// The number of the first entry to print.
    pub fn start(&self, journal: &Journal) -> u64 {
        match self.lines {
            Some(lines) => journal.tail(&self.filter, lines),
            None => journal.range().start,
        }
    }
}

/// `err`, which is all from `emerg` to it, or `warning..err`.
fn priorities(text: &str) -> Result<(u8, u8), String> {
    let unknown = |_| format!("Unknown log level '{text}'");
    match text.split_once("..") {
        Some((from, to)) => {
            let (from, to) = (
                priority(from).map_err(unknown)?,
                priority(to).map_err(unknown)?,
            );
            Ok((from.min(to), from.max(to)))
        }
        None => Ok((0, priority(text).map_err(unknown)?)),
    }
}
