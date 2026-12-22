//! What `journalctl` is asked.

use std::rc::Rc;

use crate::calendar::{clocks, Clocks};
use crate::config::exec::priority;
use crate::journal::{Entry, Filter, Journal, Output, Style};
use crate::name::Name;
use crate::value::{span, Usec, SEC};
use crate::zone::{self, Zone, Zones, WEEKDAYS};

/// Which entries to print, how, and whether to go on with new ones.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Reading {
    pub filter: Filter,
    pub output: Output,
    /// Only the last of them.
    pub lines: Option<usize>,
    /// Only this many more from the first on, as `-n +N` asks.
    oldest: Option<usize>,
    pub follow: bool,
    pub reverse: bool,
    pub all: bool,
    no_hostname: bool,
    utc: bool,
    pub show_cursor: bool,
    /// The clocks of the times given and printed.
    pub local: Rc<Zone>,
    /// Sequence numbers in cursors start at one, journal indexes at zero.
    after: Option<u64>,
}

/// Lines shown when only the last ones are asked for.
const LAST: usize = 10;
/// Lines shown of the end of the log, which `-e` asks a pager to open at.
const PAGE_END: usize = 1000;

impl Reading {
    /// Reads the arguments, without the program's name. `Ok(None)` is a
    /// request about the files of a journal on disk, which needs no answer.
    pub fn parse(
        arguments: &[String],
        boot_id: &str,
        now: Usec,
        zones: &Zones,
    ) -> Result<Option<Reading>, String> {
        let mut reading = Reading {
            local: zones.local().clone(),
            ..Reading::default()
        };
        let mut explicit_lines = false;
        let mut no_tail = false;
        let mut pager_end = false;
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
                    if "upotnbSU".contains(flag) && !after.is_empty() {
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
                        explicit_lines = true;
                        // The number is optional.
                        let next = next == "all" || next.parse::<usize>().is_ok();
                        let text = match given || next {
                            false => LAST.to_string(),
                            true => value()?,
                        };
                        let from_first = text.strip_prefix('+');
                        let number = match text.as_str() {
                            "all" => None,
                            text => Some(
                                from_first
                                    .unwrap_or(text)
                                    .parse()
                                    .map_err(|_| format!("Failed to parse lines '{text}'"))?,
                            ),
                        };
                        (reading.lines, reading.oldest) = match from_first {
                            Some(_) => (None, number),
                            None => (number, None),
                        };
                    }
                    "-b" | "--boot" => {
                        if given || next == "all" || next.parse::<i64>().is_ok() {
                            let boot = value()?;
                            if !matches!(boot.as_str(), "0" | "all") && boot != boot_id {
                                return Err(format!("No journal of boot {boot} is kept."));
                            }
                        }
                    }
                    "-k" | "--dmesg" => reading.filter.kernel = true,
                    "-f" | "--follow" => reading.follow = true,
                    "--no-tail" => no_tail = true,
                    "-e" | "--pager-end" => pager_end = true,
                    "-a" | "--all" => reading.all = true,
                    "--show-cursor" => reading.show_cursor = true,
                    "--after-cursor" => {
                        let cursor = value()?;
                        reading.after = Some(after_cursor(&cursor, boot_id).ok_or_else(|| {
                            "Failed to seek to cursor: Invalid argument".to_string()
                        })?);
                    }
                    "-S" | "--since" | "-U" | "--until" => {
                        let time = value()?;
                        let at = timestamp(&time, now, zones)
                            .ok_or_else(|| format!("Failed to parse timestamp: {time}"))?;
                        match flag.as_str() {
                            "-S" | "--since" => reading.filter.since = Some(at),
                            _ => reading.filter.until = Some(at),
                        }
                    }
                    "--namespace" => {
                        let ns = value()?;
                        if !matches!(ns.as_str(), "" | "*") && !ns.starts_with('+') {
                            return Err(format!("No journal of namespace {ns} is kept."));
                        }
                    }
                    "-r" | "--reverse" => reading.reverse = true,
                    "--flush" | "--sync" | "--rotate" | "--relinquish-var" => return Ok(None),
                    // These ask for what is done anyway.
                    "-x" | "--catalog" | "-q" | "--quiet" | "-l" | "--full" | "-m" | "--merge"
                    | "--no-pager" | "--system" => {}
                    "-W" | "--no-hostname" => reading.no_hostname = true,
                    "--utc" => reading.utc = true,
                    _ => return Err(format!("unrecognized option '{flag}'")),
                }
            }
        }
        if reading.follow && reading.reverse {
            return Err("Please specify either --reverse or --follow, not both.".into());
        }
        if reading.oldest.is_some() && (reading.follow || reading.reverse) {
            return Err(
                "--lines=+N is unsupported when --reverse or --follow is specified.".into(),
            );
        }
        if let (Some(since), Some(until)) = (reading.filter.since, reading.filter.until) {
            if since > until {
                return Err("--since= must be before --until=.".into());
            }
        }
        if reading.after.is_some() && reading.filter.since.is_some() {
            return Err("Please specify only one of --since= and --after-cursor=.".into());
        }
        // A starting point takes precedence over the implied ten-line tail,
        // regardless of the order in which the options were given.
        if no_tail {
            (reading.lines, reading.oldest) = (None, None);
        } else if !explicit_lines {
            if reading.follow && reading.filter.since.is_none() && reading.after.is_none() {
                reading.lines = Some(LAST);
            } else if pager_end {
                reading.lines = Some(PAGE_END);
            }
        }
        Ok(Some(reading))
    }

    pub fn style(&self) -> Style {
        Style {
            local: match self.utc {
                true => Rc::default(),
                false => self.local.clone(),
            },
            all: self.all,
            no_hostname: self.no_hostname,
        }
    }

    /// Whether `entry` is one to print, which counts it if only the oldest
    /// are.
    pub fn takes(&mut self, entry: &Entry) -> bool {
        if !self.filter.admits(entry) || self.is_spent() {
            return false;
        }
        if let Some(left) = &mut self.oldest {
            *left -= 1;
        }
        true
    }

    /// Whether there is nothing more to print, however much is to come.
    pub fn is_spent(&self) -> bool {
        self.oldest == Some(0)
    }

    /// The number of the first entry to print.
    pub fn start(&self, journal: &Journal) -> u64 {
        if let Some(after) = self.after {
            let range = journal.range();
            return if self.reverse {
                range.start
            } else {
                after.clamp(range.start, range.end)
            };
        }
        match self.lines {
            Some(lines) => journal.tail(&self.filter, lines),
            None => journal.range().start,
        }
    }

    /// The upper bound when reading backwards, excluding the cursor itself.
    pub fn reverse_end(&self, journal: &Journal) -> u64 {
        let end = journal.range().end;
        self.after.map_or(end, |seq| seq.saturating_sub(1).min(end))
    }
}

/// What `journalctl` prints when the reader of the log in memory refuses
/// what it is asked. The last line says where the rest is to be had, and
/// whether the journal writer has failed.
pub fn refusal(problem: &str, writer_failed: bool) -> String {
    let why = match writer_failed {
        true => "the journal writer of epitaph.journal-writer has failed (journalctl --writer-state), so this reads the log in memory; for earlier boots: journalctl --directory=/var/log/journal",
        false => "this reads the log in memory; for journal files see epitaph.journal-writer",
    };
    format!("{problem}\njournalctl: {why}")
}

/// The manager has one sequence per boot. A checkpoint from an older
/// boot resumes at the first entry still available.
fn after_cursor(text: &str, boot_id: &str) -> Option<u64> {
    let (mut id, mut number) = (None, None);
    for field in text.split(';') {
        let (key, value) = field.split_once('=')?;
        match key {
            "s" | "b" if value.len() == 32 && value.bytes().all(|b| b.is_ascii_hexdigit()) => {
                if key == "s" {
                    id = Some(value);
                }
            }
            "i" => number = Some(u64::from_str_radix(value, 16).ok()?),
            "m" | "t" | "x" => {
                u64::from_str_radix(value, 16).ok()?;
            }
            _ => return None,
        }
    }
    let number = number?;
    Some(if id?.eq_ignore_ascii_case(boot_id) {
        number
    } else {
        0
    })
}

/// Wall time in microseconds, as systemd's tools take it: `now`, `today`,
/// `yesterday`, `tomorrow`, `@SECONDS`, a span before or after now, a time of
/// today, or a date with or without one. Days and times are on the machine's
/// clocks, or in the zone that ends them, and may start with their weekday.
/// The dates that `systemctl show` prints are among those it takes.
fn timestamp(text: &str, now: Usec, zones: &Zones) -> Option<Usec> {
    if text == "now" {
        return Some(now);
    }
    if let Some(seconds) = text.strip_prefix('@') {
        return seconds.parse::<Usec>().ok()?.checked_mul(SEC);
    }
    if let Some(span) = text.strip_prefix('+') {
        return now.checked_add(self::span(span)?);
    }
    if let Some(span) = text.strip_prefix('-').or(text.strip_suffix(" ago")) {
        return Some(now.saturating_sub(self::span(span)?));
    }
    if let Some(span) = text.strip_suffix(" left") {
        return now.checked_add(self::span(span)?);
    }
    let (text, clocks) = clocks(text, zones);
    let (weekday, text) = match text.split_once(' ') {
        Some((first, rest)) if WEEKDAYS.iter().any(|day| day.eq_ignore_ascii_case(first)) => {
            (Some(first), rest)
        }
        _ => (None, text),
    };
    let (zone, summer) = match &clocks {
        Clocks::Local => (&**zones.local(), None),
        Clocks::LocalIn { summer } => (&**zones.local(), Some(*summer)),
        Clocks::Of(_, zone) => (&**zone, None),
    };
    let mut wall = zone::Reading {
        hour: 0,
        minute: 0,
        second: 0,
        ..zone.reading((now / SEC) as i64)
    };
    let time = match text {
        "today" => None,
        "yesterday" => {
            wall.day -= 1;
            None
        }
        "tomorrow" => {
            wall.day += 1;
            None
        }
        time if !time.contains('-') => Some(time),
        dated => {
            let (date, time) = match dated.split_once([' ', 'T']) {
                Some((date, time)) => (date, Some(time)),
                None => (dated, None),
            };
            (wall.year, wall.month, wall.day) = self::date(date)?;
            time
        }
    };
    if let Some(time) = time {
        (wall.hour, wall.minute, wall.second) = self::time(time)?;
    }
    // A day before the first or after the last of its month is one of the
    // month beside it.
    let wall = zone::Reading::new(wall.seconds());
    if weekday.is_some_and(|day| !day.eq_ignore_ascii_case(WEEKDAYS[wall.weekday()])) {
        return None;
    }
    let instant = zone.find(&wall, summer, &mut 0).instant;
    Usec::try_from(instant).ok()?.checked_mul(SEC)
}

/// `2026-12-15`: the year, the month and the day.
fn date(text: &str) -> Option<(i64, i64, i64)> {
    let mut fields = text.split('-').map(|field| field.parse::<u32>().ok());
    let (year, month, day) = (fields.next()??, fields.next()??, fields.next()??);
    let known = fields.next().is_none()
        && (1970..=9999).contains(&year)
        && (1..=12).contains(&month)
        && (1..=crate::zone::month_length(year.into(), month)).contains(&day);
    known.then(|| (year.into(), month.into(), day.into()))
}

/// `04:55`, or with the seconds.
fn time(text: &str) -> Option<(i64, i64, i64)> {
    let mut fields = text.split(':').map(|field| field.parse::<u32>().ok());
    let (hour, minute) = (fields.next()??, fields.next()??);
    let second = fields.next().unwrap_or(Some(0))?;
    let known = fields.next().is_none() && hour < 24 && minute < 60 && second < 60;
    known.then(|| (hour.into(), minute.into(), second.into()))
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
