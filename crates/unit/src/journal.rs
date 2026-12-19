//! The log: the messages services and programs leave, the formats they
//! arrive in, and how `journalctl` picks and prints them.

use std::collections::{HashMap, VecDeque};
use std::fmt::Write as _;
use std::rc::Rc;

use crate::calendar::civil;
use crate::config::exec::LogRate;
use crate::manager::{Clock, Pid};
use crate::value::{Usec, SEC};

/// The longest message kept; the rest of a longer one is cut off.
pub const LINE_MAX: usize = 48 * 1024;

/// What an entry costs beyond its message.
const OVERHEAD: usize = 128;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub clock: Clock,
    pub priority: u8,
    pub unit: Option<Rc<str>>,
    pub identifier: Option<Rc<str>>,
    pub pid: Option<Pid>,
    pub transport: Transport,
    pub message: Vec<u8>,
}

/// The way an entry came, as `_TRANSPORT` names it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Transport {
    Kernel,
    Syslog,
    #[default]
    Journal,
    Stdout,
}

impl Transport {
    fn name(self) -> &'static str {
        match self {
            Transport::Kernel => "kernel",
            Transport::Syslog => "syslog",
            Transport::Journal => "journal",
            Transport::Stdout => "stdout",
        }
    }
}

impl Entry {
    /// An entry of the service manager's own.
    pub fn manager(unit: Option<Rc<str>>, priority: u8, message: String) -> Entry {
        Entry {
            clock: Clock::default(),
            priority,
            unit,
            identifier: Some("systemd".into()),
            pid: Some(1),
            transport: Transport::Journal,
            message: message.into_bytes(),
        }
    }

    /// Takes the sender's name off the front of the message, and its process
    /// if it is there: `name[123]: text`.
    fn take_tag(&mut self) {
        let Some(end) = self.message.iter().position(|b| *b == b':') else {
            return;
        };
        let Ok(tag) = std::str::from_utf8(&self.message[..end]) else {
            return;
        };
        let (name, pid) = match tag.split_once('[') {
            Some((name, pid)) => (name, pid.strip_suffix(']').and_then(|pid| pid.parse().ok())),
            None => (tag, None),
        };
        if name.is_empty() || tag.contains(char::is_whitespace) {
            return;
        }
        self.identifier = Some(name.into());
        self.pid = pid;
        let space = self.message.get(end + 1) == Some(&b' ');
        self.message.drain(..end + 1 + usize::from(space));
    }

    fn cost(&self) -> usize {
        OVERHEAD + self.message.len()
    }
}

/// What a unit added since `since`.
#[derive(Default)]
struct Added {
    rate: LogRate,
    since: Usec,
    count: u32,
    refused: u64,
}

/// How many units are counted before those that are quiet are dropped.
const COUNTED: usize = 512;

/// The newest entries, as many as fit in a number of bytes. Each has a
/// number of its own, counted from the first one ever added.
pub struct Journal {
    entries: VecDeque<Entry>,
    /// The number of the oldest entry kept.
    first: u64,
    bytes: usize,
    limit: usize,
    added: HashMap<Rc<str>, Added>,
}

impl Journal {
    pub fn new(limit: usize) -> Journal {
        Journal {
            entries: VecDeque::new(),
            first: 0,
            bytes: 0,
            limit,
            added: HashMap::new(),
        }
    }

    pub fn set_rate(&mut self, unit: &str, rate: LogRate) {
        match self.added.get_mut(unit) {
            Some(added) => added.rate = rate,
            None if rate == LogRate::default() => {}
            None => {
                let added = Added {
                    rate,
                    ..Added::default()
                };
                self.added.insert(unit.into(), added);
            }
        }
    }

    /// Counts an entry against its unit's rate. Returns whether it may be
    /// added. The first that may be after others were refused has a note of
    /// how many put before it. What the manager says is not counted.
    pub fn admits(&mut self, entry: &Entry) -> bool {
        let Some(unit) = entry.unit.as_ref().filter(|_| entry.pid != Some(1)) else {
            return true;
        };
        let now = entry.clock.monotonic;
        if !self.added.contains_key(unit) {
            if self.added.len() >= COUNTED {
                self.added.retain(|_, added| {
                    added.rate != LogRate::default() || now - added.since < added.rate.interval
                });
            }
            self.added.insert(unit.clone(), Added::default());
        }
        let added = self.added.get_mut(unit).expect("inserted above");
        let LogRate { interval, burst } = added.rate;
        if interval == 0 || burst == 0 {
            return true;
        }
        if added.count == 0 || now.saturating_sub(added.since) >= interval {
            added.since = now;
            added.count = 0;
            let refused = std::mem::take(&mut added.refused);
            if refused > 0 {
                let text = format!("Suppressed {refused} messages from {unit}");
                let mut note = Entry::manager(Some(unit.clone()), 4, text);
                note.clock = entry.clock;
                self.add(note);
            }
        }
        let added = self.added.get_mut(unit).expect("inserted above");
        if added.count >= burst {
            added.refused += 1;
            return false;
        }
        added.count += 1;
        true
    }

    pub fn add(&mut self, mut entry: Entry) {
        entry.message.truncate(LINE_MAX);
        entry.message.shrink_to_fit();
        self.bytes += entry.cost();
        self.entries.push_back(entry);
        while self.bytes > self.limit && self.entries.len() > 1 {
            let oldest = self.entries.pop_front().expect("more than one entry");
            self.bytes -= oldest.cost();
            self.first += 1;
        }
    }

    /// The numbers of the entries kept.
    pub fn range(&self) -> std::ops::Range<u64> {
        self.first..self.first + self.entries.len() as u64
    }

    pub fn get(&self, number: u64) -> Option<&Entry> {
        let index = number.checked_sub(self.first)?;
        self.entries.get(usize::try_from(index).ok()?)
    }

    /// Where reading begins for the last `count` entries that `filter` lets
    /// through: the number of the first of them.
    pub fn tail(&self, filter: &Filter, count: usize) -> u64 {
        let range = self.range();
        if count == 0 {
            return range.end;
        }
        range
            .clone()
            .rev()
            .filter(|number| self.get(*number).is_some_and(|entry| filter.admits(entry)))
            .nth(count - 1)
            .unwrap_or(range.start)
    }
}

/// Which entries to show.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Filter {
    /// Units by name or glob. Empty is any.
    pub units: Vec<String>,
    pub identifiers: Vec<String>,
    pub priorities: Option<(u8, u8)>,
    /// Only what came from the kernel's log.
    pub kernel: bool,
    pub since: Option<Usec>,
}

impl Filter {
    pub fn admits(&self, entry: &Entry) -> bool {
        let unit = entry.unit.as_deref();
        (self.units.is_empty()
            || unit.is_some_and(|unit| self.units.iter().any(|want| matches(want, unit))))
            && (self.identifiers.is_empty()
                || entry
                    .identifier
                    .as_deref()
                    .is_some_and(|name| self.identifiers.iter().any(|want| want == name)))
            && self.since.is_none_or(|since| entry.clock.realtime >= since)
            && (!self.kernel || entry.transport == Transport::Kernel)
            && self
                .priorities
                .is_none_or(|(low, high)| (low..=high).contains(&entry.priority))
    }
}

/// Whether `text` matches the shell pattern `glob`, of `*`, `?` and `[...]`.
pub fn matches(glob: &str, text: &str) -> bool {
    let (glob, text): (Vec<char>, Vec<char>) = (glob.chars().collect(), text.chars().collect());
    let (mut glob, mut text) = (&glob[..], &text[..]);
    // What follows the last `*`, and where its match was last tried from.
    // Matching an earlier `*` against more never helps.
    let mut star: Option<(&[char], &[char])> = None;
    loop {
        if let ['*', rest @ ..] = glob {
            glob = rest;
            star = Some((glob, text));
            continue;
        }
        if text.is_empty() && glob.is_empty() {
            return true;
        }
        if let Some(rest) = text.first().and_then(|char| one(glob, *char)) {
            (glob, text) = (rest, &text[1..]);
            continue;
        }
        let Some((after, from)) = star.filter(|(_, from)| !from.is_empty()) else {
            return false;
        };
        (glob, text) = (after, &from[1..]);
        star = Some((glob, text));
    }
}

/// What follows the first element of `glob`, other than `*`, if it matches
/// `char`.
fn one(glob: &[char], char: char) -> Option<&[char]> {
    match glob {
        ['?', rest @ ..] => Some(rest),
        ['[', rest @ ..] => match class(rest, char) {
            Some((holds, rest)) => holds.then_some(rest),
            None => (char == '[').then_some(rest),
        },
        [want, rest @ ..] => (*want == char).then_some(rest),
        [] => None,
    }
}

/// Whether `char` is in the class that begins `glob`, after its `[`, and what
/// follows its `]`.
fn class(glob: &[char], char: char) -> Option<(bool, &[char])> {
    let negated = matches!(glob.first(), Some('!' | '^'));
    let glob = &glob[usize::from(negated)..];
    let end = 1 + glob.iter().skip(1).position(|char| *char == ']')?;
    let mut members = &glob[..end];
    let mut holds = false;
    while let [from, rest @ ..] = members {
        match rest {
            ['-', to, rest @ ..] => {
                holds |= (*from..=*to).contains(&char);
                members = rest;
            }
            _ => {
                holds |= *from == char;
                members = rest;
            }
        }
    }
    Some((holds != negated, &glob[end + 1..]))
}

/// How to print entries: the `-o` of `journalctl`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Output {
    #[default]
    Short,
    ShortIso,
    ShortMonotonic,
    Cat,
    Json,
}

impl Output {
    pub fn parse(text: &str) -> Option<Output> {
        Some(match text {
            "short" | "short-full" => Output::Short,
            "short-iso" => Output::ShortIso,
            "short-monotonic" => Output::ShortMonotonic,
            "cat" => Output::Cat,
            "json" => Output::Json,
            _ => return None,
        })
    }

    /// Adds `entry` to `out`, with the end of its line.
    pub fn print(
        self,
        entry: &Entry,
        hostname: &str,
        boot_id: &str,
        number: u64,
        all: bool,
        out: &mut String,
    ) {
        let realtime = entry.clock.realtime;
        match self {
            Output::Cat => {
                out.push_str(&String::from_utf8_lossy(&entry.message));
                out.push('\n');
                return;
            }
            Output::Json => return json(entry, hostname, boot_id, number, all, out),
            Output::Short => {
                let (_, month, day, hour, minute, second) = broken_down(realtime);
                let month = MONTHS[month as usize - 1];
                let _ = write!(out, "{month} {day:02} {hour:02}:{minute:02}:{second:02}");
            }
            Output::ShortIso => {
                let (year, month, day, hour, minute, second) = broken_down(realtime);
                let _ = write!(
                    out,
                    "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}+00:00"
                );
            }
            Output::ShortMonotonic => {
                let monotonic = entry.clock.monotonic;
                let _ = write!(out, "[{:5}.{:06}]", monotonic / SEC, monotonic % SEC);
            }
        }
        let start = out.len();
        let _ = write!(
            out,
            " {hostname} {}",
            entry.identifier.as_deref().unwrap_or("unknown")
        );
        if let Some(pid) = entry.pid {
            let _ = write!(out, "[{pid}]");
        }
        out.push_str(": ");
        // Further lines of a message are indented below its first.
        let indent = out.len() - start;
        for (index, line) in String::from_utf8_lossy(&entry.message)
            .split('\n')
            .enumerate()
        {
            if index > 0 {
                out.push('\n');
                out.extend(std::iter::repeat_n(' ', indent));
            }
            out.push_str(line);
        }
        out.push('\n');
    }
}

const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

/// Year, month, day, hour, minute and second in UTC.
fn broken_down(realtime: Usec) -> (i64, u32, u32, u64, u64, u64) {
    let seconds = realtime / SEC;
    let (year, month, day) = civil((seconds / 86_400) as i64);
    let rest = seconds % 86_400;
    (year, month, day, rest / 3600, rest / 60 % 60, rest % 60)
}

/// The in-memory journal has one sequence per boot. Its sequence number
/// remains unique even if two messages arrived in the same microsecond.
pub fn cursor(boot_id: &str, number: u64, clock: Clock) -> String {
    format!(
        "s={boot_id};i={:x};b={boot_id};m={:x};t={:x}",
        number + 1,
        clock.monotonic,
        clock.realtime
    )
}

/// One object a line, with the names journald gives the fields.
fn json(entry: &Entry, hostname: &str, boot_id: &str, number: u64, all: bool, out: &mut String) {
    let realtime = entry.clock.realtime.to_string();
    let monotonic = entry.clock.monotonic.to_string();
    let priority = entry.priority.to_string();
    let pid = entry.pid.map(|pid| pid.to_string());
    let cursor = cursor(boot_id, number, entry.clock);
    let seq = (number + 1).to_string();
    let manager = entry.pid == Some(1);
    let fields = [
        ("__CURSOR", Some(cursor.as_str())),
        ("__SEQNUM", Some(seq.as_str())),
        ("__SEQNUM_ID", Some(boot_id)),
        ("__REALTIME_TIMESTAMP", Some(realtime.as_str())),
        ("__MONOTONIC_TIMESTAMP", Some(&monotonic)),
        ("_BOOT_ID", Some(boot_id)),
        ("_HOSTNAME", Some(hostname)),
        ("_TRANSPORT", Some(entry.transport.name())),
        ("PRIORITY", Some(&priority)),
        (
            "_SYSTEMD_UNIT",
            if manager {
                Some("init.scope")
            } else {
                entry.unit.as_deref()
            },
        ),
        ("UNIT", entry.unit.as_deref().filter(|_| manager)),
        ("SYSLOG_IDENTIFIER", entry.identifier.as_deref()),
        ("_PID", pid.as_deref()),
    ];
    let present = fields
        .iter()
        .filter_map(|(name, value)| Some((name, (*value)?)));
    for (index, (name, value)) in present.enumerate() {
        out.push_str(if index == 0 { "{" } else { "," });
        quote(name, out);
        out.push(':');
        json_value(name, value.as_bytes(), all, out);
    }
    out.push_str(",\"MESSAGE\":");
    json_value("MESSAGE", &entry.message, all, out);
    out.push_str("}\n");
}

/// Non-printable fields are arrays of unsigned bytes, including when
/// their contents are not valid UTF-8.
fn json_value(name: &str, bytes: &[u8], all: bool, out: &mut String) {
    // systemd counts the field name and '=' against the JSON threshold.
    if !all && name.len() + 1 + bytes.len() >= 4096 {
        out.push_str("null");
        return;
    }
    if let Ok(text) = std::str::from_utf8(bytes) {
        if text
            .chars()
            .all(|c| !c.is_control() || matches!(c, '\n' | '\t'))
        {
            quote(text, out);
            return;
        }
    }
    out.push('[');
    for (i, byte) in bytes.iter().enumerate() {
        if i != 0 {
            out.push(',');
        }
        let _ = write!(out, "{byte}");
    }
    out.push(']');
}

fn quote(text: &str, out: &mut String) {
    out.push('"');
    for char in text.chars() {
        match char {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            '\r' => out.push_str("\\r"),
            char if char < ' ' => {
                let _ = write!(out, "\\u{:04x}", char as u32);
            }
            char => out.push(char),
        }
    }
    out.push('"');
}

/// Takes a `<n>` priority, or a syslog facility and priority, off the front
/// of a line.
pub fn prefixed(line: &[u8]) -> (Option<u8>, &[u8]) {
    let parse = || {
        let line = line.strip_prefix(b"<")?;
        let end = line.iter().take(4).position(|b| *b == b'>')?;
        let (number, rest) = (&line[..end], &line[end + 1..]);
        if !number.iter().all(u8::is_ascii_digit) {
            return None;
        }
        let number = std::str::from_utf8(number).ok()?.parse::<u16>().ok()?;
        Some((Some((number & 7) as u8), rest))
    };
    parse().unwrap_or((None, line))
}

/// Reads a message of `syslog(3)`, as sent to `/dev/log`:
/// `<13>Jan  2 03:04:05 name[123]: text`. The sender is whoever the socket
/// says it is.
pub fn syslog(datagram: &[u8]) -> Entry {
    let end = datagram
        .iter()
        .rposition(|b| !matches!(b, b'\n' | 0))
        .map_or(0, |i| i + 1);
    let (priority, rest) = prefixed(&datagram[..end]);
    let rest = without_date(rest);
    let mut entry = Entry {
        clock: Clock::default(),
        priority: priority.unwrap_or(5),
        unit: None,
        identifier: None,
        pid: None,
        transport: Transport::Syslog,
        message: rest.to_vec(),
    };
    entry.take_tag();
    entry
}

/// Reads a message of the kernel's log, as `/dev/kmsg` gives it:
/// `6,339,5140900,-;text`, with bytes of the text as `\x0a`. Lines about the
/// device it is from follow. Returns its number, too, and the entry's clock
/// has only the time since boot. `None` if it is malformed.
pub fn kernel(message: &[u8]) -> Option<(u64, Entry)> {
    let text = String::from_utf8_lossy(message);
    let (head, text) = text.split_once(';')?;
    let mut fields = head.split(',');
    let priority: u16 = fields.next()?.parse().ok()?;
    let number = fields.next()?.parse().ok()?;
    let monotonic = fields.next()?.parse().ok()?;
    let is_kernels = priority >> 3 == 0;
    let mut entry = Entry {
        clock: Clock {
            monotonic,
            realtime: 0,
        },
        priority: (priority & 7) as u8,
        unit: None,
        identifier: is_kernels.then(|| "kernel".into()),
        pid: None,
        transport: Transport::Kernel,
        message: unescape(text.split('\n').next()?),
    };
    if !is_kernels {
        entry.take_tag();
    }
    Some((number, entry))
}

/// Text with the bytes that `\x0a` and the like stand for.
fn unescape(text: &str) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(text.len());
    let mut rest = text.as_bytes();
    while let [byte, after @ ..] = rest {
        let escaped = || {
            let (digits, after) = after.strip_prefix(b"x")?.split_first_chunk::<2>()?;
            let digits = std::str::from_utf8(digits).ok()?;
            Some((u8::from_str_radix(digits, 16).ok()?, after))
        };
        let (byte, after) = match byte {
            b'\\' => escaped().unwrap_or((b'\\', after)),
            _ => (*byte, after),
        };
        bytes.push(byte);
        rest = after;
    }
    bytes
}

/// Takes `Jan  2 03:04:05 ` off the front.
fn without_date(bytes: &[u8]) -> &[u8] {
    if bytes.len() >= 16
        && bytes[3] == b' '
        && bytes[9] == b':'
        && bytes[12] == b':'
        && bytes[15] == b' '
        && MONTHS.iter().any(|month| month.as_bytes() == &bytes[..3])
    {
        &bytes[16..]
    } else {
        bytes
    }
}

/// Reads a message of journald's own protocol: fields as `KEY=value` lines,
/// or as `KEY`, a newline, the length in eight bytes and the value. `None` if
/// it is malformed or has no `MESSAGE`.
///
/// `trusted` is whether the sender may speak for a unit, with `UNIT=`.
pub fn native(datagram: &[u8], trusted: bool) -> Option<Entry> {
    let mut entry = Entry {
        clock: Clock::default(),
        priority: 6,
        unit: None,
        identifier: None,
        pid: None,
        transport: Transport::Journal,
        message: Vec::new(),
    };
    let mut found = false;
    let mut rest = datagram;
    while !rest.is_empty() {
        let end = rest.iter().position(|byte| *byte == b'\n');
        let line = &rest[..end.unwrap_or(rest.len())];
        rest = end.map_or(&[], |end| &rest[end + 1..]);
        let (key, value) = match line.iter().position(|byte| *byte == b'=') {
            Some(at) => (&line[..at], &line[at + 1..]),
            None if line.is_empty() => continue,
            None => {
                let (length, after) = rest.split_first_chunk::<8>()?;
                let length = usize::try_from(u64::from_le_bytes(*length)).ok()?;
                let value = after.get(..length)?;
                rest = after.get(length + 1..).unwrap_or(&[]);
                (line, value)
            }
        };
        let text = || String::from_utf8_lossy(value).into_owned();
        match key {
            b"MESSAGE" => {
                entry.message = value.to_vec();
                found = true;
            }
            b"PRIORITY" => entry.priority = text().parse().ok().filter(|level| *level < 8)?,
            b"SYSLOG_IDENTIFIER" => entry.identifier = Some(text().into()),
            b"UNIT" if trusted => entry.unit = Some(text().into()),
            _ => {}
        }
    }
    found.then_some(entry)
}

/// The lines of a byte stream such as a service's output.
#[derive(Default)]
pub struct Lines {
    rest: Vec<u8>,
}

impl Lines {
    /// Adds what was read and hands each whole line to `line`. A line longer
    /// than [`LINE_MAX`] comes in pieces.
    pub fn push(&mut self, bytes: &[u8], mut line: impl FnMut(&[u8])) {
        for piece in bytes.split_inclusive(|byte| *byte == b'\n') {
            self.rest.extend_from_slice(piece);
            if self.rest.ends_with(b"\n") || self.rest.len() >= LINE_MAX {
                self.finish(&mut line);
            }
        }
    }

    /// Hands over what is left when the stream ends.
    pub fn finish(&mut self, mut line: impl FnMut(&[u8])) {
        if self.rest.is_empty() {
            return;
        }
        while matches!(self.rest.last(), Some(b'\n' | b'\r')) {
            self.rest.pop();
        }
        line(&self.rest);
        self.rest.clear();
    }
}

/// What a program says first on `/run/systemd/journal/stdout`, a line each.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StreamHeader {
    pub identifier: Option<String>,
    pub unit: Option<String>,
    pub priority: u8,
    /// Lines may begin with a priority of their own.
    pub prefixed: bool,
}

impl StreamHeader {
    /// The lines of a header.
    pub const LINES: usize = 7;

    pub fn parse(lines: &[String]) -> Option<StreamHeader> {
        let [identifier, unit, priority, prefixed, _, _, _] = lines else {
            return None;
        };
        let text = |text: &String| Some(text.clone()).filter(|text| !text.is_empty());
        // The user manager sends the facility and level together. As in
        // journald-stream.c, accept up to 999. Our journal keeps only the level.
        let priority = priority.parse::<u16>().ok().filter(|level| *level <= 999)?;
        Some(StreamHeader {
            identifier: text(identifier),
            unit: text(unit),
            priority: (priority & 7) as u8,
            prefixed: prefixed != "0",
        })
    }
}
