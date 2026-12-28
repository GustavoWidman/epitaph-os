//! Time zones: the compiled files of the zone database (RFC 9636), and what a
//! time on a zone's clocks means.

use std::rc::Rc;

pub const DAY: i64 = 86_400;

pub const WEEKDAYS: [&str; 7] = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];

/// How a zone's clocks are set for a time.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Setting {
    /// Seconds ahead of UTC.
    pub offset: i64,
    pub summer: bool,
    /// `CET`, `-03`.
    pub name: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Zone {
    settings: Vec<Setting>,
    /// When the clocks are set anew, and to which of `settings`.
    changes: Vec<(i64, usize)>,
    /// What holds after the last change.
    rule: Option<Rule>,
}

/// The `TZ` string that ends a file: `CET-1CEST,M3.5.0,M10.5.0/3`.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Rule {
    standard: Setting,
    summer: Option<(Setting, Turn, Turn)>,
}

/// A day of every year, and the seconds after its midnight.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Turn {
    day: RuleDay,
    time: i64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RuleDay {
    /// `M3.5.0`: a month, a week of it, where 5 is the last, and a weekday,
    /// where 0 is Sunday.
    Weekday(u32, u32, i64),
    /// `J60`: counted from 1, never the leap day.
    WithoutLeap(i64),
    /// `59`: counted from 0.
    OfYear(i64),
}

/// A date and a time as a clock shows them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Reading {
    pub year: i64,
    /// From 1, as is the day.
    pub month: i64,
    pub day: i64,
    pub hour: i64,
    pub minute: i64,
    pub second: i64,
}

impl Reading {
    /// The reading of a clock that has run since the epoch.
    pub fn new(seconds: i64) -> Reading {
        let (year, month, day) = civil(seconds.div_euclid(DAY));
        let time = seconds.rem_euclid(DAY);
        Reading {
            year,
            month: month.into(),
            day: day.into(),
            hour: time / 3600,
            minute: time / 60 % 60,
            second: time % 60,
        }
    }

    /// The inverse, for fields beyond their range too: the 32nd of January is
    /// the 1st of February.
    pub fn seconds(&self) -> i64 {
        let month = self.month - 1;
        let year = self.year + month.div_euclid(12);
        let first = days(year, month.rem_euclid(12) as u32 + 1, 1);
        (first + self.day - 1) * DAY + self.hour * 3600 + self.minute * 60 + self.second
    }

    /// The place of its day in [`WEEKDAYS`].
    pub fn weekday(&self) -> usize {
        // The epoch was a Thursday.
        (self.seconds().div_euclid(DAY) + 3).rem_euclid(7) as usize
    }
}

/// Where a time on the clocks has been found.
#[derive(Clone, Copy, Debug)]
pub struct Found {
    /// Seconds since the epoch.
    pub instant: i64,
    /// What the clocks show then: another time than the one asked for if they
    /// skipped that one.
    pub reading: Reading,
    pub summer: bool,
}

impl Default for Zone {
    fn default() -> Zone {
        Zone::utc()
    }
}

impl Zone {
    pub fn utc() -> Zone {
        Zone {
            settings: vec![Setting {
                offset: 0,
                summer: false,
                name: "UTC".into(),
            }],
            changes: Vec::new(),
            rule: None,
        }
    }

    pub fn parse(file: &[u8]) -> Option<Zone> {
        let (first, rest) = Header::parse(file)?;
        // The first block has 32-bit times. A second one with 64 bits follows
        // it from version 2 on.
        if first.version == 0 {
            return first.zone(rest, 4);
        }
        let (second, rest) = Header::parse(rest.get(first.length(4)..)?)?;
        let mut zone = second.zone(rest, 8)?;
        let footer = rest.get(second.length(8)..)?.strip_prefix(b"\n")?;
        let end = footer.iter().position(|byte| *byte == b'\n')?;
        let footer = std::str::from_utf8(&footer[..end]).ok()?;
        if !footer.is_empty() {
            zone.rule = Some(Rule::parse(footer)?);
        }
        Some(zone)
    }

    /// A zone that a `TZ` string describes in full.
    pub fn from_rule(text: &str) -> Option<Zone> {
        let rule = Rule::parse(text)?;
        Some(Zone {
            settings: vec![rule.standard.clone()],
            changes: Vec::new(),
            rule: Some(rule),
        })
    }

    pub fn at(&self, instant: i64) -> &Setting {
        let next = self.changes.partition_point(|(at, _)| *at <= instant);
        match (&self.rule, next.checked_sub(1)) {
            (Some(rule), _) if next == self.changes.len() => rule.at(instant),
            (_, Some(last)) => &self.settings[self.changes[last].1],
            (_, None) => &self.settings[0],
        }
    }

    /// How far the clocks are behind UTC, as the kernel takes a time zone.
    pub fn minutes_west(&self, instant: i64) -> i32 {
        -(self.at(instant).offset / 60) as i32
    }

    pub fn reading(&self, instant: i64) -> Reading {
        Reading::new(instant + self.at(instant).offset)
    }

    /// `2026-12-15 04:55:28 UTC` for a second since the epoch.
    pub fn timestamp(&self, instant: i64) -> String {
        let it = self.reading(instant);
        format!(
            "{:04}-{:02}-{:02} {:02}:{:02}:{:02} {}",
            it.year,
            it.month,
            it.day,
            it.hour,
            it.minute,
            it.second,
            self.at(instant).name
        )
    }

    /// The names of standard and of summer time at present.
    pub fn names(&self) -> [Option<&str>; 2] {
        [false, true].map(|summer| {
            let of_rule = self.rule.iter().flat_map(|rule| {
                let other = rule.summer.as_ref().map(|(setting, ..)| setting);
                [Some(&rule.standard), other].into_iter().flatten()
            });
            let changes = self.changes.iter().rev();
            of_rule
                .chain(changes.map(|(_, index)| &self.settings[*index]))
                .chain(&self.settings)
                .find(|setting| setting.summer == summer)
                .map(|setting| setting.name.as_str())
        })
    }

    /// When the clocks show `reading`, with the results of `mktime`.
    ///
    /// Clocks put back show some times twice; `offset` then selects the one
    /// at the offset found last, so that who goes forward through a day meets
    /// the first. A time that clocks put forward skip becomes the time as
    /// long after the change as it is after the start of the gap. `summer`
    /// asks for the reading of a clock on that kind of time, whichever the
    /// zone uses on that day.
    pub fn find(&self, reading: &Reading, summer: Option<bool>, offset: &mut i64) -> Found {
        let wanted = reading.seconds();
        let instant = self.instant(wanted, summer, wanted - *offset);
        *offset = wanted - instant;
        let setting = self.at(instant);
        Found {
            instant,
            reading: Reading::new(instant + setting.offset),
            summer: setting.summer,
        }
    }

    /// When the clocks were put forward past `reading`, if they never showed
    /// it for that reason. [`Zone::find`] gave `found` for it, which is on
    /// either side of the change.
    pub fn skipped(&self, reading: &Reading, found: &Found) -> Option<i64> {
        let off = found.reading.seconds() - reading.seconds();
        let other = found.instant - off;
        let mut before = other.min(found.instant);
        let mut after = other.max(found.instant);
        let old = self.at(before).offset;
        if off == 0 || old + off.abs() != self.at(after).offset {
            return None;
        }
        while after - before > 1 {
            let middle = before + (after - before) / 2;
            match self.at(middle).offset == old {
                true => before = middle,
                false => after = middle,
            }
        }
        Some(after)
    }

    fn instant(&self, wanted: i64, summer: Option<bool>, guess: i64) -> i64 {
        // Every step takes the offset found at the one before. Offsets differ
        // little and change seldom, so more steps than these lead nowhere.
        const STEPS: usize = 6;
        let mut instant = guess;
        let (mut last, mut before_last) = (guess, guess);
        let mut last_summer = false;
        for _ in 0..STEPS {
            let setting = self.at(instant);
            let off = wanted - (instant + setting.offset);
            if off == 0 {
                break;
            }
            // In a gap the offset of either side leads to the other.
            let between = instant == before_last && instant != last;
            let preferred = match summer {
                None => setting.summer || !last_summer,
                Some(summer) => setting.summer != summer,
            };
            if between && preferred {
                return instant;
            }
            (before_last, last) = (last, instant);
            last_summer = setting.summer;
            instant += off;
        }
        match summer {
            Some(summer) if self.at(instant).summer != summer => {
                // Without such a time in years it counts as an hour apart.
                let hour = if summer { 3600 } else { -3600 };
                let offset = self.nearest_offset(instant, summer);
                wanted - offset.unwrap_or(self.at(instant).offset + hour)
            }
            _ => instant,
        }
    }

    /// The offset of summer or of standard time in the years around `instant`.
    fn nearest_offset(&self, instant: i64, summer: bool) -> Option<i64> {
        // Changes are at least about a week apart, and what a zone did
        // further away says nothing about this time.
        const STEP: i64 = 601_200;
        const STEPS: i64 = 446;
        (1..=STEPS)
            .flat_map(|n| [instant - n * STEP, instant + n * STEP])
            .map(|instant| self.at(instant))
            .find(|setting| setting.summer == summer)
            .map(|setting| setting.offset)
    }
}

/// The counts at the start of each block of a file.
struct Header {
    version: u8,
    universal: usize,
    standard: usize,
    leaps: usize,
    changes: usize,
    settings: usize,
    names: usize,
}

impl Header {
    fn parse(file: &[u8]) -> Option<(Header, &[u8])> {
        let (head, rest) = file.split_at_checked(44)?;
        let count = |index: usize| number(&head[20 + index * 4..][..4]) as usize;
        (head.starts_with(b"TZif")).then_some(())?;
        let header = Header {
            version: head[4],
            universal: count(0),
            standard: count(1),
            leaps: count(2),
            changes: count(3),
            settings: count(4),
            names: count(5),
        };
        // More than any file has, and few enough to add up.
        let counts = [header.leaps, header.changes, header.names];
        let kinds = [header.settings, header.standard, header.universal];
        (kinds.iter().all(|count| *count <= 256) && counts.iter().all(|count| *count <= 1 << 20))
            .then_some((header, rest))
    }

    /// The bytes after the header, where a time takes `width` bytes.
    fn length(&self, width: usize) -> usize {
        self.changes * (width + 1)
            + self.settings * 6
            + self.names
            + self.leaps * (width + 4)
            + self.standard
            + self.universal
    }

    fn zone(&self, block: &[u8], width: usize) -> Option<Zone> {
        let block = block.get(..self.length(width))?;
        let (times, block) = block.split_at(self.changes * width);
        let (kinds, block) = block.split_at(self.changes);
        let (settings, block) = block.split_at(self.settings * 6);
        let names = &block[..self.names];
        let settings = settings
            .as_chunks::<6>()
            .0
            .iter()
            .map(|setting| {
                let name = names.get(usize::from(setting[5])..)?;
                let end = name.iter().position(|byte| *byte == 0)?;
                Some(Setting {
                    offset: number(&setting[..4]),
                    summer: setting[4] != 0,
                    name: String::from_utf8(name[..end].to_vec()).ok()?,
                })
            })
            .collect::<Option<Vec<_>>>()?;
        let changes: Vec<_> = times
            .chunks_exact(width)
            .map(number)
            .zip(kinds.iter().map(|kind| usize::from(*kind)))
            .collect();
        (!settings.is_empty()
            && changes.iter().all(|(_, kind)| *kind < settings.len())
            && changes.is_sorted_by(|a, b| a.0 < b.0))
        .then_some(Zone {
            settings,
            changes,
            rule: None,
        })
    }
}

/// A signed number of four or eight bytes, the highest first.
fn number(bytes: &[u8]) -> i64 {
    let first = i64::from(bytes[0] as i8);
    let rest = bytes[1..].iter();
    rest.fold(first, |number, byte| number << 8 | i64::from(*byte))
}

impl Rule {
    fn parse(text: &str) -> Option<Rule> {
        let mut text = Text(text);
        let name = text.name()?;
        let standard = Setting {
            offset: -text.time()?,
            summer: false,
            name,
        };
        if text.0.is_empty() {
            return Some(Rule {
                standard,
                summer: None,
            });
        }
        let name = text.name()?;
        let offset = match text.0.starts_with(',') {
            true => standard.offset + 3600,
            false => -text.time()?,
        };
        let setting = Setting {
            offset,
            summer: true,
            name,
        };
        let start = text.turn()?;
        let end = text.turn()?;
        text.0.is_empty().then_some(Rule {
            standard,
            summer: Some((setting, start, end)),
        })
    }

    fn at(&self, instant: i64) -> &Setting {
        let Some((summer, start, end)) = &self.summer else {
            return &self.standard;
        };
        let year = Reading::new(instant + self.standard.offset).year;
        // Each change is given on the clocks that it ends.
        let start = start.seconds(year) - self.standard.offset;
        let end = end.seconds(year) - summer.offset;
        let is_summer = match start < end {
            true => (start..end).contains(&instant),
            false => !(end..start).contains(&instant),
        };
        match is_summer {
            true => summer,
            false => &self.standard,
        }
    }
}

impl Turn {
    /// Since the epoch, on the zone's clocks.
    fn seconds(self, year: i64) -> i64 {
        let new_year = days(year, 1, 1);
        let day = match self.day {
            RuleDay::OfYear(day) => new_year + day,
            RuleDay::WithoutLeap(day) => {
                let after_leap_day = month_length(year, 2) == 29 && day >= 60;
                new_year + day - 1 + i64::from(after_leap_day)
            }
            RuleDay::Weekday(month, week, weekday) => {
                let first = days(year, month, 1);
                // The epoch was a Thursday.
                let ahead = (weekday - (first + 4)).rem_euclid(7);
                let day = ahead + i64::from(week - 1) * 7;
                let is_in_month = day < i64::from(month_length(year, month));
                first + if is_in_month { day } else { day - 7 }
            }
        };
        day * DAY + self.time
    }
}

/// The rest of a `TZ` string.
struct Text<'a>(&'a str);

impl Text<'_> {
    fn eat(&mut self, prefix: char) -> bool {
        let rest = self.0.strip_prefix(prefix);
        self.0 = rest.unwrap_or(self.0);
        rest.is_some()
    }

    fn take(&mut self, holds: impl Fn(char) -> bool) -> &str {
        let end = self.0.find(|c| !holds(c)).unwrap_or(self.0.len());
        let (taken, rest) = self.0.split_at(end);
        self.0 = rest;
        taken
    }

    /// `CET`, or `<-03>` for one with more than letters.
    fn name(&mut self) -> Option<String> {
        let name = if self.eat('<') {
            let name = self.take(|c| c != '>').to_string();
            self.eat('>').then_some(name)?
        } else {
            self.take(|c| c.is_ascii_alphabetic()).to_string()
        };
        (name.len() >= 3).then_some(name)
    }

    fn number(&mut self, range: std::ops::RangeInclusive<i64>) -> Option<i64> {
        let number = self.take(|c| c.is_ascii_digit()).parse().ok()?;
        range.contains(&number).then_some(number)
    }

    /// `[+-]hh[:mm[:ss]]`
    fn time(&mut self) -> Option<i64> {
        let sign = match self.eat('-') {
            true => -1,
            false => {
                self.eat('+');
                1
            }
        };
        let mut time = self.number(0..=167)? * 3600;
        for unit in [60, 1] {
            if !self.eat(':') {
                break;
            }
            time += self.number(0..=59)? * unit;
        }
        Some(sign * time)
    }

    fn turn(&mut self) -> Option<Turn> {
        self.eat(',').then_some(())?;
        let day = if self.eat('M') {
            let month = self.number(1..=12)? as u32;
            self.eat('.').then_some(())?;
            let week = self.number(1..=5)? as u32;
            self.eat('.').then_some(())?;
            RuleDay::Weekday(month, week, self.number(0..=6)?)
        } else if self.eat('J') {
            RuleDay::WithoutLeap(self.number(1..=365)?)
        } else {
            RuleDay::OfYear(self.number(0..=365)?)
        };
        let time = match self.eat('/') {
            true => self.time()?,
            false => 7200,
        };
        Some(Turn { day, time })
    }
}

/// The zones of a machine.
#[derive(Clone, Debug)]
pub struct Zones {
    local: Rc<Zone>,
    /// The file of a zone, or of the local one without a name.
    read: fn(Option<&str>) -> Option<Vec<u8>>,
}

impl Default for Zones {
    /// UTC alone.
    fn default() -> Zones {
        Zones::new(|_| None)
    }
}

impl Zones {
    pub fn new(read: fn(Option<&str>) -> Option<Vec<u8>>) -> Zones {
        let mut zones = Zones {
            local: Rc::new(Zone::utc()),
            read,
        };
        zones.refresh();
        zones
    }

    /// Reads the local zone again. Returns whether it is another one.
    pub fn refresh(&mut self) -> bool {
        let file = (self.read)(None);
        let local = file.and_then(|file| Zone::parse(&file));
        let local = local.unwrap_or_else(Zone::utc);
        let is_other = local != *self.local;
        if is_other {
            self.local = Rc::new(local);
        }
        is_other
    }

    /// The machine's own, which is UTC if it has none.
    pub fn local(&self) -> &Rc<Zone> {
        &self.local
    }

    /// `Europe/Berlin`
    pub fn named(&self, name: &str) -> Option<Zone> {
        let is_known = |c: char| c.is_ascii_alphanumeric() || "+-_".contains(c);
        let mut parts = name.split('/');
        parts
            .all(|part| !part.is_empty() && part.chars().all(is_known))
            .then_some(())?;
        Zone::parse(&(self.read)(Some(name))?)
    }
}

/// Whether the hardware clock shows local time, by the text of `/etc/adjtime`.
/// It shows UTC if nobody says so there.
pub fn is_hardware_clock_local(adjtime: &str) -> bool {
    adjtime.lines().nth(2) == Some("LOCAL")
}

/// The date of a day counted from the epoch.
pub fn civil(days: i64) -> (i64, u32, u32) {
    // Years start in March here, so that a leap day ends one.
    let shifted = days + 719_468;
    let era = shifted.div_euclid(146_097);
    let of_era = shifted.rem_euclid(146_097);
    let year_of_era = (of_era - of_era / 1460 + of_era / 36_524 - of_era / 146_096) / 365;
    let of_year = of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let shifted_month = (5 * of_year + 2) / 153;
    let day = of_year - (153 * shifted_month + 2) / 5 + 1;
    let month = if shifted_month < 10 {
        shifted_month + 3
    } else {
        shifted_month - 9
    };
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    (year, month as u32, day as u32)
}

/// The day of a date, counted from the epoch.
pub fn days(year: i64, month: u32, day: u32) -> i64 {
    let year = year - i64::from(month <= 2);
    let of_year = (153 * ((i64::from(month) + 9) % 12) + 2) / 5 + i64::from(day) - 1;
    year * 365 + year.div_euclid(4) - year.div_euclid(100) + year.div_euclid(400) + of_year
        - 719_468
}

pub fn month_length(year: i64, month: u32) -> u32 {
    match month {
        2 if year % 4 == 0 && (year % 100 != 0 || year % 400 == 0) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}
