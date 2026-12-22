//! Calendar expressions, the `OnCalendar=` of timers: `Mon..Fri 9:00`,
//! `*-*-1 04:00:00`, `hourly`, `12:00 Europe/Berlin`. Times are on the clocks
//! of the machine's zone unless a zone follows them.

use std::cmp::Ordering;
use std::rc::Rc;

use crate::zone::{month_length, Found, Reading, Zone, Zones, WEEKDAYS};

/// One field: every matching value is in one of the parts.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Field(Vec<Part>);

#[derive(Clone, Debug, PartialEq, Eq)]
struct Part {
    from: u32,
    /// The last value of a range; a repetition without one has no end.
    to: Option<u32>,
    step: u32,
}

impl Field {
    fn any() -> Field {
        Field(Vec::new())
    }

    fn only(value: u32) -> Field {
        Field(vec![Part {
            from: value,
            to: Some(value),
            step: 1,
        }])
    }

    /// The first match from `from` on. Where there are only so many values,
    /// the caller knows.
    fn next(&self, from: i64) -> Option<i64> {
        if self.0.is_empty() {
            return Some(from);
        }
        let ranges = self
            .0
            .iter()
            .map(|part| (part.from.into(), part.to.map(i64::from), part.step.into()));
        first(ranges, from)
    }

    /// The same for days that count back from the end of a month. A
    /// repetition goes on to that end.
    fn next_from_end(&self, from: i64, length: i64) -> Option<i64> {
        if self.0.is_empty() {
            return Some(from);
        }
        let ranges = self.0.iter().map(|part| {
            let [near, far] = [part.from, part.to.unwrap_or(part.from)].map(i64::from);
            let to = part.to.map(|_| length + 1 - near);
            (length + 1 - far, to, part.step.into())
        });
        // The first of a repetition can be before the month.
        first(ranges, from).filter(|day| *day <= length)
    }

    /// The normal form that systemd writes: sorted, each part once, and ranges
    /// that end with a value of theirs.
    fn text(&self, width: usize) -> String {
        if self.0.is_empty() {
            return "*".to_string();
        }
        let mut parts: Vec<(u32, Option<u32>, u32)> = (self.0.iter())
            .map(|part| {
                let to = part.to.map(|to| to - (to - part.from) % part.step);
                match to == Some(part.from) {
                    true => (part.from, None, 0),
                    false => (part.from, to, part.step),
                }
            })
            .collect();
        parts.sort_unstable();
        parts.dedup();
        let texts = parts.iter().map(|&(from, to, step)| {
            let mut text = format!("{from:0width$}");
            if let Some(to) = to {
                text += &format!("..{to:0width$}");
            }
            if step > u32::from(to.is_some()) {
                text += &format!("/{step}");
            }
            text
        });
        texts.collect::<Vec<_>>().join(",")
    }

    /// `*`, or a list of values, ranges `a..b` and repetitions `a/n`.
    fn parse(text: &str, min: u32, max: u32) -> Option<Field> {
        if text == "*" {
            return Some(Field::any());
        }
        let mut parts = Vec::new();
        for item in text.split(',') {
            let (range, step) = match item.split_once('/') {
                Some((range, step)) => (range, Some(step.parse().ok().filter(|n| *n > 0)?)),
                None => (item, None),
            };
            let number = |text: &str| {
                text.parse::<u32>()
                    .ok()
                    .filter(|value| (min..=max).contains(value))
            };
            let (from, to) = match range.split_once("..") {
                Some((from, to)) => (number(from)?, Some(number(to)?)),
                None if range == "*" => (min, None),
                None => {
                    let value = number(range)?;
                    (value, step.is_none().then_some(value))
                }
            };
            if to.is_some_and(|to| to < from) {
                return None;
            }
            parts.push(Part {
                from,
                to,
                step: step.unwrap_or(1),
            });
        }
        Some(Field(parts))
    }
}

/// The lowest value from `from` on in ranges with a step.
fn first(ranges: impl Iterator<Item = (i64, Option<i64>, i64)>, from: i64) -> Option<i64> {
    ranges
        .filter_map(|(start, end, step)| {
            let steps = ((from - start).max(0) + step - 1) / step;
            let value = start + steps * step;
            end.is_none_or(|end| value <= end).then_some(value)
        })
        .min()
}

/// Whose clocks a time or a calendar goes by.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Clocks {
    Local,
    /// The machine's on summer or on standard time only, as after `CEST`.
    LocalIn {
        summer: bool,
    },
    Of(Rc<str>, Rc<Zone>),
}

impl Clocks {
    fn utc() -> Clocks {
        Clocks::Of("UTC".into(), Rc::new(Zone::utc()))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Calendar {
    /// Bit 0 for Monday; every bit for any day.
    weekdays: u8,
    year: Field,
    month: Field,
    day: Field,
    /// `~`: days count back from the end of the month.
    from_end: bool,
    hour: Field,
    minute: Field,
    second: Field,
    clocks: Clocks,
}

const LAST_YEAR: u32 = 2199;

/// The units of a time from the year down. The next match is found for one
/// after the other, and starts the ones below it again.
#[derive(Clone, Copy)]
enum Unit {
    Year,
    Month,
    Day,
    Hour,
    Minute,
    Second,
}

impl Unit {
    const ALL: [Unit; 6] = [
        Unit::Year,
        Unit::Month,
        Unit::Day,
        Unit::Hour,
        Unit::Minute,
        Unit::Second,
    ];

    fn of(self, reading: &mut Reading) -> &mut i64 {
        match self {
            Unit::Year => &mut reading.year,
            Unit::Month => &mut reading.month,
            Unit::Day => &mut reading.day,
            Unit::Hour => &mut reading.hour,
            Unit::Minute => &mut reading.minute,
            Unit::Second => &mut reading.second,
        }
    }

    /// Sets what is below the unit to its first value.
    fn start(self, reading: &mut Reading) {
        for unit in &Unit::ALL[self as usize + 1..] {
            *unit.of(reading) = i64::from(matches!(unit, Unit::Month | Unit::Day));
        }
    }

    /// The largest unit in which two readings differ.
    fn of_difference(mut a: Reading, mut b: Reading) -> Option<Unit> {
        Unit::ALL
            .into_iter()
            .find(|unit| unit.of(&mut a) != unit.of(&mut b))
    }
}

impl Calendar {
    pub fn parse(text: &str, zones: &Zones) -> Option<Calendar> {
        let (text, clocks) = clocks(text.trim(), zones);
        let full = match text.to_ascii_lowercase().as_str() {
            "minutely" => "*-*-* *:*:00",
            "hourly" => "*-*-* *:00:00",
            "daily" => "*-*-* 00:00:00",
            "weekly" => "Mon *-*-* 00:00:00",
            "monthly" => "*-*-01 00:00:00",
            "quarterly" => "*-01,04,07,10-01 00:00:00",
            "semiannually" | "biannually" | "bi-annually" | "semi-annually" => {
                "*-01,07-01 00:00:00"
            }
            "yearly" | "annually" => "*-01-01 00:00:00",
            _ => text,
        };
        let mut calendar = Calendar {
            weekdays: 0x7f,
            year: Field::any(),
            month: Field::any(),
            day: Field::any(),
            from_end: false,
            hour: Field::only(0),
            minute: Field::only(0),
            second: Field::only(0),
            clocks,
        };
        if let Some(seconds) = full.strip_prefix('@') {
            return calendar.once(seconds.parse().ok()?);
        }
        let mut words = full.split_whitespace().peekable();
        words.peek()?;
        if words.peek()?.starts_with(|c: char| c.is_ascii_alphabetic()) {
            calendar.weekdays = weekdays(words.next()?)?;
        }
        if words.peek().is_some_and(|word| !word.contains(':')) {
            calendar.date(words.next()?)?;
        }
        if let Some(time) = words.next_if(|word| word.contains(':')) {
            let mut fields = time.split(':');
            calendar.hour = Field::parse(fields.next()?, 0, 23)?;
            calendar.minute = Field::parse(fields.next()?, 0, 59)?;
            calendar.second = match fields.next() {
                Some(second) => Field::parse(second, 0, 59)?,
                None => Field::only(0),
            };
            fields.next().is_none().then_some(())?;
        }
        words.next().is_none().then_some(calendar)
    }

    /// `@` and seconds since the epoch: that time alone, which is in UTC
    /// whatever zone follows it.
    fn once(mut self, seconds: u32) -> Option<Calendar> {
        let time = Reading::new(seconds.into());
        for (field, value) in [
            (&mut self.year, time.year),
            (&mut self.month, time.month),
            (&mut self.day, time.day),
            (&mut self.hour, time.hour),
            (&mut self.minute, time.minute),
            (&mut self.second, time.second),
        ] {
            *field = Field::only(u32::try_from(value).ok()?);
        }
        self.clocks = Clocks::utc();
        Some(self)
    }

    fn date(&mut self, text: &str) -> Option<()> {
        let (rest, day) = match text.rsplit_once('~') {
            Some((rest, day)) => {
                self.from_end = true;
                (rest, day)
            }
            None => text.rsplit_once('-')?,
        };
        self.day = Field::parse(day, 1, 31)?;
        let month = match rest.rsplit_once('-') {
            Some((year, month)) => {
                self.year = Field::parse(year, 1970, LAST_YEAR)?;
                month
            }
            None => rest,
        };
        self.month = Field::parse(month, 1, 12)?;
        Some(())
    }

    /// The normal form, as `systemd-analyze calendar` prints it. `local` is the
    /// zone of the machine.
    pub fn text(&self, local: &Zone) -> String {
        let mut text = String::new();
        if self.weekdays != 0x7f {
            text = weekdays_text(self.weekdays) + " ";
        }
        // Seconds from 0 on, one at a time, are all of them.
        let every = Part {
            from: 0,
            to: None,
            step: 1,
        };
        let second = match self.second.0.contains(&every) {
            true => "*".to_string(),
            false => self.second.text(2),
        };
        let from_end = self.from_end && !self.day.0.is_empty();
        text += &format!(
            "{}-{}{}{} {}:{}:{second}",
            self.year.text(4),
            self.month.text(2),
            if from_end { '~' } else { '-' },
            self.day.text(2),
            self.hour.text(2),
            self.minute.text(2),
        );
        let zone = match &self.clocks {
            Clocks::Local => None,
            Clocks::LocalIn { summer } => local.names()[usize::from(*summer)],
            Clocks::Of(name, _) => Some(&**name),
        };
        if let Some(zone) = zone {
            text += " ";
            text += zone;
        }
        text
    }

    /// The first matching second after `after`, both since the epoch. `local`
    /// is the zone of the machine.
    ///
    /// The times that clocks skip when they are put forward do not come that
    /// day. Those that they show twice when they are put back come once.
    pub fn next(&self, after: i64, local: &Zone) -> Option<i64> {
        // A step gets to another year, month or day, or past a change of the
        // clocks. What takes more never comes.
        const STEPS: usize = 1000;
        let (zone, wanted) = match &self.clocks {
            Clocks::Local => (local, None),
            Clocks::LocalIn { summer } => (local, Some(*summer)),
            Clocks::Of(_, zone) => (&**zone, None),
        };
        let start = zone.reading(after);
        let mut search = Search {
            zone,
            now: start,
            is_over: true,
            summer: Some(zone.at(after).summer),
            offset: zone.at(after).offset,
        };
        let mut goes_back = false;
        for _ in 0..STEPS {
            let found = search.find();
            search.now = found.reading;
            search.summer = if goes_back {
                Some(found.summer)
            } else {
                wanted
            };
            if !self.step(&mut search)? {
                continue;
            }
            let at = search.find().instant;
            if search.now > start && at > after {
                return Some(at);
            }
            if wanted.is_some() {
                // The kind of time that the calendar asks for is over.
                return None;
            }
            // The match is on clocks that were put back since. From here on
            // the search stays on the new ones.
            goes_back = true;
            search.now.hour += 1;
        }
        None
    }

    /// Goes on to the next value of each unit. Returns whether all of them
    /// match, and nothing if there is no match any more.
    fn step(&self, search: &mut Search<'_>) -> Option<bool> {
        for unit in Unit::ALL {
            let now = search.now;
            let from = match unit {
                Unit::Second => now.second + i64::from(search.is_over),
                _ => *unit.of(&mut search.now),
            };
            let Some(next) = self.next_in(unit, from, &now) else {
                search.carry(unit)?;
                return Some(false);
            };
            if next != *unit.of(&mut search.now) {
                *unit.of(&mut search.now) = next;
                search.start(unit);
            }
            if search.now.year > i64::from(LAST_YEAR) {
                return None;
            }
            let found = search.find();
            if let Some(change) = search.zone.skipped(&search.now, &found) {
                search.now = search.zone.reading(change);
                search.is_over = false;
                return Some(false);
            }
            match found.reading.cmp(&search.now) {
                Ordering::Equal => {}
                Ordering::Less => {
                    search.carry(unit)?;
                    return Some(false);
                }
                // The clocks are not on the kind of time that `CEST` or `CET`
                // asks for. As with systemd that ends the calendar.
                Ordering::Greater if matches!(unit, Unit::Year) => return None,
                // There is no such day in the month.
                Ordering::Greater => {
                    let above = Unit::of_difference(found.reading, search.now)?;
                    search.now = found.reading;
                    search.summer = Some(found.summer);
                    search.start(above);
                    return Some(false);
                }
            }
            if matches!(unit, Unit::Day) && !self.holds_weekday(&search.now) {
                search.carry(Unit::Hour)?;
                return Some(false);
            }
        }
        Some(true)
    }

    /// The first match of one unit from `from` on.
    fn next_in(&self, unit: Unit, from: i64, now: &Reading) -> Option<i64> {
        let field = match unit {
            Unit::Year => &self.year,
            Unit::Month => &self.month,
            Unit::Day if self.from_end => {
                let length = month_length(now.year, now.month as u32);
                return self.day.next_from_end(from, length.into());
            }
            Unit::Day => &self.day,
            Unit::Hour => &self.hour,
            Unit::Minute => &self.minute,
            Unit::Second => &self.second,
        };
        field.next(from)
    }

    fn holds_weekday(&self, now: &Reading) -> bool {
        self.weekdays >> now.weekday() & 1 == 1
    }
}

/// Where the search for the next match is.
struct Search<'a> {
    zone: &'a Zone,
    now: Reading,
    /// Whether the second of `now` has begun already.
    is_over: bool,
    /// The kind of time that `now` is to be on.
    summer: Option<bool>,
    /// The offset of the clocks where the search has been last.
    offset: i64,
}

impl Search<'_> {
    fn find(&mut self) -> Found {
        self.zone.find(&self.now, self.summer, &mut self.offset)
    }

    fn start(&mut self, unit: Unit) {
        unit.start(&mut self.now);
        self.is_over = false;
    }

    /// Goes to the next value of the unit above, if there is one.
    fn carry(&mut self, unit: Unit) -> Option<()> {
        let above = Unit::ALL[(unit as usize).checked_sub(1)?];
        *above.of(&mut self.now) += 1;
        self.start(above);
        Some(())
    }
}

/// Splits off the zone that ends an expression.
pub(crate) fn clocks<'a>(text: &'a str, zones: &Zones) -> (&'a str, Clocks) {
    let Some((rest, last)) = text.rsplit_once(char::is_whitespace) else {
        return (text, Clocks::Local);
    };
    let clocks = if last.eq_ignore_ascii_case("UTC") {
        Clocks::utc()
    } else {
        let is_last = |name: Option<&str>| name.is_some_and(|it| it.eq_ignore_ascii_case(last));
        match zones.local().names().map(is_last) {
            [true, _] => Clocks::LocalIn { summer: false },
            [_, true] => Clocks::LocalIn { summer: true },
            _ => match zones.named(last) {
                Some(zone) => Clocks::Of(last.into(), Rc::new(zone)),
                None => return (text, Clocks::Local),
            },
        }
    };
    (rest.trim_end(), clocks)
}

/// `Mon..Thu,Sat,Sun`
fn weekdays_text(set: u8) -> String {
    let holds = |day: usize| set >> day & 1 == 1;
    let mut runs = Vec::new();
    let mut day = 0;
    while day < WEEKDAYS.len() {
        let end = (day..WEEKDAYS.len())
            .find(|day| !holds(*day))
            .unwrap_or(WEEKDAYS.len());
        let (from, to) = (WEEKDAYS[day], WEEKDAYS[end.saturating_sub(1).max(day)]);
        match end - day {
            0 => {}
            1 => runs.push(from.to_string()),
            2 => runs.push(format!("{from},{to}")),
            _ => runs.push(format!("{from}..{to}")),
        }
        day = end + 1;
    }
    runs.join(",")
}

fn weekdays(text: &str) -> Option<u8> {
    let day = |text: &str| {
        let name = text.get(..3)?;
        WEEKDAYS
            .iter()
            .position(|known| known.eq_ignore_ascii_case(name))
    };
    let mut set = 0;
    for item in text.strip_suffix(',').unwrap_or(text).split(',') {
        let (from, to) = match item.split_once("..") {
            Some((from, to)) => (day(from)?, day(to)?),
            None => (day(item)?, day(item)?),
        };
        let mut current = from;
        loop {
            set |= 1 << current;
            if current == to {
                break;
            }
            current = (current + 1) % 7;
        }
    }
    Some(set)
}
