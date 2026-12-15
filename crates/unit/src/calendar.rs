//! Calendar expressions, the `OnCalendar=` of timers: `Mon..Fri 9:00`,
//! `*-*-1 04:00:00`, `hourly`. Times are UTC.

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

    fn holds(&self, value: u32) -> bool {
        self.0.is_empty()
            || self.0.iter().any(|part| {
                value >= part.from
                    && part.to.is_none_or(|to| value <= to)
                    && (value - part.from).is_multiple_of(part.step)
            })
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
}

const DAY: i64 = 86_400;
/// How far ahead a match is looked for. A leap day recurs within it.
const HORIZON_DAYS: i64 = 366 * 9;

impl Calendar {
    pub fn parse(text: &str) -> Option<Calendar> {
        let text = text.trim();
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
        };
        let mut words = full.split_whitespace().peekable();
        words.peek()?;
        if words.peek()?.starts_with(|c: char| c.is_ascii_alphabetic()) {
            calendar.weekdays = weekdays(words.next()?)?;
        }
        if words.peek().is_some_and(|word| !word.contains(':')) {
            if let Some(date) = words.next_if(|word| *word != "UTC") {
                calendar.date(date)?;
            }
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
        match words.next() {
            None | Some("UTC") => words.next().is_none().then_some(calendar),
            Some(_) => None,
        }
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
                self.year = Field::parse(year, 1970, 2199)?;
                month
            }
            None => rest,
        };
        self.month = Field::parse(month, 1, 12)?;
        Some(())
    }

    /// The first matching second after `after`, both since the epoch.
    pub fn next(&self, after: i64) -> Option<i64> {
        let start = after + 1;
        let today = start.div_euclid(DAY);
        for day in today..today + HORIZON_DAYS {
            if !self.holds_day(day) {
                continue;
            }
            let from = if day == today {
                start.rem_euclid(DAY)
            } else {
                0
            };
            if let Some(second) = self.next_in_day(from as u32) {
                return Some(day * DAY + i64::from(second));
            }
        }
        None
    }

    fn holds_day(&self, days: i64) -> bool {
        let (year, month, day) = civil(days);
        // The epoch was a Thursday.
        let weekday = (days + 3).rem_euclid(7);
        let day = if self.from_end {
            month_length(year, month) - day + 1
        } else {
            day
        };
        self.weekdays >> weekday & 1 == 1
            && self.year.holds(year as u32)
            && self.month.holds(month)
            && self.day.holds(day)
    }

    fn next_in_day(&self, from: u32) -> Option<u32> {
        for hour in (from / 3600..24).filter(|hour| self.hour.holds(*hour)) {
            for minute in (0..60).filter(|minute| self.minute.holds(*minute)) {
                let start = hour * 3600 + minute * 60;
                if start + 59 < from {
                    continue;
                }
                let found = (0..60)
                    .filter(|second| self.second.holds(*second))
                    .map(|second| start + second)
                    .find(|time| *time >= from);
                if found.is_some() {
                    return found;
                }
            }
        }
        None
    }
}

fn weekdays(text: &str) -> Option<u8> {
    const NAMES: [&str; 7] = ["mon", "tue", "wed", "thu", "fri", "sat", "sun"];
    let day = |text: &str| {
        let text = text.to_ascii_lowercase();
        let name = text.get(..3)?;
        NAMES.iter().position(|known| *known == name)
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

fn month_length(year: i64, month: u32) -> u32 {
    match month {
        2 if year % 4 == 0 && (year % 100 != 0 || year % 400 == 0) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// `2026-12-15 04:55:28 UTC` for a second since the epoch.
pub fn timestamp(seconds: i64) -> String {
    let (year, month, day) = civil(seconds.div_euclid(DAY));
    let time = seconds.rem_euclid(DAY);
    format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02}:{:02} UTC",
        time / 3600,
        time / 60 % 60,
        time % 60
    )
}
