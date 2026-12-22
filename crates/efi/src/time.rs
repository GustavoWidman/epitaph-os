/// `EFI_TIME`. Firmware may leave its time zone unsaid or wrong, and Linux
/// takes the clock to be in UTC whatever it says, so that the clock agrees
/// between the two.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Time {
    pub year: u16,
    pub month: u8,
    pub day: u8,
    pub hour: u8,
    pub minute: u8,
    pub second: u8,
    _pad: u8,
    pub nanosecond: u32,
    pub zone: i16,
    pub daylight: u8,
    _pad2: u8,
}

/// The value of `zone` for a time that is of no zone in particular.
const NO_ZONE: i16 = 0x7ff;

const DAY: u64 = 86_400;
/// The years a clock may show. None before 1970 can be told in seconds since.
const YEARS: core::ops::RangeInclusive<u16> = 1970..=9999;

/// Bits of `daylight`: whether the zone has summer time, and whether it is.
const HAS_SUMMER: u8 = 1 << 0;
const IS_SUMMER: u8 = 1 << 1;

impl Time {
    /// The time of a clock that shows this month and day, and this hour,
    /// minute and second. `None` if there is none.
    pub fn new(year: u16, [month, day]: [u8; 2], [hour, minute, second]: [u8; 3]) -> Option<Self> {
        let time = Self {
            year,
            month,
            day,
            hour,
            minute,
            second,
            zone: NO_ZONE,
            ..Self::default()
        };
        time.unix_seconds().map(|_| time)
    }

    /// The day of the week, from Sunday, which is 0.
    pub fn weekday(&self) -> u8 {
        // The first day of 1970 was a Thursday.
        let days = self.unix_seconds().unwrap_or(0) / DAY;
        ((days + 4) % 7) as u8
    }

    /// The day of the year, of which the first is 0.
    pub fn day_of_year(&self) -> u16 {
        let days = self.unix_seconds().unwrap_or(0) / DAY;
        (days - days_before_year(self.year.max(1970))) as u16
    }

    /// Whether it is summer time, if the firmware knows.
    pub fn is_summer(&self) -> Option<bool> {
        (self.daylight & HAS_SUMMER != 0).then_some(self.daylight & IS_SUMMER != 0)
    }

    /// The seconds since 1970, or `None` for what is no time.
    pub fn unix_seconds(&self) -> Option<u64> {
        let fits = YEARS.contains(&self.year)
            && (1..=12).contains(&self.month)
            && (1..=days_of_month(self.year, self.month)).contains(&self.day)
            && self.hour < 24
            && self.minute < 60
            && self.second < 60;
        if !fits {
            return None;
        }
        let days = days_before_year(self.year)
            + (1..self.month)
                .map(|month| u64::from(days_of_month(self.year, month)))
                .sum::<u64>()
            + u64::from(self.day - 1);
        let minutes = u64::from(self.hour) * 60 + u64::from(self.minute);
        Some(days * DAY + minutes * 60 + u64::from(self.second))
    }

    /// The time `seconds` after 1970 began, or `None` for one after the year
    /// 9999.
    pub fn from_unix_seconds(seconds: u64) -> Option<Self> {
        let (mut days, rest) = (seconds / DAY, seconds % DAY);
        // No year has more days, so this is not after the right one.
        let mut year = u16::try_from(1970 + days / 366)
            .ok()
            .filter(|year| YEARS.contains(year))?;
        while days_before_year(year + 1) <= days {
            year += 1;
        }
        if !YEARS.contains(&year) {
            return None;
        }
        days -= days_before_year(year);
        let mut month = 1;
        while days >= u64::from(days_of_month(year, month)) {
            days -= u64::from(days_of_month(year, month));
            month += 1;
        }
        Some(Self {
            year,
            month,
            day: days as u8 + 1,
            hour: (rest / 3600) as u8,
            minute: (rest / 60 % 60) as u8,
            second: (rest % 60) as u8,
            zone: NO_ZONE,
            ..Self::default()
        })
    }
}

const fn is_leap(year: u16) -> bool {
    year.is_multiple_of(4) && !year.is_multiple_of(100) || year.is_multiple_of(400)
}

const fn days_of_month(year: u16, month: u8) -> u8 {
    match month {
        2 if is_leap(year) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// The days from 1970 to the start of `year`.
const fn days_before_year(year: u16) -> u64 {
    const fn leaps(before: u64) -> u64 {
        let last = before - 1;
        last / 4 - last / 100 + last / 400
    }
    (year as u64 - 1970) * 365 + leaps(year as u64) - leaps(1970)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn time(year: u16, month: u8, day: u8, [hour, minute, second]: [u8; 3]) -> Time {
        Time {
            year,
            month,
            day,
            hour,
            minute,
            second,
            zone: NO_ZONE,
            ..Time::default()
        }
    }

    #[test]
    fn the_layout_is_that_of_uefi() {
        assert_eq!(size_of::<Time>(), 16);
        assert_eq!(core::mem::offset_of!(Time, nanosecond), 8);
        assert_eq!(core::mem::offset_of!(Time, daylight), 14);
    }

    #[test]
    fn known_times_are_told_in_seconds() {
        for (time, seconds) in [
            (time(1970, 1, 1, [0, 0, 0]), 0),
            (time(2000, 2, 29, [12, 0, 0]), 951_825_600),
            (time(2038, 1, 19, [3, 14, 8]), 1 << 31),
            (time(2100, 3, 1, [0, 0, 0]), 4_107_542_400),
            (time(9999, 12, 31, [23, 59, 59]), 253_402_300_799),
        ] {
            assert_eq!(time.unix_seconds(), Some(seconds));
            assert_eq!(Time::from_unix_seconds(seconds), Some(time));
        }
        assert_eq!(Time::from_unix_seconds(253_402_300_800), None);
        assert_eq!(Time::from_unix_seconds(u64::MAX), None);
    }

    #[test]
    fn days_are_counted() {
        let day = |year, date| Time::new(year, date, [1, 2, 3]).unwrap();
        let first = day(1970, [1, 1]);
        assert_eq!((first.weekday(), first.day_of_year()), (4, 0));
        let leap = day(2000, [2, 29]);
        assert_eq!((leap.weekday(), leap.day_of_year()), (2, 59));
        let last = day(2024, [12, 31]);
        assert_eq!((last.weekday(), last.day_of_year()), (2, 365));
        assert_eq!(Time::new(2023, [2, 29], [0; 3]), None);
    }

    #[test]
    fn summer_time_may_be_unknown() {
        for (daylight, summer) in [(0, None), (1, Some(false)), (3, Some(true)), (2, None)] {
            let time = Time {
                daylight,
                ..Time::default()
            };
            assert_eq!(time.is_summer(), summer);
        }
    }

    #[test]
    fn every_day_comes_back() {
        for day in 0..200_000 {
            let seconds = day * DAY + day % DAY;
            let time = Time::from_unix_seconds(seconds).unwrap();
            assert_eq!(time.unix_seconds(), Some(seconds));
        }
    }

    #[test]
    fn what_is_no_time_has_no_seconds() {
        for bad in [
            time(0, 0, 0, [0, 0, 0]),
            time(1969, 12, 31, [0, 0, 0]),
            time(2023, 2, 29, [0, 0, 0]),
            time(2023, 13, 1, [0, 0, 0]),
            time(2023, 1, 1, [24, 0, 0]),
            time(2023, 1, 1, [0, 0, 60]),
        ] {
            assert_eq!(bad.unix_seconds(), None, "{bad:?}");
        }
    }
}
