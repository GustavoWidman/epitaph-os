//! FAT timestamps use the Gregorian calendar, local to the volume. Use UTC
//! so the same disk always yields the same timestamps on every machine.

const EPOCH: i64 = 315532800;
fn days(year: i64, month: i64) -> i64 {
    match month {
        2 if year % 4 == 0 && year != 2100 => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

pub fn encode(seconds: i64) -> (u16, u16) {
    let delta = seconds.clamp(EPOCH, 4354819199) - EPOCH;
    let mut left = delta / 86400;
    let mut year = 1980;
    let mut month = 1;
    while left >= days(year, month) {
        left -= days(year, month);
        month += 1;
        if month == 13 {
            month = 1;
            year += 1;
        }
    }
    let date = ((year - 1980) << 9) | (month << 5) | (left + 1);
    let time = ((delta / 3600 % 24) << 11) | ((delta / 60 % 60) << 5) | (delta % 60 / 2);
    (date as u16, time as u16)
}

pub fn decode(date: u16, time: u16) -> i64 {
    let year = 1980 + i64::from(date >> 9);
    let month = i64::from(date >> 5 & 15);
    let day = i64::from(date & 31);
    if !(1..=12).contains(&month) || !(1..=days(year, month)).contains(&day) {
        return 0;
    }
    let before = (1980..year).map(|y| 337 + days(y, 2)).sum::<i64>();
    let elapsed = before + (1..month).map(|m| days(year, m)).sum::<i64>() + day - 1;
    EPOCH
        + elapsed * 86400
        + i64::from(time >> 11) * 3600
        + i64::from(time >> 5 & 63) * 60
        + i64::from(time & 31) * 2
}
