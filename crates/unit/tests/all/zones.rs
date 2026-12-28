//! Calendars on the clocks of time zones. The expected times are those of
//! systemd's own tests where they have the case.

use std::cell::Cell;

use crate::common::host;
use crate::common::world::World;
use unit::calendar::Calendar;
use unit::journalctl;
use unit::load::Loader;
use unit::manager::{Event, Manager};
use unit::specifier::Host;
use unit::value::SEC;
use unit::zone::{days, is_hardware_clock_local, Reading, Zone, Zones};

const BERLIN: &str = "CET-1CEST,M3.5.0,M10.5.0/3";

/// A file of the zone database that has nothing but a rule.
fn file(rule: &str) -> Vec<u8> {
    let block = [
        b"TZif2".as_slice(),
        &[0; 15],
        &[0; 16],
        // One setting, and a name of four bytes with its end.
        &[0, 0, 0, 1, 0, 0, 0, 4],
        &[0; 6],
        b"UTC\0",
    ]
    .concat();
    [&block, &block, b"\n".as_slice(), rule.as_bytes(), b"\n"].concat()
}

fn rule(name: &str) -> Option<&'static str> {
    Some(match name {
        "Europe/Berlin" => BERLIN,
        "Europe/Helsinki" => "EET-2EEST,M3.5.0/3,M10.5.0/4",
        "Europe/Dublin" => "IST-1GMT0,M10.5.0,M3.5.0/1",
        "Pacific/Auckland" => "NZST-12NZDT,M9.5.0,M4.1.0/3",
        "America/Sao_Paulo" => "<-03>3",
        _ => return None,
    })
}

/// A machine in Berlin.
fn zones() -> Zones {
    Zones::new(|name| rule(name.unwrap_or("Europe/Berlin")).map(file))
}

fn next(zone: &str, text: &str, after: i64) -> Option<i64> {
    let local = Zone::from_rule(zone).expect(zone);
    Calendar::parse(text, &zones())
        .expect(text)
        .next(after, &local)
}

#[test]
fn calendars_go_by_the_zone_they_name_or_the_local_one() {
    let helsinki = rule("Europe/Helsinki").expect("a rule");
    for (zone, text, after, expected) in [
        ("UTC0", "2016-03-27 03:17:00", 12345, Some(1_459_048_620)),
        (BERLIN, "2016-03-27 03:17:00", 12345, Some(1_459_041_420)),
        // The clocks go from 03:00 to 04:00.
        (helsinki, "2016-03-27 03:17:00", 12345, None),
        (
            helsinki,
            "2016-03-27 03:17:00 UTC",
            12345,
            Some(1_459_048_620),
        ),
        (BERLIN, "Sun 16:00:00", 1_456_041_600, Some(1_456_066_800)),
        (BERLIN, "*-04-31", 12345, None),
        ("UTC0", "2016-02~01 UTC", 12345, Some(1_456_704_000)),
        (BERLIN, "daily UTC", 1_456_041_600, Some(1_456_099_200)),
        ("UTC0", "2017-05~07/3", 1_495_756_800, Some(1_495_929_600)),
        ("UTC0", "Mon 2017-05~01..07 UTC", 12345, Some(1_496_016_000)),
        ("UTC0", "Mon 2017-05~07/1 UTC", 12345, Some(1_496_016_000)),
        (
            "UTC0",
            "*-*-01/5 04:00:00 UTC",
            1_646_010_000,
            Some(1_646_107_200),
        ),
        (
            "UTC0",
            "*-01/7-01 04:00:00 UTC",
            1_664_607_600,
            Some(1_672_545_600),
        ),
        (
            "UTC0",
            "*-*-1/11 23:00:00 UTC",
            1_763_938_800,
            Some(1_764_630_000),
        ),
        (
            helsinki,
            "2017-09-09 20:42:00 Pacific/Auckland",
            12345,
            Some(1_504_946_520),
        ),
        (
            "UTC0",
            "2017-09-24 03:30:00 Pacific/Auckland",
            12345,
            Some(1_506_177_000),
        ),
        ("UTC0", "2017-09-24 02:30:00 Pacific/Auckland", 12345, None),
        // A time that comes twice, and the one an hour later.
        (
            "UTC0",
            "2017-04-02 02:30:00 Pacific/Auckland",
            12345,
            Some(1_491_053_400),
        ),
        (
            "UTC0",
            "2017-04-02 02:30:00 Pacific/Auckland",
            1_491_053_400,
            None,
        ),
        (
            "UTC0",
            "2017-04-02 03:30:00 Pacific/Auckland",
            12345,
            Some(1_491_060_600),
        ),
        // Berlin is on summer time in July. A calendar that asks for winter
        // time then has ended.
        (BERLIN, "12:00 CET", 1_767_225_600, Some(1_767_265_200)),
        (BERLIN, "12:00 CET", 1_782_864_000, None),
        (BERLIN, "12:00 CEST", 1_782_864_000, Some(1_782_900_000)),
        // Nor does summer time come where there is none any more.
        ("<-03>3", "12:00 CEST", 1_782_864_000, None),
        // Winter time is the one with the flag of summer time.
        (
            "UTC0",
            "Sun *-*-* 01:00:00 Europe/Dublin",
            1_616_412_478,
            Some(1_617_494_400),
        ),
        (
            "IST-1GMT-0,M10.5.0/1,M3.5.0/1",
            "hourly",
            1_743_292_800,
            Some(1_743_296_400),
        ),
    ] {
        assert_eq!(next(zone, text, after), expected, "{text} in {zone}");
    }
}

/// At 02:30 CET, an hour after 02:30 CEST, the last 02:45 CEST has been. What
/// comes later that day is on CET.
#[test]
fn a_calendar_on_summer_time_ends_as_the_clocks_are_put_back() {
    for (text, after, expected) in [
        ("*:45 CEST", 1_792_888_200, Some(1_792_889_100)),
        ("*:45 CEST", 1_792_891_800, None),
        ("1..3:0:30 CEST", 1_792_892_713, None),
    ] {
        assert_eq!(next(BERLIN, text, after), expected, "{text} after {after}");
    }
}

/// On the Chatham Islands the clocks go from 02:45 to 03:45, so the hour that
/// has the first time after that began in what they skip.
#[test]
fn a_calendar_goes_on_after_clocks_that_skip_to_the_middle_of_an_hour() {
    let chatham = "<+1245>-12:45<+1345>,M9.5.0/2:45,M4.1.0/3:45";
    let at = next(chatham, "1..3:45:30", 1_790_427_700);
    assert_eq!(at, Some(1_790_431_230));
}

/// Dublin has the flag of summer time in winter. The hour that the clocks skip
/// there takes nothing with it of the rest of the day.
#[test]
fn a_calendar_goes_on_after_clocks_that_leave_summer_time_forward() {
    let dublin = "IST-1GMT0,M10.5.0,M3.5.0/1";
    let at = next(dublin, "1..3:45", 1_806_186_868);
    assert_eq!(at, Some(1_806_198_300));
}

/// What a calendar gives is later than the time it is asked about, on it, and
/// the first such. Most of the times are close to a change of the clocks.
#[test]
fn calendars_find_the_first_match_around_a_change_of_the_clocks() {
    const ROUNDS: usize = 3000;
    /// How far each round looks for a match that was left out.
    const MINUTES: i64 = 5 * 60;
    /// The names are those of standard and of summer time, if both have one.
    const ZONES: [(&str, [&str; 2]); 8] = [
        (BERLIN, [" CET", " CEST"]),
        ("EST5EDT,M3.2.0,M11.1.0", [" EST", " EDT"]),
        ("EET-2EEST,M3.5.0/0,M10.5.0/0", [" EET", " EEST"]),
        ("<+1030>-10:30<+11>-11,M10.1.0,M4.1.0", ["", ""]),
        ("<-02>2<-01>,M3.5.0/-1,M10.5.0/0", ["", ""]),
        ("<+1245>-12:45<+1345>,M9.5.0/2:45,M4.1.0/3:45", ["", ""]),
        ("IST-1GMT0,M10.5.0,M3.5.0/1", ["", ""]),
        ("<-03>3", ["", ""]),
    ];
    /// Parts of an expression, with what they let through.
    type Days = (&'static str, fn(&Reading) -> bool);
    type Times = (&'static str, fn(i64) -> bool);
    const DAYS: [Days; 4] = [
        ("", |_| true),
        ("Sun ", |now| weekday(now) == 6),
        ("Sat,Mon ", |now| [0, 5].contains(&weekday(now))),
        ("*-*-8..31 ", |now| now.day >= 8),
    ];
    const HOURS: [Times; 6] = [
        ("*", |_| true),
        ("0", |hour| hour == 0),
        ("2", |hour| hour == 2),
        ("1..3", |hour| (1..=3).contains(&hour)),
        ("0/2", |hour| hour % 2 == 0),
        ("23", |hour| hour == 23),
    ];
    const MINUTE: [Times; 4] = [
        ("*", |_| true),
        ("0", |minute| minute == 0),
        ("45", |minute| minute == 45),
        ("0/20", |minute| minute % 20 == 0),
    ];
    thread_local!(static LOCAL: Cell<&'static str> = const { Cell::new(BERLIN) });

    let mut state = 1_u64;
    let mut below = |end: usize| {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        (state >> 33) as usize % end
    };
    let mut found = 0;
    for _ in 0..ROUNDS {
        let (rule, names) = ZONES[below(ZONES.len())];
        LOCAL.set(rule);
        let zones = Zones::new(|name| name.is_none().then(|| file(LOCAL.get())));
        let zone = zones.local();
        let (kind, name) = match below(3) {
            0 => (None, ""),
            summer => (Some(summer == 2), names[summer - 1]),
        };
        let kind = kind.filter(|_| !name.is_empty());
        let (day, is_day) = DAYS[below(DAYS.len())];
        let (hour, is_hour) = HOURS[below(HOURS.len())];
        let (minute, is_minute) = MINUTE[below(MINUTE.len())];
        let second = [0, 30][below(2)];
        let text = format!("{day}{hour}:{minute}:{second}{name}");
        let holds = |at: i64| {
            let now = zone.reading(at);
            now.second == second
                && is_minute(now.minute)
                && is_hour(now.hour)
                && is_day(&now)
                && kind.is_none_or(|summer| zone.at(at).summer == summer)
        };

        // Somewhere in 2026, or up to three hours from the next change.
        let mut after = 1_767_225_600 + below(365 * 86400) as i64;
        let offset = |at: i64| zone.at(at).offset;
        let days = (after..after + 366 * 86400).step_by(86400);
        let day = days.into_iter().find(|day| offset(*day) != offset(after));
        if let Some(day) = day.filter(|_| below(8) != 0) {
            let (mut low, mut high) = (day - 86400, day);
            while high - low > 1 {
                let middle = (low + high) / 2;
                match offset(middle) == offset(low) {
                    true => low = middle,
                    false => high = middle,
                }
            }
            after = high - 3 * 3600 + below(6 * 3600) as i64;
        }

        let calendar = Calendar::parse(&text, &zones).expect(&text);
        let at = calendar.next(after, zone);
        let what = format!("{text} after {} in {rule}", zone.timestamp(after));
        if let Some(at) = at {
            found += 1;
            assert!(at > after, "{what} is {}", zone.timestamp(at));
            assert!(holds(at), "{what} is {}", zone.timestamp(at));
        }
        // One that names a kind of time ends with it, and has not begun before.
        if at.is_none() && kind.is_some_and(|summer| zone.at(after).summer != summer) {
            continue;
        }
        let end = at.unwrap_or(i64::MAX);
        let first = after - after.rem_euclid(60) + second;
        for between in (first..).step_by(60).take(MINUTES as usize) {
            // A time that the clocks show again does not come again.
            let is_again = zone.reading(between) <= zone.reading(after);
            if between > after && between < end && !is_again {
                assert!(!holds(between), "{what} is not {between}, but {at:?}");
            }
        }
    }
    assert!(found > ROUNDS / 2, "only {found} calendars had a match");
}

/// The days from Monday on.
fn weekday(now: &Reading) -> i64 {
    (days(now.year, now.month as u32, now.day as u32) + 3).rem_euclid(7)
}

/// The pairs of systemd's test-calendarspec.c that use what is parsed here.
#[test]
fn calendars_have_a_normal_form() {
    let zones = zones();
    let zone = zones.local();
    for (text, normal) in [
        (
            "Sat,Thu,Mon..Wed,Sat..Sun",
            "Mon..Thu,Sat,Sun *-*-* 00:00:00",
        ),
        ("Mon,Sun 2012-*-* 2,1:23", "Mon,Sun 2012-*-* 01,02:23:00"),
        ("Wed..Wed,Wed *-1", "Wed *-*-01 00:00:00"),
        ("Wed, 17:48", "Wed *-*-* 17:48:00"),
        (
            "Wed..Sat,Tue 2012-10-15 1:2:3",
            "Tue..Sat 2012-10-15 01:02:03",
        ),
        ("10-15", "*-10-15 00:00:00"),
        ("Mon,Fri *-*-3,1,2 *:30:45", "Mon,Fri *-*-01,02,03 *:30:45"),
        ("12,14,13,12:20,10,30", "*-*-* 12,13,14:10,20,30:00"),
        ("mon,fri *-1/2-1,3 *:30:45", "Mon,Fri *-01/2-01,03 *:30:45"),
        ("hourly", "*-*-* *:00:00"),
        ("weekly", "Mon *-*-* 00:00:00"),
        ("minutely", "*-*-* *:*:00"),
        ("@1395716396", "2014-03-25 02:59:56 UTC"),
        ("quarterly", "*-01,04,07,10-01 00:00:00"),
        ("*:2/3", "*-*-* *:02/3:00"),
        ("2015-10-25 01:00:00 uTc", "2015-10-25 01:00:00 UTC"),
        (
            "weekly Pacific/Auckland",
            "Mon *-*-* 00:00:00 Pacific/Auckland",
        ),
        ("12:00 cest", "*-*-* 12:00:00 CEST"),
        ("1..3-1..3 1..3:1..3", "*-01..03-01..03 01..03:01..03:00"),
        ("00:00:01/2,02..03", "*-*-* 00:00:01/2,02..03"),
        ("*:4,30:0/1,3,5", "*-*-* *:04,30:*"),
        ("*-*~05,3", "*-*~03,05 00:00:00"),
        ("*-*~* 00:00:00", "*-*-* 00:00:00"),
        ("*:*:*", "*-*-* *:*:*"),
        ("*:20..39/5", "*-*-* *:20..35/5:00"),
        ("00:00:20..40/1", "*-*-* 00:00:20..40"),
        ("*~03/1,03..05", "*-*~03/1,03..05 00:00:00"),
        ("*:05..05", "*-*-* *:05:00"),
        ("*:05..10/6", "*-*-* *:05:00"),
    ] {
        let calendar = Calendar::parse(text, &zones).unwrap_or_else(|| panic!("{text}"));
        assert_eq!(calendar.text(zone), normal, "{text}");
        let again = Calendar::parse(normal, &zones).unwrap_or_else(|| panic!("{normal}"));
        assert_eq!(again.text(zone), normal, "{normal}");
    }
}

#[test]
fn only_known_zones_end_a_calendar() {
    let zones = zones();
    for (text, is_known) in [
        ("daily", true),
        ("12:00 utc", true),
        ("12:00 cest", true),
        ("Mon *-*-* 12:00 America/Sao_Paulo", true),
        ("UTC", false),
        ("Europe/Berlin", false),
        ("12:00 EST", false),
        ("12:00 Europe/Atlantis", false),
        ("12:00 ../Europe/Berlin", false),
        ("12:00 /Europe/Berlin", false),
        ("12:00 UTC UTC", false),
    ] {
        assert_eq!(Calendar::parse(text, &zones).is_some(), is_known, "{text}");
    }
}

#[test]
fn a_hardware_clock_in_local_time_is_minutes_west_of_utc() {
    for (adjtime, is_local) in [
        ("0.0 0 0\n0\nLOCAL\n", true),
        ("0.0 0 0\n0\nLOCAL", true),
        ("0.0 0 0\n0\nUTC\n", false),
        ("0.0 0 0\n0\n", false),
        ("LOCAL\n", false),
        ("", false),
    ] {
        assert_eq!(is_hardware_clock_local(adjtime), is_local, "{adjtime:?}");
    }
    let berlin = Zone::from_rule(BERLIN).unwrap();
    // January and July of 2026.
    assert_eq!(berlin.minutes_west(1_767_225_600), -60);
    assert_eq!(berlin.minutes_west(1_782_864_000), -120);
    let half = Zone::from_rule("NST3:30").unwrap();
    assert_eq!(half.minutes_west(0), 210);
    assert_eq!(Zone::utc().minutes_west(0), 0);
}

#[test]
fn zone_files_that_make_no_sense_are_refused() {
    let whole = file(BERLIN);
    assert!(Zone::parse(&whole).is_some());
    for length in 0..whole.len() {
        assert_eq!(Zone::parse(&whole[..length]), None, "{length} bytes");
    }
    // No count, kind or place in the file may lead outside of it.
    for index in 0..whole.len() {
        for value in [0, 1, 0x7f, 0x80, 0xff] {
            let mut file = whole.clone();
            file[index] = value;
            if let Some(zone) = Zone::parse(&file) {
                zone.at(0);
                zone.at(i64::from(u32::MAX));
            }
        }
    }
    for rule in [
        "CET",
        "CET-1CEST",
        "CET-1CEST,M3.5.0",
        "C-1",
        "CET-1CEST,M13.5.0,M10.5.0",
    ] {
        assert_eq!(Zone::from_rule(rule), None, "{rule}");
    }
}

#[test]
fn a_file_gives_its_changes_and_then_its_rule() {
    let header = |changes: u8, settings: u8, names: u8| {
        // Six counts of four bytes, of which the first three are none.
        let mut block = [b"TZif2".as_slice(), &[0; 15], &[0; 15]].concat();
        block.extend([changes, 0, 0, 0, settings, 0, 0, 0, names]);
        block
    };
    // From two hours behind to one ahead, with a rule of three ahead.
    let file = [
        header(0, 1, 4).as_slice(),
        &[0; 6],
        b"UTC\0",
        &header(1, 2, 8),
        &1_700_000_010_i64.to_be_bytes(),
        &[1],
        &(-7200_i32).to_be_bytes(),
        &[0, 0],
        &3600_i32.to_be_bytes(),
        &[0, 4],
        b"AAA\0BBB\0",
        b"\nCCC-3\n",
    ]
    .concat();
    let zone = Zone::parse(&file).expect("a zone");
    assert_eq!(zone.at(1_700_000_009).name, "AAA");
    // The rule holds from the last change on.
    assert_eq!(zone.at(1_700_000_010).name, "CCC");
    assert_eq!(zone.at(1_700_000_010).offset, 10_800);
}

#[test]
fn times_are_shown_with_the_name_of_their_zone() {
    let zones = zones();
    let show = |at| zones.local().timestamp(at);
    assert_eq!(show(1_459_040_399), "2016-03-27 01:59:59 CET");
    assert_eq!(show(1_459_040_400), "2016-03-27 03:00:00 CEST");
    let sao_paulo = zones.named("America/Sao_Paulo").expect("a zone");
    assert_eq!(sao_paulo.timestamp(0), "1969-12-31 21:00:00 -03");
}

#[test]
fn journalctl_takes_a_time_with_its_weekday_and_zone() {
    let since = |text: &str| {
        let arguments = [format!("--since={text}")];
        let reading = journalctl::Reading::parse(&arguments, "", 0, &zones());
        reading.ok()?.expect("a reading").filter.since
    };
    for (text, expected) in [
        ("2016-03-27 01:59:59", 1_459_040_399),
        ("2016-03-27 01:59:59 UTC", 1_459_043_999),
        ("2016-03-27 01:59:59 CET", 1_459_040_399),
        ("Sun 2016-03-27 01:59:59 CET", 1_459_040_399),
        ("sun 2016-03-27 03:00:00 CEST", 1_459_040_400),
        ("Sun 2016-03-27", 1_459_033_200),
        // The clocks of Berlin show this time twice.
        ("Sun 2016-10-30 02:30:00 CEST", 1_477_787_400),
        ("Sun 2016-10-30 02:30:00 CET", 1_477_791_000),
        ("Thu 1970-01-01 00:00:00 America/Sao_Paulo", 10_800),
    ] {
        assert_eq!(since(text), Some(expected * SEC), "{text}");
    }
    for text in [
        "Mon 2016-03-27 01:59:59 CET",
        "Any 2016-03-27 01:59:59 CET",
        "2016-03-27 01:59:59 Europe/Atlantis",
        "Sun",
        "1970-01-01 00:30:00 CET",
    ] {
        assert_eq!(since(text), None, "{text}");
    }
}

#[test]
fn a_calendar_timer_follows_the_zone_of_the_machine() {
    thread_local!(static LOCAL: Cell<&'static str> = const { Cell::new("Europe/Berlin") });
    let units = [
        (
            "a.timer",
            "[Unit]\nDefaultDependencies=no\n[Timer]\nOnCalendar=12:00",
        ),
        (
            "a.service",
            "[Unit]\nDefaultDependencies=no\n[Service]\nType=oneshot\nExecStart=/true",
        ),
    ];
    let mut world = World::new(&units);
    let host = Host {
        zones: Zones::new(|name| rule(name.unwrap_or(LOCAL.get())).map(file)),
        ..host()
    };
    let paths = unit::load::SEARCH_PATH.map(str::to_string).to_vec();
    let loader = Loader::new(world.tree.clone(), host, paths);
    world.manager = Manager::new(loader, world.clock, 7);
    // It is 09:00 in Berlin, and 05:00 in São Paulo.
    world.start("a.timer");
    world.pass(2.0 * 3600.0);
    LOCAL.set("America/Sao_Paulo");
    world.event(Event::Zone);
    world.pass(2.0 * 3600.0);
    assert_eq!(world.started.len(), 0, "it is noon in Berlin, but not here");
    world.pass(3.0 * 3600.0);
    assert_eq!(world.started.len(), 1);
}
