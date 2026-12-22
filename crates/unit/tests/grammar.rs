//! The formats of unit files, as systemd.syntax(7), systemd.time(7),
//! systemd.unit(5), systemd.service(5) and systemd.exec(5) describe them.
//! The tables follow the examples of those pages.

mod common;

use common::host;
use unit::calendar::Calendar;
use unit::file;
use unit::name::{escape, escape_path, unescape, unescape_path, Kind, Name};
use unit::specifier::{Context, Error};
use unit::value::{self, span, Exit, ExitSet, DAY, HOUR, INFINITY, MINUTE, MSEC, SEC};
use unit::words::{self, Environment};
use unit::zone::{Zone, Zones};

#[test]
fn files_have_sections_continuations_and_comments() {
    let text = "# a comment\n; another\n[Section A]\nKeyOne=value 1\nKeyTwo=value 2\n\n\
                [Section B]\nSetting=\"something\" \"some thing\" \"…\"\nKeyTwo=value 2 \\\n       \
                value 2 continued\n\n[Section C]\nKeyThree=value 3\\\n# this line is ignored\n\
                ; this line is ignored too\n       value 3 continued\nEmpty=\n  Spaced  =  kept x  \n";
    let (assignments, malformed) = file::parse(text);
    let found: Vec<(&str, &str, &str, usize)> = assignments
        .iter()
        .map(|it| {
            (
                it.section.as_str(),
                it.key.as_str(),
                it.value.as_str(),
                it.line,
            )
        })
        .collect();
    assert_eq!(
        found,
        [
            ("Section A", "KeyOne", "value 1", 4),
            ("Section A", "KeyTwo", "value 2", 5),
            (
                "Section B",
                "Setting",
                "\"something\" \"some thing\" \"…\"",
                8
            ),
            (
                "Section B",
                "KeyTwo",
                "value 2         value 2 continued",
                9
            ),
            (
                "Section C",
                "KeyThree",
                "value 3        value 3 continued",
                13
            ),
            ("Section C", "Empty", "", 17),
            ("Section C", "Spaced", "kept x", 18),
        ]
    );
    assert!(malformed.is_empty());
    let (assignments, malformed) = file::parse("before=1\n[Open\n[A]\nno equals\nkey=\n=x\n");
    assert_eq!(assignments.len(), 1);
    assert_eq!(malformed.len(), 4);
}

#[test]
fn words_split_at_whitespace_outside_quotes() {
    for (text, expected) in [
        ("a b\tc", vec!["a", "b", "c"]),
        ("  a   b  ", vec!["a", "b"]),
        ("", vec![]),
        ("'a b' \"c d\"", vec!["a b", "c d"]),
        ("a'b c'd", vec!["ab cd"]),
        ("\"\" ''", vec!["", ""]),
        ("\"it's\" '\"'", vec!["it's", "\""]),
        (
            r"a\x20b \101 \u00e9 \U0001f600",
            vec!["a b", "A", "é", "😀"],
        ),
        (
            r#"\a\b\f\n\r\t\v\\\"\'\s"#,
            vec!["\x07\x08\x0c\n\r\t\x0b\\\"' "],
        ),
        (r"\;", vec![";"]),
    ] {
        let expected: Vec<String> = expected.into_iter().map(str::to_string).collect();
        assert_eq!(words::split(text), Ok(expected), "{text}");
    }
    for text in ["'open", "\"open", "'a' \"b"] {
        assert_eq!(
            words::split(text),
            Err(words::Error::UnbalancedQuotes),
            "{text}"
        );
    }
    for text in [r"\q", r"\x2", r"\xzz", r"\400", r"\u12", "\\"] {
        assert_eq!(words::split(text), Err(words::Error::BadEscape), "{text}");
    }
}

#[test]
fn arguments_expand_variables() {
    // The examples of "Command lines" in systemd.service(5).
    let environment = |variables: &[(&str, &str)]| -> Environment {
        let owned = |(name, value): &(&str, &str)| (name.to_string(), value.to_string());
        variables.iter().map(owned).collect()
    };
    let expand = |line: &str, environment: &Environment| {
        let arguments = words::split(line).expect("the line is well formed");
        words::expand_arguments(&arguments, environment)
    };
    let all = environment(&[("ONE", "one"), ("TWO", "two two")]);
    let (words, unset) = expand("echo $ONE $TWO ${TWO}", &all);
    assert_eq!(words, ["echo", "one", "two", "two", "two two"]);
    assert!(unset.is_empty());
    let quoted = environment(&[("ONE", "'one'"), ("TWO", "'two two' too"), ("THREE", "")]);
    let (words, _) = expand("/bin/echo ${ONE} ${TWO} ${THREE}", &quoted);
    assert_eq!(words, ["/bin/echo", "'one'", "'two two' too", ""]);
    let (words, _) = expand("/bin/echo $ONE $TWO $THREE", &quoted);
    assert_eq!(words, ["/bin/echo", "one", "two two", "too"]);
    let (words, unset) = expand("a$ONE x${ONE}y $$ONE $$ $NONE ${NONE}z $1 a$", &all);
    assert_eq!(words, ["a$ONE", "xoney", "$ONE", "$", "z", "$1", "a$"]);
    assert_eq!(unset, ["NONE", "NONE"]);
}

#[test]
fn environment_files() {
    let text = "# comment\n; comment\\\nstill\nA=1\n B = two words  \nC='single \\n $x'\n\
                D=\"double \\\" \\$ \\n\"\nE=joined\\\nline\nF=\nno assignment\n1G=x\nH=a'b c'd\n\
                I=\"many\nlines\"\n";
    let owned: Vec<(String, String)> = words::environment_file(text);
    let found: Vec<(&str, &str)> = owned
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    assert_eq!(
        found,
        [
            ("A", "1"),
            ("B", "two words"),
            ("C", "single \\n $x"),
            ("D", "double \" $ \\n"),
            ("E", "joinedline"),
            ("F", ""),
            ("H", "ab cd"),
            ("I", "many\nlines"),
        ]
    );
}

#[test]
fn every_specifier() {
    let host = host();
    let name = Name::new("foo-bar@a-b\\x2dc.service");
    let context = Context {
        host: &host,
        name: &name,
        source: "/etc/systemd/system/foo-bar@.service",
    };
    for (specifier, expected) in [
        ("%a", "x86-64"),
        ("%A", "33"),
        ("%b", "0123456789abcdef0123456789abcdef"),
        ("%B", "26.05.1"),
        ("%C", "/var/cache"),
        ("%d", "/run/credentials/foo-bar@a-b\\x2dc.service"),
        ("%D", "/usr/share"),
        ("%E", "/etc"),
        ("%f", "/a/b-c"),
        ("%g", "root"),
        ("%G", "0"),
        ("%h", "/root"),
        ("%H", "box.example.org"),
        ("%i", "a-b\\x2dc"),
        ("%I", "a/b-c"),
        ("%j", "bar"),
        ("%J", "bar"),
        ("%l", "box"),
        ("%L", "/var/log"),
        ("%m", "fedcba9876543210fedcba9876543210"),
        ("%M", "img"),
        ("%n", "foo-bar@a-b\\x2dc.service"),
        ("%N", "foo-bar@a-b\\x2dc"),
        ("%o", "nixos"),
        ("%p", "foo-bar"),
        ("%P", "foo/bar"),
        ("%q", "A Box"),
        ("%s", "/bin/sh"),
        ("%S", "/var/lib"),
        ("%t", "/run"),
        ("%T", "/tmp"),
        ("%u", "root"),
        ("%U", "0"),
        ("%v", "6.1.0"),
        ("%V", "/var/tmp"),
        ("%w", "26.05"),
        ("%W", "server"),
        ("%y", "/etc/systemd/system/foo-bar@.service"),
        ("%Y", "/etc/systemd/system"),
        ("%%", "%"),
        ("100%% of %p@%i", "100% of foo-bar@a-b\\x2dc"),
    ] {
        assert_eq!(
            context.expand(specifier).as_deref(),
            Ok(expected),
            "{specifier}"
        );
    }
    // What begins no specifier stays.
    assert_eq!(context.expand("50%").as_deref(), Ok("50%"));
    assert_eq!(context.expand("50%, %p").as_deref(), Ok("50%, foo-bar"));
    assert_eq!(context.expand("%k"), Err(Error::Unknown('k')));
    let plain = Name::new("some-dir.service");
    let context = Context {
        name: &plain,
        ..context
    };
    assert_eq!(context.expand("%i|%I|%f").as_deref(), Ok("||/some/dir"));
    let broken = Name::new("a@b\\x2.service");
    let context = Context {
        name: &broken,
        ..context
    };
    assert_eq!(context.expand("%I"), Err(Error::Unresolved('I')));
}

#[test]
fn names_have_a_prefix_an_instance_and_a_type() {
    let name = Name::new("getty@tty1.service");
    assert_eq!((name.prefix(), name.instance()), ("getty", Some("tty1")));
    assert_eq!(name.kind(), Kind::Service);
    assert_eq!(name.template(), Some(Name::new("getty@.service")));
    let template = Name::new("getty@.service");
    assert!(template.is_template() && !name.is_template());
    assert_eq!(
        template.with_instance("tty2"),
        Some(Name::new("getty@tty2.service"))
    );
    assert_eq!(name.with_kind(Kind::Socket), Name::new("getty@tty1.socket"));
    let long = format!("{}.service", "a".repeat(300));
    for bad in [
        "",
        "a",
        "a.b",
        ".service",
        "a b.service",
        "a/b.service",
        "@a.service",
        &long,
    ] {
        assert_eq!(Name::parse(bad), None, "{bad}");
    }
    for good in [
        "-.mount",
        "dev-hda3.swap",
        "a:b_c.d\\x2d@x.service",
        "a@b@c.service",
    ] {
        assert!(Name::parse(good).is_some(), "{good}");
    }
}

#[test]
fn escaping_goes_both_ways() {
    for (text, escaped) in [
        ("Hallöchen, Meister", "Hall\\xc3\\xb6chen\\x2c\\x20Meister"),
        ("foo/bar", "foo-bar"),
        (".hidden", "\\x2ehidden"),
        ("a-b", "a\\x2db"),
        ("a.b:c_d", "a.b:c_d"),
    ] {
        assert_eq!(escape(text), escaped);
        assert_eq!(unescape(escaped).as_deref(), Some(text));
    }
    for (path, escaped, back) in [
        ("/", "-", "/"),
        (
            "/tmp//waldi/foobar/",
            "tmp-waldi-foobar",
            "/tmp/waldi/foobar",
        ),
        (
            "/dev/disk/by-id/x",
            "dev-disk-by\\x2did-x",
            "/dev/disk/by-id/x",
        ),
    ] {
        assert_eq!(escape_path(path).as_deref(), Some(escaped));
        assert_eq!(unescape_path(escaped).as_deref(), Some(back));
    }
    assert_eq!(escape_path("/a/../b"), None);
    assert_eq!(unescape("a\\x2"), None);
    assert_eq!(
        Name::from_path("/srv/www", Kind::Mount),
        Some(Name::new("srv-www.mount"))
    );
    assert_eq!(
        Name::new("srv-www.mount").path().as_deref(),
        Some("/srv/www")
    );
}

#[test]
fn spans() {
    for (text, expected) in [
        ("2 h", 2 * HOUR),
        ("2hours", 2 * HOUR),
        ("48hr", 48 * HOUR),
        ("1y 12month", (31_557_600 + 12 * 2_629_800) * SEC),
        ("55s500ms", 55 * SEC + 500 * MSEC),
        ("300ms20s 5day", 300 * MSEC + 20 * SEC + 5 * DAY),
        ("5", 5 * SEC),
        ("5min 20s", 5 * MINUTE + 20 * SEC),
        ("1.5h", 90 * MINUTE),
        (".5s", 500 * MSEC),
        ("7usec", 7),
        ("2w", 14 * DAY),
        ("0", 0),
        ("infinity", INFINITY),
    ] {
        assert_eq!(span(text), Some(expected), "{text}");
    }
    for text in ["", "s", "5 parsecs", "-5", "5s x", "1.2.3"] {
        assert_eq!(span(text), None, "{text}");
    }
    for (value, expected) in [
        (90 * SEC, "1min 30s"),
        (100 * MSEC, "100ms"),
        (0, "0"),
        (INFINITY, "infinity"),
        (DAY + 3, "1d 3us"),
    ] {
        assert_eq!(value::format_span(value), expected);
    }
}

#[test]
fn scalars() {
    for text in ["1", "yes", "y", "true", "t", "on", "Yes", "TRUE"] {
        assert_eq!(value::boolean(text), Some(true));
    }
    for text in ["0", "no", "n", "false", "f", "off"] {
        assert_eq!(value::boolean(text), Some(false));
    }
    assert_eq!(value::boolean("maybe"), None);
    for (text, bytes) in [
        ("4096", 4096),
        ("4K", 4096),
        ("2M", 2 << 20),
        ("1G", 1 << 30),
    ] {
        assert_eq!(value::size(text), Some(bytes));
    }
    assert_eq!(value::size("infinity"), Some(INFINITY));
    assert_eq!(value::size("4Q"), None);
    assert_eq!(value::mode("0750"), Some(0o750));
    assert_eq!(value::mode("778"), None);
    for (text, signal) in [
        ("SIGTERM", 15),
        ("TERM", 15),
        ("9", 9),
        ("SIGRTMIN+3", 37),
        ("RTMAX-1", 63),
        ("SIGRTMIN", 34),
    ] {
        assert_eq!(value::signal(text), Some(signal), "{text}");
    }
    for text in ["SIGNOPE", "0", "65", "RTMIN+40"] {
        assert_eq!(value::signal(text), None, "{text}");
    }
}

#[test]
fn exit_statuses_by_number_and_name() {
    let mut set = ExitSet::default();
    assert!(set.assign("TEMPFAIL 250 SIGKILL").is_empty());
    assert!(Exit::Status(75).is_in(&set) && Exit::Status(250).is_in(&set));
    let killed = Exit::Signal {
        signal: 9,
        core: false,
    };
    assert!(killed.is_in(&set) && !Exit::Status(9).is_in(&set));
    assert_eq!(set.assign("NOPE 256 1"), ["NOPE", "256"]);
    set.assign("");
    assert_eq!(set, ExitSet::default());
    assert_eq!(
        Exit::Status(203).to_string(),
        "code=exited, status=203/EXEC"
    );
    assert_eq!(killed.to_string(), "code=killed, status=9/KILL");
}

/// Days since the epoch of a date, the slow way.
fn at(year: i64, month: u32, day: u32, time: i64) -> i64 {
    let days = (0..80_000)
        .find(|days| unit::zone::civil(*days) == (year, month, day))
        .expect("a date");
    days * 86_400 + time
}

#[test]
fn calendar_expressions() {
    // From Tuesday 2026-12-15 10:20:30.
    let now = at(2026, 12, 15, 37_230);
    let zone = Zone::utc();
    let zones = Zones::default();
    assert_eq!(zone.timestamp(now), "2026-12-15 10:20:30 UTC");
    for (text, expected) in [
        ("minutely", at(2026, 12, 15, 37_260)),
        ("hourly", at(2026, 12, 15, 39_600)),
        ("daily", at(2026, 12, 16, 0)),
        ("weekly", at(2026, 12, 21, 0)),
        ("monthly", at(2027, 1, 1, 0)),
        ("quarterly", at(2027, 1, 1, 0)),
        ("semiannually", at(2027, 1, 1, 0)),
        ("yearly", at(2027, 1, 1, 0)),
        ("Sat,Thu,Mon..Wed,Sat..Sun", at(2026, 12, 16, 0)),
        ("Mon,Sun 2012..2027-*-* 2,1:23", at(2026, 12, 20, 4_980)),
        ("Wed *-1", at(2027, 9, 1, 0)),
        ("Wed..Wed,Wed *-1", at(2027, 9, 1, 0)),
        ("Wed, 17:48", at(2026, 12, 16, 64_080)),
        ("10-15", at(2027, 10, 15, 0)),
        ("monday *-12-* 17:00", at(2026, 12, 21, 61_200)),
        ("Mon,Fri *-*-3,1,2 *:30:45", at(2027, 1, 1, 1_845)),
        ("12,14,13,12:20,10,30", at(2026, 12, 15, 43_800)),
        ("12..14:10,20,30", at(2026, 12, 15, 43_800)),
        ("03-05 08:05:40", at(2027, 3, 5, 29_140)),
        ("08:05:40", at(2026, 12, 16, 29_140)),
        ("05:40", at(2026, 12, 16, 20_400)),
        ("Sat,Sun 12-05 08:05:40", at(2027, 12, 5, 29_140)),
        ("2027-03-05", at(2027, 3, 5, 0)),
        ("*-02-29", at(2028, 2, 29, 0)),
        ("*-*~01", at(2026, 12, 31, 0)),
        ("*:0/15", at(2026, 12, 15, 37_800)),
        ("*-*-* 00:00:00 UTC", at(2026, 12, 16, 0)),
        ("@1800000000", 1_800_000_000),
    ] {
        let next = Calendar::parse(text, &zones)
            .unwrap_or_else(|| panic!("{text}"))
            .next(now, &zone);
        let shown = next.map(|at| zone.timestamp(at));
        assert_eq!(shown, Some(zone.timestamp(expected)), "{text}");
    }
    for past in ["2003-03-05", "@1395716396"] {
        let next = Calendar::parse(past, &zones).map(|it| it.next(now, &zone));
        assert_eq!(next, Some(None), "{past}");
    }
    for text in [
        "",
        "sometimes",
        "25:00",
        "*-13-01",
        "12:60",
        "*-*-* 1:2:3:4",
        "daily x",
        "@",
        "@x",
        "@1800000000 12:00",
    ] {
        assert_eq!(Calendar::parse(text, &zones), None, "{text}");
    }
}
