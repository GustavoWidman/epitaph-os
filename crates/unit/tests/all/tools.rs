//! The log, `systemctl` and `tmpfiles.d`.

use std::rc::Rc;
use unit::notify::{self, Processes};

use crate::common::world::World;
use crate::common::{host, Tree};
use unit::config::exec::{LogRate, LIMITS};
use unit::config::{EmergencyAction, JobMode};
use unit::journal::{
    kernel, matches, native, prefixed, syslog, Attribution, Entry, Fields, Filter, Id, Identity,
    Journal, Lines, Origin, Output, Process, Record, Sender, SourceTime, StreamHeader, Style,
    Transport, LINE_MAX,
};
use unit::journalctl::{refusal, Reading};
use unit::manager::{Action, Clock, Event, JobResult, Pid, Request};
use unit::name::Name;
use unit::system_conf::{Kernel, SystemConf};
use unit::systemctl::{self, Call, DiskUse, Reply, System, Usage};
use unit::tmpfiles::{self, path_matches, Kind, Scope};
use unit::value::{Exit, Usec, DAY, SEC};
use unit::zone::{Zone, Zones};

fn identity() -> Identity {
    let boot = Id::from_bytes([0xab; 16]).unwrap();
    let machine = Id::from_bytes([0xcd; 16]).unwrap();
    Identity::new("box".into(), boot, machine, true)
}

fn entry(unit: &str, priority: u8, message: &str) -> Entry {
    Entry {
        clock: Clock {
            monotonic: 1_500_000,
            // 2026-12-15 04:55:28 UTC
            realtime: 1_797_310_528 * SEC,
        },
        priority,
        unit: Some(unit.into()),
        identifier: Some("prog".into()),
        origin: Origin::Process(Sender {
            pid: 42,
            uid: 12,
            gid: 34,
        }),
        transport: Transport::Stdout,
        message: message.as_bytes().to_vec(),
        ..Default::default()
    }
}

fn messages(journal: &Journal, filter: &Filter, from: u64) -> Vec<String> {
    (from..journal.range().end)
        .filter_map(|number| journal.get(number))
        .filter(|entry| filter.admits(entry))
        .map(|entry| String::from_utf8(entry.message.clone()).unwrap())
        .collect()
}

#[test]
fn startup_filter_preserves_cursors_and_charges_skipped_slots() {
    let mut journal = Journal::new(4096);
    for priority in [6, 2, 7, 3] {
        journal.submit(entry("a.service", priority, "test").into(), |_, _| {});
    }
    let before = journal.bytes();
    journal.retain(|e| e.priority <= 3);
    assert_eq!(journal.range(), 1..4);
    assert_eq!(journal.get(1).unwrap().priority, 2);
    assert!(journal.get(2).is_none());
    assert_eq!(journal.get(3).unwrap().priority, 3);
    assert!(journal.bytes() < before && journal.bytes() > before / 2);
    journal.retain(|_| false);
    assert_eq!(journal.bytes(), 0);
    assert_eq!(journal.range(), 4..4);
    journal.set_default_rate(LogRate {
        interval: SEC,
        burst: 1,
    });
    for _ in 0..2 {
        journal.submit(entry("b.service", 6, "test").into(), |_, _| {});
    }
    assert_eq!(journal.range(), 4..5);
}

#[test]
fn a_busy_console_gets_forwarded_entries_but_no_status_lines() {
    let status = Entry::manager(None, 6, "started".into());
    let unexpected = || panic!("no console ownership check needed");
    assert!(!status.show_on_console(3, false, unexpected));
    assert!(status.show_on_console(6, false, || false));
    assert!(!status.show_on_console(6, false, || true));
    assert!(status.show_on_console(6, true, unexpected));
    assert!(status.show_on_console(3, true, unexpected));

    let output = entry("a.service", 3, "message");
    assert!(!output.show_on_console(6, false, unexpected));
    assert!(output.show_on_console(6, true, unexpected));
    let (_, kernel) = kernel(b"6,1,500,-;message").unwrap();
    assert!(!kernel.show_on_console(6, true, unexpected));
}

#[test]
fn console_lines_are_those_of_journald() {
    let mut sent = entry("a.service", 6, "one\ntwo");
    sent.clock.monotonic = 12 * SEC + 345;
    sent.identifier = Some("cat".into());
    sent.origin = Origin::Unknown;
    assert_eq!(
        sent.console_line(true),
        "[   12.000345] cat: one\r\ntwo\r\n"
    );
    sent.origin = Origin::Process(Sender {
        pid: 42,
        uid: 0,
        gid: 0,
    });
    assert_eq!(sent.console_line(false), "cat[42]: one\r\ntwo\r\n");
    sent.identifier = None;
    assert_eq!(sent.console_line(false), "[42]: one\r\ntwo\r\n");
}

#[test]
fn the_journal_keeps_the_newest_entries_within_its_size() {
    let mut journal = Journal::new(4096);
    for number in 0..100 {
        journal.submit(
            entry("a.service", 6, &format!("{number:0100}")).into(),
            |_, _| {},
        );
    }
    let range = journal.range();
    assert_eq!(range.end, 100);
    assert!((5..40).contains(&(range.end - range.start)), "{range:?}");
    assert!(journal.get(range.start - 1).is_none());
    assert!(journal.get(99).unwrap().message.ends_with(b"99"));
    // One that is too large on its own still is the newest entry.
    journal.submit(
        entry("a.service", 6, &"x".repeat(2 * LINE_MAX)).into(),
        |_, _| {},
    );
    assert_eq!(journal.range(), 100..101);
    assert_eq!(journal.get(100).unwrap().message.len(), LINE_MAX);
}

#[test]
fn a_unit_that_talks_too_much_is_cut_short() {
    let mut journal = Journal::new(1 << 20);
    let (interval, burst) = (2 * SEC, 3);
    journal.set_rate("a.service", LogRate { interval, burst });
    let mut sequences = Vec::new();
    let mut say = |unit: &str, pid: Pid, at: u64, message: &str| {
        let mut entry = entry(unit, 6, message);
        if pid == 1 {
            entry = Entry::manager(entry.unit, 6, message.into());
        }
        entry.clock = Clock {
            monotonic: at * SEC,
            realtime: (at + 1000) * SEC,
        };
        journal.submit(entry.into(), |number, record| {
            sequences.push((number, record.entry.origin))
        });
    };
    for number in 0..5 {
        say("a.service", 42, 10, &format!("a{number}"));
        say("b.service", 43, 10, &format!("b{number}"));
    }
    say("a.service", 1, 10, "the manager's");
    say("a.service", 42, 12, "later");
    assert_eq!(
        sequences.iter().map(|s| s.0).collect::<Vec<_>>(),
        (1..=11).collect::<Vec<_>>()
    );
    assert_eq!(sequences[9], (10, Origin::Manager));
    let all = Filter::default();
    let a = Filter {
        units: vec!["a.service".to_string()],
        ..Filter::default()
    };
    assert_eq!(
        messages(&journal, &a, 0),
        [
            "a0",
            "a1",
            "a2",
            "the manager's",
            "Suppressed 2 messages from a.service",
            "later"
        ]
    );
    assert_eq!(messages(&journal, &all, 0).len(), 11);
}

#[test]
fn a_flood_of_one_priority_leaves_room_for_the_others() {
    let mut journal = Journal::new(1 << 20);
    let (interval, burst) = (30 * SEC, 2);
    journal.set_rate("a.service", LogRate { interval, burst });
    let mut say = |priority: u8, at: u64| {
        let mut entry = entry("a.service", priority, &format!("p{priority}"));
        entry.clock = Clock {
            monotonic: at * SEC,
            realtime: (at + 1000) * SEC,
        };
        journal.submit(entry.into(), |_, _| {});
    };
    for priority in [7, 6, 5, 4, 3, 2, 1, 0] {
        for _ in 0..5 {
            say(priority, 10);
        }
    }
    // Each group tells of its own.
    say(3, 41);
    assert_eq!(
        messages(&journal, &Filter::default(), 0),
        [
            "p7",
            "p7",
            "p6",
            "p6",
            "p4",
            "p4",
            "p3",
            "p3",
            "p2",
            "p2",
            "Suppressed 3 messages from a.service",
            "p3"
        ]
    );
}

#[test]
fn more_records_pass_where_the_files_have_much_room() {
    const MIB: u64 = 1 << 20;
    let passed = |room: u64, burst: u32| {
        let mut journal = Journal::new(1 << 20);
        let interval = 30 * SEC;
        journal.set_rate("a.service", LogRate { interval, burst });
        journal.set_room(room);
        for _ in 0..1000 {
            journal.submit(entry("a.service", 6, "x").into(), |_, _| {});
        }
        journal.range().end
    };
    for (room, expected) in [
        (0, 100),
        (2 * MIB - 1, 100),
        (2 * MIB, 125),
        (16 * MIB, 200),
        (256 * MIB, 300),
        (4096 * MIB - 1, 375),
        (4096 * MIB, 400),
        (MIB * MIB, 600),
    ] {
        assert_eq!(passed(room, 100), expected, "{room}");
    }
    assert_eq!(passed(MIB * MIB, u32::MAX), 1000);
}

#[test]
fn filters_pick_units_priorities_and_the_last_lines() {
    let mut journal = Journal::new(1 << 20);
    for (unit, priority, message) in [
        ("a.service", 6, "a1"),
        ("b.service", 3, "b1"),
        ("a.service", 3, "a2"),
        ("b.service", 7, "b2"),
        ("a.service", 7, "a3"),
    ] {
        journal.submit(entry(unit, priority, message).into(), |_, _| {});
    }
    let filter = |units: &[&str], priorities| Filter {
        units: units.iter().map(|unit| unit.to_string()).collect(),
        priorities,
        ..Filter::default()
    };
    let a = filter(&["a.service"], None);
    assert_eq!(messages(&journal, &a, 0), ["a1", "a2", "a3"]);
    assert_eq!(messages(&journal, &a, journal.tail(&a, 2)), ["a2", "a3"]);
    assert_eq!(
        messages(&journal, &a, journal.tail(&a, 9)),
        ["a1", "a2", "a3"]
    );
    assert!(messages(&journal, &a, journal.tail(&a, 0)).is_empty());
    let errors = filter(&[], Some((0, 3)));
    assert_eq!(messages(&journal, &errors, 0), ["b1", "a2"]);
    let glob = filter(&["b*"], Some((7, 7)));
    assert_eq!(messages(&journal, &glob, 0), ["b2"]);
}

#[test]
fn globs_match_as_the_shell_has_them() {
    for (glob, yes, no) in [
        ("*.service", "a.service", "a.socket"),
        ("a?c", "abc", "ac"),
        ("[a-c]x", "bx", "dx"),
        ("[!a-c]x", "dx", "bx"),
        ("[]]", "]", "["),
        ("a*b*c", "aXbYbZc", "aXbY"),
        ("[", "[", "a"),
        ("", "", "a"),
    ] {
        assert!(matches(glob, yes), "{glob} {yes}");
        assert!(!matches(glob, no), "{glob} {no}");
    }
    assert!(matches("*", ""));
    // Many stars against a long text take no longer than both multiplied.
    assert!(!matches(&"*a".repeat(40), &"a".repeat(39)));
    assert!(!matches(&("*a".repeat(30) + "b"), &"a".repeat(2000)));
}

#[test]
fn entries_print_as_journalctl_prints_them() {
    let print = |output: &str, entry: &Entry| {
        let mut out = String::new();
        let output = Output::parse(output).unwrap();
        output.print(entry, &identity(), 9, false, &mut out);
        out
    };
    let one = entry("a.service", 4, "say \"hi\"\tnow");
    assert_eq!(
        print("short", &one),
        "Dec 15 04:55:28 box prog[42]: say \"hi\"\tnow\n"
    );
    assert_eq!(
        print("short-iso", &one),
        "2026-12-15T04:55:28+00:00 box prog[42]: say \"hi\"\tnow\n"
    );
    assert_eq!(
        print("short-monotonic", &one),
        "[    1.500000] box prog[42]: say \"hi\"\tnow\n"
    );
    assert_eq!(print("cat", &one), "say \"hi\"\tnow\n");
    assert_eq!(
        print("json", &one),
        "{\"__CURSOR\":\"s=abababababababababababababababab;i=a;b=abababababababababababababababab;m=16e360;t=662a4f7929000\",\
         \"__SEQNUM\":\"10\",\"__SEQNUM_ID\":\"abababababababababababababababab\",\
         \"__REALTIME_TIMESTAMP\":\"1797310528000000\",\"__MONOTONIC_TIMESTAMP\":\"1500000\",\
         \"_BOOT_ID\":\"abababababababababababababababab\",\"_MACHINE_ID\":\"cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\",\
         \"_HOSTNAME\":\"box\",\"_RUNTIME_SCOPE\":\"system\",\"_TRANSPORT\":\"stdout\",\
         \"_PID\":\"42\",\"_UID\":\"12\",\"_GID\":\"34\",\"_SYSTEMD_UNIT\":\"a.service\",\
         \"PRIORITY\":\"4\",\"SYSLOG_IDENTIFIER\":\"prog\",\"MESSAGE\":\"say \\\"hi\\\"\\tnow\"}\n"
    );
    let binary = native(b"MESSAGE=\x01\xff\x00\n").unwrap().0;
    assert!(print("json", &binary.entry).ends_with("\"MESSAGE\":[1,255,0]}\n"));
    let two = entry("a.service", 4, "first\nsecond");
    let indent = " box prog[42]: ".len();
    assert_eq!(
        print("short", &two),
        format!(
            "Dec 15 04:55:28 box prog[42]: first\n{}second\n",
            " ".repeat(indent)
        )
    );
    assert_eq!(Output::parse("export"), None);
}

#[test]
fn a_long_name_does_not_multiply_with_the_lines_of_a_message() {
    let datagram = format!("{}:{}x", "a".repeat(100_000), "\n".repeat(48_000));
    let mut out = String::new();
    Output::parse("short").unwrap().print(
        &syslog(datagram.as_bytes()),
        &identity(),
        9,
        false,
        &mut out,
    );
    assert!(out.len() < 8 << 20, "{} bytes", out.len());
}

#[test]
fn syslog_messages_give_their_priority_name_and_process() {
    let read = |text: &str| {
        let entry = syslog(text.as_bytes());
        let identifier = entry.identifier.as_deref().map(str::to_string);
        (
            entry.priority,
            identifier,
            entry.syslog_pid,
            String::from_utf8(entry.message).unwrap(),
        )
    };
    let name = |name: &str| Some(name.to_string());
    assert_eq!(
        read("<86>Jan  2 03:04:05 sshd[7]: Accepted key: yes\n"),
        (6, name("sshd"), Some(7), "Accepted key: yes".to_string())
    );
    assert_eq!(
        read("<3>cron: no date"),
        (3, name("cron"), None, "no date".to_string())
    );
    assert_eq!(
        read("just some text: here"),
        (5, None, None, "just some text: here".to_string())
    );
    for whole in [
        "http://example.com is down",
        "a:b c: d",
        ": x",
        "[3]: x",
        "",
    ] {
        assert_eq!(
            read(&format!("<13>{whole}")),
            (5, None, None, whole.to_string())
        );
    }
    for (text, identifier, pid, message) in [
        ("Foo::Bar[12]: hello", "Foo::Bar", Some(12), "hello"),
        ("a[1][2]: x", "a[1]", Some(2), "x"),
        ("a[b]: x", "a", None, "x"),
        ("a[1: x", "a[1", None, "x"),
        ("  a:  x", "a", None, " x"),
        ("a:\tx", "a", None, "x"),
        ("a:", "a", None, ""),
    ] {
        assert_eq!(
            read(&format!("<13>{text}")),
            (5, name(identifier), pid, message.to_string())
        );
    }
    assert_eq!(prefixed(b"<3>x"), (Some(3), b"x".as_slice()));
    for plain in ["<>x", "<x>y", "<+3>x", "<3", "x<3>"] {
        assert_eq!(prefixed(plain.as_bytes()), (None, plain.as_bytes()));
    }
    assert_eq!(syslog("<13>Jän: x".as_bytes()).priority, 5);
}

#[test]
fn messages_of_the_kernel_say_when_they_came_and_from_whom() {
    let read = |text: &str| {
        let (number, entry) = kernel(text.as_bytes())?;
        assert_eq!(entry.transport, Transport::Kernel);
        let identifier = entry.identifier.as_deref().map(str::to_string);
        let who = (identifier, entry.syslog_pid);
        Some((
            number,
            match entry.source {
                SourceTime::Kernel(t) => t,
                _ => panic!("missing source time"),
            },
            entry.priority,
            who,
            String::from_utf8(entry.message).unwrap(),
        ))
    };
    let who = |name: &str, pid| (Some(name.to_string()), pid);
    let said = |text: &str| text.to_string();
    let device = "4,339,5140900,-;e1000: link\n SUBSYSTEM=pci\n DEVICE=+pci:0000:00:1f.6\n";
    assert_eq!(
        read(device),
        Some((339, 5_140_900, 4, who("kernel", None), said("e1000: link")))
    );
    assert_eq!(
        read("30,7,1,-,caller=T1;udevd[12]: a\\x0ab \\x5cx41 \\xzz\n"),
        Some((7, 1, 6, who("udevd", Some(12)), said("a\nb \\x41 \\xzz")))
    );
    assert_eq!(
        read("12,0,0,-;no name\n"),
        Some((0, 0, 4, (None, None), said("no name")))
    );
    for wrong in ["", "6,1,2,-", "6,1;x", "six,1,2,-;x"] {
        assert_eq!(read(wrong), None, "{wrong}");
    }
}

#[test]
fn native_messages_hold_fields_of_lines_and_of_bytes() {
    let mut binary = b"PRIORITY=3\nSYSLOG_IDENTIFIER=me\nUNIT=x.service\nMESSAGE\n".to_vec();
    binary.extend(5u64.to_le_bytes());
    binary.extend(b"a\nb\nc\nOTHER=1\n");
    let (record, rest) = native(&binary).unwrap();
    assert!(rest.is_empty());
    assert_eq!(record.entry.message, b"a\nb\nc");
    assert_eq!(record.entry.priority, 3);
    assert_eq!(record.entry.identifier.as_deref(), Some("me"));
    assert_eq!(record.entry.unit, None);
    let fields = fields(&record);
    assert!(fields.contains(&b"UNIT=x.service".to_vec()));
    assert!(fields.contains(&b"OTHER=1".to_vec()));
    assert!(fields.contains(&b"MESSAGE=a\nb\nc".to_vec()));
    assert!(!fields.iter().any(|f| f.starts_with(b"_SYSTEMD_UNIT=")));

    let (record, _) = native(b"PRIORITY=3\n").unwrap();
    assert_eq!(record.entry.priority, 3);
    assert!(!self::fields(&record)
        .iter()
        .any(|f| f.starts_with(b"MESSAGE=")));
    let mut short = b"MESSAGE\n".to_vec();
    short.extend(u64::MAX.to_le_bytes());
    short.extend(b"abc");
    assert_eq!(native(&short), None);
    assert_eq!(native(b"MESSAGE\nabc"), None);
}

fn fields(record: &Record<'_>) -> Vec<Vec<u8>> {
    let mut fields = Vec::new();
    record.fields(&identity(), |name, value| {
        fields.push([name.as_bytes(), b"=", value].concat())
    });
    fields
}

#[test]
fn native_priority_preserves_the_field_even_when_the_level_is_ignored() {
    for (value, level) in [("0", 0), ("7", 7), ("9", 1), ("", 6), ("12", 6), ("x", 6)] {
        let field = format!("PRIORITY={value}");
        let data = format!("MESSAGE=x\n{field}\n");
        let (record, rest) = native(data.as_bytes()).unwrap();
        assert!(rest.is_empty());
        assert_eq!(record.entry.message, b"x");
        assert_eq!(record.entry.priority, level);
        let priorities: Vec<_> = fields(&record)
            .into_iter()
            .filter(|field| field.starts_with(b"PRIORITY="))
            .collect();
        assert_eq!(priorities, [field.into_bytes()]);
    }
}

#[test]
fn native_framing_keeps_binary_values_and_separates_entries() {
    let mut data = b"\nA=one\nA\n".to_vec();
    data.extend(4u64.to_le_bytes());
    data.extend(b"\xff\0\n\n\n\nMESSAGE=two\n");
    let (first, rest) = native(&data).unwrap();
    assert_eq!(
        &fields(&first)[..2],
        &[b"A=one".to_vec(), b"A=\xff\0\n\n".to_vec()]
    );
    let (second, rest) = native(rest).unwrap();
    assert!(rest.is_empty());
    assert_eq!(second.entry.message, b"two");
    for broken in [
        b"MESSAGE=missing newline".as_slice(),
        b"A\n\x01\0\0\0\0\0\0\0x",
        b"A\n\x01\0\0\0\0\0\0\0x!",
    ] {
        assert!(native(broken).is_none());
    }
    // What came before the broken field is a record.
    for broken in [
        b"PRIORITY=3".as_slice(),
        b"A\nabc",
        b"A\n\xff\xff\xff\xff\xff\xff\xff\xffx\n",
        b"A\n\x01\0\0\0\0\0\0\0x!",
    ] {
        let data = [b"MESSAGE=hi\n", broken].concat();
        let (record, rest) = native(&data).unwrap();
        assert_eq!(record.entry.message, b"hi");
        assert_eq!(rest, broken);
        assert!(native(rest).is_none());
    }
    assert!(native(&b"A=x\n".repeat(1024)).is_some());
    assert!(native(&b"A=x\n".repeat(1025)).is_none());
    let mut data = b"MESSAGE=".to_vec();
    data.extend(vec![b'x'; LINE_MAX + 1]);
    data.push(b'\n');
    let (record, _) = native(&data).unwrap();
    assert_eq!(fields(&record)[0].len(), data.len() - 1);
    assert_eq!(record.entry.message.len(), LINE_MAX);
}

#[test]
fn only_authenticated_metadata_can_identify_the_sender() {
    let name = "A".repeat(64);
    let data = format!("_UID=0\n_PID=1\n_SYSTEMD_UNIT=other\n_COMM=other\nUNIT=other\na=x\nB!=x\n3D=x\n=x\n{name}A=x\n{name}=ok\n");
    let (mut record, _) = native(data.as_bytes()).unwrap();
    let sender = Sender {
        pid: 23,
        uid: 24,
        gid: 25,
    };
    record.entry.origin = Origin::Process(sender);
    record.entry.unit = Some("actual".into());
    let mut process = Process::default();
    process.set_program(b"cat\n", b"/bin/cat", b"cat\0-n\0");
    process.set_group("/system.slice/actual");
    process.set_invocation("efefefefefefefefefefefefefefefef");
    let known = Attribution::default().describe(sender, 0, |_| (None, process));
    record.sender = Some(known.fields);
    assert_eq!(
        fields(&record),
        [
            "UNIT=other",
            &format!("{name}=ok"),
            "PRIORITY=6",
            "_TRANSPORT=journal",
            "_SYSTEMD_UNIT=actual",
            "_BOOT_ID=abababababababababababababababab",
            "_MACHINE_ID=cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd",
            "_HOSTNAME=box",
            "_RUNTIME_SCOPE=system",
            "_PID=23",
            "_UID=24",
            "_GID=25",
            "_COMM=cat",
            "_EXE=/bin/cat",
            "_CMDLINE=cat -n",
            "_SYSTEMD_CGROUP=/system.slice/actual",
            "_SYSTEMD_SLICE=system.slice",
            "_SYSTEMD_INVOCATION_ID=efefefefefefefefefefefefefefefef"
        ]
        .map(|s| s.as_bytes().to_vec())
    );
    let tag = syslog(b"<86>systemd[1]: text");
    assert_eq!(tag.origin, Origin::Unknown);
    let tag = fields(&tag.into());
    assert!(tag.contains(&b"SYSLOG_PID=1".to_vec()));
    assert!(tag.contains(&b"SYSLOG_FACILITY=10".to_vec()));
    assert!(!tag.iter().any(|f| f.starts_with(b"_PID=")));
    let manager = fields(&Entry::manager(Some("a.service".into()), 6, "started".into()).into());
    for name in [
        "_PID=1",
        "_UID=0",
        "_GID=0",
        "_SYSTEMD_CGROUP=/init.scope",
        "_SYSTEMD_UNIT=init.scope",
        "UNIT=a.service",
    ] {
        assert!(manager.contains(&name.as_bytes().to_vec()));
    }
    let mut about_unit = Record::from(Entry::manager(None, 6, "started".into()));
    let extra = ["TEAM=web".to_string(), "NOTE=a=b\nc".to_string()];
    about_unit.sender = Some(Fields::of_unit(&extra).into());
    let about_unit = fields(&about_unit);
    for field in ["_PID=1", "TEAM=web", "NOTE=a=b\nc"] {
        assert!(about_unit.contains(&field.as_bytes().to_vec()));
    }
}

#[test]
fn the_ring_charges_names_as_well_as_the_message() {
    let mut journal = Journal::new(4096);
    for _ in 0..10 {
        let mut entry = entry(&"a".repeat(1000), 6, "x");
        entry.identifier = Some("b".repeat(1000).into());
        journal.submit(entry.into(), |_, _| {});
    }
    assert_eq!(journal.range(), 9..10);
}

#[test]
fn a_stream_is_cut_into_lines() {
    let mut lines = Lines::default();
    let mut seen = Vec::new();
    for piece in ["one\ntw", "o\r\n\nthr", "ee"] {
        lines.push(piece.as_bytes(), |line| {
            seen.push(std::str::from_utf8(line).unwrap().to_string())
        });
    }
    assert_eq!(seen, ["one", "two", ""]);
    lines.finish(|line| seen.push(std::str::from_utf8(line).unwrap().to_string()));
    lines.finish(|line| seen.push(std::str::from_utf8(line).unwrap().to_string()));
    assert_eq!(seen[3..], ["three"]);

    let mut pieces = Vec::new();
    lines.push(&vec![b'x'; LINE_MAX + 10], |line| pieces.push(line.len()));
    lines.push(b"\n", |line| pieces.push(line.len()));
    assert!(!pieces.is_empty() && pieces.iter().sum::<usize>() == LINE_MAX + 10);

    let header = ["cat", "", "5", "1", "0", "0", "0"].map(str::to_string);
    assert_eq!(
        StreamHeader::parse(&header),
        Some(StreamHeader {
            identifier: Some("cat".to_string()),
            unit: None,
            priority: 5,
            facility: None,
            prefixed: true,
            console: false,
        })
    );
    assert_eq!(StreamHeader::parse(&header[..6]), None);
    let mut header = header;
    header[6] = "1".into();
    assert!(StreamHeader::parse(&header).unwrap().console);
    for (priority, level) in [
        ("30", Some(6)),
        ("999", Some(7)),
        ("1000", None),
        ("-1", None),
    ] {
        header[2] = priority.into();
        assert_eq!(StreamHeader::parse(&header).map(|h| h.priority), level);
    }
}

/// What `journalctl` is asked on a machine in UTC.
fn read_arguments(
    arguments: &[String],
    boot_id: &str,
    now: Usec,
) -> Result<Option<Reading>, String> {
    Reading::parse(arguments, boot_id, now, &Zones::default())
}

#[test]
fn a_refusal_of_the_log_in_memory_names_the_files() {
    let arguments = ["--grep=x".to_string()];
    let problem = read_arguments(&arguments, "0123456789abcdef0123456789abcdef", 0).unwrap_err();
    for failed in [false, true] {
        let text = refusal(&problem, failed);
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines[0], "unrecognized option '--grep'");
        assert_eq!(lines.len(), 2);
        assert!(lines[1].contains("epitaph.journal-writer"), "{text}");
        assert_eq!(lines[1].contains("has failed"), failed, "{text}");
        let way = "journalctl --directory=/var/log/journal";
        assert_eq!(lines[1].contains(way), failed, "{text}");
    }
}

#[test]
fn journalctl_reads_its_options() {
    let read = |line: &str| {
        let arguments: Vec<String> = line.split_whitespace().map(str::to_string).collect();
        read_arguments(&arguments, "0123456789abcdef0123456789abcdef", 0)
    };
    let reading = read("-b --no-pager -u nginx -u x.socket -p warning..err -o cat -n 5").unwrap();
    let reading = reading.unwrap();
    assert_eq!(reading.filter.units, ["nginx.service", "x.socket"]);
    assert_eq!(reading.filter.priorities, Some((3, 4)));
    assert_eq!((reading.output, reading.lines), (Output::Cat, Some(5)));
    assert!(!reading.follow);
    let reading = read("-fu a*").unwrap().unwrap();
    assert_eq!(reading.filter.units, ["a*"]);
    assert_eq!((reading.follow, reading.lines), (true, Some(10)));
    let reading = read("-n -p3 -tcron").unwrap().unwrap();
    assert_eq!(reading.lines, Some(10));
    assert_eq!(reading.filter.priorities, Some((0, 3)));
    assert_eq!(reading.filter.identifiers, ["cron"]);
    assert_eq!(read("--lines=all -b 0").unwrap().unwrap().lines, None);
    assert_eq!(read("--flush"), Ok(None));
    let of_kernel = read("-kb").unwrap().unwrap().filter;
    let mut message = entry("a.service", 4, "");
    assert!(!of_kernel.admits(&message));
    message.transport = Transport::Kernel;
    assert!(of_kernel.admits(&message));
    for line in [
        "-u", "-b -1", "-p loud", "-o xml", "-n x", "--frob", "_PID=1",
    ] {
        assert!(read(line).is_err(), "{line}");
    }

    let mut journal = Journal::new(1 << 20);
    for number in 0..20 {
        journal.submit(entry("a.service", 6, &number.to_string()).into(), |_, _| {});
    }
    assert_eq!(read("-n 3").unwrap().unwrap().start(&journal), 17);
    assert_eq!(read("").unwrap().unwrap().start(&journal), 0);
}

#[test]
fn journalctl_follows_from_a_time_or_checkpoint_without_losing_the_backlog() {
    const BOOT: &str = "0123456789abcdef0123456789abcdef";
    let now = 1_797_310_529 * SEC;
    let parse = |line: &str| {
        let arguments: Vec<_> = line.split_whitespace().map(str::to_string).collect();
        read_arguments(&arguments, BOOT, now)
    };
    let read = |line: &str| parse(line).unwrap().unwrap();
    let options = "--follow --all --show-cursor --output=json --boot=all --merge";
    let mut journal = Journal::new(1 << 20);
    for i in 0..32 {
        journal.submit(entry("a.service", 6, &i.to_string()).into(), |_, _| {});
    }
    let first = read(&format!("{options} --since=2000-01-01"));
    assert!(first.follow && first.all && first.show_cursor);
    assert_eq!(first.output, Output::Json);
    assert_eq!(first.filter.since, Some(946_684_800 * SEC));
    assert_eq!(first.start(&journal), 0);
    assert_eq!(read("-f").start(&journal), 22);
    assert_eq!(read("-f --no-tail").start(&journal), 0);
    assert_eq!(read("--lines=all -f").start(&journal), 0);
    assert_eq!(read("-S2000-01-01 -f -n 1").start(&journal), 31);

    let live = read("--since=now --follow");
    assert!(messages(&journal, &live.filter, live.start(&journal)).is_empty());
    let mut new = entry("a.service", 6, "new");
    new.clock.realtime = now;
    journal.submit(new.into(), |_, _| {});
    assert_eq!(
        messages(&journal, &live.filter, live.start(&journal)),
        ["new"]
    );

    let clock = journal.get(9).unwrap().clock;
    let cursor = unit::journal::cursor(BOOT, 9, clock);
    let resume = read(&format!("{options} --after-cursor={cursor}"));
    assert_eq!(resume.start(&journal), 10);
    assert_eq!(
        read(&format!("-r --after-cursor={cursor}")).reverse_end(&journal),
        9
    );
    let other = "ffffffffffffffffffffffffffffffff";
    assert_eq!(
        read(&format!("-f --after-cursor=s={other};i=fff")).start(&journal),
        0
    );
    let mut small = Journal::new(256);
    for _ in 0..20 {
        small.submit(entry("a.service", 6, "x").into(), |_, _| {});
    }
    assert_eq!(resume.start(&small), small.range().start);
    for bad in [
        "--since=2025-02-29",
        "--since=never",
        "--after-cursor=abc",
        "--after-cursor",
        "--follow --reverse",
        &format!("--since=now --after-cursor={cursor}"),
    ] {
        assert!(parse(bad).is_err(), "{bad}");
    }
}

#[test]
fn json_all_keeps_long_fields_and_identifies_the_sender_of_lifecycle_messages() {
    let print = |entry: &Entry, all| {
        let mut out = String::new();
        Output::Json.print(entry, &identity(), 0, all, &mut out);
        out
    };
    let long = entry("a.service", 6, &"x".repeat(4096 - "MESSAGE=".len()));
    assert!(print(&long, false).ends_with("\"MESSAGE\":null}\n"));
    assert!(print(&long, true).contains(&"x".repeat(long.message.len())));
    let started = Entry::manager(Some("a.service".into()), 6, "started".into());
    let json = print(&started, true);
    assert!(json.contains("\"_SYSTEMD_UNIT\":\"init.scope\""));
    assert!(json.contains("\"UNIT\":\"a.service\""));
    let multi = print(&entry("a.service", 6, "olá\nline two"), true);
    assert!(multi.contains("\"MESSAGE\":\"olá\\nline two\""));
    assert_eq!(multi.lines().count(), 1);
}

struct Machine {
    identity: Identity,
    journal: Journal,
    processes: Vec<(Pid, String)>,
}

/// The `io.stat` of `web.service`.
const DISKS: &str = "\
253:0 rbytes=5242880 wbytes=8192 rios=80 wios=2 dbytes=4096 dios=1
259:1 rbytes=1048576 wbytes=0 rios=16 wios=0 dbytes=0 dios=0
";

impl System for Machine {
    fn usage(&self, unit: &Name) -> Usage {
        match unit.as_str() {
            "web.service" => Usage {
                cpu: Some(1_234_567),
                cpus: vec![0, 1, 2, 7],
                nodes: vec![0],
                memory: Some(5 << 20),
                memory_peak: Some(6_500_000),
                tasks: Some(3),
                swap: Some(8192),
                swap_peak: Some(12288),
                disks: Some(DiskUse::of(DISKS)),
                available: Some(1 << 30),
                oom_kills: Some(2),
                managed_oom_kills: Some(0),
            },
            _ => Usage::default(),
        }
    }

    fn processes(&self, unit: &Name) -> Vec<(Pid, String)> {
        match unit.as_str() {
            "web.service" => self.processes.clone(),
            _ => Vec::new(),
        }
    }

    fn program(&self, pid: Pid) -> Option<String> {
        let (_, line) = self.processes.iter().find(|(known, _)| *known == pid)?;
        let program = line.split(' ').next()?;
        Some(program.trim_start_matches('/').to_string())
    }

    fn stored(&self, _unit: &Name) -> usize {
        0
    }

    fn owner(&self, unit: &Name) -> [Option<u32>; 2] {
        match unit.as_str() {
            "web.service" => [Some(998), Some(100)],
            _ => [None; 2],
        }
    }

    fn journal(&self) -> Option<&Journal> {
        Some(&self.journal)
    }

    fn identity(&self) -> &Identity {
        &self.identity
    }

    // A process that a service started itself.
    fn unit_of(&self, pid: Pid) -> Option<Name> {
        (pid == 555).then(|| Name::new("web.service"))
    }
}

#[test]
fn systemctl_selects_the_manager_before_parsing_its_commands() {
    let other = |line: &str| {
        systemctl::other_manager(
            &line
                .split_whitespace()
                .map(str::to_string)
                .collect::<Vec<_>>(),
        )
    };
    for line in [
        "--user is-system-running",
        "status --machine=box",
        "--machine box list-units",
        "-M visitor@ status",
        "-qMbox status",
    ] {
        assert!(other(line), "{line}");
    }
    for line in [
        "--system status",
        "show -pMainPID",
        "show --property --user",
        "status -- -Mbox",
    ] {
        assert!(!other(line), "{line}");
    }
}

fn call(line: &str) -> Result<Call, String> {
    let arguments: Vec<String> = line.split_whitespace().map(str::to_string).collect();
    systemctl::parse(&arguments, false)
}

/// What a query answers.
fn ask(world: &mut World, line: &str) -> Reply {
    let Ok(Call::Query(query)) = call(line) else {
        panic!("not a query: {line}");
    };
    let mut journal = Journal::new(1 << 20);
    journal.submit(entry("web.service", 6, "hello").into(), |_, _| {});
    journal.submit(entry("other.service", 6, "not mine").into(), |_, _| {});
    let machine = Machine {
        identity: identity(),
        journal,
        processes: vec![(100, "/daemon -x".to_string()), (101, "worker".to_string())],
    };
    query.answer(&mut world.manager, &machine)
}

/// Units without the default dependencies, for which there are no targets.
fn world(units: &[(&str, &str)]) -> World {
    let tree = Tree::default();
    for (name, text) in units {
        tree.unit(name, &format!("[Unit]\nDefaultDependencies=no\n{text}"));
    }
    World::on(tree)
}

fn system() -> World {
    let mut world = world(&[
        (
            "web.service",
            "[Unit]\nDescription=The Web\nWants=side.service\n\
             [Service]\nType=notify\nExecStart=/daemon -x\nPrivateBPF=yes\n",
        ),
        ("side.service", "[Service]\nExecStart=/daemon\n"),
        ("bad.service", "[Service]\nType=oneshot\nExecStart=/false\n"),
        ("idle.service", "[Service]\nExecStart=/daemon\n"),
        (
            "all.target",
            "[Unit]\nWants=web.service inner.target\nRequires=bad.service\n",
        ),
        ("inner.target", "[Unit]\nWants=side.service\n"),
    ]);
    world.start("web.service");
    world.notify("web.service", "READY=1\nSTATUS=serving");
    world.start("bad.service");
    world
}

#[test]
fn systemctl_reads_verbs_names_and_options() {
    let jobs = |request, units: &[&str], mode, wait| {
        Ok(Call::Jobs {
            request,
            units: units.iter().map(|unit| Name::new(unit)).collect(),
            mode,
            wait,
            quiet: false,
        })
    };
    let replace = JobMode::Replace;
    assert_eq!(
        call("start nginx /mnt/data x.socket"),
        jobs(
            Request::Start,
            &["nginx.service", "mnt-data.mount", "x.socket"],
            replace,
            true
        )
    );
    assert_eq!(
        call("--no-block restart a.service"),
        jobs(Request::Restart, &["a.service"], replace, false)
    );
    assert_eq!(
        call("stop --job-mode=fail a"),
        jobs(Request::Stop, &["a.service"], JobMode::Fail, true)
    );
    assert_eq!(
        call("isolate rescue.target"),
        jobs(Request::Start, &["rescue.target"], JobMode::Isolate, true)
    );
    assert_eq!(
        call("poweroff"),
        jobs(
            Request::Start,
            &["poweroff.target"],
            JobMode::ReplaceIrreversibly,
            false
        )
    );
    assert_eq!(
        call("reboot -f"),
        Ok(Call::System(EmergencyAction::RebootForce))
    );
    assert_eq!(call("reset-failed"), Ok(Call::ResetFailed(Vec::new())));
    for (line, unset) in [
        ("set-environment X=y", false),
        ("unset-environment X=y", true),
    ] {
        let command = call(line).unwrap();
        assert!(command.changes_state());
        assert_eq!(
            command,
            Call::Environment {
                unset,
                items: vec!["X=y".into()]
            }
        );
    }
    assert_eq!(call("daemon-reload"), Ok(Call::DaemonReload));
    for (line, problem) in [
        ("start", "Too few arguments."),
        ("frobnicate", "Unknown command verb 'frobnicate'."),
        ("start --frob x", "unrecognized option '--frob'"),
        ("show x -p", "-p needs a value"),
        ("start a/b", "Invalid unit name \"a/b\"."),
    ] {
        assert_eq!(call(line), Err(problem.to_string()), "{line}");
    }
    assert!(!call("status x").unwrap().changes_state());
    assert!(call("start x").unwrap().changes_state());
}

#[test]
fn a_loaded_kernel_starts_in_place_of_a_restart() {
    let call = |line: &str, kernel_is_loaded| {
        let arguments: Vec<String> = line.split_whitespace().map(str::to_string).collect();
        systemctl::parse(&arguments, kernel_is_loaded)
    };
    let target = |name| {
        Ok(Call::Jobs {
            request: Request::Start,
            units: vec![Name::new(name)],
            mode: JobMode::ReplaceIrreversibly,
            wait: false,
            quiet: false,
        })
    };
    assert_eq!(call("reboot", false), target("reboot.target"));
    assert_eq!(call("reboot", true), target("kexec.target"));
    assert_eq!(call("kexec", true), target("kexec.target"));
    assert_eq!(
        call("kexec", false),
        Err("No kexec kernel loaded.".to_string())
    );
    let system = |action| Ok(Call::System(action));
    assert_eq!(
        call("reboot -f", true),
        system(EmergencyAction::RebootForce)
    );
    assert_eq!(
        call("--force kexec", true),
        system(EmergencyAction::KexecForce)
    );
    let needs_kernel = |line: &str| {
        let arguments: Vec<String> = line.split_whitespace().map(str::to_string).collect();
        systemctl::needs_kernel(&arguments)
    };
    assert!(needs_kernel("--no-block kexec") && needs_kernel("kexec -f"));
    assert!(!needs_kernel("reboot") && !needs_kernel("start kexec") && !needs_kernel(""));
    // The kernel was unloaded since, and the units have stopped.
    assert_eq!(
        call("--force kexec", false),
        system(EmergencyAction::KexecForce)
    );
}

#[test]
fn is_active_and_is_failed_answer_with_their_status() {
    let mut world = system();
    for (line, out, status) in [
        ("is-active web", "active\n", 0),
        ("is-active idle", "inactive\n", 3),
        ("is-active idle web", "inactive\nactive\n", 0),
        ("is-active bad", "failed\n", 3),
        ("is-active absent", "inactive\n", 4),
        ("is-active -q web", "", 0),
        ("is-failed bad", "failed\n", 0),
        ("is-failed web", "active\n", 1),
        ("is-system-running", "degraded\n", 1),
    ] {
        let reply = ask(&mut world, line);
        assert_eq!((reply.out.as_str(), reply.status), (out, status), "{line}");
    }
}

#[test]
fn status_tells_what_a_unit_is_doing() {
    let mut world = system();
    world.pass(90.0);
    let reply = ask(&mut world, "status web");
    assert_eq!(reply.status, 0);
    let since = "Fri 2027-01-15 08:00:00 UTC";
    assert_eq!(
        reply.out,
        format!(
            "● web.service - The Web\n     \
                  Loaded: loaded (/etc/systemd/system/web.service)\n     \
                  Active: active (running) since {since}; 1min 30s ago\n   \
                Main PID: 100 (daemon)\n     \
                  Status: \"serving\"\n\
             Not applied: PrivateBPF\n         \
                      IO: 6.0M read, 8.0K written\n      \
                   Tasks: 3 (limit: 4915)\n     \
                  Memory: 5.0M (peak: 6.1M)\n        \
                     CPU: 1s 234ms\n     \
                  CGroup: /system.slice/web.service\n             \
             ├─100 /daemon -x\n             \
             └─101 worker\n\
             \n\
             Dec 15 04:55:28 box prog[42]: hello\n"
        )
    );
    let failed = ask(&mut world, "status bad.service");
    assert_eq!(failed.status, 3);
    assert!(failed.out.starts_with("× bad.service\n"), "{}", failed.out);
    assert!(
        failed.out.contains("Active: failed (Result: exit-code)"),
        "{}",
        failed.out
    );
    assert!(failed.out.contains("(code=exited, status=1/FAILURE)"));
    let absent = ask(&mut world, "status absent");
    assert_eq!(absent.status, 4);
    assert_eq!(absent.err, "Unit absent.service could not be found.\n");
    // A process ID stands for its unit.
    let by_pid = ask(&mut world, "status 100");
    assert!(by_pid.out.starts_with("● web.service"), "{}", by_pid.out);
}

#[test]
fn status_finds_the_unit_of_any_process() {
    let mut world = system();
    let child = ask(&mut world, "status 555");
    assert_eq!(child.status, 0, "{}", child.err);
    assert!(child.out.starts_with("● web.service"), "{}", child.out);
    // The service manager is in the scope that systemd names for it.
    let manager = ask(&mut world, "status 1");
    assert_eq!(manager.status, 0, "{}", manager.err);
    assert!(
        manager.out.starts_with(
            "● init.scope - System and Service Manager\n     \
                  Loaded: loaded\n     \
                  Active: active (running)\n   \
                Main PID: 1 ("
        ),
        "{}",
        manager.out
    );
    assert_eq!(ask(&mut world, "status init.scope").out, manager.out);
    let both = ask(&mut world, "status web 1");
    assert!(both.out.starts_with("● web.service"), "{}", both.out);
    assert!(both.out.contains("\n\n● init.scope"), "{}", both.out);
}

#[test]
fn pam_name_is_not_listed_as_unapplied_in_status() {
    let mut world = world(&[(
        "session.service",
        "[Service]\nExecStart=/daemon\nUser=visitor\nPAMName=login\nPrivateBPF=yes",
    )]);
    world.start("session.service");
    let status = ask(&mut world, "status session.service");
    assert_eq!(status.status, 0);
    assert!(
        status.out.contains("Not applied: PrivateBPF\n"),
        "{}",
        status.out
    );
    assert!(
        !status.out.contains("PAMName"),
        "PAMName should not be reported as unapplied: {}",
        status.out
    );
    let show = ask(&mut world, "show session.service -p PAMName");
    assert_eq!(show.status, 0);
    assert_eq!(show.out, "PAMName=login\n");
}

#[test]
fn show_answers_a_unit_at_a_time() {
    let mut world = system();
    let machine = Machine {
        identity: identity(),
        journal: Journal::new(1 << 20),
        processes: Vec::new(),
    };
    let showing = |world: &World, line: &str| match call(line) {
        Ok(Call::Query(query)) => query.showing(&world.manager),
        _ => panic!("not a query: {line}"),
    };
    assert!(showing(&world, "status web").is_none());
    let mut some = showing(&world, "show web bad a/b -p Id").unwrap();
    assert_eq!(some.reply.status, 1);
    assert!(!some.is_over());
    let mut next = |world: &mut World| some.next(&mut world.manager, &machine);
    assert_eq!(next(&mut world).as_deref(), Some("Id=web.service\n"));
    assert_eq!(next(&mut world).as_deref(), Some("\nId=bad.service\n"));
    assert_eq!(next(&mut world), None);
    assert!(some.is_over());
    let count = world.manager.list().len();
    let mut all = showing(&world, "show * -p Id").unwrap();
    let texts = std::iter::from_fn(|| all.next(&mut world.manager, &machine));
    assert_eq!(texts.count(), count);
}

#[test]
fn show_prints_properties_and_cat_the_files() {
    let mut world = system();
    let reply = ask(&mut world, "show web -p ActiveState,MainPID");
    assert_eq!(reply.out, "ActiveState=active\nMainPID=100\n");
    let reply = ask(&mut world, "show web bad -p Result --value");
    assert_eq!(reply.out, "success\n\nexit-code\n");
    let reply = ask(
        &mut world,
        "show web -p MemoryCurrent,MemoryMax,TasksMax,CPUUsageNSec",
    );
    assert_eq!(
        reply.out,
        "MemoryMax=infinity\nTasksMax=4915\nCPUUsageNSec=1234567000\nMemoryCurrent=5242880\n"
    );
    let reply = ask(&mut world, "show web -p AllowedCPUs,EffectiveCPUs");
    assert_eq!(reply.out, "AllowedCPUs=\nEffectiveCPUs=0-2 7\n");
    let reply = ask(&mut world, "show bad -p ControlGroup,TasksCurrent");
    assert_eq!(
        reply.out,
        "ControlGroup=/system.slice/bad.service\nTasksCurrent=[not set]\n"
    );
    let reply = ask(&mut world, "show web bad -p UID,GID --value");
    assert_eq!(reply.out, "998\n100\n\n[not set]\n[not set]\n");
    let reply = ask(&mut world, "show");
    assert!(reply.out.contains("SystemState=degraded\nNFailedUnits=1\n"));
    let reply = ask(&mut world, "show -p RuntimeWatchdogUSec,RebootWatchdogUSec");
    assert_eq!(reply.out, "RuntimeWatchdogUSec=0\nRebootWatchdogUSec=0\n");

    world.tree.file(
        "/etc/systemd/system/side.service.d/more.conf",
        "[Service]\nNice=3",
    );
    world.event(Event::DaemonReload);
    let reply = ask(&mut world, "cat side");
    assert_eq!(
        reply.out,
        "# /etc/systemd/system/side.service\n[Unit]\nDefaultDependencies=no\n[Service]\nExecStart=/daemon\n\n\
         # /etc/systemd/system/side.service.d/more.conf\n[Service]\nNice=3\n"
    );
    assert_eq!(ask(&mut world, "cat absent").status, 1);
}

#[test]
fn each_address_of_a_socket_has_a_line() {
    let mut world = world(&[
        (
            "two.socket",
            "[Unit]\nDefaultDependencies=no\n\
             [Socket]\nListenStream=/run/two\nListenDatagram=127.0.0.1:53\nListenFIFO=/run/fifo",
        ),
        ("two.service", "[Service]\nExecStart=/daemon"),
    ]);
    world.start("two.socket");
    let show = ask(&mut world, "show two.socket -p Listen");
    assert_eq!(
        show.out,
        "Listen=/run/two (Stream)\nListen=127.0.0.1:53 (Datagram)\nListen=/run/fifo (FIFO)\n"
    );
    let status = ask(&mut world, "status two.socket").out;
    let lines = "     Listen: /run/two (Stream)\n             127.0.0.1:53 (Datagram)\n\
                 \u{20}            /run/fifo (FIFO)\n";
    assert!(status.contains(lines), "{status}");
}

#[test]
fn each_setting_of_a_timer_has_a_line() {
    let mut world = world(&[
        (
            "two.timer",
            "[Timer]\nOnBootSec=1h 30min\nOnUnitActiveSec=2h\nOnCalendar=daily\n\
             OnCalendar=2001-01-01\nRandomizedDelaySec=90",
        ),
        ("two.service", "[Service]\nExecStart=/daemon"),
    ]);
    let show = "show two.timer -p TimersMonotonic,TimersCalendar,RandomizedDelayUSec";
    assert_eq!(
        ask(&mut world, show).out,
        "RandomizedDelayUSec=1min 30s\n\
         TimersCalendar={ OnCalendar=2001-01-01 00:00:00 ; next_elapse=n/a }\n\
         TimersCalendar={ OnCalendar=*-*-* 00:00:00 ; next_elapse=n/a }\n\
         TimersMonotonic={ OnUnitActiveUSec=2h ; next_elapse=0 }\n\
         TimersMonotonic={ OnBootUSec=1h 30min ; next_elapse=0 }\n"
    );
}

#[test]
fn a_command_has_a_line_with_its_run() {
    let mut world = world(&[(
        "a.service",
        "[Service]\nExecStartPre=-!/exit 3\nExecStart=/daemon -x\nExecStop=/true\n\
         ExecReload=|echo hello",
    )]);
    world.start("a.service");
    let pid = world.main_pid("a.service");
    let show =
        "show a.service -p ExecStartPre,ExecStartPreEx,ExecStart,ExecStop,ExecReload,ExecReloadEx";
    let start = ask(&mut world, "show a.service -P ExecMainStartTimestamp").out;
    let start = start.trim();
    let first = pid - 1;
    assert_eq!(
        ask(&mut world, show).out,
        format!(
            "ExecReload={{ path=/bin/sh ; argv[]=sh echo hello ; ignore_errors=no ; \
             start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }}\n\
             ExecReloadEx={{ path=/bin/sh ; argv[]=sh echo hello ; flags=via-shell ; \
             start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }}\n\
             ExecStart={{ path=/daemon ; argv[]=/daemon -x ; ignore_errors=no ; \
             start_time=[{start}] ; stop_time=[n/a] ; pid={pid} ; code=(null) ; status=0/0 }}\n\
             ExecStartPre={{ path=/exit ; argv[]=/exit 3 ; ignore_errors=yes ; \
             start_time=[{start}] ; stop_time=[{start}] ; pid={first} ; code=exited ; status=3 }}\n\
             ExecStartPreEx={{ path=/exit ; argv[]=/exit 3 ; flags=ignore-failure no-setuid ; \
             start_time=[{start}] ; stop_time=[{start}] ; pid={first} ; code=exited ; status=3 }}\n\
             ExecStop={{ path=/true ; argv[]=/true ; ignore_errors=no ; \
             start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }}\n"
        )
    );
    world.exit(
        "a.service",
        Exit::Signal {
            signal: 15,
            core: false,
        },
    );
    let out = ask(&mut world, "show a.service -P ExecStart").out;
    assert!(out.ends_with("; code=killed ; status=15/TERM }\n"), "{out}");
}

#[test]
fn a_command_through_a_shell_keeps_its_words_until_it_runs() {
    let mut world = world(&[(
        "a.service",
        "[Service]\nType=oneshot\nRemainAfterExit=yes\n\
         ExecStart=|echo 'one two'  three\nExecStart=|@echo\nExecStart=/daemon",
    )]);
    let out = ask(&mut world, "show a.service -P ExecStart").out;
    let argv: Vec<&str> = out
        .lines()
        .filter_map(|line| line.split(" ; ").nth(1))
        .collect();
    assert_eq!(
        argv,
        [
            "argv[]=sh echo one two three",
            "argv[]=-sh echo",
            "argv[]=/daemon",
        ]
    );
    world.start("a.service");
    for command in ["sh -c echo one two three", "-sh -c echo", "/daemon"] {
        assert_eq!(world.running("a.service")[0].command, command);
        world.exit("a.service", Exit::Status(0));
    }
}

#[test]
fn a_pattern_in_a_request_stands_for_the_units_that_are_listed() {
    let mut world = world(&[
        ("run-a.service", "[Service]\nExecStart=/daemon"),
        ("run-b.service", "[Service]\nType=oneshot\nExecStart=/false"),
        ("run-c.service", "[Service]\nExecStart=/daemon"),
        ("run-d.socket", "[Socket]\nListenStream=/run/d"),
        ("run-d.service", "[Service]\nExecStart=/daemon"),
    ]);
    world.start("run-a.service");
    world.start("run-b.service");
    world.start("run-d.socket");
    world.manager.look_up(&Name::new("run-c.service"));
    let units = |world: &World, line: &str| {
        let Ok(Call::Matching(matching)) = call(line) else {
            panic!("no pattern: {line}");
        };
        let names = match matching.expand(&world.manager) {
            Some(Call::Jobs { units, .. } | Call::ResetFailed(units)) => units,
            None => Vec::new(),
            other => panic!("{other:?}"),
        };
        names
            .iter()
            .map(Name::to_string)
            .collect::<Vec<_>>()
            .join(" ")
    };
    // One that rests is listed only with `--all`.
    assert_eq!(
        units(&world, "restart run-*"),
        "run-a.service run-b.service run-d.socket"
    );
    assert_eq!(
        units(&world, "restart run-* --all --type=service"),
        "run-a.service run-b.service run-c.service run-d.service"
    );
    assert_eq!(units(&world, "stop run-* --state=failed"), "run-b.service");
    assert_eq!(
        units(&world, "stop run-c run-[ab]*"),
        "run-c.service run-a.service run-b.service"
    );
    assert_eq!(units(&world, "stop run-a run-a*"), "run-a.service");
    assert_eq!(
        units(&world, "reset-failed run-?.service"),
        "run-a.service run-b.service"
    );
    // Nothing matched is nothing to do, not every unit.
    assert_eq!(units(&world, "reset-failed none-*"), "");
    assert_eq!(units(&world, "stop none-*"), "");
    let Ok(Call::Matching(matching)) = call("reset-failed none-*") else {
        panic!("no pattern");
    };
    assert_eq!(matching.expand(&world.manager), None);
}

#[test]
fn a_unit_says_what_it_gives_its_processes() {
    let mut world = world(&[(
        "a.service",
        "[Unit]\nStartLimitIntervalSec=30\nStartLimitBurst=3\nStartLimitAction=reboot-force\n\
         [Service]\nExecStart=/daemon\nLimitNOFILE=100:200\nLimitCORE=infinity\nNice=5\n\
         RestartPreventExitStatus=7 SIGKILL 1 7\nRestartKillSignal=SIGHUP\n\
         StandardOutput=append:/log\nStandardInputText=hi\nSyslogFacility=local0\n\
         SyslogLevel=err\nRestrictRealtime=yes\n",
    )]);
    let mut inherited = [(u64::MAX, u64::MAX); 16];
    inherited[7] = (1024, 4096);
    inherited[4] = (0, u64::MAX);
    world.manager.set_inherited_limits(inherited);
    let names = "LimitNOFILE,LimitNOFILESoft,LimitCORE,LimitCORESoft,LimitSTACK,LimitRTPRIO,\
        Nice,RestartMode,RestartKillSignal,RestartPreventExitStatus,RestartForceExitStatus,\
        RestartUSecNext,StandardInput,StandardInputData,StandardOutput,StandardError,\
        StandardOutputFileDescriptorName,SyslogFacility,SyslogLevel,SyslogPriority,\
        StartLimitIntervalUSec,StartLimitBurst,StartLimitAction";
    let shown = ask(&mut world, &format!("show a.service -p {names}")).out;
    let mut lines: Vec<_> = shown.lines().collect();
    lines.sort_unstable();
    let mut expected = vec![
        "LimitCORE=infinity",
        "LimitCORESoft=infinity",
        "LimitNOFILE=200",
        "LimitNOFILESoft=100",
        "LimitRTPRIO=0",
        "LimitSTACK=infinity",
        "Nice=5",
        "RestartForceExitStatus=",
        "RestartKillSignal=1",
        "RestartMode=normal",
        "RestartPreventExitStatus=1 7 KILL",
        "RestartUSecNext=100ms",
        "StandardError=inherit",
        "StandardInput=data",
        "StandardInputData=aGkK",
        "StandardOutput=append",
        "StandardOutputFileDescriptorName=",
        "StartLimitAction=reboot-force",
        "StartLimitBurst=3",
        "StartLimitIntervalUSec=30s",
        "SyslogFacility=16",
        "SyslogLevel=3",
        "SyslogPriority=131",
    ];
    expected.sort_unstable();
    assert_eq!(lines, expected);
}

#[test]
fn a_unit_says_what_its_last_check_found() {
    let text = "[Unit]\nConditionPathExists=/one\nConditionKernelVersion=!6\n\
        AssertPathExists=|/two\n[Service]\nExecStart=/daemon\n";
    let mut world = world(&[("a.service", text), ("b.service", text)]);
    // A unit that was only asked about is dropped again, so another is asked.
    let unchecked = ask(
        &mut world,
        "show b.service -p ConditionTimestamp,AssertResult",
    )
    .out;
    assert_eq!(unchecked, "AssertResult=no\nConditionTimestamp=\n");

    world.holds = false;
    world.start("a.service");
    let refused = ask(
        &mut world,
        "show a.service -p ConditionResult,ConditionTimestampMonotonic,AssertTimestamp,Conditions",
    )
    .out;
    let stamp = world.clock.monotonic;
    for line in [
        "ConditionResult=no".to_string(),
        format!("ConditionTimestampMonotonic={stamp}"),
        "AssertTimestamp=".to_string(),
        "Conditions=[unprintable]".to_string(),
    ] {
        assert!(refused.lines().any(|it| it == line), "{line}: {refused}");
    }
    // What has no form to print is left out unless asked for.
    let all = ask(&mut world, "show a.service").out;
    assert!(!all.contains("[unprintable]"), "{all}");
    let all = ask(&mut world, "show a.service --all").out;
    assert!(all.contains("Asserts=[unprintable]"), "{all}");

    world.holds = true;
    world.pass(2.0);
    world.start("a.service");
    let started = ask(
        &mut world,
        "show a.service -p AssertResult,AssertTimestampMonotonic,StateChangeTimestampMonotonic",
    )
    .out;
    let stamp = world.clock.monotonic;
    for line in [
        "AssertResult=yes".to_string(),
        format!("AssertTimestampMonotonic={stamp}"),
        format!("StateChangeTimestampMonotonic={stamp}"),
    ] {
        assert!(started.lines().any(|it| it == line), "{line}: {started}");
    }
}

#[test]
fn what_is_not_counted_has_the_words_of_systemctl() {
    let mut world = system();
    let names = "IOAccounting,IPAccounting,IOReadBytes,IOWriteOperations,IPIngressBytes,\
        IPEgressPackets,MemorySwapCurrent,MemorySwapPeak,MemoryZSwapCurrent,MemoryAvailable,\
        OOMKills,ManagedOOMKills";
    let shown = |world: &mut World, unit: &str| {
        let out = ask(world, &format!("show {unit} -p {names}")).out;
        let mut lines: Vec<String> = out.lines().map(str::to_string).collect();
        lines.sort();
        lines
    };
    let never = [
        "IOAccounting=no",
        "IPAccounting=no",
        "IPEgressPackets=[no data]",
        "IPIngressBytes=[no data]",
    ];
    let mut measured = never.to_vec();
    measured.extend([
        "IOReadBytes=6291456",
        "IOWriteOperations=2",
        "ManagedOOMKills=0",
        "MemoryAvailable=1073741824",
        "MemorySwapCurrent=8192",
        "MemorySwapPeak=12288",
        "MemoryZSwapCurrent=[not set]",
        "OOMKills=2",
    ]);
    measured.sort();
    assert_eq!(shown(&mut world, "web.service"), measured);
    let mut unmeasured = never.to_vec();
    unmeasured.extend([
        "IOReadBytes=[not set]",
        "IOWriteOperations=[not set]",
        "ManagedOOMKills=18446744073709551615",
        "MemoryAvailable=[not set]",
        "MemorySwapCurrent=[not set]",
        "MemorySwapPeak=[not set]",
        "MemoryZSwapCurrent=[not set]",
        "OOMKills=18446744073709551615",
    ]);
    unmeasured.sort();
    assert_eq!(shown(&mut world, "side.service"), unmeasured);

    world.tree.unit(
        "asks.service",
        "[Service]\nExecStart=/daemon\nIOAccounting=yes\nIPAccounting=yes",
    );
    let asked = ask(
        &mut world,
        "show asks.service -p IOAccounting,IPAccounting,SettingsNotApplied",
    )
    .out;
    for line in [
        "IOAccounting=yes",
        "IPAccounting=no",
        "SettingsNotApplied=IPAccounting",
    ] {
        assert!(asked.lines().any(|it| it == line), "{asked}");
    }
}

#[test]
fn an_escape_that_means_nothing_stays_in_a_command() {
    let mut world = world(&[(
        "a.service",
        "[Service]\nExecStart=/daemon a\\ b c\\qd \\x41",
    )]);
    world.start("a.service");
    assert_eq!(
        world.running("a.service")[0].command,
        "/daemon a\\ b c\\qd A"
    );
}

#[test]
fn what_processes_run_in_has_the_words_of_systemctl() {
    let mut world = world(&[
        (
            "a.service",
            "[Service]\nExecStart=/daemon\nEnvironment=ONE=1 \"TWO=a $b\"\n\
             EnvironmentFile=-/run/env\nCapabilityBoundingSet=CAP_CHOWN CAP_KILL\n\
             BindPaths=-/a:/b /c\nTemporaryFileSystem=/t:ro /u\nIPAddressDeny=any\n\
             DeviceAllow=/dev/null rw\nRestrictNamespaces=user net\nUMask=7\n\
             SystemCallFilter=~reboot\nRestrictAddressFamilies=none\n\
             ProtectHostname=yes:box\nMountFlags=private\nStateDirectory=a:b",
        ),
        (
            "b.service",
            "[Service]\nExecStart=/daemon\nRestrictNamespaces=yes",
        ),
        ("c.service", "[Service]\nExecStart=/daemon"),
    ]);
    let names = "Environment,EnvironmentFiles,CapabilityBoundingSet,BindPaths,\
        TemporaryFileSystem,IPAddressDeny,DeviceAllow,RestrictNamespaces,UMask,\
        SystemCallFilter,RestrictAddressFamilies,ProtectHostnameEx,MountFlags,\
        StateDirectoryMode,StateDirectorySymlink";
    let out = ask(&mut world, &format!("show a.service -p {names}")).out;
    let mut lines: Vec<&str> = out.lines().collect();
    lines.sort_unstable();
    assert_eq!(
        lines,
        [
            "BindPaths=-/a:/b:rbind /c:/c:rbind",
            "CapabilityBoundingSet=cap_chown cap_kill",
            "DeviceAllow=/dev/null rw",
            "Environment=ONE=1 \"TWO=a \\$b\"",
            "EnvironmentFiles=/run/env (ignore_errors=yes)",
            "IPAddressDeny=0.0.0.0/0 ::/0",
            "MountFlags=private",
            "ProtectHostnameEx=yes:box",
            "RestrictAddressFamilies=",
            "RestrictNamespaces=net user",
            "StateDirectoryMode=0755",
            "StateDirectorySymlink=a:b",
            "SystemCallFilter=~reboot",
            "TemporaryFileSystem=/t:ro /u",
            "UMask=0007",
        ]
    );
    for (unit, namespaces) in [("b.service", "yes\n"), ("c.service", "no\n")] {
        let out = ask(&mut world, &format!("show {unit} -P RestrictNamespaces")).out;
        assert_eq!(out, namespaces);
    }
}

#[test]
fn units_and_their_dependencies_are_listed() {
    let mut world = system();
    world.manager.look_up(&Name::new("idle.service"));
    let names = |reply: &Reply| -> Vec<String> {
        let words = reply
            .out
            .lines()
            .filter_map(|line| line.split_whitespace().next());
        words.map(str::to_string).collect()
    };
    let reply = ask(&mut world, "list-units --type=service --no-legend --plain");
    assert_eq!(
        names(&reply),
        ["bad.service", "side.service", "web.service"]
    );
    let reply = ask(
        &mut world,
        "list-units --all --no-legend --plain *le.service",
    );
    assert_eq!(names(&reply), ["idle.service"]);
    let reply = ask(&mut world, "--failed --no-legend --plain");
    assert_eq!(names(&reply), ["bad.service"]);
    let reply = ask(&mut world, "list-units web.service");
    let lines: Vec<&str> = reply.out.lines().collect();
    assert_eq!(lines[0], "  UNIT        LOAD   ACTIVE SUB     DESCRIPTION");
    assert_eq!(lines[1], "  web.service loaded active running The Web");
    assert_eq!(lines[3].split('.').next(), Some("1 loaded units listed"));

    let reply = ask(&mut world, "list-dependencies all.target");
    assert_eq!(
        reply.out,
        "all.target\n\
         × ├─bad.service\n\
         ○ ├─inner.target\n\
         ● │ └─side.service\n\
         ● └─web.service\n"
    );
    let reply = ask(&mut world, "list-dependencies --reverse --plain side");
    assert_eq!(
        reply.out,
        "side.service\n○   inner.target\n○     all.target\n●   web.service\n"
    );
    let reply = ask(&mut world, "list-jobs");
    assert_eq!(reply.out, "No jobs running.\n");
}

#[test]
fn list_jobs_keeps_to_the_units_it_names() {
    let slow = "[Service]\nType=notify\nExecStart=/daemon\n";
    let mut world = world(&[("one.service", slow), ("two.service", slow)]);
    world.start("one.service");
    world.start("two.service");
    for line in ["list-jobs two.service", "list-jobs tw*"] {
        let out = ask(&mut world, line).out;
        assert!(out.contains("two.service") && !out.contains("one.service"));
        assert!(out.ends_with("\n1 jobs listed.\n"), "{out}");
    }
    // As systemd does, it takes a name for what it is.
    assert_eq!(ask(&mut world, "list-jobs two").out, "No jobs listed.\n");
}

#[test]
fn a_list_has_a_legend_unless_it_is_asked_without() {
    let mut world = world(&[(
        "slow.service",
        "[Service]\nType=notify\nExecStart=/daemon\n",
    )]);
    let none = ask(&mut world, "list-jobs --no-legend");
    assert_eq!(none.out, "");
    world.start("slow.service");
    for (line, legend) in [
        ("list-jobs", true),
        ("list-jobs --legend=yes", true),
        ("list-jobs --legend true", true),
        ("list-jobs --no-legend", false),
        ("list-jobs --legend=no", false),
        ("list-jobs --legend false", false),
        ("list-jobs -q", false),
        ("list-jobs -q --legend=yes", true),
        ("list-units --legend=yes", true),
        ("list-units --legend no", false),
        ("list-units --quiet", false),
    ] {
        let reply = ask(&mut world, line);
        let lines: Vec<&str> = reply.out.lines().collect();
        let header = lines[0].contains("UNIT");
        assert_eq!(header, legend, "{line}: {}", reply.out);
        let footer = lines.iter().any(|line| line.contains("listed."));
        assert_eq!(footer, legend, "{line}: {}", reply.out);
        assert!(reply.out.contains("slow.service"), "{line}: {}", reply.out);
    }
    assert_eq!(
        call("list-jobs --legend=perhaps"),
        Err("Failed to parse --legend= argument: perhaps".to_string())
    );
}

#[test]
fn a_type_that_does_not_exist_is_an_error() {
    let mut world = world(&[("idle.service", "[Service]\nExecStart=/daemon\n")]);
    world.manager.look_up(&Name::new("idle.service"));
    for line in ["list-units -t serivce", "list-units --type=service,bogus"] {
        let problem = call(line).unwrap_err();
        assert!(
            problem.starts_with("Unknown unit type or load state '"),
            "{line}: {problem}"
        );
    }
    // A load state is taken for `--state=`, which shows inactive units too.
    let reply = ask(&mut world, "list-units --type=loaded --no-legend --plain");
    assert!(reply.out.contains("idle.service"), "{}", reply.out);
    // Only systemd's client has the lists to print.
    assert!(systemctl::lacks(&["--type=help".to_string()]));
    // Any state may be asked for, and one that no unit is in finds none.
    let reply = ask(&mut world, "list-units --state=bogus --no-legend");
    assert_eq!(reply.out, "");
}

#[test]
fn a_client_hears_why_its_request_was_refused() {
    let mut world = world(&[
        (
            "hidden.service",
            "[Unit]\nRefuseManualStart=yes\nRefuseManualStop=yes\n[Service]\nExecStart=/daemon\n",
        ),
        (
            "user.service",
            "[Unit]\nWants=hidden.service\n[Service]\nExecStart=/daemon\n",
        ),
    ]);
    world.start("hidden.service");
    assert_eq!(world.started, Vec::<String>::new());
    assert_eq!(
        world.finished,
        [(0, "hidden.service".to_string(), JobResult::Failed)]
    );
    // A dependency still starts it.
    world.start("user.service");
    assert_eq!(world.started.len(), 2);

    let reply = systemctl::finished(
        &["no".to_string()],
        &[
            (Name::new("a.service"), JobResult::Done),
            (Name::new("b.service"), JobResult::Timeout),
        ],
        false,
    );
    assert_eq!(reply.err, "no\nJob for b.service timed out.\n");
    assert_eq!(reply.status, 1);
    assert_eq!(systemctl::finished(&[], &[], false), Reply::default());
}

fn items(text: &str) -> (Vec<tmpfiles::Item>, Vec<String>) {
    tmpfiles::parse(&[("x.conf".to_string(), text.to_string())], &host())
}

#[test]
fn user_tmpfiles_skip_only_rules_that_need_a_missing_directory() {
    let user = unit::specifier::User {
        uid: 1000,
        gid: 100,
        name: "visitor".into(),
        group: "users".into(),
        home: Some("/home/visitor".into()),
        runtime: None,
        cache: None,
        state: None,
        data: None,
    };
    let text = "d %t/cache\nf %h/log - - - - %L\nf %h/id - - - - %%t:%u:%U:%g:%G\nd %n\n";
    let (items, problems) =
        tmpfiles::parse_as(&[("user.conf".into(), text.into())], &host(), Some(&user));
    assert_eq!(problems, ["user.conf:4: unknown specifier %n"]);
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].path, "/home/visitor/id");
    assert_eq!(
        items[0].argument.as_deref(),
        Some("%t:visitor:1000:users:100")
    );
}

#[test]
fn tmpfiles_lines_give_their_fields() {
    let (items, problems) = items(
        "# a comment\n\
         z /dev/kvm 0666 - kvm -\n\
         d /run/a 0750 root :wheel 10d\n\
         f+! /run/nologin 0644 - - - \"Wait.\" \\x41\\n\n\
         L+ /run/link - - - - ../%H\n\
         'd-' '/root' ':700' - - '-' \n\
         q /tmp ~1777 - - ~2h\n\
         c /dev/x 0600 - - - 1:3\n\
         R! /tmp/x-%b-*\n",
    );
    assert_eq!(problems, Vec::<String>::new());
    let paths: Vec<&str> = items.iter().map(|item| item.path.as_str()).collect();
    assert_eq!(
        paths,
        [
            "/dev/x",
            "/root",
            "/run/a",
            "/run/link",
            "/run/nologin",
            "/tmp",
            "/dev/kvm",
            "/tmp/x-0123456789abcdef0123456789abcdef-*"
        ]
    );
    let [device, root, a, link, nologin, tmp, kvm, _] = items.as_slice() else {
        panic!("{items:#?}");
    };
    assert_eq!(device.kind, Kind::Device { block: false });
    assert_eq!(
        tmpfiles::device(device.argument.as_ref().unwrap()),
        Some((1, 3))
    );
    assert!(root.may_fail && root.mode.unwrap().if_new);
    assert_eq!(a.mode.unwrap().bits, 0o750);
    assert!(!a.user.as_ref().unwrap().if_new && a.group.as_ref().unwrap().if_new);
    assert_eq!(a.age, Some(10 * DAY));
    assert!(link.force);
    assert_eq!(link.argument.as_deref(), Some("../box.example.org"));
    assert!(nologin.force && nologin.boot);
    assert_eq!(nologin.argument.as_deref(), Some("\"Wait.\" A\n"));
    assert!(tmp.keep_first_level && tmp.mode.unwrap().masked);
    assert_eq!(kvm.group.as_ref().unwrap().name, "kvm");
}

#[test]
fn tmpfiles_mistakes_are_told_and_the_first_maker_wins() {
    let (items, problems) = items(
        "d /run/a 0750\n\
         d /run/a 0750\n\
         d /run/a 0700\n\
         z /run/a 0711\n\
         k /run/b\n\
         d relative\n\
         d /run/../etc\n\
         d /run/c 0999\n\
         w /run/d\n\
         f~ /run/e - - - - QQ==\n\
         d /run/f%?\n\
         d /run/%Z\n\
         d\n",
    );
    let kinds: Vec<Kind> = items.iter().map(|item| item.kind).collect();
    assert_eq!(kinds, [Kind::Directory, Kind::Directory, Kind::Adjust]);
    let lines: Vec<&str> = problems
        .iter()
        .filter_map(|problem| problem.split(':').nth(1))
        .collect();
    assert_eq!(lines, ["3", "5", "6", "7", "8", "9", "10", "12", "13"]);
}

#[test]
fn a_run_of_tmpfiles_is_about_its_prefixes() {
    let (items, _) = items("d /dev/a\nd /development\nd! /run/b\nd /run/c\n");
    let admitted = |scope: Scope| -> Vec<&str> {
        let items = items.iter().filter(|item| scope.admits(item));
        items.map(|item| item.path.as_str()).collect()
    };
    assert_eq!(
        admitted(Scope::default()),
        ["/dev/a", "/development", "/run/c"]
    );
    assert_eq!(
        admitted(Scope {
            boot: true,
            excluded: vec!["/dev".to_string()],
            ..Scope::default()
        }),
        ["/development", "/run/b", "/run/c"]
    );
    assert_eq!(
        admitted(Scope {
            prefixes: vec!["/dev/".to_string()],
            ..Scope::default()
        }),
        ["/dev/a"]
    );
    assert!(path_matches("/tmp/.X[0-9]*-lock", "/tmp/.X0-lock"));
    assert!(!path_matches("/tmp/*", "/tmp/.hidden"));
    assert!(!path_matches("/tmp/*", "/tmp/a/b"));
}

#[test]
fn tmpfiles_accepts_decimal_ids_without_an_account() {
    for id in [0, 9987, 65534, 65536, u32::MAX - 1] {
        assert_eq!(tmpfiles::numeric_id(&id.to_string()), Some(id));
    }
    for invalid in [
        "",
        "+3",
        "-1",
        "012",
        "65535",
        "4294967295",
        "4294967296",
        "user",
    ] {
        assert_eq!(tmpfiles::numeric_id(invalid), None);
    }
    let (items, errors) = items("d /tmp/trial-ep 0750 9987 :9988 -");
    assert!(errors.is_empty());
    assert_eq!(items[0].user.as_ref().unwrap().name, "9987");
    assert!(items[0].group.as_ref().unwrap().if_new);
}

#[test]
fn journal_ids_are_nonzero_with_one_canonical_form() {
    let id = Id::uuid("00112233-4455-6677-8899-AABBCCDDEEFF").unwrap();
    assert_eq!(id.to_string(), "00112233445566778899aabbccddeeff");
    assert_eq!(Id::parse(&id.to_string()), Some(id));
    assert_eq!(id.bytes(), std::array::from_fn(|i| i as u8 * 17));
    for bad in [
        "",
        "00112233",
        "00000000000000000000000000000000",
        "g0112233445566778899aabbccddeeff",
        "+0112233445566778899aabbccddeeff",
    ] {
        assert_eq!(Id::parse(bad), None);
    }
    assert_eq!(Id::uuid("0011223-34455-6677-8899-aabbccddeeff"), None);
}

#[test]
fn a_kernel_backlog_keeps_source_times_in_admission_order() {
    let mut journal = Journal::new(4096);
    for (i, source) in [500, 100, 100].into_iter().enumerate() {
        let (_, mut entry) = kernel(format!("6,{i},{source},-;log").as_bytes()).unwrap();
        entry.clock = Clock {
            monotonic: 900 + i as u64,
            realtime: 1000 + i as u64,
        };
        journal.submit(entry.into(), |number, record| {
            assert_eq!(number, i as u64 + 1);
            for name in ["_SOURCE_BOOTTIME_TIMESTAMP", "_SOURCE_MONOTONIC_TIMESTAMP"] {
                assert!(fields(record).contains(&format!("{name}={source}").into_bytes()));
            }
        });
        assert_eq!(
            journal.get(i as u64).unwrap().clock.monotonic,
            900 + i as u64
        );
    }
    for (realtime, monotonic) in [(0, 0), (1 << 55, 10), (1, 1 << 55)] {
        let mut bad = entry("x.service", 6, "bad clock");
        bad.clock = Clock {
            monotonic,
            realtime,
        };
        journal.submit(bad.into(), |_, _| panic!("invalid clock"));
    }
    assert_eq!(journal.range(), 0..3);
}

#[test]
fn journal_identity_falls_back_without_losing_a_saved_machine_id() {
    const UUID: &str = "00112233-4455-4677-8899-aabbccddeeff";
    let machine = identity().machine;
    for (boot, uuid, expected) in [
        ("", UUID, Id::uuid(UUID).unwrap()),
        (
            "malformed",
            "",
            Id::parse("01010101010141018101010101010101").unwrap(),
        ),
    ] {
        let mut problems = Vec::new();
        let host = Identity::resolve(
            "box".into(),
            boot,
            Some(machine),
            || Id::random(uuid, || Some([1; 16])),
            |_| panic!("existing machine ID rewritten"),
            &mut problems,
        );
        assert_eq!(host.boot, expected);
        assert_eq!(host.machine, machine);
        assert!(!host.stable);
        assert!(problems.iter().any(|p| p.contains("boot ID")));
    }
    for saved in [true, false] {
        let mut problems = Vec::new();
        let host = Identity::resolve(
            "box".into(),
            UUID,
            None,
            || Id::random("invalid", || Some([2; 16])),
            |id| {
                assert_eq!(id.to_string(), "02020202020242028202020202020202");
                saved
            },
            &mut problems,
        );
        assert_eq!(host.stable, saved);
        assert_eq!(problems.is_empty(), saved);
    }
    let host = Identity::resolve(
        "box".into(),
        "",
        None,
        || None,
        |_| panic!("temporary ID persisted"),
        &mut Vec::new(),
    );
    assert!(!host.stable);
}

#[test]
fn numeric_journal_fields_use_only_their_own_digits() {
    let entry = Entry {
        source: SourceTime::Socket(u64::MAX),
        origin: Origin::Process(Sender {
            pid: i32::MAX,
            uid: 0,
            gid: u32::MAX,
        }),
        ..Entry::default()
    };
    let encoded = fields(&entry.into());
    for field in [
        "_SOURCE_REALTIME_TIMESTAMP=18446744073709551615",
        "_PID=2147483647",
        "_UID=0",
        "_GID=4294967295",
    ] {
        assert!(encoded.iter().any(|value| value == field.as_bytes()));
    }
}

#[test]
fn units_that_somebody_only_asks_about_are_not_kept() {
    let mut world = world(&[
        (
            "idle@.service",
            "Wants=side@%i.service\n[Service]\nExecStart=/daemon",
        ),
        (
            "up.service",
            "Wants=missing.service\n[Service]\nExecStart=/daemon",
        ),
    ]);
    world.start("up.service");
    let names = |world: &World| -> Vec<String> {
        let list = world.manager.list();
        list.iter().map(|info| info.name.to_string()).collect()
    };
    let before = names(&world);
    assert!(before.contains(&"missing.service".to_string()));
    for round in 0..100 {
        for line in [
            format!("status idle@{round}.service nobody{round}.service"),
            format!("show -p Id dev-nothing{round}.device x{round}.mount y{round}.slice"),
            format!("is-active z{round}.socket z{round}.timer z{round}.path"),
            format!("list-dependencies idle@{round}.service"),
            "cat up.service missing.service".to_string(),
        ] {
            ask(&mut world, &line);
            let actions = world.manager.handle(world.clock, Event::Tick);
            assert_eq!(names(&world), before, "{line}");
            let told = actions
                .iter()
                .find(|action| matches!(action, Action::UnitNew(_) | Action::UnitRemoved(_)));
            assert!(told.is_none(), "{line}: {told:?}");
        }
    }
    assert_eq!(world.state("up.service"), "active (running)");
    // Those that something is done with are kept as before.
    ask(&mut world, "status idle@a.service");
    world.start("idle@a.service");
    assert_eq!(world.state("idle@a.service"), "active (running)");
    assert!(names(&world).contains(&"side@a.service".to_string()));
}

const BERLIN: &str = "CET-1CEST,M3.5.0,M10.5.0/3";

/// A file of the zone database that has nothing but a rule.
fn zone_file(rule: &str) -> Vec<u8> {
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

#[test]
fn the_log_is_read_on_the_machines_clocks() {
    let local = Rc::new(Zone::from_rule(BERLIN).unwrap());
    let print = |output: &str, local: &Rc<Zone>, second: u64| {
        let mut entry = entry("web.service", 6, "hello");
        entry.clock.realtime = second * SEC;
        let mut out = String::new();
        let output = Output::parse(output).unwrap();
        let style = Style {
            local: local.clone(),
            ..Style::default()
        };
        output.print_on(&style, &entry, &identity(), 9, &mut out);
        out.split(" box ").next().unwrap().to_string()
    };
    // The clocks go from 02:00 to 03:00 on 2027-03-28, and from 03:00 back
    // to 02:00 on 2027-10-31.
    for (second, short, iso) in [
        (
            1_806_195_599,
            "Mar 28 01:59:59",
            "2027-03-28T01:59:59+01:00",
        ),
        (
            1_806_195_600,
            "Mar 28 03:00:00",
            "2027-03-28T03:00:00+02:00",
        ),
        (
            1_824_944_399,
            "Oct 31 02:59:59",
            "2027-10-31T02:59:59+02:00",
        ),
        (
            1_824_944_400,
            "Oct 31 02:00:00",
            "2027-10-31T02:00:00+01:00",
        ),
    ] {
        assert_eq!(print("short", &local, second), short);
        assert_eq!(print("short-iso", &local, second), iso);
    }

    // A date given to `--since` is of the same clocks, unless it says UTC.
    let zones = Zones::new(|name| name.is_none().then(|| zone_file(BERLIN)));
    let since = |text: &str| {
        let arguments = ["--since".to_string(), text.to_string()];
        let reading = Reading::parse(&arguments, &"0".repeat(32), 0, &zones);
        reading.unwrap().unwrap().filter.since.unwrap() / SEC
    };
    assert_eq!(since("2027-03-28 01:59:59"), 1_806_195_599);
    assert_eq!(since("2027-03-28 03:00:00"), 1_806_195_600);
    assert_eq!(since("2027-03-28 01:00:00 UTC"), 1_806_195_600);
    assert_eq!(since("@1806195600"), 1_806_195_600);

    // A machine without a zone, or with a file that is none, reads UTC.
    let junk: fn(Option<&str>) -> Option<Vec<u8>> = |_| Some(b"junk".to_vec());
    for zones in [Zones::new(|_| None), Zones::new(junk)] {
        let local = zones.local();
        assert_eq!(print("short", local, 1_806_195_600), "Mar 28 01:00:00");
        assert_eq!(
            print("short-iso", local, 1_806_195_600),
            "2027-03-28T01:00:00+00:00"
        );
    }
}

#[test]
fn lines_with_a_plus_are_the_oldest() {
    let mut journal = Journal::new(1 << 20);
    for message in ["one", "two", "three", "four"] {
        journal.submit(entry("web.service", 6, message).into(), |_, _| {});
        journal.submit(entry("other.service", 6, message).into(), |_, _| {});
    }
    let parse = |line: &str| {
        let arguments: Vec<String> = line.split_whitespace().map(str::to_string).collect();
        read_arguments(&arguments, &"0".repeat(32), 0)
    };
    let printed = |line: &str| {
        let mut reading = parse(line).unwrap().unwrap();
        let mut messages = Vec::new();
        for number in reading.start(&journal)..journal.range().end {
            let entry = journal.get(number).unwrap();
            if reading.takes(entry) {
                messages.push(String::from_utf8_lossy(&entry.message).into_owned());
            }
        }
        messages
    };
    assert_eq!(printed("-u web -n +2"), ["one", "two"]);
    assert_eq!(printed("-u web -n+3"), ["one", "two", "three"]);
    assert_eq!(printed("-u web --lines=+0"), [""; 0]);
    assert_eq!(printed("-u web -n 2"), ["three", "four"]);
    assert_eq!(printed("-u web -n +2 --no-tail").len(), 4);
    for line in ["-f -n +2", "-r -n +2"] {
        assert_eq!(
            parse(line),
            Err("--lines=+N is unsupported when --reverse or --follow is specified.".to_string()),
            "{line}"
        );
    }
}

#[test]
fn short_full_names_the_day_and_the_zone() {
    let mut out = String::new();
    let entry = entry("web.service", 6, "hello");
    let output = Output::parse("short-full").unwrap();
    output.print(&entry, &identity(), 9, false, &mut out);
    assert_eq!(out, "Tue 2026-12-15 04:55:28 UTC box prog[42]: hello\n");
}

#[test]
fn the_end_of_the_log_is_its_last_thousand_lines() {
    for (line, lines) in [
        ("-e", Some(1000)),
        ("--pager-end --since=@1", Some(1000)),
        ("-e -n 5", Some(5)),
        ("-e -n all", None),
        ("-e -f", Some(10)),
        ("-e --no-tail", None),
        ("-e -n +2", None),
    ] {
        let arguments: Vec<String> = line.split_whitespace().map(str::to_string).collect();
        let reading = read_arguments(&arguments, &"0".repeat(32), 0);
        assert_eq!(reading.unwrap().unwrap().lines, lines, "{line}");
    }
}

#[test]
fn the_log_can_be_read_without_the_host() {
    let arguments = ["--no-hostname".to_string()];
    let reading = read_arguments(&arguments, &"0".repeat(32), 0);
    let reading = reading.unwrap().unwrap();
    let entry = entry("web.service", 6, "first\nsecond");
    let mut out = String::new();
    let style = reading.style();
    reading
        .output
        .print_on(&style, &entry, &identity(), 9, &mut out);
    let indent = " ".repeat(" prog[42]: ".len());
    assert_eq!(
        out,
        format!("Dec 15 04:55:28 prog[42]: first\n{indent}second\n")
    );
}

#[test]
fn since_takes_the_times_systemd_takes() {
    let zones = Zones::new(|name| name.is_none().then(|| zone_file("<-03>3")));
    // 2026-12-15 04:55:28 UTC, which is 01:55:28 on these clocks.
    let now = 1_797_310_528;
    let since = |text: &str| {
        let arguments = ["--since".to_string(), text.to_string()];
        let reading = Reading::parse(&arguments, &"0".repeat(32), now * SEC, &zones);
        reading.map(|reading| reading.unwrap().filter.since.unwrap() / SEC)
    };
    // 00:00:00 of the 15th on these clocks.
    let midnight = now - 6928;
    for (text, second) in [
        ("today", midnight),
        ("yesterday", midnight - 86_400),
        ("tomorrow", midnight + 86_400),
        ("-90s", now - 90),
        ("-1h 30min", now - 5400),
        ("+1min", now + 60),
        ("1 hour ago", now - 3600),
        ("2 days ago", now - 172_800),
        ("5s left", now + 5),
        ("00:30", midnight + 1800),
        ("00:30:15", midnight + 1815),
        ("2026-12-15", midnight),
        ("2026-12-15T00:30:15", midnight + 1815),
        ("2026-12-15 04:55:28 UTC", now),
        ("today UTC", now - 17_728),
    ] {
        assert_eq!(since(text), Ok(second), "{text}");
    }
    for text in ["soon", "ago", "-", "25:00", "1 hour", "2026-13-01"] {
        assert_eq!(
            since(text),
            Err(format!("Failed to parse timestamp: {text}")),
            "{text}"
        );
    }
}

#[test]
fn until_bounds_the_log_from_above() {
    let mut journal = Journal::new(1 << 20);
    for second in [10, 20, 30] {
        let mut entry = entry("web.service", 6, &second.to_string());
        entry.clock.realtime = second * SEC;
        journal.submit(entry.into(), |_, _| {});
    }
    let printed = |line: &str| {
        let arguments: Vec<String> = line.split_whitespace().map(str::to_string).collect();
        let mut reading = read_arguments(&arguments, &"0".repeat(32), 40 * SEC)?.unwrap();
        let mut messages = Vec::new();
        for number in reading.start(&journal)..journal.range().end {
            let entry = journal.get(number).unwrap();
            if reading.takes(entry) {
                messages.push(String::from_utf8_lossy(&entry.message).into_owned());
            }
        }
        Ok::<_, String>(messages)
    };
    assert_eq!(printed("--until @20").unwrap(), ["10", "20"]);
    assert_eq!(printed("-U -15s").unwrap(), ["10", "20"]);
    assert_eq!(printed("--since=@15 --until=@25").unwrap(), ["20"]);
    assert_eq!(printed("--until=@20 -n 1").unwrap(), ["20"]);
    assert_eq!(
        printed("--since=@25 --until=@15"),
        Err("--since= must be before --until=.".to_string())
    );
}

#[test]
fn utc_is_how_times_are_printed_and_not_how_they_are_given() {
    let zones = Zones::new(|name| name.is_none().then(|| zone_file("<-03>3")));
    let arguments = [
        "--utc".to_string(),
        "--since=2026-12-15 01:55:28".to_string(),
    ];
    let reading = Reading::parse(&arguments, &"0".repeat(32), 0, &zones);
    let reading = reading.unwrap().unwrap();
    assert_eq!(reading.filter.since, Some(1_797_310_528 * SEC));
    let entry = entry("web.service", 6, "hello");
    let mut out = String::new();
    let style = reading.style();
    reading
        .output
        .print_on(&style, &entry, &identity(), 9, &mut out);
    assert_eq!(out, "Dec 15 04:55:28 box prog[42]: hello\n");
}

#[test]
fn precise_outputs_have_the_microseconds() {
    let mut entry = entry("web.service", 6, "hello");
    entry.clock.realtime += 1234;
    for (output, time) in [
        ("short-precise", "Dec 15 04:55:28.001234"),
        ("short-iso-precise", "2026-12-15T04:55:28.001234+00:00"),
        ("short-unix", "1797310528.001234"),
    ] {
        let mut out = String::new();
        let output = Output::parse(output).expect(output);
        output.print(&entry, &identity(), 9, false, &mut out);
        assert_eq!(out, format!("{time} box prog[42]: hello\n"));
    }
}

#[test]
fn tmpfiles_reads_its_command_line() {
    let request = |line: &str| {
        let arguments: Vec<String> = line.split_whitespace().map(str::to_string).collect();
        tmpfiles::request(&arguments)
    };
    for line in [
        "--create --prefix /run --exclude-prefix /run/x a.conf",
        "--create --prefix=/run --exclude-prefix=/run/x -- a.conf",
    ] {
        let asked = request(line).expect(line);
        assert_eq!(asked.scope.prefixes, ["/run"], "{line}");
        assert_eq!(asked.scope.excluded, ["/run/x"], "{line}");
        assert_eq!(asked.files, ["a.conf"], "{line}");
        assert!(asked.create && !asked.remove, "{line}");
    }
    // Looking needs no command to carry out.
    assert!(request("--cat-config").unwrap().cat_config);
    assert!(request("--help").unwrap().help);
    assert!(request("-h --create").unwrap().help);
    assert!(request("--version").unwrap().version);
    assert!(request("--dry-run --create").unwrap().dry_run);
    let refused = |line: &str| request(line).unwrap_err();
    assert_eq!(refused("--create --prefix"), "--prefix needs a value");
    assert_eq!(
        refused("--create --root=/x"),
        "unrecognized option '--root=/x'"
    );
    assert_eq!(
        refused("a.conf"),
        "give one of --create, --clean and --remove"
    );
}

#[test]
fn notify_reads_its_command_line() {
    let request = |arguments: &[&str]| {
        let arguments: Vec<String> = arguments.iter().map(|word| word.to_string()).collect();
        let processes = Processes {
            own: 30,
            parent: 20,
            manager: Some(10),
        };
        notify::request(&arguments, processes, 7)
    };
    let asked = request(&["--status", "half way there", "--ready", "X_Y=1"]).unwrap();
    assert_eq!(asked.lines, ["STATUS=half way there", "READY=1", "X_Y=1"]);
    assert!(asked.block);
    assert_eq!(asked.sender, 20);
    for (argument, pid) in [
        ("--pid", 20),
        ("--pid=", 20),
        ("--pid=auto", 20),
        ("--pid=self", 30),
        ("--pid=parent", 20),
        ("--pid=44", 44),
    ] {
        let asked = request(&[argument]).expect(argument);
        assert_eq!(asked.sender, pid, "{argument}");
        assert_eq!(asked.lines, [format!("MAINPID={pid}")], "{argument}");
    }
    assert!(request(&["--booted"]).unwrap().booted);
    assert!(request(&["--help"]).unwrap().help);
    assert!(request(&["--version"]).unwrap().version);
    let refused = |arguments: &[&str]| request(arguments).unwrap_err();
    assert_eq!(refused(&["--status"]), "--status needs a value");
    assert_eq!(refused(&["--pid=soon"]), "not a process ID: soon");
    assert_eq!(refused(&["--uid=1"]), "unrecognized option '--uid=1'");
    assert_eq!(refused(&["ready"]), "not an assignment: ready");
    assert_eq!(refused(&["--no-block"]), "nothing to say");
}

#[test]
fn show_of_the_manager_has_the_defaults_of_units() {
    let mut world = world(&[]);
    let text = "[Manager]\nDefaultLimitNOFILE=100:200\nDefaultTimeoutStopSec=8s\n";
    let kernel = Kernel {
        limits: [(u64::MAX, u64::MAX); LIMITS.len()],
        nr_open: 1 << 20,
        tasks: 1000,
    };
    let (defaults, problems) = SystemConf::parse([("system.conf", text)]).unit_defaults(&kernel);
    assert!(problems.is_empty(), "{problems:?}");
    world.manager.set_unit_defaults(defaults);
    let show = "show -p DefaultLimitNOFILE,DefaultLimitNOFILESoft,DefaultTimeoutStopUSec";
    let reply = ask(&mut world, show);
    let mut lines: Vec<_> = reply.out.lines().collect();
    lines.sort_unstable();
    assert_eq!(
        lines,
        [
            "DefaultLimitNOFILE=200",
            "DefaultLimitNOFILESoft=100",
            "DefaultTimeoutStopUSec=8s",
        ]
    );
}
