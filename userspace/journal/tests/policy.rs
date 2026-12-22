use journal::config::{writes_files, Config, Limits, Mode};
use journal::policy::Timer;
use std::fs;
use unit::manager::Clock;
use unit::value::{MINUTE, SEC};
const MIB: u64 = 1 << 20;

#[test]
fn config_shadowing_masks_errors_and_defaults() {
    let root = std::env::temp_dir().join(format!("journal-conf-{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    for prefix in ["etc", "run", "usr/local/lib", "usr/lib"] {
        fs::create_dir_all(root.join(prefix).join("systemd/journald.conf.d")).unwrap();
    }
    let write =
        |name: &str, text: &str| fs::write(root.join(name), format!("[Journal]\n{text}")).unwrap();
    write("usr/lib/systemd/journald.conf", "ReadKMsg=no");
    write(
        "etc/systemd/journald.conf",
        "Storage=persistent\nSyncIntervalSec=4s\nMaxFileSec=10d\nSystemMaxUse=30M",
    );
    write(
        "usr/lib/systemd/journald.conf.d/50-a.conf",
        "Storage=none\nReadKMsg=no",
    );
    write(
        "usr/local/lib/systemd/journald.conf.d/50-a.conf",
        "Storage=volatile",
    );
    write(
        "run/systemd/journald.conf.d/50-a.conf",
        "Storage=auto\nSystemMaxUse=1G\nRuntimeMaxFiles=0",
    );
    write("run/systemd/journald.conf.d/60-b.conf", "SplitMode=none");
    std::os::unix::fs::symlink(
        "/dev/null",
        root.join("etc/systemd/journald.conf.d/60-b.conf"),
    )
    .unwrap();
    write("etc/systemd/journald.conf.d/80-c.conf","SystemMaxUse=2M\nSystemMaxUse=9999999999999999999999T\nSyncIntervalSec=0\nMaxFileSec=0\nMaxRetentionSec=1h 2s\nRateLimitBurst=0\nRateLimitInterval=3\nRateLimitIntervalSec=2min\nMaxLevelStore=err\nForwardToConsole=yes\nSplitMode=login\nCompress=no\nSeal=no\nCompress=invalid\nCompress=4K\nSeal=yes\nAudit=yes\nStorage=bad");
    let (c, errors) = Config::read(&root, false);
    assert_eq!(errors.len(), 6, "{errors:?}");
    assert!(errors[0].contains("80-c.conf:3:"));
    assert_eq!(c.storage, Mode::Auto);
    assert_eq!(c.compress, Some(4096));
    for (setting, expected) in [("no", None), ("yes", Some(512)), ("2", Some(8))] {
        write(
            "etc/systemd/journald.conf.d/90-compress.conf",
            &format!("Compress={setting}"),
        );
        assert_eq!(Config::read(&root, false).0.compress, expected);
    }
    assert!(c.split_uid && c.read_kmsg && c.forward_console);
    assert_eq!(c.rate.interval, 2 * MINUTE);
    assert_eq!(c.rate.burst, 0);
    assert_eq!(c.max_level_store, 3);
    assert_eq!(c.system.max_use, Some(2 * MIB));
    assert_eq!(c.runtime.max_files, Some(0));
    assert_eq!(c.retention, 3602 * SEC);
    assert_eq!(c.sync_interval, 5 * MINUTE);
    assert_eq!(c.max_file_age, 0);
    write(
        "etc/systemd/journald.conf.d/90-retention.conf",
        "MaxRetentionSec=0",
    );
    assert_eq!(Config::read(&root, false).0.retention, 0);
    assert_eq!(Config::default().max_file_age, 2_629_800 * SEC);
    assert_eq!(Config::read(&root, true).0.storage, Mode::Volatile);
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn metric_floors_ceiling_and_disabled_tests() {
    let defaults = Limits::default().resolve(100 * MIB, 3 * MIB, 4096);
    assert_eq!(
        (
            defaults.max_use,
            defaults.keep_free,
            defaults.min_use,
            defaults.max_size,
            defaults.max_files
        ),
        (10 * MIB, 5 * MIB, 3 * MIB, 5 * MIB / 4, 100)
    );
    assert_eq!(defaults.limit(2 * MIB, 0), 3 * MIB);
    assert_eq!(defaults.limit(2 * MIB, 7 * MIB), 4 * MIB);
    assert_eq!(defaults.limit(2 * MIB, u64::MAX), 10 * MIB);
    let small = Limits {
        max_use: Some(1),
        max_size: Some(MIB + 1),
        ..Limits::default()
    }
    .resolve(0, u64::MAX, 4096);
    assert_eq!(small.max_size, MIB + 4096);
    assert_eq!(small.max_use, 2 * small.max_size);
    assert_eq!(small.min_use, small.max_use);
    let mut unlimited = Limits {
        max_use: Some(0),
        max_size: Some(0),
        max_files: Some(0),
        keep_free: Some(0),
    }
    .resolve(0, 9 * MIB, 4096);
    assert_eq!(unlimited.limit(42, 1000), 0);
    assert_eq!(unlimited.file_limit, 0xfffff000);
    assert_eq!(unlimited.table_limit, 128 * MIB);
    unlimited.clamp_runtime(&small);
    assert_eq!(unlimited.file_limit, small.file_limit);
    assert_eq!(unlimited.table_limit, small.file_limit);
    let huge = Limits::default().resolve(u64::MAX, 0, 4096);
    assert_eq!(
        (huge.max_use, huge.keep_free, huge.min_use, huge.max_size),
        (4096 * MIB, 4096 * MIB, 16 * MIB, 128 * MIB)
    );
}

#[test]
fn speculation_shrinks_before_it_touches_the_reserve() {
    let m = Limits::default().resolve(100 * MIB, 0, 4096);
    assert_eq!(m.growth(0, MIB / 4, MIB, MIB, 4096), Some(MIB / 2));
    assert_eq!(m.growth(MIB / 2, MIB, MIB, 5 * MIB, 4096), None);
    assert_eq!(
        m.growth(MIB / 2, MIB, 2 * MIB, 5 * MIB + MIB / 2 + 99, 4096),
        Some(MIB)
    );
    assert_eq!(m.growth(0, MIB / 4, MIB, 1, 4096), None);
}

#[test]
fn urgency_advances_but_traffic_never_postpones_a_sync() {
    let mut timer = Timer::default();
    timer.dirty(4, 3, 20);
    timer.dirty(10, 7, 20);
    assert_eq!(timer.sync, Some(24));
    timer.vacuum = Some(104);
    let clock = Clock {
        realtime: 100,
        monotonic: 11,
    };
    assert_eq!(timer.wait(clock), Some(4));
    timer.dirty(11, 2, 20);
    assert_eq!(timer.wait(clock), Some(0));
}

#[test]
fn a_terminal_takes_the_place_of_the_console() {
    let root = std::env::temp_dir().join(format!("journal-terminal-{}", std::process::id()));
    fs::create_dir_all(root.join("etc/systemd")).unwrap();
    let read = |settings: &str| {
        let text = format!("[Journal]\n{settings}\n");
        fs::write(root.join("etc/systemd/journald.conf"), text).unwrap();
        let (config, warnings) = Config::for_boot(&root, "");
        (config.console, warnings.len())
    };
    let terminal = "TTYPath=/dev/ttyS0";
    assert_eq!(read(""), ("/dev/console".into(), 0));
    assert_eq!(read(terminal), ("/dev/ttyS0".into(), 0));
    assert_eq!(
        read(&format!("{terminal}\nTTYPath=ttyS1")),
        ("/dev/ttyS0".into(), 1)
    );
    assert_eq!(
        read(&format!("{terminal}\nTTYPath=")),
        ("/dev/console".into(), 0)
    );
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn console_forwarding_uses_the_last_valid_override_of_each_setting() {
    let root = std::env::temp_dir().join(format!("journal-console-{}", std::process::id()));
    fs::create_dir_all(root.join("etc/systemd")).unwrap();
    let read = |args: &str| {
        let (c, warnings) = Config::for_boot(&root, args);
        (c.forward_console, c.max_level_console, warnings.len())
    };
    let forward = "systemd.journald.forward_to_console";
    let level = "systemd.journald.max_level_console";
    assert_eq!(read(""), (false, 6, 0));
    assert_eq!(read(forward), (true, 6, 0));
    fs::write(
        root.join("etc/systemd/journald.conf"),
        "[Journal]\nForwardToConsole=yes\nMaxLevelConsole=notice\n",
    )
    .unwrap();
    assert_eq!(read(""), (true, 5, 0));
    assert_eq!(read(&format!("{forward}=no {level}=debug")), (false, 7, 0));
    assert_eq!(
        read(&format!("{forward}=off {forward} {level}=err {level}=4")),
        (true, 4, 0)
    );
    assert_eq!(read(&format!("{forward}= {level} {level}=8")), (true, 5, 3));
    assert_eq!(
        read(&format!(
            "{forward}=0 {forward}=maybe {level}=0 {level}=bad"
        )),
        (false, 0, 2)
    );
    let rd = "rd.systemd.journald.max-level-console=crit";
    assert_eq!(read(rd), (true, 5, 0));
    fs::write(root.join("etc/initrd-release"), "").unwrap();
    assert_eq!(read(rd), (true, 2, 0));
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn files_that_never_leave_run_have_the_size_that_was_asked_for() {
    let mut config = Config {
        runtime: Limits {
            max_size: Some(64 * MIB),
            max_use: Some(500 * MIB),
            ..Limits::default()
        },
        ..Config::default()
    };
    for (storage, size) in [
        (Mode::Volatile, 64 * MIB),
        (Mode::Auto, MIB / 2),
        (Mode::Persistent, MIB / 2),
    ] {
        config.storage = storage;
        let metrics = config.resolve_runtime(1000 * MIB, 0, 4096);
        assert_eq!((metrics.file_limit, metrics.table_limit), (size, size));
        assert_eq!(metrics.max_use, 500 * MIB);
    }
}

#[test]
fn files_are_written_where_there_is_a_reader_unless_the_command_line_says() {
    for reader in [false, true] {
        assert_eq!(writes_files("quiet root=/dev/vda", reader), reader);
        assert_eq!(writes_files("epitaph.journal-writer=maybe", reader), reader);
        for on in ["", "=1", "=yes", "=true"] {
            assert!(writes_files(
                &format!("ro epitaph.journal-writer{on} quiet"),
                reader
            ));
        }
        for off in ["=0", "=no", "=false"] {
            assert!(!writes_files(
                &format!("epitaph.journal-writer{off}"),
                reader
            ));
        }
    }
    assert!(!writes_files(
        "epitaph.journal-writer=1 epitaph.journal-writer=0",
        true
    ));
    assert!(writes_files(
        "epitaph.journal-writer=0 epitaph.journal-writer",
        false
    ));
}
