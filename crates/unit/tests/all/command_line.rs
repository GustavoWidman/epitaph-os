//! What the manager makes of the kernel's command line.

use unit::command_line::{debug, default_unit, fstab, run, words};
use unit::generate::Generated;

#[test]
fn quotes_hold_words_together_and_backslashes_stay() {
    let line = "ro systemd.run=\"/bin/echo a  b\" x='c d' y=e\\ f z=\"g\n";
    assert_eq!(
        words(line),
        [
            "ro",
            "systemd.run=/bin/echo a  b",
            "x=c d",
            "y=e\\ f",
            "z=g\n"
        ]
    );
    assert_eq!(words("rd.systemd.unit=a.target quiet"), ["quiet"]);
}

#[test]
fn the_last_unit_or_runlevel_word_counts() {
    let unit = |line| default_unit(line).map(|name| name.to_string());
    for (line, target) in [
        ("emergency", "emergency.target"),
        ("-b", "emergency.target"),
        ("rescue", "rescue.target"),
        ("single", "rescue.target"),
        ("-s", "rescue.target"),
        ("s", "rescue.target"),
        ("S", "rescue.target"),
        ("1", "rescue.target"),
        ("2", "multi-user.target"),
        ("3", "multi-user.target"),
        ("4", "multi-user.target"),
        ("5", "graphical.target"),
        ("systemd.unit=a.target single", "rescue.target"),
        ("single systemd.unit=a.target", "a.target"),
        ("3 systemd.unit=broken", "multi-user.target"),
    ] {
        assert_eq!(unit(line).as_deref(), Some(target), "{line}");
    }
    for line in [
        "",
        "quiet 6 0 x=1",
        "rd.systemd.unit=a.target",
        "a=\"b single c\"",
        "rd.rescue",
    ] {
        assert_eq!(unit(line), None, "{line}");
    }
}

#[test]
fn the_line_switches_the_entries_of_an_fstab_off() {
    let (disk, swap) = ("/dev/sda1 / ext4", "/dev/sda2 none swap sw");
    let table = format!("{disk}\n{swap}");
    for (line, left) in [
        ("quiet rd.fstab=no", table.as_str()),
        ("fstab=no", ""),
        ("fstab=0 fstab", &table),
        ("systemd.swap=no", disk),
        ("systemd.swap=no systemd.swap=yes", &table),
    ] {
        assert_eq!(fstab(line, &table), (left.to_string(), vec![]), "{line}");
    }
    let (left, problems) = fstab("fstab=never", &table);
    assert_eq!(left, table);
    assert_eq!(problems, ["fstab=never: not a boolean"]);
}

fn link(path: &str, target: &str) -> Generated {
    Generated::Link {
        path: path.to_string(),
        target: target.to_string(),
    }
}

fn wants(target: &str, name: &str) -> Generated {
    link(
        &format!("{target}.wants/{name}"),
        &format!("/usr/lib/systemd/system/{name}"),
    )
}

#[test]
fn masks_and_wants_go_before_every_other_unit_file() {
    let written = debug(
        "systemd.mask=nginx systemd.mask=/dev/vda2 systemd.wants=a.timer \
         systemd.mask=/home systemd.mask",
    );
    assert_eq!(
        written.early,
        [
            link("nginx.service", "/dev/null"),
            link("dev-vda2.device", "/dev/null"),
            link("home.mount", "/dev/null"),
            wants("default.target", "a.timer"),
        ]
    );
    assert_eq!(written.normal, []);
    assert_eq!(written.problems, ["systemd.mask: not a unit name"]);
    let written = debug("systemd.wants=b single");
    assert_eq!(written.early, [wants("rescue.target", "b.service")]);
}

#[test]
fn a_debug_shell_is_wanted_on_the_terminal_asked_for() {
    let shell = wants("default.target", "debug-shell.service");
    for line in [
        "systemd.debug_shell",
        "systemd.debug-shell=yes",
        "systemd.debug_shell systemd.default_debug_tty=/dev/tty9",
    ] {
        assert_eq!(debug(line).early, std::slice::from_ref(&shell), "{line}");
    }
    for line in [
        "",
        "systemd.debug_shell=no",
        "systemd.default_debug_tty=ttyS1",
        "rd.systemd.debug_shell",
    ] {
        assert_eq!(debug(line).early, [], "{line}");
    }
    for line in [
        "systemd.debug_shell=/dev/ttyS1",
        "systemd.default_debug_tty=ttyS1 systemd.debug_shell",
    ] {
        let early = debug(line).early;
        let Some(Generated::File { path, text }) = early.first() else {
            panic!("{line}: {early:?}");
        };
        assert_eq!(path, "debug-shell.service.d/50-tty.conf");
        assert!(text.ends_with("[Service]\nTTYPath=/dev/ttyS1\n"), "{text}");
        assert_eq!(early[1], shell);
    }
}

#[test]
fn commands_of_the_line_become_the_service_that_the_boot_is_for() {
    assert_eq!(
        run("quiet systemd.run_failure_action=reboot"),
        Default::default()
    );
    let written = run("systemd.run=\"/bin/echo 100%\" systemd.run=/bin/true \
                       systemd.run-failure-action=none");
    let files: Vec<_> = written
        .normal
        .iter()
        .map(|unit| match unit {
            Generated::File { path, text } => (path.as_str(), text.as_str()),
            Generated::Link { path, target } => (path.as_str(), target.as_str()),
        })
        .collect();
    let [service, target, alias] = files.as_slice() else {
        panic!("{files:?}");
    };
    assert_eq!(service.0, "kernel-command-line.service");
    assert!(
        service.1.contains("\nSuccessAction=exit\n"),
        "{}",
        service.1
    );
    assert!(!service.1.contains("FailureAction"), "{}", service.1);
    assert!(
        service.1.ends_with(
            "\n[Service]\nType=oneshot\nStandardOutput=journal+console\n\
             ExecStart=/bin/echo 100%%\nExecStart=/bin/true\n"
        ),
        "{}",
        service.1
    );
    assert_eq!(target.0, "kernel-command-line.target");
    assert!(target.1.contains("Requires=kernel-command-line.service\n"));
    assert_eq!(*alias, ("default.target", "kernel-command-line.target"));
    assert!(written.early.is_empty() && written.problems.is_empty());
}
