//! What `systemctl` makes of its command line.

use unit::config::EmergencyAction;
use unit::manager::Request;
use unit::systemctl::{self, compat, lacks, now, reloads, Call, Compat};

fn words(line: &str) -> Vec<String> {
    line.split_whitespace().map(str::to_string).collect()
}

#[test]
fn only_verbs_and_options_without_an_answer_here_are_left() {
    for line in [
        "list-unit-files",
        "--type=service list-unit-files nginx*",
        "enable nginx.service",
        "is-enabled a",
        "list-timers --all",
        "kill --signal=HUP a",
        "start --wait a",
        "-o json list-units",
    ] {
        assert!(lacks(&words(line)), "{line}");
    }
    for line in [
        "start a",
        "-i reboot",
        "status a --no-pager",
        "show a -p Id",
        "start",
        "show a -p",
        "start a/b",
    ] {
        assert!(!lacks(&words(line)), "{line}");
    }
}

#[test]
fn now_is_the_change_of_the_files_and_then_a_job() {
    let split = |line: &str| now(&words(line));
    for (line, files, job) in [
        ("enable --now a b", "enable a b", "start a b"),
        ("--now reenable a", "reenable a", "start a"),
        ("disable --now -q a", "disable -q a", "stop a -q"),
        (
            "mask --now --runtime --no-block a",
            "mask --runtime --no-block a",
            "stop a --no-block",
        ),
        (
            "enable --now /etc/x/a.service b@.service c@d.service",
            "enable /etc/x/a.service b@.service c@d.service",
            "start a.service c@d.service",
        ),
    ] {
        assert_eq!(split(line), Some((words(files), words(job))), "{line}");
    }
    for line in [
        "enable a",
        "start --now a",
        "enable --now --global a",
        "enable --now --root=/mnt a",
        "enable --now --image=/x a",
    ] {
        assert_eq!(split(line), None, "{line}");
    }
}

#[test]
fn a_change_of_unit_files_is_followed_by_a_reload() {
    for line in [
        "enable a",
        "--now disable a",
        "reenable a",
        "preset a",
        "preset-all",
        "--runtime mask a",
        "unmask a",
        "link /etc/a.service",
        "revert a",
        "add-wants b.target a",
        "add-requires b.target a",
        "set-default b.target",
        "edit a",
        "--preset-mode full -qt service enable a",
    ] {
        assert!(reloads(&words(line)), "{line}");
    }
    for line in [
        "start enable",
        "-t mask list-unit-files",
        "-qt mask list-unit-files",
        "--state enabled list-unit-files",
        "is-enabled a",
        "list-unit-files",
        "enable --no-reload a",
        "enable --global a",
        "enable --root=/mnt a",
        "enable --root /mnt a",
        "enable --image=/x a",
        "daemon-reload",
    ] {
        assert!(!reloads(&words(line)), "{line}");
    }
    let split = now(&words("--preset-mode full enable --now a"));
    assert_eq!(split.map(|(_, job)| job), Some(words("start a")));
}

#[test]
fn the_names_of_a_reload_or_try_restart_are_one_request() {
    for verb in [
        "try-reload-or-restart",
        "reload-or-try-restart",
        "force-reload",
        "condreload",
    ] {
        let Ok(Call::Jobs { request, .. }) = systemctl::parse(&words(&format!("{verb} a")), false)
        else {
            panic!("{verb}");
        };
        assert_eq!(request, Request::ReloadOrTryRestart);
    }
}

#[test]
fn a_verb_that_takes_nothing_is_refused_with_an_argument() {
    for line in [
        "poweroff now",
        "reboot web.service",
        "reboot -f now",
        "halt 0",
        "kexec now",
        "default web",
        "rescue web",
        "emergency web",
        "daemon-reload web",
        "daemon-reexec web",
        "is-system-running web",
    ] {
        assert_eq!(
            systemctl::parse(&words(line), false),
            Err("Too many arguments.".to_string()),
            "{line}"
        );
        assert!(!lacks(&words(line)), "{line}");
    }
}

#[test]
fn only_this_managers_kexec_needs_a_kernel() {
    for line in ["kexec", "kexec -f", "kexec -ff", "--no-block kexec"] {
        assert!(systemctl::needs_kernel(&words(line)), "{line}");
    }
    for line in ["reboot", "kexec now", "kexec -M box", "start kexec"] {
        assert!(!systemctl::needs_kernel(&words(line)), "{line}");
    }
}

#[test]
fn forced_twice_asks_nobody_to_end_the_system() {
    for (line, action) in [
        ("reboot -ff", EmergencyAction::RebootForce),
        ("poweroff --force --force", EmergencyAction::PoweroffForce),
        ("-f halt -f", EmergencyAction::HaltForce),
        ("kexec -ff", EmergencyAction::KexecForce),
    ] {
        assert_eq!(systemctl::immediate(&words(line)), Some(action), "{line}");
    }
    for line in [
        "reboot",
        "reboot -f",
        "reboot -ff now",
        "start -ff a",
        "reboot -ff --user",
        "reboot -ff -M box",
    ] {
        assert_eq!(systemctl::immediate(&words(line)), None, "{line}");
    }
}

#[test]
fn the_units_of_containers_are_listed_by_systemds_client() {
    for line in ["-r list-units", "list-units --recursive", "-ar"] {
        assert!(lacks(&words(line)), "{line}");
    }
}

#[test]
fn halt_poweroff_and_reboot_have_their_own_options() {
    let read = |line: &str| {
        let mut words = words(line);
        let name = words.remove(0);
        compat(&name, &words)
    };
    let asked = |verb| Compat {
        verb,
        ..Compat::default()
    };
    assert_eq!(read("reboot"), Ok(asked("reboot")));
    assert_eq!(read("halt -p"), Ok(asked("poweroff")));
    assert_eq!(read("halt --reboot"), Ok(asked("reboot")));
    // As the reboot it is: `-p` is only what `halt` is turned into.
    assert_eq!(read("reboot -p"), Ok(asked("reboot")));
    assert_eq!(read("poweroff --no-wall -d -i -h"), Ok(asked("poweroff")));
    // One `-f` already goes without the manager, and `-n` without a sync.
    assert_eq!(
        read("reboot -fn"),
        Ok(Compat {
            force: true,
            no_sync: true,
            ..asked("reboot")
        })
    );
    assert_eq!(
        read("poweroff --wtmp-only"),
        Ok(Compat {
            wtmp_only: true,
            ..asked("poweroff")
        })
    );
    assert_eq!(
        read("reboot now"),
        Ok(Compat {
            parameter: Some("now".to_string()),
            ..asked("reboot")
        })
    );
    for line in ["reboot now please", "poweroff now", "halt 0"] {
        assert_eq!(read(line), Err("Too many arguments.".to_string()), "{line}");
    }
    assert_eq!(
        read("reboot -z"),
        Err("unrecognized option '-z'".to_string())
    );
}

#[test]
fn what_this_manager_has_not_is_named() {
    for (text, what) in [
        ("bind a /x /y", "mounts into a running unit"),
        ("mount-image a /x /y", "mounts into a running unit"),
        ("log-target journal", "log target to read or set"),
        (
            "service-watchdogs no",
            "switch for the watchdogs of services",
        ),
        ("enqueue-marked", "units marked for a restart"),
        (
            "kill -s HUP --kill-subgroup=/x a",
            "way to signal a part of a unit",
        ),
    ] {
        let arguments = words(text);
        assert_eq!(
            systemctl::parse(&arguments, false).unwrap_err(),
            format!("This manager has no {what}."),
            "{text}"
        );
        // systemd's client would only be told of an unknown method.
        assert!(!systemctl::lacks(&arguments), "{text}");
    }
    for text in [
        "clean a --what=state",
        "freeze a",
        "log-level debug",
        "--kill-value 3 kill -s RTMIN+1 a",
        "thaw a",
        "service-log-level a debug",
        "service-log-target a",
        "kill -s HUP a",
        "list-dependencies --before a",
        "list-jobs --after",
        "--before list-jobs",
        "enable a",
    ] {
        assert!(systemctl::lacks(&words(text)), "{text}");
    }
}
