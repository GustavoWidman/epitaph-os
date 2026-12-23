//! What the log says of units and jobs, in systemd's words. The guest test
//! `nixos::unit_messages` compares the same with systemd's own.

mod common;

use common::world::World;
use unit::config::JobMode;
use unit::manager::{show_status, Request};
use unit::system_conf::SystemConf;
use unit::value::{Exit, SIGKILL};

const HEAD: &str = "[Unit]\nDefaultDependencies=no\nDescription=The Unit\n";

fn unit(text: &str) -> String {
    format!("{HEAD}{text}")
}

/// What `act` adds to the log.
fn said(world: &mut World, act: impl FnOnce(&mut World)) -> Vec<String> {
    let before = world.log.len();
    act(world);
    world.log[before..].to_vec()
}

fn fields(world: &World, text: &str) -> Vec<(&'static str, String)> {
    let line = world.said.iter().rfind(|line| line.text == text);
    let line = line.unwrap_or_else(|| panic!("no line is {text:?}: {:#?}", world.log));
    line.fields.clone()
}

fn field(world: &World, text: &str, name: &str) -> String {
    let fields = fields(world, text);
    let found = fields.iter().find(|(held, _)| *held == name);
    found
        .unwrap_or_else(|| panic!("{text:?} has no {name}: {fields:?}"))
        .1
        .clone()
}

#[test]
fn a_service_that_runs_at_once_has_no_line_for_its_beginning() {
    let mut world = World::new(&[("a.service", &unit("[Service]\nExecStart=/daemon"))]);
    assert_eq!(
        said(&mut world, |world| world.start("a.service")),
        ["Started The Unit."]
    );
    // It is up already.
    assert!(said(&mut world, |world| world.start("a.service")).is_empty());
    assert_eq!(
        said(&mut world, |world| {
            world.stop("a.service");
            world.settle();
        }),
        [
            "Stopping The Unit...",
            "a.service: Deactivated successfully.",
            "Stopped The Unit."
        ]
    );
    assert!(said(&mut world, |world| world.stop("a.service")).is_empty());
}

#[test]
fn one_that_takes_a_while_has_both_lines() {
    let mut world = World::new(&[
        (
            "once.service",
            &unit("[Service]\nType=oneshot\nExecStart=/sleep 1"),
        ),
        (
            "told.service",
            &unit("[Service]\nType=notify\nExecStart=/daemon"),
        ),
    ]);
    assert_eq!(
        said(&mut world, |world| world.start("once.service")),
        ["Starting The Unit..."]
    );
    assert_eq!(
        said(&mut world, |world| world.pass(2.0)),
        [
            "once.service: Deactivated successfully.",
            "Finished The Unit."
        ]
    );
    assert_eq!(
        said(&mut world, |world| world.start("told.service")),
        ["Starting The Unit..."]
    );
    assert_eq!(
        said(&mut world, |world| world.notify("told.service", "READY=1")),
        ["Started The Unit."]
    );
}

#[test]
fn a_restart_has_the_lines_of_a_stop_and_a_start() {
    let mut world = World::new(&[("a.service", &unit("[Service]\nExecStart=/daemon"))]);
    world.start("a.service");
    let lines = said(&mut world, |world| {
        world.request(Request::Restart, "a.service", JobMode::Replace);
        world.settle();
    });
    assert_eq!(
        lines,
        [
            "Stopping The Unit...",
            "a.service: Deactivated successfully.",
            "Stopped The Unit.",
            "Started The Unit."
        ]
    );
    assert_eq!(field(&world, "Stopping The Unit...", "JOB_TYPE"), "stop");
    assert_eq!(field(&world, "Stopped The Unit.", "JOB_TYPE"), "restart");
}

#[test]
fn a_failure_says_how_the_process_ended_and_what_came_of_it() {
    let mut world = World::new(&[(
        "a.service",
        &unit("[Service]\nExecStart=/daemon\nRestart=on-failure\nRestartSec=1"),
    )]);
    world.start("a.service");
    assert_eq!(
        said(&mut world, |world| world.exit("a.service", Exit::Status(3))),
        [
            "a.service: Main process exited, code=exited, status=3/NOTIMPLEMENTED",
            "a.service: Failed with result 'exit-code'."
        ]
    );
    let exited = "a.service: Main process exited, code=exited, status=3/NOTIMPLEMENTED";
    assert_eq!(field(&world, exited, "EXIT_CODE"), "exited");
    assert_eq!(field(&world, exited, "EXIT_STATUS"), "3");
    assert_eq!(field(&world, exited, "COMMAND"), "ExecStart");
    let failed = "a.service: Failed with result 'exit-code'.";
    assert_eq!(field(&world, failed, "UNIT_RESULT"), "exit-code");
    assert_eq!(
        said(&mut world, |world| world.pass(2.0)),
        [
            "a.service: Scheduled restart job, restart counter is at 1.",
            "Started The Unit."
        ]
    );
    let killed = Exit::Signal {
        signal: SIGKILL,
        core: false,
    };
    assert_eq!(
        said(&mut world, |world| world.exit("a.service", killed)),
        [
            "a.service: Main process exited, code=killed, status=9/KILL",
            "a.service: Failed with result 'signal'."
        ]
    );
}

#[test]
fn a_start_that_fails_lets_down_what_requires_it() {
    let mut world = World::new(&[
        (
            "a.service",
            &unit("[Service]\nType=oneshot\nExecStart=/sleep 1"),
        ),
        (
            "b.service",
            "[Unit]\nDefaultDependencies=no\nDescription=Other\nRequires=a.service\n\
             After=a.service\n[Service]\nExecStart=/daemon",
        ),
    ]);
    world.start("b.service");
    let lines = said(&mut world, |world| {
        world.exit("a.service", Exit::Status(42))
    });
    assert_eq!(
        lines,
        [
            "a.service: Main process exited, code=exited, status=42/n/a",
            "a.service: Failed with result 'exit-code'.",
            "Failed to start The Unit.",
            "Dependency failed for Other.",
            "b.service: Job b.service/start failed with result 'dependency'."
        ]
    );
    let failed = fields(&world, "Failed to start The Unit.");
    let expected = [
        ("JOB_TYPE", "start"),
        ("JOB_RESULT", "failed"),
        ("MESSAGE_ID", "be02cf6855d2428ba40df7e9d022f03d"),
    ];
    for (name, value) in expected {
        assert!(failed.contains(&(name, value.to_string())), "{failed:?}");
    }
    assert!(failed.iter().any(|(name, _)| *name == "INVOCATION_ID"));
}

#[test]
fn a_unit_whose_condition_fails_is_skipped() {
    let mut world = World::new(&[
        (
            "a.service",
            &unit("ConditionPathExists=!/there\n[Service]\nExecStart=/daemon"),
        ),
        (
            "b.service",
            &unit("ConditionPathExists=|/there\n[Service]\nExecStart=/daemon"),
        ),
        (
            "c.service",
            &unit("AssertPathExists=/there\n[Service]\nExecStart=/daemon"),
        ),
    ]);
    world.holds = false;
    assert_eq!(
        said(&mut world, |world| world.start("a.service")),
        ["The Unit skipped, unmet condition check ConditionPathExists=!/there"]
    );
    assert_eq!(
        said(&mut world, |world| world.start("b.service")),
        ["The Unit skipped, no trigger condition checks were met."]
    );
    assert_eq!(
        said(&mut world, |world| world.start("c.service")),
        ["Assertion failed for The Unit."]
    );
    world.holds = true;
    assert_eq!(
        said(&mut world, |world| world.start("a.service")),
        ["Started The Unit."]
    );
}

#[test]
fn each_type_of_unit_has_its_own_words() {
    let mut world = World::new(&[
        ("a.target", HEAD),
        ("a.slice", HEAD),
        ("a.socket", &unit("[Socket]\nListenStream=/run/a")),
        ("a.service", &unit("[Service]\nExecStart=/daemon")),
        ("a.timer", &unit("[Timer]\nOnActiveSec=1h")),
    ]);
    for (name, up, down) in [
        ("a.target", "Reached target", "Stopped target"),
        ("a.slice", "Created slice", "Removed slice"),
        ("a.socket", "Listening on", "Closed"),
        ("a.timer", "Started", "Stopped"),
    ] {
        let lines = said(&mut world, |world| world.start(name));
        assert_eq!(lines, [format!("{up} The Unit.")], "{name}");
        let lines = said(&mut world, |world| {
            world.stop(name);
            world.settle();
        });
        let mut expected = vec![format!("{down} The Unit.")];
        if matches!(name, "a.socket" | "a.timer") {
            expected.insert(0, format!("{name}: Deactivated successfully."));
        }
        assert_eq!(lines, expected, "{name}");
    }
}

#[test]
fn a_mount_is_mounted_and_unmounted() {
    let text = unit("[Mount]\nWhat=tmpfs\nWhere=/data\nType=tmpfs");
    let mut world = World::new(&[("data.mount", &text)]);
    let lines = said(&mut world, |world| {
        world.start("data.mount");
        world.settle();
    });
    assert_eq!(lines, ["Mounting The Unit...", "Mounted The Unit."]);
    let lines = said(&mut world, |world| {
        world.stop("data.mount");
        world.settle();
    });
    assert_eq!(
        lines,
        [
            "Unmounting The Unit...",
            "data.mount: Deactivated successfully.",
            "Unmounted The Unit."
        ]
    );
}

#[test]
fn a_start_that_takes_too_long_times_out() {
    let mut world = World::new(&[(
        "a.service",
        &unit("[Service]\nType=notify\nTimeoutStartSec=5\nExecStart=/daemon"),
    )]);
    world.start("a.service");
    let lines = said(&mut world, |world| world.pass(10.0));
    assert_eq!(
        lines,
        [
            "a.service: start operation timed out. Terminating.",
            "a.service: Failed with result 'timeout'.",
            "Failed to start The Unit."
        ]
    );
}

#[test]
fn the_console_gets_what_jobs_do_and_what_goes_wrong() {
    let mut world = World::new(&[("a.service", &unit("[Service]\nExecStart=/daemon"))]);
    world.start("a.service");
    world.stop("a.service");
    world.settle();
    assert_eq!(
        world.console,
        [
            "Started The Unit.",
            "Stopping The Unit...",
            "Stopped The Unit."
        ]
    );
}

#[test]
fn show_status_is_read_from_both_places() {
    let conf = &SystemConf::parse([("system.conf", "[Manager]\nShowStatus=yes\n")]);
    let none = &SystemConf::default();
    assert_eq!(show_status(none, "quiet"), 3);
    assert_eq!(show_status(conf, "quiet"), 6);
    assert_eq!(show_status(conf, "systemd.show_status=no"), 0);
    assert_eq!(show_status(none, "systemd.show_status quiet"), 6);
    assert_eq!(show_status(conf, "systemd.show_status=error"), 3);
    assert_eq!(show_status(conf, "systemd.show_status=what"), 6);
}
