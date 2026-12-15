//! Dependencies, ordering, and how jobs are planned, merged and ended.

mod common;

use common::world::World;
use unit::config::JobMode;
use unit::manager::{JobResult, Request};
use unit::value::Exit;

const DAEMON: &str = "[Unit]\nDefaultDependencies=no\n[Service]\nExecStart=/daemon\n";
const TARGET: &str = "[Unit]\nDefaultDependencies=no\n";

/// A simple service with more in its `[Unit]` section, that runs `command`.
fn service(unit: &str, command: &str) -> String {
    format!("[Unit]\nDefaultDependencies=no\n{unit}\n[Service]\nExecStart={command}\n")
}

/// A oneshot service that takes a second, so that ordering shows.
fn slow(unit: &str, name: &str) -> String {
    format!(
        "[Unit]\nDefaultDependencies=no\n{unit}\n[Service]\nType=oneshot\n\
         ExecStart=/sleep 1 {name}\nRemainAfterExit=yes\n"
    )
}

#[test]
fn after_waits_and_the_rest_runs_in_parallel() {
    let mut world = World::new(&[
        (
            "all.target",
            "[Unit]\nWants=a.service b.service c.service\nAfter=a.service b.service c.service\n",
        ),
        ("a.service", &slow("", "a")),
        ("b.service", &slow("After=a.service", "b")),
        ("c.service", &slow("", "c")),
    ]);
    world.start("all.target");
    assert_eq!(
        world.started,
        ["a.service: /sleep 1 a", "c.service: /sleep 1 c"]
    );
    assert_eq!(world.state("all.target"), "inactive (dead)");
    world.pass(30.0);
    assert_eq!(world.started.len(), 3);
    assert_eq!(world.state("b.service"), "active (exited)");
    assert_eq!(world.state("all.target"), "active (active)");
    world.assert_idle();
}

#[test]
fn before_is_after_seen_from_the_other_side() {
    let mut world = World::new(&[
        ("all.target", "[Unit]\nWants=a.service b.service\n"),
        ("a.service", &slow("", "a")),
        ("b.service", &slow("Before=a.service", "b")),
    ]);
    world.start("all.target");
    assert_eq!(world.started, ["b.service: /sleep 1 b"]);
}

#[test]
fn stopping_reverses_the_order() {
    let mut world = World::new(&[
        ("a.service", &service("", "/stubborn a")),
        ("b.service", &service("After=a.service", "/stubborn b")),
        ("end.target", "[Unit]\nConflicts=a.service b.service\n"),
    ]);
    world.start("a.service");
    world.start("b.service");
    world.start("end.target");
    assert_eq!(world.state("b.service"), "deactivating (stop-sigterm)");
    assert_eq!(world.state("a.service"), "active (running)");
    world.pass(100.0);
    assert_eq!(world.state("b.service"), "failed (failed)");
    assert_eq!(world.state("a.service"), "deactivating (stop-sigterm)");
    world.pass(100.0);
    world.assert_idle();
}

#[test]
fn a_stop_goes_before_the_start_of_what_it_is_ordered_with() {
    // Whichever way the ordering goes, the conflicting unit is gone first.
    for order in ["After=old.service", "Before=old.service"] {
        let mut world = World::new(&[
            ("old.service", &service("", "/stubborn")),
            (
                "new.service",
                &service(&format!("Conflicts=old.service\n{order}"), "/daemon"),
            ),
        ]);
        world.start("old.service");
        world.start("new.service");
        assert_eq!(world.state("new.service"), "inactive (dead)", "{order}");
        world.pass(100.0);
        assert_eq!(world.state("new.service"), "active (running)", "{order}");
        assert_eq!(world.state("old.service"), "failed (failed)", "{order}");
    }
}

#[test]
fn requires_fails_with_what_it_needs() {
    let mut world = World::new(&[
        (
            "a.service",
            &service("Requires=b.service\nAfter=b.service", "/daemon"),
        ),
        ("b.service", &slow("", "").replace("/sleep 1 ", "/false")),
    ]);
    world.start("a.service");
    assert_eq!(world.state("b.service"), "failed (failed)");
    assert_eq!(world.state("a.service"), "inactive (dead)");
    assert_eq!(world.last_result(), Some(JobResult::Dependency));
    assert_eq!(world.started, ["b.service: /false"]);
    world.assert_idle();
}

#[test]
fn wants_goes_on_without() {
    let mut world = World::new(&[
        (
            "a.service",
            &service("Wants=b.service gone.service\nAfter=b.service", "/daemon"),
        ),
        ("b.service", &slow("", "").replace("/sleep 1 ", "/false")),
    ]);
    world.start("a.service");
    assert_eq!(world.state("a.service"), "active (running)");
    assert_eq!(world.last_result(), Some(JobResult::Done));
}

#[test]
fn a_restart_says_nothing_of_a_wanted_unit_that_does_not_exist() {
    let settings = service("Wants=b.service gone.service", "/daemon");
    let mut world = World::new(&[
        ("a.service", &format!("{settings}Restart=always\n")),
        ("b.service", &service("", "/daemon")),
    ]);
    world.start("a.service");
    world.stop("b.service");
    world.exit("a.service", Exit::Status(1));
    world.pass(1.0);
    assert_eq!(world.state("a.service"), "active (running)");
    assert!(!world.logged("gone.service"), "{:#?}", world.log);
}

#[test]
fn requires_of_a_unit_that_does_not_exist_cannot_be_planned() {
    let mut world = World::new(&[("a.service", &service("Requires=gone.service", "/daemon"))]);
    world.start("a.service");
    assert_eq!(world.last_result(), Some(JobResult::Failed));
    assert!(world.started.is_empty());
    assert!(world.logged("gone.service"), "{:?}", world.log);
}

#[test]
fn requisite_does_not_start_what_it_needs() {
    let mut world = World::new(&[
        (
            "a.service",
            &service("Requisite=b.service\nAfter=b.service", "/daemon"),
        ),
        ("b.service", DAEMON),
    ]);
    world.start("a.service");
    assert_eq!(world.last_result(), Some(JobResult::Dependency));
    assert!(world.started.is_empty());
    world.start("b.service");
    world.start("a.service");
    assert_eq!(world.state("a.service"), "active (running)");
}

#[test]
fn stopping_what_a_unit_requires_stops_it() {
    for (dep, stops) in [
        ("Requires", true),
        ("Requisite", true),
        ("BindsTo", true),
        ("PartOf", true),
        ("Wants", false),
    ] {
        let a = service(&format!("{dep}=b.service\nAfter=b.service"), "/daemon");
        let mut world = World::new(&[("a.service", &a), ("b.service", DAEMON)]);
        world.start("b.service");
        world.start("a.service");
        world.stop("b.service");
        world.pass(1.0);
        let expected = if stops {
            "inactive (dead)"
        } else {
            "active (running)"
        };
        assert_eq!(world.state("a.service"), expected, "{dep}");
        world.assert_idle();
    }
}

#[test]
fn only_binds_to_follows_a_unit_that_ends_by_itself() {
    for (dep, stops) in [("Requires", false), ("BindsTo", true), ("PartOf", false)] {
        let a = service(&format!("{dep}=b.service\nAfter=b.service"), "/daemon");
        let mut world = World::new(&[("a.service", &a), ("b.service", DAEMON)]);
        world.start("b.service");
        world.start("a.service");
        world.exit("b.service", unit::value::Exit::SUCCESS);
        let expected = if stops {
            "inactive (dead)"
        } else {
            "active (running)"
        };
        assert_eq!(world.state("a.service"), expected, "{dep}");
    }
}

#[test]
fn restarting_a_unit_restarts_its_parts() {
    let mut world = World::new(&[
        (
            "a.service",
            &service("PartOf=b.service\nAfter=b.service", "/daemon a"),
        ),
        ("b.service", &service("", "/daemon b")),
        ("c.service", &service("Wants=b.service", "/daemon c")),
    ]);
    for name in ["a.service", "b.service", "c.service"] {
        world.start(name);
    }
    world.started.clear();
    world.request(Request::Restart, "b.service", JobMode::Replace);
    assert_eq!(
        world.started,
        ["b.service: /daemon b", "a.service: /daemon a"]
    );
    world.assert_idle();
}

#[test]
fn upholds_keeps_a_unit_up() {
    let mut world = World::new(&[
        ("a.service", &service("Upholds=b.service", "/daemon")),
        ("b.service", DAEMON),
    ]);
    world.start("a.service");
    assert_eq!(world.state("b.service"), "active (running)");
    world.exit("b.service", unit::value::Exit::SUCCESS);
    world.pass(1.0);
    assert_eq!(world.state("b.service"), "active (running)");
    assert_eq!(world.started.len(), 3);
}

#[test]
fn conflicts_stops_the_other() {
    let mut world = World::new(&[
        ("a.service", &service("Conflicts=b.service", "/daemon")),
        ("b.service", DAEMON),
    ]);
    world.start("b.service");
    world.start("a.service");
    assert_eq!(world.state("b.service"), "inactive (dead)");
    world.start("b.service");
    assert_eq!(world.state("a.service"), "inactive (dead)");
    assert_eq!(world.state("b.service"), "active (running)");
}

#[test]
fn a_transaction_that_conflicts_with_itself_drops_what_is_only_wanted() {
    let mut world = World::new(&[
        (
            "all.target",
            "[Unit]\nRequires=a.service\nWants=b.service\n",
        ),
        ("a.service", &service("Conflicts=b.service", "/daemon")),
        ("b.service", DAEMON),
    ]);
    world.start("all.target");
    assert_eq!(world.state("a.service"), "active (running)");
    assert_eq!(world.started, ["a.service: /daemon"]);

    let mut world = World::new(&[
        ("all.target", "[Unit]\nRequires=a.service b.service\n"),
        ("a.service", &service("Conflicts=b.service", "/daemon")),
        ("b.service", DAEMON),
    ]);
    world.start("all.target");
    assert_eq!(world.last_result(), Some(JobResult::Failed));
    assert!(world.started.is_empty());
}

#[test]
fn a_cycle_loses_a_job_that_nothing_requires() {
    let mut world = World::new(&[
        (
            "all.target",
            "[Unit]\nRequires=a.service\nWants=b.service c.service\n",
        ),
        ("a.service", &service("After=c.service", "/daemon")),
        ("b.service", &service("After=a.service", "/daemon")),
        ("c.service", &service("After=b.service", "/daemon")),
    ]);
    world.start("all.target");
    assert_eq!(world.state("a.service"), "active (running)");
    assert_eq!(world.state("all.target"), "active (active)");
    assert!(world.logged("cycle"), "{:?}", world.log);
    assert_eq!(world.started.len(), 2, "one of the two wanted units goes");
    world.assert_idle();
}

#[test]
fn a_cycle_of_required_units_cannot_be_planned() {
    let mut world = World::new(&[
        ("all.target", "[Unit]\nRequires=a.service b.service\n"),
        ("a.service", &service("After=b.service", "/daemon")),
        ("b.service", &service("After=a.service", "/daemon")),
    ]);
    world.start("all.target");
    assert_eq!(world.last_result(), Some(JobResult::Failed));
    assert!(world.logged("cycle"), "{:?}", world.log);
    assert!(world.started.is_empty());
}

#[test]
fn on_failure_and_on_success_start_their_units() {
    let mut world = World::new(&[
        (
            "a.service",
            &service("OnFailure=bad.service\nOnSuccess=good.service", "/daemon"),
        ),
        ("bad.service", DAEMON),
        ("good.service", DAEMON),
    ]);
    world.start("a.service");
    world.exit("a.service", unit::value::Exit::SUCCESS);
    assert_eq!(world.state("good.service"), "active (running)");
    assert!(world.running("bad.service").is_empty());
    world.start("a.service");
    world.exit("a.service", unit::value::Exit::Status(3));
    assert_eq!(world.state("bad.service"), "active (running)");
}

#[test]
fn a_target_comes_after_what_it_pulls_in() {
    let mut world = World::new(&[
        ("all.target", "[Unit]\nWants=a.service\n"),
        (
            "a.service",
            "[Service]\nType=oneshot\nExecStart=/sleep 5\nRemainAfterExit=yes",
        ),
        ("sysinit.target", TARGET),
        ("basic.target", TARGET),
        ("shutdown.target", TARGET),
    ]);
    world.start("all.target");
    assert_eq!(world.state("a.service"), "activating (start)");
    assert_eq!(world.state("all.target"), "inactive (dead)");
    world.pass(5.0);
    assert_eq!(world.state("all.target"), "active (active)");
}

#[test]
fn services_stop_for_shutdown_in_reverse_order() {
    let mut world = World::new(&[
        (
            "a.service",
            "[Service]\nExecStart=/daemon\nExecStopPost=/true a",
        ),
        (
            "b.service",
            "[Unit]\nAfter=a.service\n[Service]\nExecStart=/daemon\nExecStopPost=/true b",
        ),
        ("sysinit.target", "[Unit]\nConflicts=shutdown.target\n"),
        (
            "basic.target",
            "[Unit]\nRequires=sysinit.target\nAfter=sysinit.target\n",
        ),
        ("shutdown.target", TARGET),
        (
            "poweroff.target",
            "[Unit]\nDefaultDependencies=no\nRequires=end.service\nAfter=end.service\n\
             AllowIsolate=yes\n",
        ),
        (
            "end.service",
            "[Unit]\nDefaultDependencies=no\nRequires=shutdown.target\nAfter=shutdown.target\n\
             [Service]\nType=oneshot\nExecStart=/true end",
        ),
    ]);
    world.start("a.service");
    world.start("b.service");
    assert_eq!(world.state("sysinit.target"), "active (active)");
    world.request(
        Request::Start,
        "poweroff.target",
        JobMode::ReplaceIrreversibly,
    );
    world.assert_order(&[
        "b.service: /true b",
        "a.service: /true a",
        "end.service: /true end",
    ]);
    assert_eq!(world.state("sysinit.target"), "inactive (dead)");
    world.assert_idle();
}

#[test]
fn a_job_that_must_run_is_not_replaced() {
    let mut world = World::new(&[
        ("a.service", &service("Conflicts=end.target", "/stubborn")),
        ("end.target", TARGET),
    ]);
    world.start("a.service");
    world.request(Request::Start, "end.target", JobMode::ReplaceIrreversibly);
    assert_eq!(world.state("a.service"), "deactivating (stop-sigterm)");
    world.start("a.service");
    assert_eq!(world.last_result(), Some(JobResult::Failed));
    world.pass(100.0);
    world.assert_idle();
}

#[test]
fn fail_mode_gives_way_to_the_job_in_place() {
    let mut world = World::new(&[("a.service", &slow("", "a"))]);
    world.start("a.service");
    world.request(Request::Stop, "a.service", JobMode::Fail);
    assert_eq!(world.last_result(), Some(JobResult::Failed));
    world.pass(2.0);
    assert_eq!(world.state("a.service"), "active (exited)");
}

#[test]
fn stopping_a_unit_replaces_the_job_that_starts_it() {
    let mut world = World::new(&[("a.service", &slow("", "a"))]);
    world.start("a.service");
    world.stop("a.service");
    assert_eq!(
        world
            .finished
            .iter()
            .map(|(_, _, result)| *result)
            .collect::<Vec<_>>(),
        [JobResult::Canceled, JobResult::Done]
    );
    // A signal is no clean end for a command that should end by itself.
    assert_eq!(world.state("a.service"), "failed (failed)");
    world.assert_idle();
}

#[test]
fn isolating_a_target_stops_everything_else() {
    let mut world = World::new(&[
        ("a.service", DAEMON),
        ("b.service", DAEMON),
        ("c.service", &service("IgnoreOnIsolate=yes", "/daemon")),
        (
            "rescue.target",
            "[Unit]\nRequires=b.service\nAllowIsolate=yes\n",
        ),
        ("plain.target", TARGET),
    ]);
    for name in ["a.service", "b.service", "c.service"] {
        world.start(name);
    }
    world.request(Request::Start, "plain.target", JobMode::Isolate);
    assert_eq!(
        world.last_result(),
        Some(JobResult::Failed),
        "it does not allow it"
    );
    world.request(Request::Start, "rescue.target", JobMode::Isolate);
    assert_eq!(world.state("a.service"), "inactive (dead)");
    assert_eq!(world.state("b.service"), "active (running)");
    assert_eq!(world.state("c.service"), "active (running)");
}

#[test]
fn a_unit_nothing_needs_stops() {
    let mut world = World::new(&[
        ("a.service", &service("Wants=b.service", "/daemon")),
        ("b.service", &service("StopWhenUnneeded=yes", "/daemon")),
    ]);
    world.start("a.service");
    assert_eq!(world.state("b.service"), "active (running)");
    world.stop("a.service");
    assert_eq!(world.state("b.service"), "inactive (dead)");
}

#[test]
fn conditions_skip_and_assertions_fail() {
    let mut world = World::new(&[
        ("a.service", &service("ConditionPathExists=/x", "/daemon")),
        ("b.service", &service("AssertPathExists=/x", "/daemon")),
        (
            "c.service",
            &service("Requires=a.service\nAfter=a.service", "/daemon"),
        ),
        (
            "d.service",
            &service("Requires=b.service\nAfter=b.service", "/daemon"),
        ),
    ]);
    world.holds = false;
    world.start("a.service");
    assert_eq!(world.last_result(), Some(JobResult::Done));
    world.start("c.service");
    assert_eq!(world.state("c.service"), "active (running)");
    world.start("d.service");
    assert_eq!(world.last_result(), Some(JobResult::Dependency));
    assert_eq!(world.started, ["c.service: /daemon"]);
}

#[test]
fn a_job_that_takes_too_long_fails() {
    let mut world = World::new(&[
        (
            "all.target",
            "[Unit]\nWants=dev-sda.device a.service\nAfter=dev-sda.device\n",
        ),
        (
            "a.service",
            &service("Requires=dev-sdb.device\nAfter=dev-sdb.device", "/daemon"),
        ),
    ]);
    world.devices.push("/dev/sda".to_string());
    world.start("all.target");
    assert_eq!(world.state("dev-sda.device"), "active (plugged)");
    world.pass(89.0);
    assert_eq!(world.manager.jobs().len(), 2);
    world.pass(2.0);
    world.assert_idle();
    assert!(world.started.is_empty());
    assert_eq!(world.state("all.target"), "active (active)");
}

#[test]
fn a_device_that_appears_lets_its_units_go_on() {
    let mut world = World::new(&[(
        "a.service",
        &service("Requires=dev-sda.device\nAfter=dev-sda.device", "/daemon"),
    )]);
    world.start("a.service");
    world.pass(1.0);
    assert!(world.started.is_empty());
    world.devices.push("/dev/sda".to_string());
    world.pass(0.1);
    assert_eq!(world.state("a.service"), "active (running)");
}

#[test]
fn every_client_hears_how_its_job_ended() {
    let mut world = World::new(&[("a.service", &slow("", "a"))]);
    world.start("a.service");
    world.start("a.service");
    assert!(world.finished.is_empty());
    world.pass(1.0);
    assert_eq!(world.finished.len(), 2);
    world.start("a.service");
    assert_eq!(world.finished.len(), 3, "it already is up");
}

#[test]
fn reloading_the_files_keeps_what_runs() {
    let mut world = World::new(&[("a.service", &service("", "/daemon 1"))]);
    world.start("a.service");
    world
        .tree
        .unit("a.service", &service("Wants=b.service", "/daemon 2"));
    world.tree.unit("b.service", DAEMON);
    world.event(unit::manager::Event::DaemonReload);
    assert_eq!(world.state("a.service"), "active (running)");
    assert_eq!(world.started, ["a.service: /daemon 1"]);
    world.request(Request::Restart, "a.service", JobMode::Replace);
    world.assert_order(&["a.service: /daemon 1", "a.service: /daemon 2"]);
    assert_eq!(world.state("b.service"), "active (running)");
    world.tree.remove("/etc/systemd/system/b.service");
    world.event(unit::manager::Event::DaemonReload);
    assert_eq!(world.state("b.service"), "active (running)");
    world.stop("b.service");
    assert_eq!(world.property("b.service", "LoadState"), "not-found");
}

#[test]
fn files_that_appear_count_for_units_that_are_new() {
    let mut world = World::new(&[("a.service", &service("", "/daemon 1"))]);
    world.start("a.service");
    let drop_in = |unit: &str| format!("/run/systemd/system/{unit}.d/more.conf");
    let setting = "[Service]\nExecStart=\nExecStart=/daemon 2\n";
    world.tree.unit("b@.service", DAEMON);
    for unit in ["a.service", "b@x.service"] {
        world.tree.file(&drop_in(unit), setting);
    }
    world.start("b@x.service");
    world.stop("a.service");
    world.start("a.service");
    assert_eq!(
        world.started,
        [
            "a.service: /daemon 1",
            "b@x.service: /daemon 2",
            "a.service: /daemon 1",
        ]
    );
}
