//! Dependencies, ordering, and how jobs are planned, merged and ended.

use crate::common::world::World;
use unit::config::{Dep, JobMode};
use unit::defaults::Barriers;
use unit::manager::{Action, Device, Event, JobId, JobResult, Refusal, Request};
use unit::name::Name;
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
fn daemon_reload_rebuilds_the_order_with_the_new_barriers() {
    let mut world = World::new(&[("a.service", "[Service]\nExecStart=/daemon")]);
    let unit = world.manager.look_up(&Name::new("a.service"));
    let original = world.manager.config(unit).deps.clone();
    world.manager.set_barriers(Barriers::Narrow);
    world.event(Event::DaemonReload);
    let after = world.manager.config(unit).deps(Dep::After);
    assert!(after.contains(&Name::new("local-fs.target")));
    assert!(!after.contains(&Name::new("sysinit.target")));
    world.manager.set_barriers(Barriers::Systemd);
    world.event(Event::DaemonReload);
    assert_eq!(world.manager.config(unit).deps, original);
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
fn a_unit_that_comes_up_starts_what_it_upholds() {
    let mut world = World::new(&[
        (
            "a.service",
            &service("Upholds=b.service", "/daemon\nType=notify"),
        ),
        ("b.service", &service("StopWhenUnneeded=yes", "/daemon")),
    ]);
    world.start("a.service");
    world.exit("b.service", unit::value::Exit::SUCCESS);
    world.pass(1.0);
    assert_eq!(world.state("a.service"), "activating (start)");
    assert_eq!(world.state("b.service"), "inactive (dead)");
    world.notify("a.service", "READY=1");
    assert_eq!(world.state("b.service"), "active (running)");
    world.stop("a.service");
    assert_eq!(world.state("b.service"), "inactive (dead)");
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
fn on_success_replaces_no_other_job_unless_it_is_told_to() {
    for (settings, state) in [
        ("", "inactive (dead)"),
        ("OnSuccessJobMode=replace", "active (running)"),
    ] {
        let settings = format!("OnSuccess=next.service\n{settings}");
        let mut world = World::new(&[
            ("a.service", &service(&settings, "/daemon")),
            ("next.service", &format!("{DAEMON}ExecStop=/sleep 5\n")),
        ]);
        world.start("next.service");
        world.start("a.service");
        world.stop("next.service");
        world.exit("a.service", unit::value::Exit::SUCCESS);
        assert_eq!(world.state("next.service"), "deactivating (stop)");
        world.pass(5.0);
        assert_eq!(world.state("next.service"), state, "{settings}");
    }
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
fn udev_readiness_releases_jobs_and_removal_stops_bound_units() {
    let mut world = World::new(&[
        (
            "watch.service",
            &service("BindsTo=dev-x.device\nAfter=dev-x.device", "/daemon"),
        ),
        ("probe.service", DAEMON),
        ("late.service", DAEMON),
    ]);
    let update = |ready: bool, wants: &[&str]| {
        let device = Device {
            ready,
            wants: wants.iter().map(|s| Name::new(s)).collect(),
            disk: None,
        };
        Event::Udev([(Name::new("dev-x.device"), device)].into())
    };
    world.event(update(false, &[]));
    world.devices.push("/dev/x".into());
    world.start("watch.service");
    world.pass(1.0);
    assert!(world.started.is_empty());
    world.event(update(true, &["probe.service"]));
    world.assert_idle();
    assert_eq!(world.state("watch.service"), "active (running)");
    assert_eq!(world.state("probe.service"), "active (running)");
    world.event(update(true, &["late.service"]));
    assert_eq!(world.state("late.service"), "inactive (dead)");
    world.event(Event::DaemonReload);
    let device = world.id("dev-x.device");
    assert_eq!(
        world.manager.dependencies(device, false),
        [world.id("late.service")]
    );
    world.event(Event::Udev(Default::default()));
    world.settle();
    assert!(world.manager.dependencies(device, false).is_empty());
    assert_eq!(world.state("watch.service"), "inactive (dead)");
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
fn a_unit_whose_files_are_gone_is_listed_only_while_it_counts() {
    let mut world = World::new(&[
        (
            "a.service",
            &service("Wants=missing.service\nAfter=later.service", "/daemon a"),
        ),
        ("stopped.service", &service("", "/daemon s")),
        ("failed.service", &service("", "/daemon f")),
        ("running.service", &service("", "/daemon r")),
    ]);
    for unit in ["a.service", "stopped.service", "failed.service"] {
        world.start(unit);
    }
    world.start("running.service");
    world.stop("stopped.service");
    world.exit("failed.service", Exit::Status(1));
    let listed = |world: &World| -> Vec<String> {
        let names = world.manager.list().into_iter().map(|unit| unit.name);
        names
            .map(|name| name.to_string())
            .filter(|name| name.ends_with(".service"))
            .collect()
    };
    for unit in ["stopped", "failed", "running"] {
        world
            .tree
            .remove(&format!("/etc/systemd/system/{unit}.service"));
    }
    world.event(Event::DaemonReload);
    // A unit something depends on is listed without files.
    assert_eq!(
        listed(&world),
        [
            "a.service",
            "failed.service",
            "later.service",
            "missing.service",
            "running.service"
        ]
    );
    world.event(Event::ResetFailed(Vec::new()));
    world.stop("running.service");
    assert_eq!(
        listed(&world),
        ["a.service", "later.service", "missing.service"]
    );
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

fn queue(
    world: &mut World,
    client: u64,
    request: Request,
    name: &str,
    mode: JobMode,
) -> Vec<Action> {
    world.manager.handle(
        world.clock,
        Event::QueueJob {
            client,
            request,
            name: Name::new(name),
            mode,
        },
    )
}

fn reply(actions: &[Action]) -> Result<JobId, Refusal> {
    let mut replies = actions.iter().filter_map(|action| match action {
        Action::JobReply { result, .. } => Some(result.clone()),
        _ => None,
    });
    let result = replies.next().expect("a reply");
    assert!(replies.next().is_none());
    result
}

#[test]
fn an_active_anchor_gets_a_job_but_its_active_dependencies_do_not() {
    let mut world = World::new(&[
        (
            "all.target",
            "[Unit]\nDefaultDependencies=no\nRequires=a.service",
        ),
        ("a.service", DAEMON),
    ]);
    world.start("all.target");
    let unit = world.id("all.target");
    let actions = queue(
        &mut world,
        7,
        Request::Start,
        "all.target",
        JobMode::Replace,
    );
    let id = reply(&actions).unwrap();
    let mut events = Vec::new();
    for action in actions {
        match action {
            Action::UnitChanged(changed) => {
                assert_eq!(changed, unit);
                events.push("changed");
            }
            Action::JobNew {
                id: new,
                unit: owner,
            } => {
                assert_eq!((new, owner), (id, unit));
                events.push("new");
            }
            Action::JobReply { client, .. } => {
                assert_eq!(client, 7);
                events.push("reply");
            }
            Action::JobRemoved {
                id: ended,
                unit: owner,
                result,
                requesters,
            } => {
                assert_eq!((ended, owner, result), (id, unit, JobResult::Done));
                assert_eq!(requesters, [7]);
                events.push("removed");
            }
            Action::Finished { .. } | Action::Refused { .. } => panic!("local reply"),
            _ => {}
        }
    }
    assert_eq!(events, ["changed", "new", "reply", "removed"]);
}

#[test]
fn the_reply_does_not_wait_for_the_signals_of_other_units() {
    let mut world = World::new(&[
        (
            "all.target",
            "[Unit]\nDefaultDependencies=no\nWants=a.service b.service",
        ),
        ("a.service", DAEMON),
        ("b.service", DAEMON),
    ]);
    let actions = queue(
        &mut world,
        7,
        Request::Start,
        "all.target",
        JobMode::Replace,
    );
    let target = world.id("all.target");
    let events: Vec<_> = actions
        .iter()
        .filter_map(|action| match action {
            Action::UnitNew(name) => Some(format!("new {name}")),
            Action::UnitChanged(unit) if *unit == target => Some("changed".into()),
            Action::JobNew { unit, .. } if *unit == target => Some("job".into()),
            Action::JobReply { .. } => Some("reply".into()),
            Action::UnitChanged(_) | Action::JobNew { .. } => Some("other".into()),
            _ => None,
        })
        .collect();
    assert_eq!(events[..4], ["new all.target", "changed", "job", "reply"]);
    for name in ["new a.service", "new b.service"] {
        assert!(events.iter().any(|event| event == name), "{events:?}");
    }
}

#[test]
fn refusals_name_the_problem_before_any_job_is_installed() {
    use unit::bus::Error;
    let mut world = World::new(&[
        (
            "locked.service",
            &service("RefuseManualStart=yes", "/daemon"),
        ),
        ("invalid.service", "[Service]\nType=nonsense"),
        ("plain.service", DAEMON),
    ]);
    world
        .tree
        .link("/etc/systemd/system/masked.service", "/dev/null");
    for (request, name, error) in [
        (Request::Start, "missing.service", Error::NoSuchUnit),
        (Request::Stop, "missing.service", Error::NoSuchUnit),
        (Request::TryRestart, "missing.service", Error::NoSuchUnit),
        (
            Request::Restart,
            "dev-wait.device",
            Error::JobTypeNotApplicable,
        ),
        (Request::Stop, "system.slice", Error::JobTypeNotApplicable),
        (Request::Start, "masked.service", Error::UnitMasked),
        (Request::Start, "invalid.service", Error::BadUnitSetting),
        (Request::Start, "locked.service", Error::OnlyByDependency),
        (
            Request::Reload,
            "plain.service",
            Error::JobTypeNotApplicable,
        ),
    ] {
        let actions = queue(&mut world, 9, request, name, JobMode::Replace);
        assert_eq!(reply(&actions).unwrap_err().error(), error, "{name}");
        assert!(!actions
            .iter()
            .any(|action| matches!(action, Action::JobNew { .. })));
    }
    world.request(Request::TryRestart, "missing.service", JobMode::Replace);
    assert_eq!(world.last_result(), Some(JobResult::Done));
    world.start("dev-wait.device");
    let actions = queue(
        &mut world,
        9,
        Request::Stop,
        "dev-wait.device",
        JobMode::Fail,
    );
    assert!(matches!(reply(&actions), Err(Refusal::Destructive(..))));
    assert_eq!(world.manager.jobs().len(), 1);
}

#[test]
fn canceling_a_waiting_job_fails_its_dependents_and_reaches_every_requester() {
    let mut world = World::new(&[
        (
            "top.target",
            "[Unit]\nRequires=middle.target\nAfter=middle.target",
        ),
        (
            "middle.target",
            "[Unit]\nRequires=dev-wait.device\nAfter=dev-wait.device",
        ),
    ]);
    let actions = queue(
        &mut world,
        1,
        Request::Start,
        "top.target",
        JobMode::Replace,
    );
    let top = reply(&actions).unwrap();
    let mut signals = actions
        .iter()
        .filter(|action| matches!(action, Action::JobNew { .. } | Action::JobReply { .. }));
    assert!(matches!(signals.next(), Some(Action::JobNew { id, .. }) if *id == top));
    assert!(matches!(
        signals.next(),
        Some(Action::JobReply { client: 1, .. })
    ));
    assert_eq!(signals.count(), 2);
    let middle = world
        .manager
        .jobs()
        .into_iter()
        .find(|job| job.unit.as_str() == "middle.target")
        .unwrap();
    assert!(!middle.running);
    for client in [2, 3, 2] {
        let actions = queue(
            &mut world,
            client,
            Request::Start,
            "middle.target",
            JobMode::Replace,
        );
        assert_eq!(reply(&actions), Ok(middle.id));
        assert!(!actions
            .iter()
            .any(|action| matches!(action, Action::JobNew { .. })));
    }
    // A try-restart of a unit which is still down must leave its start pending.
    let actions = queue(
        &mut world,
        4,
        Request::TryRestart,
        "middle.target",
        JobMode::Fail,
    );
    let nop = reply(&actions).unwrap();
    assert_ne!(nop, middle.id);
    assert!(actions.iter().any(|action| matches!(action, Action::JobRemoved { id, result: JobResult::Done, .. } if *id == nop)));

    let cancel = Event::CancelJob {
        client: 5,
        id: middle.id,
    };
    let actions = world.manager.handle(world.clock, cancel.clone());
    let removed: Vec<_> = actions
        .iter()
        .filter_map(|action| match action {
            Action::JobRemoved {
                id,
                result,
                requesters,
                ..
            } => Some((*id, *result, requesters.as_slice())),
            _ => None,
        })
        .collect();
    assert_eq!(
        removed,
        [
            (middle.id, JobResult::Canceled, &[2, 3][..]),
            (top, JobResult::Dependency, &[1][..]),
        ]
    );
    assert!(matches!(
        actions.last(),
        Some(Action::Reply {
            client: 5,
            result: Ok(())
        })
    ));
    let again = world.manager.handle(world.clock, cancel);
    assert!(
        matches!(again.as_slice(), [Action::Reply { result: Err(Refusal::NoSuchJob(id)), .. }] if *id == middle.id)
    );
}

#[test]
fn canceling_a_running_device_job_ends_its_polling() {
    let mut world = World::new(&[]);
    world.start("dev-wait.device");
    let id = world.manager.jobs()[0].id;
    assert!(world.manager.deadline().is_some());
    world.event(Event::CancelJob { client: 8, id });
    assert_eq!(world.last_result(), Some(JobResult::Canceled));
    assert_eq!(world.manager.deadline(), None);
}

#[test]
fn reloading_an_inactive_service_is_invalid_but_the_local_tool_still_gets_failed() {
    let mut world = World::new(&[("a.service", &format!("{DAEMON}ExecReload=/true\n"))]);
    world.request(Request::Reload, "a.service", JobMode::Replace);
    assert_eq!(world.last_result(), Some(JobResult::Failed));
    assert!(matches!(
        world.job_events.last(),
        Some((_, _, Some(JobResult::Invalid)))
    ));
}

#[test]
fn a_reload_goes_through_a_unit_that_has_none() {
    let mut world = World::new(&[
        (
            "all.target",
            "[Unit]\nPropagatesReloadTo=a.service b.service",
        ),
        ("none.target", "[Unit]\nDescription=Nothing to reload"),
        ("a.service", &format!("{DAEMON}ExecReload=/true a\n")),
        ("b.service", &format!("{DAEMON}ExecReload=/true b\n")),
    ]);
    for unit in ["all.target", "none.target", "a.service"] {
        world.start(unit);
    }
    assert_eq!(world.property("all.target", "CanReload"), "yes");
    assert_eq!(world.property("none.target", "CanReload"), "no");
    world.request(Request::Reload, "all.target", JobMode::Replace);
    assert_eq!(world.last_result(), Some(JobResult::Done));
    assert_eq!(world.state("all.target"), "active (active)");
    // The one that is down stays so.
    assert_eq!(world.started, ["a.service: /daemon", "a.service: /true a"]);
    world.request(Request::Reload, "none.target", JobMode::Replace);
    assert_ne!(world.last_result(), Some(JobResult::Done));
    world.stop("all.target");
    world.request(Request::Reload, "all.target", JobMode::Replace);
    assert_ne!(world.last_result(), Some(JobResult::Done));
    world.assert_idle();
}

#[test]
fn a_missing_device_wakes_on_creation_without_a_timer() {
    let mut world = World::new(&[(
        "dev-late.device.d/wait.conf",
        "[Unit]\nJobTimeoutSec=infinity",
    )]);
    world.start("dev-late.device");
    let device = world.id("dev-late.device");
    assert_eq!(world.manager.deadline(), None);
    assert_eq!(world.device_watches[&device], "/dev/late");
    world.devices.push("/dev/late".into());
    world.settle();
    assert_eq!(world.last_result(), Some(JobResult::Done));
    assert!(world.device_watches.is_empty());
    assert_eq!(world.state("dev-late.device"), "active (plugged)");
}

#[test]
fn a_missing_device_keeps_only_its_job_timeout() {
    let mut world = World::new(&[("dev-late.device.d/wait.conf", "[Unit]\nJobTimeoutSec=3")]);
    world.start("dev-late.device");
    assert_eq!(
        world.manager.deadline(),
        Some(world.clock.monotonic + 3 * unit::value::SEC)
    );
    world.pass(3.0);
    assert_eq!(world.last_result(), Some(JobResult::Timeout));
    assert!(world.device_watches.is_empty());
    assert_eq!(world.manager.deadline(), None);
}

#[test]
fn a_running_job_has_a_timeout_of_its_own_whatever_the_order() {
    let ends_after = |settings: &str| {
        let text = format!(
            "[Unit]\nDefaultDependencies=no\n{settings}\n\
             [Service]\nType=oneshot\nExecStart=/daemon"
        );
        let mut world = World::new(&[("a.service", &text)]);
        world.start("a.service");
        let deadline = world.manager.deadline();
        deadline.map(|at| (at - world.clock.monotonic) / unit::value::SEC)
    };
    let running = "JobRunningTimeoutSec=3";
    for settings in [
        format!("{running}\nJobTimeoutSec=20"),
        format!("JobTimeoutSec=20\n{running}"),
        running.to_string(),
    ] {
        assert_eq!(ends_after(&settings), Some(3), "{settings}");
    }
    assert_eq!(ends_after("JobTimeoutSec=20"), Some(20));
    assert_eq!(ends_after("JobRunningTimeoutSec=0"), None);
}

#[test]
fn udev_takes_over_an_outstanding_node_watch() {
    let mut world = World::new(&[]);
    world.start("dev-late.device");
    let unit = world.id("dev-late.device");
    assert_eq!(world.device_watches[&unit], "/dev/late");
    let report = |ready| {
        Event::Udev(
            [(
                Name::new("dev-late.device"),
                Device {
                    ready,
                    wants: vec![],
                    disk: None,
                },
            )]
            .into(),
        )
    };
    world.event(report(false));
    assert!(world.device_watches.is_empty());
    world.event(Event::PathChanged {
        unit,
        holds: Some("/x".to_string()),
        changed: None,
    });
    assert_eq!(world.state("dev-late.device"), "inactive (dead)");
    world.event(report(true));
    assert_eq!(world.last_result(), Some(JobResult::Done));
    world.event(Event::Udev(Default::default()));
    assert_eq!(world.state("dev-late.device"), "inactive (dead)");
}

#[test]
fn udev_supplies_wants_after_an_early_node_start() {
    let mut world = World::new(&[("probe.service", DAEMON), ("late.service", DAEMON)]);
    world.devices.push("/dev/disk".into());
    world.start("dev-disk.device");
    assert_eq!(world.state("dev-disk.device"), "active (plugged)");
    let report = |want| {
        Event::Udev(
            [(
                Name::new("dev-disk.device"),
                Device {
                    ready: true,
                    wants: vec![Name::new(want)],
                    disk: None,
                },
            )]
            .into(),
        )
    };
    world.event(report("probe.service"));
    world.event(report("late.service"));
    assert_eq!(world.started, ["probe.service: /daemon"]);
}

#[test]
fn canceling_a_device_job_discards_queued_path_events() {
    let mut world = World::new(&[]);
    world.start("dev-late.device");
    let unit = world.id("dev-late.device");
    let id = world.manager.jobs()[0].id;
    assert_eq!(world.device_watches[&unit], "/dev/late");
    world.event(Event::CancelJob { client: 8, id });
    assert!(world.device_watches.is_empty());
    world.event(Event::PathChanged {
        unit,
        holds: Some("/x".to_string()),
        changed: None,
    });
    assert_eq!(world.state("dev-late.device"), "inactive (dead)");
}

#[test]
fn a_unit_with_two_jobs_brings_along_what_either_asks_for() {
    let service = |unit: &str| {
        format!("[Unit]\nDefaultDependencies=no\n{unit}\n[Service]\nExecStart=/daemon\n")
    };
    let mut world = World::new(&[
        (
            "t.target",
            "[Unit]\nDefaultDependencies=no\nRequires=x.service\n",
        ),
        ("x.service", &service("PartOf=t.target")),
        ("z.service", &service("Requires=x.service\nAfter=x.service")),
    ]);
    world.start("t.target");
    world.start("z.service");
    world.started.clear();
    // It starts x, which it requires, and restarts it as a part of it.
    world.request(Request::Restart, "t.target", JobMode::Replace);
    assert_eq!(world.started, ["x.service: /daemon", "z.service: /daemon"]);
    world.assert_idle();
}

#[test]
fn isolating_a_target_keeps_what_the_triggers_that_stay_started() {
    let mut world = World::new(&[
        (
            "a.socket",
            "[Unit]\nDefaultDependencies=no\n[Socket]\nListenStream=/run/a\n",
        ),
        ("a.service", DAEMON),
        (
            "b.socket",
            "[Unit]\nDefaultDependencies=no\n[Socket]\nListenStream=/run/b\n",
        ),
        ("b.service", DAEMON),
        (
            "all.target",
            "[Unit]\nDefaultDependencies=no\nWants=a.socket\nAllowIsolate=yes\n",
        ),
    ]);
    for name in ["a", "b"] {
        world.start(&format!("{name}.socket"));
        world.connect(&format!("{name}.socket"));
    }
    world.request(Request::Start, "all.target", JobMode::Isolate);
    assert_eq!(world.state("a.service"), "active (running)");
    assert_eq!(world.state("b.service"), "inactive (dead)");
    assert_eq!(world.state("b.socket"), "inactive (dead)");
}

#[test]
fn isolating_a_target_leaves_mounts_and_swaps() {
    let mut world = World::new(&[
        ("data.mount", "[Mount]\nWhat=/dev/x\nWhere=/data\n"),
        ("disk.swap", "[Swap]\nWhat=/disk\n"),
        ("a.service", &service("", "/daemon")),
    ]);
    for name in ["data.mount", "disk.swap", "a.service"] {
        let unit = world.manager.look_up(&Name::new(name));
        let kept = world.manager.config(unit).ignore_on_isolate;
        assert_eq!(kept, name != "a.service", "{name}");
    }
}

#[test]
fn requisite_holds_for_a_unit_that_another_one_wants() {
    for (x, condition) in [
        (None, ""),
        (Some("ConditionPathExists=/x"), "\nAfter=x.service"),
    ] {
        let a = service(&format!("Requisite=x.service{condition}"), "/daemon");
        let mut units = vec![("a.service", a)];
        if let Some(x) = x {
            units.push(("x.service", service(x, "/daemon")));
        }
        let all = format!("{TARGET}Wants=x.service a.service\n");
        units.push(("all.target", all));
        let units: Vec<_> = units.iter().map(|(name, text)| (*name, &**text)).collect();
        let mut world = World::new(&units);
        world.holds = false;
        world.start("all.target");
        assert_eq!(world.state("all.target"), "active (active)", "{x:?}");
        assert_eq!(world.state("a.service"), "inactive (dead)", "{x:?}");
        assert!(world.started.is_empty(), "{x:?}");
        world.assert_idle();
    }
}

#[test]
fn a_target_that_is_up_does_not_start_again_two_that_ask_for_each_other() {
    let once = |unit| service(unit, "/true").replace("[Service]", "[Service]\nType=oneshot");
    let mut world = World::new(&[
        ("all.target", "[Unit]\nWants=a.service\n"),
        ("a.service", &once("Upholds=b.service")),
        ("b.service", &once("BindsTo=a.service\nAfter=a.service")),
        (
            "c.service",
            &service("Requires=all.target\nAfter=all.target", "/daemon"),
        ),
    ]);
    world.start("all.target");
    assert_eq!(world.state("all.target"), "active (active)");
    assert_eq!(world.state("a.service"), "inactive (dead)");
    world.started.clear();
    world.start("c.service");
    assert_eq!(world.started, ["c.service: /daemon"]);
    world.assert_idle();
}

#[test]
fn restarting_a_unit_does_not_bring_back_what_is_being_stopped() {
    let mut world = World::new(&[
        ("a.service", DAEMON),
        (
            "b.service",
            &service("Requires=a.service\nAfter=a.service", "/stubborn"),
        ),
    ]);
    world.start("b.service");
    world.stop("b.service");
    assert_eq!(world.state("b.service"), "deactivating (stop-sigterm)");
    world.request(Request::Restart, "a.service", JobMode::Replace);
    world.pass(100.0);
    assert_eq!(world.state("a.service"), "active (running)");
    assert_eq!(world.state("b.service"), "failed (failed)");
    world.assert_idle();
}

#[test]
fn a_stop_is_passed_on_from_a_unit_that_ends_or_restarts() {
    type Act<'a> = &'a dyn Fn(&mut World);
    let restart = |world: &mut World| {
        world.request(Request::Restart, "a.service", JobMode::Replace);
    };
    let end = |world: &mut World| world.exit("a.service", Exit::SUCCESS);
    let stop = |world: &mut World| world.stop("a.service");
    let cases: [(&str, Act, &str); 4] = [
        ("", &restart, "inactive (dead)"),
        ("Wants=b.service", &restart, "active (running)"),
        ("", &end, "inactive (dead)"),
        ("", &stop, "inactive (dead)"),
    ];
    for (also, act, expected) in cases {
        let a = service(&format!("PropagatesStopTo=b.service\n{also}"), "/daemon a");
        let b = service("", "/daemon b");
        let mut world = World::new(&[("a.service", &a), ("b.service", &b)]);
        world.start("a.service");
        world.start("b.service");
        world.started.clear();
        act(&mut world);
        assert_eq!(world.state("b.service"), expected, "{also}");
        let again = world.started.iter().any(|line| line.contains("/daemon b"));
        assert_eq!(again, expected.starts_with("active"), "{also}");
        world.assert_idle();
    }
}

#[test]
fn a_job_mode_says_what_becomes_of_the_rest() {
    let units = [
        (
            "a.service",
            &*service("Requires=b.service\nAfter=b.service", "/daemon a"),
        ),
        ("b.service", &service("", "/daemon b")),
        ("c.service", &service("After=d.service", "/daemon c")),
        ("d.service", &slow("", "d")),
    ];
    let mut world = World::new(&units);
    world.start("d.service");
    world.start("c.service");
    world.request(Request::Start, "a.service", JobMode::Flush);
    assert_eq!(world.state("a.service"), "active (running)");
    world.pass(2.0);
    assert_eq!(
        world.state("c.service"),
        "inactive (dead)",
        "it was flushed"
    );

    let mut world = World::new(&units);
    world.request(Request::Start, "a.service", JobMode::IgnoreRequirements);
    assert_eq!(world.started, ["a.service: /daemon a"]);
    world.start("d.service");
    world.request(Request::Start, "c.service", JobMode::IgnoreRequirements);
    assert_eq!(
        world.state("c.service"),
        "inactive (dead)",
        "the order holds"
    );
    // The same job once more, without the order.
    world.request(Request::Start, "c.service", JobMode::IgnoreDependencies);
    assert_eq!(world.state("c.service"), "active (running)");

    let mut world = World::new(&units);
    world.start("a.service");
    world.exit("b.service", Exit::SUCCESS);
    world.started.clear();
    world.request(Request::Start, "b.service", JobMode::RestartDependencies);
    world.assert_order(&["b.service: /daemon b", "a.service: /daemon a"]);
    world.assert_idle();
}

#[test]
fn a_unit_that_comes_up_by_itself_asks_for_what_it_wants_politely() {
    for (dep, expected) in [
        ("Wants", "failed (failed)"),
        ("Requires", "active (running)"),
    ] {
        let mount = format!(
            "[Unit]\nDefaultDependencies=no\n{dep}=b.service\n[Mount]\nWhat=/dev/x\nWhere=/data\n"
        );
        let mut world = World::new(&[
            ("data.mount", &mount),
            ("b.service", &service("", "/stubborn")),
        ]);
        world.manager.look_up(&Name::new("data.mount"));
        world.start("b.service");
        world.stop("b.service");
        assert_eq!(world.state("b.service"), "deactivating (stop-sigterm)");
        world.set_mounts(&["/data"]);
        assert_eq!(world.state("data.mount"), "active (mounted)");
        world.pass(100.0);
        assert_eq!(world.state("b.service"), expected, "{dep}");
    }
}

#[test]
fn a_restart_says_that_the_unit_stopped_if_it_ran() {
    let mut world = World::new(&[("a.service", DAEMON)]);
    let restart = |world: &mut World| {
        world.request(Request::Restart, "a.service", JobMode::Replace);
    };
    restart(&mut world);
    assert!(world.logged("Started a.service."));
    assert!(!world.logged("Stopped a.service."));
    restart(&mut world);
    assert!(world.logged("Stopped a.service."));
}
