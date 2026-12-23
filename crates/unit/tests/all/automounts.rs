//! Automounts and the mounts they start.

use crate::common::world::World;
use crate::common::Tree;
use abi::Errno;
use unit::config::{Body, Dep, JobMode, Load};
use unit::defaults::Barriers;
use unit::manager::{Event, JobResult, Request};
use unit::value::{INFINITY, MSEC, SEC};

const MOUNT: &str = "[Unit]\nDefaultDependencies=no\n[Mount]\nWhat=tmpfs\nWhere=/a\nType=tmpfs\n";

fn automount(settings: &str) -> String {
    format!("[Unit]\nDefaultDependencies=no\n[Automount]\nWhere=/a\n{settings}\n")
}

/// One that waits at `/a`.
fn waiting(settings: &str) -> World {
    let mut world = World::new(&[("a.automount", &automount(settings)), ("a.mount", MOUNT)]);
    world.start("a.automount");
    assert_eq!(world.state("a.automount"), "active (waiting)");
    assert_eq!(world.automounts, ["a.automount"]);
    world
}

/// One whose mount somebody has asked for.
fn mounted(settings: &str) -> World {
    let mut world = waiting(settings);
    let token = world.ask("a.automount", false);
    world.settle();
    assert_eq!(world.answers[&token], Ok(()));
    world.set_mounts(&["/a"]);
    world
}

#[test]
fn the_first_visitor_gets_the_mount() {
    let mut world = waiting("");
    assert_eq!(world.state("a.mount"), "inactive (dead)");
    let first = world.ask("a.automount", false);
    assert_eq!(world.state("a.automount"), "active (running)");
    assert_eq!(world.state("a.mount"), "activating (mounting)");
    assert!(!world.answers.contains_key(&first), "it is not there yet");
    world.settle();
    assert_eq!(world.answers[&first], Ok(()));
    assert_eq!(world.state("a.mount"), "active (mounted)");
    world.set_mounts(&["/a"]);
    // Somebody unmounts it, and the next visitor gets it again.
    world.set_mounts(&[]);
    assert_eq!(world.state("a.automount"), "active (waiting)");
    let second = world.ask("a.automount", false);
    world.settle();
    assert_eq!(world.answers[&second], Ok(()));
    assert_eq!(world.started.len(), 2);
    world.assert_idle();
}

#[test]
fn a_request_for_a_mount_that_is_there_is_answered() {
    let mut world = waiting("");
    world.set_mounts(&["/a"]);
    assert_eq!(world.state("a.automount"), "active (running)");
    let token = world.ask("a.automount", false);
    assert_eq!(world.answers[&token], Ok(()));
    assert!(world.started.is_empty());
    world.assert_idle();
}

#[test]
fn a_mount_that_fails_frees_who_waits() {
    let bad = MOUNT.replace(
        "DefaultDependencies=no",
        "DefaultDependencies=no\nRequires=b.service",
    );
    let mut world = World::new(&[
        ("a.automount", &automount("")),
        ("a.mount", &bad.replace("no\n", "no\nAfter=b.service\n")),
        (
            "b.service",
            "[Unit]\nDefaultDependencies=no\n[Service]\nType=oneshot\nExecStart=/false\n",
        ),
    ]);
    world.start("a.automount");
    let token = world.ask("a.automount", false);
    world.settle();
    assert_eq!(world.answers[&token], Err(Errno::ENODEV));
    assert_eq!(world.state("a.automount"), "active (waiting)");
    world.assert_idle();
}

#[test]
fn a_mount_whose_condition_fails_frees_who_waits() {
    let mount = MOUNT.replace("no\n", "no\nConditionPathExists=/b\n");
    let mut world = World::new(&[("a.automount", &automount("")), ("a.mount", &mount)]);
    world.start("a.automount");
    world.holds = false;
    let token = world.ask("a.automount", false);
    world.settle();
    assert_eq!(world.answers[&token], Err(Errno::ENODEV));
    assert_eq!(world.state("a.automount"), "active (waiting)");
}

#[test]
fn a_mount_started_too_often_ends_the_automount() {
    let mut world = waiting("");
    for _ in 0..5 {
        let token = world.ask("a.automount", false);
        world.settle();
        assert_eq!(world.answers[&token], Ok(()));
        world.set_mounts(&["/a"]);
        world.set_mounts(&[]);
    }
    let token = world.ask("a.automount", false);
    world.settle();
    assert_eq!(world.answers[&token], Err(Errno::EHOSTDOWN));
    assert_eq!(world.state("a.automount"), "failed (failed)");
    assert_eq!(world.result("a.automount"), "mount-start-limit-hit");
    assert!(world.automounts.is_empty());
}

#[test]
fn an_idle_mount_goes_and_comes_again() {
    let mut world = mounted("TimeoutIdleSec=30");
    world.pass(9.9);
    assert!(world.looks.is_empty());
    world.pass(20.2);
    assert_eq!(world.looks["a.automount"], 3);
    let idle = world.ask("a.automount", true);
    assert_eq!(world.state("a.mount"), "deactivating (unmounting)");
    assert!(!world.answers.contains_key(&idle));
    world.settle();
    world.set_mounts(&[]);
    assert_eq!(world.answers[&idle], Ok(()));
    assert_eq!(world.state("a.mount"), "inactive (dead)");
    assert_eq!(world.state("a.automount"), "active (waiting)");
    world.pass(100.0);
    assert_eq!(world.looks["a.automount"], 3, "nothing is there to go");
    let token = world.ask("a.automount", false);
    world.settle();
    assert_eq!(world.answers[&token], Ok(()));
    world.pass(10.1);
    assert_eq!(world.looks["a.automount"], 4);
}

#[test]
fn a_mount_that_stays_is_not_said_to_be_gone() {
    let mut world = mounted("TimeoutIdleSec=3");
    world.unmount_fails = true;
    let idle = world.ask("a.automount", true);
    world.settle();
    assert_eq!(world.answers[&idle], Err(Errno::ENODEV));
    assert_eq!(world.state("a.automount"), "active (running)");
    let before = world.looks.len();
    world.pass(1.1);
    assert_eq!(world.looks.len(), before + 1, "it is looked at again");
}

#[test]
fn a_mount_stays_without_an_idle_time() {
    for settings in ["", "TimeoutIdleSec=0", "TimeoutIdleSec=infinity"] {
        let mut world = mounted(settings);
        world.pass(100_000.0);
        assert!(world.looks.is_empty(), "{settings}");
    }
}

#[test]
fn a_visitor_during_the_unmount_gets_the_mount_after_it() {
    let mut world = mounted("TimeoutIdleSec=30");
    let idle = world.ask("a.automount", true);
    let token = world.ask("a.automount", false);
    world.settle();
    assert_eq!(world.answers[&token], Ok(()));
    assert!(world.answers.contains_key(&idle));
    assert_eq!(world.state("a.mount"), "active (mounted)");
    assert_eq!(world.state("a.automount"), "active (running)");
    world.assert_idle();
}

#[test]
fn stopping_an_automount_frees_who_waits() {
    let mut world = waiting("");
    let token = world.ask("a.automount", false);
    world.stop("a.automount");
    assert_eq!(world.answers[&token], Err(Errno::EHOSTDOWN));
    assert_eq!(world.state("a.automount"), "inactive (dead)");
    assert_eq!(world.result("a.automount"), "success");
    assert!(world.automounts.is_empty());
    // What the kernel wrote before that is read after it.
    let late = world.ask("a.automount", false);
    assert_eq!(world.answers[&late], Err(Errno::EHOSTDOWN));
    world.set_mounts(&[]);
    world.request(Request::Restart, "a.automount", JobMode::Replace);
    assert_eq!(world.state("a.automount"), "active (waiting)");
}

#[test]
fn nobody_is_let_in_before_a_stop_that_waits() {
    let mut world = World::new(&[
        ("a.automount", &automount("")),
        ("a.mount", MOUNT),
        (
            "b.service",
            "[Unit]\nDefaultDependencies=no\nAfter=a.automount\n[Service]\nExecStart=/stubborn\n",
        ),
    ]);
    world.start("a.automount");
    world.start("b.service");
    for name in ["b.service", "a.automount"] {
        world.stop(name);
    }
    assert_eq!(world.state("a.automount"), "active (waiting)");
    let token = world.ask("a.automount", false);
    assert_eq!(world.answers[&token], Err(Errno::EHOSTDOWN));
    assert!(!world.started.iter().any(|line| line.starts_with("a.mount")));
}

#[test]
fn an_automount_that_somebody_unmounts_fails() {
    let mut world = waiting("");
    let unit = world.id("a.automount");
    world.event(Event::AutomountLost { unit });
    assert_eq!(world.state("a.automount"), "failed (failed)");
    assert_eq!(world.result("a.automount"), "unmounted");
    world.event(Event::ResetFailed(Vec::new()));
    assert_eq!(world.state("a.automount"), "inactive (dead)");
    assert_eq!(world.result("a.automount"), "success");
}

#[test]
fn an_automount_does_not_start_over_a_mount_or_without_one() {
    let mut world = World::new(&[("a.automount", &automount("")), ("a.mount", MOUNT)]);
    world.set_mounts(&["/a"]);
    world.start("a.automount");
    assert_eq!(world.last_result(), Some(JobResult::Failed));
    assert_eq!(world.state("a.automount"), "inactive (dead)");
    assert!(world.logged("already a mount point"));

    let mut world = World::new(&[("a.automount", &automount(""))]);
    world.start("a.automount");
    assert_eq!(world.last_result(), Some(JobResult::Failed));
    assert!(world.automounts.is_empty());

    let mut world = World::new(&[("a.automount", &automount("")), ("a.mount", MOUNT)]);
    world.automount_fails = true;
    world.start("a.automount");
    assert_eq!(world.last_result(), Some(JobResult::Failed));
    assert_eq!(world.state("a.automount"), "failed (failed)");
    assert_eq!(world.result("a.automount"), "resources");
}

#[test]
fn a_reload_keeps_the_automount_and_who_waits() {
    let mut world = waiting("");
    let token = world.ask("a.automount", false);
    world.event(Event::DaemonReload);
    assert_eq!(world.state("a.automount"), "active (running)");
    world.settle();
    assert_eq!(world.answers[&token], Ok(()));
    world.set_mounts(&["/a"]);
    // Its file goes, and it stays until it is stopped.
    world.tree.remove("/etc/systemd/system/a.automount");
    world.event(Event::DaemonReload);
    assert_eq!(world.state("a.automount"), "active (running)");
    world.stop("a.automount");
    assert!(world.automounts.is_empty());
}

#[test]
fn the_settings_and_what_they_imply() {
    let tree = Tree::units(&[(
        "srv-a.automount",
        "[Automount]\nWhere=/srv/a\nExtraOptions=ignore\nDirectoryMode=0700\nTimeoutIdleSec=1500ms\n",
    )]);
    tree.file(
        "/etc/systemd/system/srv.mount",
        "[Mount]\nWhat=x\nWhere=/srv\n",
    );
    let mut unit = tree.load("srv-a.automount");
    unit.add_defaults(Barriers::Systemd, &|name| name.as_str() == "srv.mount");
    assert_eq!(unit.load, Load::Loaded);
    assert!(unit.notices.is_empty(), "{:?}", unit.notices);
    let Body::Automount(automount) = &unit.body else {
        panic!("no automount");
    };
    assert_eq!(automount.options, "ignore");
    assert_eq!(automount.directory_mode, 0o700);
    assert_eq!(automount.idle_timeout, 1500 * MSEC);
    assert_eq!(automount.idle_seconds(), Some(2));
    assert_eq!(automount.look_interval(), Some(SEC));
    let has = |dep: Dep, name: &str| unit.deps(dep).iter().any(|it| it.as_str() == name);
    for (dep, name) in [
        (Dep::Triggers, "srv-a.mount"),
        (Dep::Before, "srv-a.mount"),
        (Dep::Requires, "srv.mount"),
        (Dep::After, "srv.mount"),
        (Dep::Before, "local-fs.target"),
        (Dep::After, "local-fs-pre.target"),
        (Dep::Before, "umount.target"),
        (Dep::Conflicts, "umount.target"),
    ] {
        assert!(has(dep, name), "{dep:?} {name}");
    }
    assert!(!has(Dep::Requires, "srv-a.mount"));
    assert!(unit.ignore_on_isolate);
}

#[test]
fn what_cannot_be_an_automount_does_not_load() {
    for (name, text) in [
        ("-.automount", "Where=/"),
        ("a.automount", "Where=/b"),
        ("a.automount", "Where=/a\nExtraOptions=ignore,pgrp=4"),
        ("a.automount", "Where=/a\nExtraOptions=direct"),
    ] {
        let tree = Tree::units(&[(name, &format!("[Automount]\n{text}\n"))]);
        assert!(matches!(tree.load(name).load, Load::Bad(_)), "{text}");
    }
    let tree = Tree::units(&[("a.automount", "[Automount]\nTimeoutIdleSec=0\n")]);
    let unit = tree.load("a.automount");
    assert_eq!(unit.load, Load::Loaded, "its name says where");
    assert!(matches!(&unit.body, Body::Automount(it) if it.idle_timeout == INFINITY));
}

#[test]
fn its_properties_are_those_of_systemd() {
    let world = waiting("TimeoutIdleSec=1min\nDirectoryMode=0711");
    for (property, value) in [
        ("Where", "/a"),
        ("ExtraOptions", ""),
        ("DirectoryMode", "0711"),
        ("TimeoutIdleUSec", "1min"),
        ("Result", "success"),
        ("Triggers", "a.mount"),
    ] {
        assert_eq!(world.property("a.automount", property), value, "{property}");
    }
}
