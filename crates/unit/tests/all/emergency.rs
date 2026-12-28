//! A boot that something it requires stops. The targets relate as those of
//! systemd 258 do, and what is left of the boot is what systemd leaves.

use crate::common::{world::World, Tree};
use unit::defaults::Barriers;
use unit::generate::{fstab, Generated};
use unit::value::Exit;

const EARLY: &str = "OnFailure=emergency.target\nOnFailureJobMode=replace-irreversibly\n";

/// A boot of `fstab` with two services, one of which waits for the network.
fn boot(barriers: Barriers, table: &str, emergency: bool, more: &[(&str, &str)]) -> World {
    let mut world = machine(barriers, table, emergency, more);
    world.start("multi-user.target");
    world
}

/// The machine that [`boot`] starts.
fn machine(barriers: Barriers, table: &str, emergency: bool, more: &[(&str, &str)]) -> World {
    let tree = Tree::default();
    let target = |settings: &str| format!("[Unit]\n{settings}");
    let local = format!("After=local-fs-pre.target\nConflicts=shutdown.target\n{EARLY}");
    for (name, settings) in [
        (
            "local-fs.target",
            format!("DefaultDependencies=no\n{local}"),
        ),
        (
            "sysinit.target",
            "Wants=local-fs.target swap.target\nAfter=local-fs.target swap.target\n\
             Conflicts=emergency.service emergency.target\n\
             Before=emergency.service emergency.target\n"
                .to_string(),
        ),
        (
            "basic.target",
            "Requires=sysinit.target\nAfter=sysinit.target\n".to_string(),
        ),
        (
            "multi-user.target",
            "Requires=basic.target\nAfter=basic.target\nAllowIsolate=yes\n".to_string(),
        ),
        ("network.target", String::new()),
        ("swap.target", String::new()),
    ] {
        tree.unit(name, &target(&settings));
    }
    if emergency {
        tree.unit(
            "emergency.target",
            &target("Requires=emergency.service\nAfter=emergency.service\nAllowIsolate=yes\n"),
        );
        tree.unit(
            "emergency.service",
            "[Unit]\nDefaultDependencies=no\nConflicts=shutdown.target\n\
             [Service]\nExecStart=/shell\n",
        );
    }
    let generator = "/run/systemd/generator";
    for made in fstab(table, &|_| false, &|_| None).0 {
        match made {
            Generated::File { path, text } => tree.file(&format!("{generator}/{path}"), &text),
            Generated::Link { path, target } => {
                let file = target.rsplit('/').next().unwrap();
                tree.link(
                    &format!("{generator}/{path}"),
                    &format!("{generator}/{file}"),
                );
            }
        }
    }
    let wanted = [
        ("app.service", "[Service]\nExecStart=/app\n"),
        (
            "sshd.service",
            "[Unit]\nAfter=network.target\n[Service]\nExecStart=/sshd\n",
        ),
    ];
    for (name, text) in wanted {
        tree.unit(name, text);
        tree.link(
            &format!("/etc/systemd/system/multi-user.target.wants/{name}"),
            &format!("/etc/systemd/system/{name}"),
        );
    }
    for (name, text) in more {
        tree.unit(name, text);
    }
    let mut world = World::on(tree);
    world.manager.set_barriers(barriers);
    world
}

fn states<'a>(world: &World, units: &[&'a str]) -> Vec<(&'a str, String)> {
    let state = |unit: &&'a str| (*unit, world.state(unit));
    units.iter().map(state).collect()
}

#[test]
fn a_required_mount_that_fails_ends_the_boot_in_emergency_mode() {
    let units = [
        "home.mount",
        "local-fs.target",
        "sysinit.target",
        "multi-user.target",
        "app.service",
        "sshd.service",
    ];
    for barriers in [Barriers::Systemd, Barriers::Narrow] {
        let mut world = boot(barriers, "/dev/gone /home ext4 defaults 0 0\n", true, &[]);
        world.pass(100.0);
        assert_eq!(world.state("emergency.target"), "active (active)");
        assert_eq!(world.state("emergency.service"), "active (running)");
        for (unit, state) in states(&world, &units) {
            assert_eq!(state, "inactive (dead)", "{barriers:?} {unit}");
        }
        assert_eq!(world.started, ["emergency.service: /shell"], "{barriers:?}");
        world.assert_idle();
    }
}

#[test]
fn the_boot_goes_on_without_a_mount_that_may_fail_and_without_emergency_mode() {
    for barriers in [Barriers::Systemd, Barriers::Narrow] {
        for (options, emergency) in [("nofail", true), ("defaults", false)] {
            let table = format!("/dev/gone /home ext4 {options} 0 0\n");
            let mut world = boot(barriers, &table, emergency, &[]);
            world.pass(100.0);
            let case = format!("{barriers:?} {options}");
            assert_eq!(world.state("home.mount"), "inactive (dead)", "{case}");
            assert_eq!(
                world.state("multi-user.target"),
                "active (active)",
                "{case}"
            );
            assert_eq!(world.state("app.service"), "active (running)", "{case}");
            assert_eq!(world.state("sshd.service"), "active (running)", "{case}");
        }
    }
}

#[test]
fn emergency_mode_stops_what_started_before_the_end_of_the_early_boot() {
    let check = format!(
        "[Unit]\nDefaultDependencies=no\nBefore=sysinit.target\n{EARLY}\
         [Service]\nType=oneshot\nExecStart=/check\n"
    );
    let early = "[Unit]\nDefaultDependencies=no\n[Service]\nExecStart=/early\n";
    let pull = "[Unit]\nWants=check.service early.service\n";
    let more = [
        ("check.service", check.as_str()),
        ("early.service", early),
        ("sysinit.target.d/pull.conf", pull),
    ];
    let mut world = boot(Barriers::Narrow, "", true, &more);
    assert_eq!(world.state("app.service"), "active (running)");
    assert_eq!(world.state("sysinit.target"), "inactive (dead)");
    world.exit("check.service", Exit::Status(1));
    world.pass(1.0);
    for unit in [
        "app.service",
        "sshd.service",
        "sysinit.target",
        "multi-user.target",
    ] {
        assert_eq!(world.state(unit), "inactive (dead)", "{unit}");
    }
    assert_eq!(world.state("early.service"), "active (running)");
    assert_eq!(world.state("emergency.service"), "active (running)");
    world.assert_idle();
}

#[test]
fn the_root_grows_at_boot_although_it_is_mounted() {
    let grow = (
        "systemd-growfs-root.service",
        "[Unit]\nDefaultDependencies=no\nConflicts=shutdown.target\n\
         Before=shutdown.target local-fs.target\n\
         [Service]\nType=oneshot\nRemainAfterExit=yes\nExecStart=/grow /\n",
    );
    let table = "/dev/vda1 / ext4 x-systemd.growfs 0 1\n";
    for barriers in [Barriers::Systemd, Barriers::Narrow] {
        let mut world = machine(barriers, table, false, &[grow]);
        world.set_mounted(&[("254:1", "/dev/vda1", "/")]);
        assert_eq!(world.state("-.mount"), "active (mounted)");
        world.start("multi-user.target");
        assert_eq!(world.state(grow.0), "activating (start)", "{barriers:?}");
        assert_eq!(world.state("local-fs.target"), "inactive (dead)");
        world.exit(grow.0, Exit::SUCCESS);
        assert_eq!(world.state("multi-user.target"), "active (active)");
    }
}
