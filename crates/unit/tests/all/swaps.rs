//! Swap units, from their fstab and fragments to the kernel's table.

use std::collections::BTreeMap;

use crate::common::world::World;
use crate::common::Tree;
use unit::config::{Body, Dep, Load};
use unit::generate::{fstab, Generated};
use unit::manager::{Device, Event, JobResult, SwapArea};
use unit::name::Name;
use unit::value::{Exit, SEC};

/// What the kernel's table has: its path of each area, that of the unit, and
/// the priority.
fn areas(areas: &[(&str, &str, i32)]) -> Event {
    let area = |&(area, path, priority): &(&str, &str, i32)| SwapArea {
        area: area.into(),
        path: path.into(),
        priority,
    };
    Event::Swaps(areas.iter().map(area).collect())
}

fn finish(world: &mut World, unit: &str, exit: Exit) {
    let pid = world.running(unit)[0].pid;
    assert_eq!(world.property(unit, "ControlPID"), pid.to_string());
    world.exit_pid(pid, exit);
    assert_eq!(world.property(unit, "ControlPID"), "0");
}

#[test]
fn the_name_and_the_path_must_agree() {
    for (name, settings) in [
        ("dev-vda.swap", "What=/dev/vdb"),
        ("dev-vda.swap", "What=dev/vda"),
        ("dev-vda.swap", "Priority=1"),
        ("dev-vda.swap", "What=/dev/vda\nOptions=pri=32768"),
        ("dev-vda.swap", "What=/dev/vda\nOptions=discard=bogus"),
        ("file@x.swap", "What=/file@x"),
    ] {
        let unit = Tree::units(&[(name, &format!("[Swap]\n{settings}"))]).load(name);
        assert!(matches!(unit.load, Load::Bad(_)), "{name} {settings}");
    }
    let name = r"var-a\x2db.swap";
    let tree = Tree::units(&[(name, "[Swap]\nWhat=/var/a-b\nTimeoutSec=2min\nPriority=7")]);
    let unit = tree.load(name);
    assert_eq!(unit.load, Load::Loaded);
    let Body::Swap(swap) = unit.body else {
        panic!()
    };
    assert_eq!(swap.timeout, Some(120 * SEC));
    assert_eq!(swap.flags(), 0x8007);
}

#[test]
fn swap_target_pulls_in_the_automatic_entries() {
    let (files, problems) = fstab(
        "LABEL=fast none swap pri=13,discard=pages,x-systemd.device-timeout=7\n\
         /var/file none swap nofail,discard,x-systemd.requires=make.service\n\
         /spare none swap noauto,discard=once\n",
        &|_| true,
        &|_| None,
    );
    assert!(problems.is_empty(), "{problems:?}");
    let tree = Tree::units(&[("swap.target", "[Unit]\nDefaultDependencies=no")]);
    for file in files {
        match file {
            Generated::File { path, text } => {
                tree.file(&format!("/run/systemd/generator/{path}"), &text)
            }
            Generated::Link { path, target } => {
                tree.link(&format!("/run/systemd/generator/{path}"), &target)
            }
        }
    }
    let target = tree.load("swap.target");
    let label = r"dev-disk-by\x2dlabel-fast.swap";
    assert_eq!(target.deps(Dep::Requires), &[Name::new(label)]);
    assert_eq!(target.deps(Dep::Wants), &[Name::new("var-file.swap")]);
    let device = r"dev-disk-by\x2dlabel-fast.device";
    assert_eq!(tree.load(device).job_timeout, 7 * SEC);
    let mut unit = tree.load(label);
    unit.add_defaults(unit::defaults::Barriers::Systemd, &|_| false);
    assert!(unit.deps(Dep::Requires).contains(&Name::new(device)));
    assert!(unit.deps(Dep::BindsTo).is_empty());
    assert!(unit.deps(Dep::After).contains(&Name::new(device)));
    assert!(unit.deps(Dep::Before).contains(&Name::new("swap.target")));
    assert!(unit.deps(Dep::Before).contains(&Name::new("umount.target")));
    assert!(unit
        .deps(Dep::Conflicts)
        .contains(&Name::new("umount.target")));
    let unit_after = unit.deps(Dep::After).to_vec();
    let Body::Swap(swap) = unit.body else {
        panic!()
    };
    assert_eq!(swap.what, "/dev/disk/by-label/fast");
    assert_eq!(swap.options, "pri=13,discard=pages");
    assert_eq!(swap.flags(), 0x5800d);
    let mut file = tree.load("var-file.swap");
    file.add_defaults(unit::defaults::Barriers::Systemd, &|_| false);
    let remount = Name::new("systemd-remount-fs.service");
    assert!(file.deps(Dep::After).contains(&remount));
    assert!(!unit_after.contains(&remount));
    assert!(file
        .deps(Dep::Requires)
        .contains(&Name::new("make.service")));
    assert!(file.deps(Dep::After).contains(&Name::new("make.service")));
    assert!(matches!(file.body, Body::Swap(swap) if swap.flags() == 0x10000));
    assert!(matches!(tree.load("spare.swap").body, Body::Swap(swap) if swap.flags() == 0x30000));
}

#[test]
fn the_backing_mount_lasts_until_swapoff() {
    let unit = "srv-file.swap";
    let mut world = World::new(&[
        ("srv.mount", "[Mount]\nWhat=/source\nWhere=/srv\nType=ext4"),
        (
            unit,
            "[Swap]\nWhat=/srv/file\nOptions=discard=once,pri=0\nPriority=9",
        ),
        ("umount.target", "[Unit]\nDefaultDependencies=no"),
    ]);
    world.start(unit);
    assert_eq!(world.state(unit), "activating (activating)");
    world.assert_order(&[
        "srv.mount: /true",
        "srv-file.swap: swapon /srv/file 0x38000",
    ]);
    finish(&mut world, unit, Exit::SUCCESS);
    assert_eq!(world.state(unit), "active (active)");
    assert_eq!(world.property(unit, "Priority"), "0");
    assert_eq!(world.property(unit, "What"), "/srv/file");
    assert_eq!(world.property(unit, "Options"), "discard=once,pri=0");
    world.start("umount.target");
    assert_eq!(world.state(unit), "deactivating (deactivating)");
    assert_eq!(world.state("srv.mount"), "active (mounted)");
    assert_eq!(world.running(unit)[0].command, "swapoff /srv/file");
    finish(&mut world, unit, Exit::SUCCESS);
    assert_eq!(world.state(unit), "inactive (dead)");
    assert_eq!(world.state("srv.mount"), "inactive (dead)");
    assert_eq!(world.state("umount.target"), "active (active)");
}

#[test]
fn failed_and_timed_out_swapon() {
    let unit = "file.swap";
    let mut world = World::new(&[(unit, "[Swap]\nWhat=/file\nTimeoutSec=2")]);
    world.start(unit);
    finish(&mut world, unit, Exit::Status(1));
    assert_eq!(world.last_result(), Some(JobResult::Failed));
    assert_eq!(world.state(unit), "failed (failed)");
    assert_eq!(world.result(unit), "exit-code");
    world.start(unit);
    world.pass(2.0);
    assert_eq!(world.state(unit), "failed (failed)");
    assert_eq!(world.result(unit), "timeout");
    assert!(world.running(unit).is_empty());
}

#[test]
fn a_discovered_swap_orders_existing_targets_and_links_new_ones() {
    let mut world = World::new(&[
        ("storage.target", "[Unit]\nRequires=existing.swap"),
        ("swap.target", "[Unit]\nRequires=extra.swap"),
        ("extra.swap", "[Swap]\nWhat=/extra"),
    ]);
    world.manager.look_up(&Name::new("storage.target"));
    world.event(areas(&[("/existing", "/existing", 1)]));
    world.start("swap.target");
    assert_eq!(world.state("extra.swap"), "activating (activating)");
    assert_eq!(world.property("storage.target", "After"), "existing.swap");
}

#[test]
fn external_changes_and_reload_preserve_the_kernel_state() {
    let mut world = World::new(&[("file.swap", "[Swap]\nWhat=/file")]);
    world.event(areas(&[
        ("/file", "/file", 9),
        ("/dev/vdb", "/dev/vdb", -2),
    ]));
    world.event(Event::DaemonReload);
    world.set_mounts(&["/"]);
    for name in ["file.swap", "dev-vdb.swap"] {
        world.start(name);
        assert_eq!(world.state(name), "active (active)");
    }
    assert!(world.started.is_empty());
    assert_eq!(world.property("dev-vdb.swap", "Priority"), "-2");
    world.event(Event::Swaps(Vec::new()));
    assert_eq!(world.state("file.swap"), "inactive (dead)");
    assert_eq!(world.state("dev-vdb.swap"), "inactive (dead)");
    assert_eq!(world.state("-.mount"), "active (mounted)");
}

#[test]
fn a_device_must_arrive_and_the_swap_stays_without_its_name() {
    let unit = "dev-vdb.swap";
    let mut world = World::new(&[(unit, "[Swap]\nWhat=/dev/vdb")]);
    world.start(unit);
    assert!(world.started.is_empty());
    let device = world.id("dev-vdb.device");
    world.event(Event::Device {
        unit: device,
        present: true,
    });
    assert_eq!(world.running(unit)[0].command, "swapon /dev/vdb 0x0");
    finish(&mut world, unit, Exit::SUCCESS);
    world.event(Event::Device {
        unit: device,
        present: false,
    });
    assert_eq!(world.state("dev-vdb.device"), "inactive (dead)");
    assert_eq!(world.state(unit), "active (active)");
    assert!(world.running(unit).is_empty());
    world.event(Event::Swaps(Vec::new()));
    assert_eq!(world.state(unit), "inactive (dead)");
}

/// Udev holds an encrypted disk back until something is on it, which here is
/// what the service puts there.
#[test]
fn a_mapped_disk_is_there_once_udev_says_so() {
    let unit = "dev-mapper-a.swap";
    let make = "[Unit]\nDefaultDependencies=no\nBefore=dev-mapper-a.swap\n\
                [Service]\nType=oneshot\nExecStart=/make\n";
    let files = [
        (
            unit,
            "[Unit]\nRequires=make.service\n[Swap]\nWhat=/dev/mapper/a",
        ),
        ("make.service", make),
    ];
    let report = |ready: Option<bool>| {
        let device = |ready| Device {
            ready,
            wants: vec![],
            disk: None,
        };
        let mut devices = BTreeMap::from([(Name::new("dev-vda.device"), device(true))]);
        devices.extend(ready.map(|ready| (Name::new("dev-mapper-a.device"), device(ready))));
        Event::Udev(devices)
    };
    for is_early in [false, true] {
        let mut world = World::new(&files);
        world.event(report(None));
        if is_early {
            world.devices.push("/dev/mapper/a".into());
        }
        world.start(unit);
        world.devices.push("/dev/mapper/a".into());
        world.settle();
        assert_eq!(world.state("dev-mapper-a.device"), "inactive (dead)");
        world.event(report(Some(false)));
        world.exit("make.service", Exit::SUCCESS);
        assert_eq!(world.state(unit), "inactive (dead)");
        world.event(report(Some(true)));
        assert_eq!(world.running(unit)[0].command, "swapon /dev/mapper/a 0x0");
        finish(&mut world, unit, Exit::SUCCESS);
        assert_eq!(world.state(unit), "active (active)");
        for report in [report(Some(false)), report(None)] {
            world.event(report);
            assert_eq!(world.state("dev-mapper-a.device"), "inactive (dead)");
            assert_eq!(world.state(unit), "active (active)");
            assert_eq!(world.started.len(), 2);
        }
    }
}

/// The kernel names a mapped disk by its node, to which udev's link leads.
#[test]
fn an_area_keeps_its_unit_without_the_link() {
    let unit = "dev-mapper-a.swap";
    let mut world = World::new(&[(unit, "[Swap]\nWhat=/dev/mapper/a")]);
    world.devices.push("/dev/mapper/a".into());
    world.start(unit);
    finish(&mut world, unit, Exit::SUCCESS);
    world.event(areas(&[("/dev/dm-0", "/dev/mapper/a", 5)]));
    world.event(areas(&[
        ("/dev/dm-0", "/dev/dm-0", 7),
        ("/dev/vdb", "/dev/vdb", -2),
    ]));
    assert_eq!(world.state(unit), "active (active)");
    assert_eq!(world.property(unit, "Priority"), "7");
    assert_eq!(world.state("dev-vdb.swap"), "active (active)");
    assert_eq!(world.state(r"dev-dm\x2d0.swap"), "inactive (dead)");

    world.stop(unit);
    assert_eq!(world.running(unit)[0].command, "swapoff /dev/dm-0");
    finish(&mut world, unit, Exit::SUCCESS);
    world.event(areas(&[("/dev/vdb", "/dev/vdb", -2)]));
    assert_eq!(world.state(unit), "inactive (dead)");

    // The next area on the node has nothing to do with the unit.
    world.event(areas(&[("/dev/dm-0", "/dev/dm-0", 1)]));
    assert_eq!(world.state(unit), "inactive (dead)");
    assert_eq!(world.state(r"dev-dm\x2d0.swap"), "active (active)");
}

#[test]
fn a_mapped_disk_needs_no_udev() {
    let unit = "dev-mapper-a.swap";
    let mut world = World::new(&[(unit, "[Swap]\nWhat=/dev/mapper/a")]);
    world.start(unit);
    assert!(world.started.is_empty());
    world.devices.push("/dev/mapper/a".into());
    world.settle();
    assert_eq!(world.running(unit)[0].command, "swapon /dev/mapper/a 0x0");
}

#[test]
fn makefs_uses_the_escaped_device_as_the_helper_instance() {
    let (files, problems) = fstab("LABEL=fast none swap x-systemd.makefs", &|_| true, &|_| {
        None
    });
    assert!(problems.is_empty());
    let tree = Tree::default();
    for file in files {
        if let Generated::File { path, text } = file {
            tree.file(&format!("/run/systemd/generator/{path}"), &text);
        }
    }
    let swap = tree.load(r"dev-disk-by\x2dlabel-fast.swap");
    let helper = Name::new(r"systemd-mkswap@dev-disk-by\x2dlabel-fast.service");
    assert_eq!(swap.deps(Dep::Requires), std::slice::from_ref(&helper));
    assert_eq!(swap.deps(Dep::After), std::slice::from_ref(&helper));
    let maker = tree.load(helper.as_str());
    let Body::Service(service) = &maker.body else {
        panic!("{maker:?}");
    };
    let command = &service.start[0].arguments[1..];
    assert_eq!(command, ["swap", "/dev/disk/by-label/fast"]);
    assert!(maker.deps(Dep::Before).contains(&swap.name));
}
