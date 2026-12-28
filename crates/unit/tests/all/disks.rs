//! Disks that udev loses the name of, or calls not ready, while the kernel
//! uses them.

use crate::common::world::World;
use unit::manager::{Device, Disk, Event, SwapArea};
use unit::name::Name;
use unit::value::Exit;

const LINK: &str = "dev-mapper-a.device";
const NODE: &str = r"dev-dm\x2d0.device";
const CHECK: &str = "systemd-fsck@dev-mapper-a.service";
const DISK: Disk = Disk {
    number: (253, 0),
    sequence: 4,
};
/// Another disk that got the number of the first.
const OTHER: Disk = Disk {
    sequence: 5,
    ..DISK
};

fn udev(names: &[(&str, bool, Disk)]) -> Event {
    let device = |&(name, ready, disk): &(&str, bool, Disk)| {
        let device = Device {
            ready,
            wants: vec![],
            disk: Some(disk),
        };
        (Name::new(name), device)
    };
    Event::Udev(names.iter().map(device).collect())
}

fn ready() -> Event {
    udev(&[(LINK, true, DISK), (NODE, true, DISK)])
}

/// What udev may say of a disk that it lost the name of: the node alone, that
/// neither is ready, or nothing.
fn losses() -> [Event; 3] {
    [
        udev(&[(NODE, false, DISK)]),
        udev(&[(LINK, false, DISK), (NODE, false, DISK)]),
        udev(&[]),
    ]
}

/// A machine with the disk mounted on /srv after a check, as an entry of
/// fstab has it, with `number` and `what` in the kernel's table.
fn mounted(number: &str, what: &str) -> World {
    let mut world = World::new(&[
        (
            "srv.mount",
            "[Unit]\nRequires=systemd-fsck@dev-mapper-a.service\n\
             After=systemd-fsck@dev-mapper-a.service\n\
             [Mount]\nWhat=/dev/mapper/a\nWhere=/srv\nType=ext4",
        ),
        (
            "systemd-fsck@.service",
            "[Unit]\nDefaultDependencies=no\nBindsTo=%i.device\nAfter=%i.device\n\
             [Service]\nType=oneshot\nRemainAfterExit=yes\nExecStart=/fsck %f",
        ),
        (
            "user.service",
            "[Unit]\nDefaultDependencies=no\nRequiresMountsFor=/srv\n[Service]\nExecStart=/user",
        ),
    ]);
    world.event(ready());
    world.start("user.service");
    world.exit(CHECK, Exit::SUCCESS);
    world.set_mounted(&[(number, what, "/srv")]);
    assert_stays(&world);
    world
}

#[track_caller]
fn assert_stays(world: &World) {
    for (unit, state) in [
        (LINK, "active (plugged)"),
        (NODE, "active (plugged)"),
        (CHECK, "active (exited)"),
        ("srv.mount", "active (mounted)"),
        ("user.service", "active (running)"),
    ] {
        assert_eq!(world.state(unit), state, "{unit}");
    }
    assert_eq!(world.mounts, ["/srv"]);
}

#[track_caller]
fn assert_goes(world: &World) {
    for unit in [LINK, CHECK, "srv.mount"] {
        assert_eq!(world.state(unit), "inactive (dead)", "{unit}");
    }
}

/// The manager ends the service and unmounts the disk.
#[track_caller]
fn assert_unmounts(world: &mut World) {
    world.pass(0.1);
    assert_eq!(world.state("user.service"), "inactive (dead)");
    assert!(world.mounts.is_empty());
    world.set_mounted(&[]);
    assert_goes(world);
}

#[test]
fn a_mounted_disk_stays_whatever_udev_says() {
    // A filesystem that may be on several disks has no number of theirs.
    for (number, what) in [("253:0", "/dev/dm-0"), ("0:41", "/dev/mapper/a")] {
        for loss in losses() {
            let mut world = mounted(number, what);
            let started = world.started.len();
            for event in [loss.clone(), losses()[2].clone(), ready(), loss] {
                world.event(event);
                world.settle();
                assert_stays(&world);
            }
            assert_eq!(world.started.len(), started);
        }
    }
}

#[test]
fn a_disk_goes_with_the_mount_that_kept_it() {
    for loss in losses() {
        let mut world = mounted("253:0", "/dev/dm-0");
        world.event(loss);
        // Mounts of other disks come and go.
        for others in [
            &[("253:0", "/dev/dm-0", "/srv"), ("8:1", "/dev/sda1", "/mnt")][..],
            &[("253:0", "/dev/dm-0", "/srv")],
        ] {
            world.set_mounted(others);
            assert_eq!(world.state(LINK), "active (plugged)");
        }
        world.set_mounted(&[]);
        world.settle();
        assert_eq!(world.state(NODE), "inactive (dead)");
        assert_goes(&world);
    }
}

#[test]
fn a_disk_that_is_ready_again_needs_no_mount() {
    let mut world = mounted("253:0", "/dev/dm-0");
    world.event(udev(&[]));
    world.event(ready());
    world.set_mounted(&[]);
    assert_eq!(world.state(LINK), "active (plugged)");
    world.event(udev(&[]));
    assert_eq!(world.state(LINK), "inactive (dead)");
}

#[test]
fn a_disk_that_is_pulled_out_takes_its_mounts_along() {
    // Udev may have lost its name before.
    for before in [ready(), udev(&[(NODE, false, DISK)])] {
        let mut world = mounted("253:0", "/dev/dm-0");
        world.event(before);
        assert_stays(&world);
        world.pulled.push(DISK);
        world.event(udev(&[]));
        assert_unmounts(&mut world);
    }
}

#[test]
fn the_number_of_a_disk_that_went_keeps_nothing() {
    let mut world = mounted("253:0", "/dev/dm-0");
    world.pulled.push(DISK);
    world.event(udev(&[(NODE, true, OTHER)]));
    assert_unmounts(&mut world);
    assert_eq!(world.state(NODE), "active (plugged)");
}

#[test]
fn a_disk_in_use_for_swap_stays_until_swapoff() {
    let area = |path: &str| {
        Event::Swaps(vec![SwapArea {
            area: "/dev/dm-0".into(),
            path: path.into(),
            priority: 1,
        }])
    };
    let files = [
        ("dev-mapper-a.swap", "[Swap]\nWhat=/dev/mapper/a"),
        (
            "with.service",
            "[Unit]\nDefaultDependencies=no\nBindsTo=dev-mapper-a.device\n[Service]\nExecStart=/with",
        ),
    ];
    for loss in losses() {
        let mut world = World::new(&files);
        world.event(ready());
        world.start("dev-mapper-a.swap");
        let swapon = world.running("dev-mapper-a.swap")[0].pid;
        world.exit_pid(swapon, Exit::SUCCESS);
        world.event(area("/dev/mapper/a"));
        world.start("with.service");
        world.event(loss);
        world.event(area("/dev/dm-0"));
        assert_eq!(world.state(LINK), "active (plugged)");
        assert_eq!(world.state("dev-mapper-a.swap"), "active (active)");
        assert_eq!(world.state("with.service"), "active (running)");
        world.event(Event::Swaps(Vec::new()));
        assert_eq!(world.state(LINK), "inactive (dead)");
        assert_eq!(world.state("dev-mapper-a.swap"), "inactive (dead)");
        world.pass(0.1);
        assert_eq!(world.state("with.service"), "inactive (dead)");
    }
}

#[test]
fn a_mount_goes_with_its_device_if_it_is_to() {
    for (option, goes) in [
        ("noatime", false),
        ("x-systemd.device-bound=no", false),
        ("noatime,x-systemd.device-bound", true),
        ("x-systemd.device-bound=no,x-systemd.device-bound=yes", true),
    ] {
        let mount = format!("[Mount]\nWhat=/dev/mapper/a\nWhere=/srv\nOptions={option}");
        let mut world = World::new(&[("srv.mount", &mount)]);
        world.event(ready());
        world.start("srv.mount");
        world.set_mounted(&[("253:0", "/dev/dm-0", "/srv")]);
        assert_eq!(world.state("srv.mount"), "active (mounted)");
        world.pulled.push(DISK);
        world.event(udev(&[]));
        world.pass(0.1);
        assert_eq!(world.mounts.is_empty(), goes, "{option}");
    }
}
