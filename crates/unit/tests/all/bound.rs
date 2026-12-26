//! What is bound to a device that goes away for a moment.

use std::collections::BTreeMap;

use crate::common::world::World;
use crate::common::Tree;
use unit::generate::{fstab, Generated};
use unit::manager::{Device, Event};
use unit::name::Name;
use unit::value::Exit;

fn udev(ready: Option<bool>) -> Event {
    let device = |ready| Device {
        ready,
        wants: vec![],
    };
    let mut devices = BTreeMap::from([(Name::new("dev-vda.device"), device(true))]);
    devices.extend(ready.map(|ready| (Name::new("dev-mapper-a.device"), device(ready))));
    Event::Udev(devices)
}

#[test]
fn probe_mount() {
    for (line, gone) in [("0 2", None), ("0 2", Some(false)), ("0 0", None)] {
        let text = format!("/dev/mapper/a /srv ext4 defaults {line}\n");
        let (files, problems) = fstab(&text, &|_| true);
        assert!(problems.is_empty(), "{problems:?}");
        let tree = Tree::units(&[
            ("local-fs.target", "[Unit]\nDefaultDependencies=no"),
            (
                "user.service",
                "[Unit]\nRequiresMountsFor=/srv\n[Service]\nExecStart=/user",
            ),
            (
                "systemd-fsck@.service",
                "[Unit]\nDefaultDependencies=no\nBindsTo=%i.device\nAfter=%i.device\n\
                 [Service]\nType=oneshot\nRemainAfterExit=yes\nExecStart=/fsck %f",
            ),
        ]);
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
        let mut world = World::on(tree);
        world.event(udev(Some(true)));
        world.start("local-fs.target");
        world.start("user.service");
        let check = "systemd-fsck@dev-mapper-a.service";
        if line == "0 2" {
            world.exit(check, Exit::SUCCESS);
        }
        eprintln!(
            "{line} {gone:?} before: mount {}, target {}, user {}",
            world.state("srv.mount"),
            world.state("local-fs.target"),
            world.state("user.service")
        );
        world.event(udev(gone));
        world.settle();
        eprintln!(
            "  gone: mount {}, target {}, user {}, mounts {:?}",
            world.state("srv.mount"),
            world.state("local-fs.target"),
            world.state("user.service"),
            world.mounts
        );
        world.event(udev(Some(true)));
        world.settle();
        eprintln!(
            "  back: mount {}, target {}, user {}, mounts {:?}",
            world.state("srv.mount"),
            world.state("local-fs.target"),
            world.state("user.service"),
            world.mounts
        );
        eprintln!("  {:?}", world.started);
    }
}
