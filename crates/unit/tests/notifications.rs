//! Who may speak for a service, and what it may say of descriptors.

mod common;

use common::world::World;
use unit::manager::{Event, Notification, Store};

#[test]
fn only_those_with_access_speak_for_a_service() {
    for (access, main, other) in [
        ("none", false, false),
        ("main", true, false),
        ("exec", true, false),
        ("all", true, true),
    ] {
        let service = format!(
            "[Unit]\nDefaultDependencies=no\n[Service]\nNotifyAccess={access}\n\
             ExecStart=/daemon"
        );
        let mut world = World::new(&[
            ("a.service", &service),
            ("a.target", "[Unit]\nDefaultDependencies=no"),
        ]);
        world.start("a.service");
        world.start("a.target");
        let unit = world.id("a.service");
        let pid = world.main_pid("a.service");
        let takes = |pid| world.manager.takes_notifications(unit, pid);
        assert_eq!([takes(pid), takes(4)], [main, other], "{access}");
        let target = world.id("a.target");
        assert!(!world.manager.takes_notifications(target, pid));
    }
}

#[test]
fn stored_descriptors_go_by_a_name_that_fits_among_others() {
    let keep = |name: &str| Some(Store::Keep(name.to_string()));
    let long = format!("FDSTORE=1\nFDNAME={}", "x".repeat(256));
    for (text, wanted) in [
        ("READY=1", None),
        ("FDSTORE=0\nFDNAME=a", None),
        ("FDSTORE=1", keep("stored")),
        ("FDNAME=a b\nFDSTORE=1", keep("a b")),
        ("FDSTORE=1\nFDNAME=", keep("stored")),
        ("FDSTORE=1\nFDNAME=a:b", keep("stored")),
        ("FDSTORE=1\nFDNAME=a\tb", keep("stored")),
        (&long, keep("stored")),
        (
            "FDSTORE=1\nFDSTOREREMOVE=1\nFDNAME=a",
            Some(Store::Remove("a".to_string())),
        ),
    ] {
        assert_eq!(Notification::parse(text).store, wanted, "{text}");
    }
}

#[test]
fn a_flood_of_bad_notifications_leaves_the_log_alone() {
    let service = "[Unit]\nDefaultDependencies=no\n[Service]\nNotifyAccess=main\n\
                   ExecStart=/daemon";
    let mut world = World::new(&[("a.service", service)]);
    let refusals = |world: &World| {
        let is_one = |line: &&String| line.contains("ignored a notification");
        world.log.iter().filter(is_one).count()
    };
    for run in 1..=2 {
        world.start("a.service");
        for _ in 0..1000 {
            world.notify_from("a.service", 4, "STATUS=flood");
        }
        assert_eq!(refusals(&world), 10 * run);
        world.stop("a.service");
    }

    world.start("a.service");
    let (unit, pid) = (world.id("a.service"), world.main_pid("a.service"));
    for _ in 0..1000 {
        let mut message = Notification::parse("STATUS=fine");
        message.problem = Some("there is no process 7".to_string());
        world.event(Event::Notified { unit, pid, message });
    }
    let is_one = |line: &&String| line.as_str() == "a.service: there is no process 7";
    assert_eq!(world.log.iter().filter(is_one).count(), 10);
}
