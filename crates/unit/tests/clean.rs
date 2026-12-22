//! `CleanUnit` removes what a unit that is down left behind.

mod common;

use common::world::World;
use unit::manager::{Action, Event, Refusal, Resource};
use unit::name::Name;
use unit::value::{Exit, SIGKILL};

/// Asks for what the words stand for and returns the answer.
fn clean(world: &mut World, name: &str, words: &[&str]) -> Result<(), Refusal> {
    let what = words
        .iter()
        .flat_map(|word| Resource::parse(word).unwrap())
        .collect();
    let mut answers = Vec::new();
    let event = Event::Clean {
        client: 17,
        name: Name::new(name),
        what,
    };
    world.observe(event, |_, action| {
        if let Action::Reply { client: 17, result } = action {
            answers.push(result.clone());
        }
    });
    world.settle();
    assert_eq!(answers.len(), 1);
    answers.remove(0)
}

/// The files, and a target that is up and refers to `a.service` and
/// `b.socket`. The manager forgets how a unit ended that no other refers to.
fn world(files: &[(&str, &str)]) -> World {
    let up = "[Unit]\nDefaultDependencies=no\nAfter=a.service b.socket";
    let mut world = World::new(&[files, &[("up.target", up)]].concat());
    world.start("up.target");
    world
}

fn service(settings: &str) -> String {
    format!("[Unit]\nDefaultDependencies=no\n[Service]\nExecStart=/daemon\n{settings}")
}

fn cleaner(world: &World, name: &str) -> i32 {
    let running = world.running(name);
    assert_eq!(running.len(), 1);
    assert!(running[0].command.starts_with("remove "));
    running[0].pid
}

#[test]
fn a_process_removes_the_directories_that_were_asked_for() {
    let mut world = world(&[(
        "a.service",
        &service(
            "Restart=always\nRestartSec=1\nStateDirectory=a a/b\n\
             CacheDirectory=a:link\nConfigurationDirectory=a",
        ),
    )]);
    assert_eq!(clean(&mut world, "a.service", &["cache", "state"]), Ok(()));
    assert_eq!(world.state("a.service"), "maintenance (cleaning)");
    assert_eq!(
        world.started,
        [
            "a.service: remove /var/lib/a /var/lib/private/a /var/lib/a/b \
          /var/lib/private/a/b /var/cache/a /var/cache/private/a /var/cache/link"
        ]
    );
    assert_eq!(
        clean(&mut world, "a.service", &["cache"]),
        Err(Refusal::UnitBusy)
    );

    // Its end is not one that `Restart=` is about.
    let pid = cleaner(&world, "a.service");
    world.exit_pid(pid, Exit::SUCCESS);
    world.pass(5.0);
    assert_eq!(world.state("a.service"), "inactive (dead)");
    assert_eq!(world.property("a.service", "CleanResult"), "success");
    assert_eq!(world.started.len(), 1);

    world.started.clear();
    assert_eq!(clean(&mut world, "a.service", &["all"]), Ok(()));
    assert!(world.started[0].ends_with(" /etc/a"), "{:?}", world.started);
    let pid = cleaner(&world, "a.service");
    world.exit_pid(pid, Exit::Status(1));
    assert_eq!(world.state("a.service"), "failed (failed)");
    assert_eq!(world.result("a.service"), "exit-code");
    assert_eq!(world.property("a.service", "CleanResult"), "exit-code");

    // A start does not make up for it, a reset does.
    world.start("a.service");
    assert_eq!(world.state("a.service"), "active (running)");
    assert_eq!(world.property("a.service", "CleanResult"), "exit-code");
    world.stop("a.service");
    world.event(Event::ResetFailed(vec![Name::new("a.service")]));
    assert_eq!(world.property("a.service", "CleanResult"), "success");
}

#[test]
fn what_starts_waits_for_it_and_what_stops_ends_it() {
    let mut world = World::new(&[
        ("a.service", &service("StateDirectory=a")),
        (
            "a.socket",
            "[Unit]\nDefaultDependencies=no\n[Socket]\nListenStream=/a\nLogsDirectory=a",
        ),
    ]);
    for (name, up) in [
        ("a.service", "active (running)"),
        ("a.socket", "active (listening)"),
    ] {
        assert_eq!(clean(&mut world, name, &["all"]), Ok(()), "{name}");
        assert_eq!(world.state(name), "maintenance (cleaning)");
        world.start(name);
        assert_eq!(world.state(name), "maintenance (cleaning)");
        let pid = cleaner(&world, name);
        world.exit_pid(pid, Exit::SUCCESS);
        assert_eq!(world.state(name), up);
        world.stop(name);
        assert_eq!(world.state(name), "inactive (dead)");

        assert_eq!(clean(&mut world, name, &["all"]), Ok(()), "{name}");
        world.signals.clear();
        world.stop(name);
        assert_eq!(world.signals[0], (name.to_string(), SIGKILL));
        assert_eq!(world.state(name), "failed (failed)");
        assert!(world.running(name).is_empty());
        world.assert_idle();
    }
}

#[test]
fn it_may_take_as_long_as_the_unit_says() {
    let socket =
        "[Unit]\nDefaultDependencies=no\n[Socket]\nListenStream=/b\nStateDirectory=b\nTimeoutCleanSec=2s";
    let mut world = world(&[
        (
            "a.service",
            &service("Restart=always\nStateDirectory=a\nTimeoutCleanSec=2s"),
        ),
        ("b.socket", socket),
        ("b.service", &service("StateDirectory=b")),
    ]);
    for name in ["a.service", "b.socket"] {
        assert_eq!(clean(&mut world, name, &["state"]), Ok(()), "{name}");
        assert_eq!(world.property(name, "TimeoutCleanUSec"), "2s");
        world.pass(1.0);
        assert_eq!(world.state(name), "maintenance (cleaning)");
        world.pass(1.5);
        assert_eq!(world.state(name), "failed (failed)");
        assert!(world.running(name).is_empty());
        assert_eq!(world.property(name, "CleanResult"), "timeout");
        assert_eq!(world.result(name), "signal");
        world.pass(5.0);
        assert_eq!(world.state(name), "failed (failed)");
        // One that failed has to be reset first.
        let again = clean(&mut world, name, &["state"]);
        assert_eq!(again, Err(Refusal::UnitBusy));
        world.event(Event::ResetFailed(vec![Name::new(name)]));
        assert_eq!(world.property(name, "CleanResult"), "success");
    }
    assert_eq!(clean(&mut world, "b.service", &["state"]), Ok(()));
    assert_eq!(world.property("b.service", "TimeoutCleanUSec"), "infinity");
    world.pass(100_000.0);
    assert_eq!(world.state("b.service"), "maintenance (cleaning)");
}

#[test]
fn only_what_a_unit_has_can_be_removed() {
    let mut world = World::new(&[
        (
            "a.service",
            &service(
                "RuntimeDirectory=a\nLogsDirectory=a\nFileDescriptorStoreMax=4\n\
                 FileDescriptorStorePreserve=yes",
            ),
        ),
        ("plain.service", &service("")),
        ("some.target", "[Unit]\nDefaultDependencies=no"),
        (
            "srv.mount",
            "[Unit]\nDefaultDependencies=no\n[Mount]\nWhat=tmpfs\nWhere=/srv\nStateDirectory=a",
        ),
    ]);
    // The descriptors are gone at once.
    assert_eq!(clean(&mut world, "a.service", &["fdstore"]), Ok(()));
    assert_eq!(world.forgotten, ["a.service"]);
    assert_eq!(world.state("a.service"), "inactive (dead)");
    assert!(world.started.is_empty());

    world.start("a.service");
    assert_eq!(
        world.property("a.service", "CanClean"),
        "runtime logs fdstore"
    );
    assert_eq!(
        clean(&mut world, "a.service", &["all"]),
        Err(Refusal::UnitBusy)
    );
    let nothing = Err(Refusal::NothingToClean);
    assert_eq!(clean(&mut world, "plain.service", &["all"]), nothing);
    assert_eq!(clean(&mut world, "srv.mount", &["all"]), nothing);
    assert_eq!(clean(&mut world, "srv.mount", &[]), nothing);
    world.stop("a.service");
    assert_eq!(clean(&mut world, "a.service", &["state"]), nothing);
    assert_eq!(
        clean(&mut world, "some.target", &["all"]),
        Err(Refusal::CannotClean(Name::new("some.target")))
    );
    assert_eq!(
        clean(&mut world, "gone.service", &["all"]),
        Err(Refusal::NoSuchUnit(Name::new("gone.service")))
    );
}
