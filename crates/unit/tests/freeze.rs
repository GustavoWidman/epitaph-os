//! `FreezeUnit` and `ThawUnit` stop and resume the processes of a unit, and
//! of all the units in a slice.

mod common;

use common::world::World;
use unit::config::JobMode;
use unit::manager::{Action, Event, JobResult, Refusal, Request};
use unit::name::Name;
use unit::value::{Exit, SIGKILL};

/// The answers to client 17 that handling `event` gives.
fn answers(world: &mut World, event: Event) -> Vec<Result<(), Refusal>> {
    let mut answers = Vec::new();
    world.observe(event, |_, action| {
        if let Action::Reply { client: 17, result } = action {
            answers.push(result.clone());
        }
    });
    answers
}

fn ask(world: &mut World, name: &str, frozen: bool) -> Vec<Result<(), Refusal>> {
    let name = Name::new(name);
    let event = Event::Freeze {
        client: 17,
        name,
        frozen,
    };
    answers(world, event)
}

fn freeze(world: &mut World, name: &str) -> Result<(), Refusal> {
    let mut answers = ask(world, name, true);
    world.settle();
    assert_eq!(answers.len(), 1);
    answers.remove(0)
}

fn thaw(world: &mut World, name: &str) -> Result<(), Refusal> {
    let mut answers = ask(world, name, false);
    world.settle();
    assert_eq!(answers.len(), 1);
    answers.remove(0)
}

/// The kernel says that the group of `name` got there.
fn done(world: &mut World, name: &str, frozen: bool) -> Vec<Result<(), Refusal>> {
    let unit = world.manager.find(&Name::new(name)).unwrap();
    let result = Ok(());
    let event = Event::Froze {
        unit,
        frozen,
        result,
    };
    answers(world, event)
}

/// How the job ends that `request` of `name` asks for.
fn job(world: &mut World, request: Request, name: &str) -> JobResult {
    let before = world.finished.len();
    world.request(request, name, JobMode::Replace);
    let ended = &world.finished[before..];
    assert_eq!(ended.len(), 1, "{ended:?}");
    ended[0].2
}

fn state(world: &World, name: &str) -> &'static str {
    let unit = world.manager.find(&Name::new(name)).unwrap();
    world.manager.freezer_state(unit)
}

fn can_freeze(world: &World, name: &str) -> bool {
    let unit = world.manager.find(&Name::new(name)).unwrap();
    world.manager.can_freeze(unit)
}

fn service(settings: &str) -> String {
    format!("[Unit]\nDefaultDependencies=no\n[Service]\nExecStart=/daemon\n{settings}")
}

/// `a.service` and `b.service` in `app.slice`, both up, and `c.service`
/// beside them, not started.
fn world() -> World {
    let sliced = service("Slice=app.slice\nExecReload=/true");
    let mut world = World::new(&[
        ("a.service", &sliced),
        ("b.service", &sliced),
        ("c.service", &sliced),
    ]);
    world.start("a.service");
    world.start("b.service");
    world
}

#[test]
fn a_service_is_frozen_once_the_kernel_says_so() {
    let mut world = world();
    world.freezes_wait = true;
    assert_eq!(ask(&mut world, "a.service", true), []);
    assert_eq!(world.frozen, [("a.service".to_string(), true)]);
    assert_eq!(state(&world, "a.service"), "freezing");
    assert_eq!(
        ask(&mut world, "a.service", true),
        [Err(Refusal::StillFreezing)]
    );
    assert_eq!(done(&mut world, "a.service", true), [Ok(())]);
    assert_eq!(state(&world, "a.service"), "frozen");
    assert_eq!(state(&world, "b.service"), "running");
    assert_eq!(freeze(&mut world, "a.service"), Ok(()));

    assert_eq!(ask(&mut world, "a.service", false), []);
    assert_eq!(state(&world, "a.service"), "thawing");
    assert_eq!(done(&mut world, "a.service", false), [Ok(())]);
    assert_eq!(state(&world, "a.service"), "running");
    assert_eq!(thaw(&mut world, "a.service"), Ok(()));
}

#[test]
fn thawing_cancels_a_freeze_that_is_under_way() {
    let mut world = world();
    world.freezes_wait = true;
    assert_eq!(ask(&mut world, "a.service", true), []);
    assert_eq!(
        ask(&mut world, "a.service", false),
        [Err(Refusal::FreezeCancelled)]
    );
    // What the first request waited for no longer counts.
    assert_eq!(done(&mut world, "a.service", true), []);
    assert_eq!(state(&world, "a.service"), "thawing");
}

#[test]
fn only_an_active_service_scope_or_slice_of_them_can_be_frozen() {
    let socket = "[Unit]\nDefaultDependencies=no\n[Socket]\nListenStream=/run/s";
    let mut world = World::new(&[
        ("a.service", &service("Slice=app.slice")),
        ("c.service", &service("")),
        ("s.socket", socket),
        ("s.service", &service("")),
        ("t.target", "[Unit]\nDefaultDependencies=no"),
    ]);
    world.start("a.service");
    world.start("s.socket");
    world.start("t.target");
    // Stopping it loads it without starting it.
    world.stop("c.service");

    assert!(can_freeze(&world, "a.service"));
    assert!(can_freeze(&world, "app.slice"));
    // PID 1 waits for what it does in the group of a socket.
    assert!(!can_freeze(&world, "system.slice"));
    assert!(!can_freeze(&world, "-.slice"));
    for name in ["s.socket", "system.slice", "t.target"] {
        assert_eq!(freeze(&mut world, name), Err(Refusal::CannotFreeze));
    }
    assert_eq!(freeze(&mut world, "c.service"), Err(Refusal::Inactive));
    assert_eq!(
        freeze(&mut world, "gone.service"),
        Err(Refusal::NotLoaded(Name::new("gone.service")))
    );
    assert_eq!(world.frozen, []);
}

#[test]
fn a_slice_holds_all_that_is_in_it() {
    let mut world = world();
    assert_eq!(freeze(&mut world, "app.slice"), Ok(()));
    assert_eq!(state(&world, "app.slice"), "frozen");
    assert_eq!(state(&world, "a.service"), "frozen-by-parent");
    assert_eq!(thaw(&mut world, "a.service"), Err(Refusal::FrozenByParent));

    // Nothing is started where it could not run.
    let starts = world.started.len();
    let result = job(&mut world, Request::Start, "c.service");
    assert_eq!(result, JobResult::Frozen);
    assert_eq!(world.started.len(), starts);

    assert_eq!(thaw(&mut world, "app.slice"), Ok(()));
    assert_eq!(state(&world, "a.service"), "running");
    let result = job(&mut world, Request::Start, "c.service");
    assert_eq!(result, JobResult::Done);
}

#[test]
fn a_frozen_unit_is_not_stopped_or_reloaded() {
    let mut world = world();
    assert_eq!(freeze(&mut world, "a.service"), Ok(()));
    for request in [Request::Stop, Request::Restart, Request::Reload] {
        let result = job(&mut world, request, "a.service");
        assert_eq!(result, JobResult::Frozen);
    }
    // It is up already.
    let result = job(&mut world, Request::Start, "a.service");
    assert_eq!(result, JobResult::Done);
    assert_eq!(world.running("a.service").len(), 1);
}

#[test]
fn a_service_that_ends_is_thawed_so_that_it_can_be_stopped() {
    let mut world = World::new(&[("a.service", &service("ExecStopPost=/true"))]);
    world.start("a.service");
    assert_eq!(freeze(&mut world, "a.service"), Ok(()));
    let exit = Exit::Signal {
        signal: SIGKILL,
        core: false,
    };
    world.exit("a.service", exit);
    assert_eq!(
        world.frozen,
        [
            ("a.service".to_string(), true),
            ("a.service".to_string(), false)
        ]
    );
    assert_eq!(state(&world, "a.service"), "running");
}

#[test]
fn a_frozen_service_need_not_feed_its_watchdog() {
    let watched = service("Slice=app.slice\nWatchdogSec=10");
    let mut world = World::new(&[("a.service", &watched)]);
    world.start("a.service");
    assert_eq!(freeze(&mut world, "app.slice"), Ok(()));
    world.pass(60.0);
    assert_eq!(world.running("a.service").len(), 1);
    assert_eq!(world.signals, []);

    // It has its whole time again.
    assert_eq!(thaw(&mut world, "app.slice"), Ok(()));
    world.pass(9.0);
    assert_eq!(world.signals, []);
    world.pass(2.0);
    assert!(!world.signals.is_empty());
}

#[test]
fn systemctl_names_the_freezer_when_a_job_meets_it() {
    let ended = [(Name::new("a.service"), JobResult::Frozen)];
    let reply = unit::systemctl::finished(&[], &ended, false);
    assert_eq!(
        reply.err,
        "Cannot perform operation on frozen unit a.service.\n"
    );
    assert_eq!(reply.status, 1);
}

#[test]
fn a_shutdown_thaws_what_is_frozen_before_it_stops_it() {
    let mut world = World::new(&[
        ("a.service", "[Service]\nSlice=app.slice\nExecStart=/daemon"),
        ("sysinit.target", "[Unit]\nConflicts=shutdown.target\n"),
        (
            "basic.target",
            "[Unit]\nRequires=sysinit.target\nAfter=sysinit.target\n",
        ),
        ("shutdown.target", "[Unit]\nDefaultDependencies=no"),
        (
            "poweroff.target",
            "[Unit]\nDefaultDependencies=no\nRequires=end.service\nAfter=end.service\n",
        ),
        (
            "end.service",
            "[Unit]\nDefaultDependencies=no\nRequires=shutdown.target\nAfter=shutdown.target\n\
             [Service]\nType=oneshot\nExecStart=/true end",
        ),
    ]);
    world.start("a.service");
    // By itself and by its slice.
    assert_eq!(freeze(&mut world, "a.service"), Ok(()));
    assert_eq!(freeze(&mut world, "app.slice"), Ok(()));
    world.request(
        Request::Start,
        "poweroff.target",
        JobMode::ReplaceIrreversibly,
    );
    for name in ["a.service", "app.slice"] {
        assert!(world.frozen.contains(&(name.to_string(), false)), "{name}");
    }
    // It was stopped, which no job does to a frozen unit.
    assert_eq!(world.state("a.service"), "inactive (dead)");
    world.position("end.service: /true end");
    world.assert_idle();
}
