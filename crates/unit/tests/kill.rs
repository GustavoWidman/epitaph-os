//! KillUnit selects processes independently of the unit's stop policy.

mod common;

use common::world::World;
use unit::manager::{Action, Event, KillWhom, Refusal, Role, Whom};
use unit::name::Name;
use unit::value::SIGHUP;

fn kill(world: &mut World, name: &str, whom: &str, signal: i32) -> Vec<Action> {
    let event = Event::KillUnit {
        client: 17,
        name: Name::new(name),
        whom: KillWhom::parse(whom).unwrap(),
        signal,
    };
    world.manager.handle(world.clock, event)
}

fn deliver(world: &mut World, whom: &str, target: Whom, any: bool) -> Result<(), Refusal> {
    let actions = kill(world, "a.service", whom, SIGHUP);
    let [Action::Signal {
        whom,
        signal,
        then,
        request: Some(request),
        ..
    }] = actions.as_slice()
    else {
        panic!("{actions:?}");
    };
    assert_eq!(*whom, target);
    assert_eq!(*signal, SIGHUP);
    assert!(then.is_empty());
    let answer = Event::KillResult {
        request: *request,
        any,
    };
    let actions = world.manager.handle(world.clock, answer);
    let [Action::Reply { client: 17, result }] = actions.as_slice() else {
        panic!("{actions:?}");
    };
    result.clone()
}

#[test]
fn each_selector_reports_delivery_and_a_race_with_exit() {
    let mut world = World::new(&[("a.service", "[Unit]\nDefaultDependencies=no\n[Service]\nExecStart=/daemon\nExecStartPost=/sleep 3\nKillMode=none")]);
    world.start("a.service");
    let main = world.main_pid("a.service");
    let control = world
        .processes
        .iter()
        .find(|p| p.role == Role::Control)
        .unwrap()
        .pid;
    for (selector, target) in [
        ("main", Whom::Process(main)),
        ("control", Whom::Process(control)),
        ("all", Whom::All),
    ] {
        for any in [true, false] {
            assert_eq!(deliver(&mut world, selector, target.clone(), any), Ok(()));
            let fail = format!("{selector}-fail");
            let result = deliver(&mut world, &fail, target.clone(), any);
            if any {
                assert_eq!(result, Ok(()));
            } else {
                assert!(matches!(result, Err(Refusal::NoSuchProcess(_))));
            }
        }
    }
    assert_eq!(world.state("a.service"), "activating (start-post)");
}

#[test]
fn no_pid_is_an_error_even_without_fail_but_an_empty_group_is_allowed() {
    let mut world = World::new(&[
        (
            "a.service",
            "[Unit]\nDefaultDependencies=no\n[Service]\nExecStart=/daemon",
        ),
        ("plain.target", "[Unit]\nDefaultDependencies=no"),
    ]);
    world.start("plain.target");
    world.stop("a.service");
    for selector in ["main", "main-fail", "control", "control-fail"] {
        let actions = kill(&mut world, "a.service", selector, SIGHUP);
        assert!(matches!(
            actions.as_slice(),
            [Action::Reply {
                result: Err(Refusal::NoSuchProcess(_)),
                ..
            }]
        ));
    }
    assert_eq!(deliver(&mut world, "", Whom::All, false), Ok(()));
    assert!(matches!(
        deliver(&mut world, "all-fail", Whom::All, false),
        Err(Refusal::NoSuchProcess(_))
    ));
    for signal in [-1, 0, 65, i32::MAX] {
        let actions = kill(&mut world, "a.service", "all", signal);
        assert!(matches!(
            actions.as_slice(),
            [Action::Reply {
                result: Err(Refusal::InvalidArgs(_)),
                ..
            }]
        ));
    }
    assert!(matches!(
        KillWhom::parse("other"),
        Err(Refusal::InvalidArgs(_))
    ));
    assert!(matches!(
        kill(&mut world, "plain.target", "all", SIGHUP).as_slice(),
        [Action::Reply {
            result: Err(Refusal::NotSupported),
            ..
        }]
    ));
    assert!(matches!(
        kill(&mut world, "missing.service", "all", SIGHUP).as_slice(),
        [Action::Reply {
            result: Err(Refusal::NoSuchUnit(_)),
            ..
        }]
    ));
}
