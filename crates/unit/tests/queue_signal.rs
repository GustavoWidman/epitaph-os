//! `QueueSignalUnit`, which `systemctl kill --kill-value` calls, sends a
//! realtime signal with a value.

mod common;

use common::world::World;
use unit::manager::{Action, Event, KillWhom, Refusal};
use unit::name::Name;

const RTMIN: i32 = 34;

/// Queues `signal` with the value 42 and returns the answer to client 17.
fn queue(world: &mut World, name: &str, whom: KillWhom, signal: i32) -> Result<(), Refusal> {
    let event = Event::QueueSignal {
        client: 17,
        name: Name::new(name),
        whom,
        signal,
        value: 42,
    };
    let mut answers = Vec::new();
    world.observe(event, |_, action| {
        if let Action::Reply { client: 17, result } = action {
            answers.push(result.clone());
        }
    });
    world.settle();
    assert_eq!(answers.len(), 1);
    answers.remove(0)
}

fn world() -> World {
    let unit = "[Unit]\nDefaultDependencies=no\n[Service]\nExecStart=/daemon";
    let mut world = World::new(&[("a.service", unit)]);
    world.start("a.service");
    world
}

#[test]
fn a_value_goes_to_the_main_process_and_no_other() {
    let mut world = world();
    let main = world.main_pid("a.service");
    let answer = queue(&mut world, "a.service", KillWhom::All, RTMIN + 1);
    assert_eq!(answer, Ok(()));
    assert_eq!(world.queued, [(main, RTMIN + 1, 42)]);
}

#[test]
fn a_value_needs_a_realtime_signal_and_a_process() {
    let mut world = world();
    let refused = queue(&mut world, "a.service", KillWhom::All, 1);
    assert_eq!(refused, Err(Refusal::NotRealtime(1)));
    assert!(refused.unwrap_err().to_string().ends_with("signal SIGHUP."));
    let none = queue(&mut world, "a.service", KillWhom::Control, RTMIN);
    assert!(matches!(none, Err(Refusal::NoSuchProcess(_))), "{none:?}");
    assert_eq!(world.queued, []);
}
