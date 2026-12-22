//! What is left of units that come and go: nothing.

mod common;

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

use common::world::World;
use unit::manager::{Action, Event};
use unit::name::Name;
use unit::value::{Exit, SEC};

/// Counts the bytes each thread holds.
struct Counting;

thread_local! {
    static HELD: Cell<isize> = const { Cell::new(0) };
}

// SAFETY: hands everything to the system's allocator.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let _ = HELD.try_with(|held| held.set(held.get() + layout.size() as isize));
        // SAFETY: the caller's promise.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, at: *mut u8, layout: Layout) {
        let _ = HELD.try_with(|held| held.set(held.get() - layout.size() as isize));
        // SAFETY: the caller's promise.
        unsafe { System.dealloc(at, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

/// Forgets what the simulated system wrote down.
fn forget_records(world: &mut World) {
    world.started = Vec::new();
    world.log = Vec::new();
    world.console = Vec::new();
    world.job_events = Vec::new();
    world.finished = Vec::new();
    world.released = Vec::new();
    world.forgotten = Vec::new();
    world.signals = Vec::new();
    world.limited = Vec::new();
    world.managed_oom_updates = Vec::new();
    world.journal = unit::journal::Journal::new(1 << 20);
}

/// The answer to what a unit asked for can come when it is gone.
#[test]
fn a_late_answer_for_a_unit_that_is_gone_does_nothing() {
    let socket = "[Unit]\nDefaultDependencies=no\n[Socket]\nListenStream=/run/a\nAccept=yes";
    let path = "[Unit]\nDefaultDependencies=no\n[Path]\nPathExists=/a";
    for (name, text) in [("a.path", path), ("a.socket", socket)] {
        let mut world = World::new(&[(name, text)]);
        let unit = world.manager.ask(&Name::new(name));
        world.tree.remove(&format!("/etc/systemd/system/{name}"));
        world.manager.handle(world.clock, Event::DaemonReload);
        assert_eq!(world.manager.find(&Name::new(name)), None);
        let problem = "gone".to_string();
        let answers = match name {
            "a.path" => vec![
                Event::PathChanged {
                    unit,
                    holds: true,
                    changed: true,
                },
                Event::Unwatched { unit, problem },
            ],
            _ => vec![
                Event::Listening {
                    unit,
                    result: Ok(()),
                },
                Event::Accepted {
                    unit,
                    connection: 7,
                    peer: None,
                },
            ],
        };
        let mut actions = Vec::new();
        for answer in answers {
            actions.extend(world.manager.handle(world.clock, answer));
        }
        let closed = |action: &Action| matches!(action, Action::CloseConnection(7));
        assert_eq!(actions.iter().any(closed), name == "a.socket");
    }
}

#[test]
fn accepted_connections_leave_nothing_behind() {
    let mut world = World::new(&[
        (
            "echo.socket",
            "[Unit]\nDefaultDependencies=no\n[Socket]\nListenStream=7\nAccept=yes\nTriggerLimitBurst=0",
        ),
        ("echo@.service", "[Unit]\nDefaultDependencies=no\n[Service]\nExecStart=/daemon"),
    ]);
    world.start("echo.socket");
    let mut serve = |connections: usize| {
        for _ in 0..connections {
            world.pass(0.02);
            world.connect("echo.socket");
            let daemon = (world.processes.iter())
                .find(|process| process.name.starts_with("echo"))
                .expect("the instance runs")
                .pid;
            world.exit_pid(daemon, Exit::SUCCESS);
            forget_records(&mut world);
        }
        (world.manager.list().len(), HELD.get())
    };
    let (units, held) = serve(100);
    let (units_after, held_after) = serve(10_000);
    assert_eq!(units_after, units);
    let grown = held_after - held;
    assert!(grown < 64 << 10, "{grown} bytes more for 10000 connections");
}

#[test]
fn an_exit_after_its_unit_is_gone_does_not_reach_the_next_one() {
    let mut world = World::new(&[
        (
            "echo.socket",
            "[Unit]\nDefaultDependencies=no\n[Socket]\nListenStream=7\nAccept=yes",
        ),
        (
            "echo@.service",
            "[Unit]\nDefaultDependencies=no\nWants=helper@%i.service\n[Service]\nExecStart=/daemon",
        ),
        (
            "helper@.service",
            "[Unit]\nDefaultDependencies=no\n[Service]\nType=oneshot\nExecStart=/true",
        ),
    ]);
    world.start("echo.socket");
    world.connect("echo.socket");
    let first = world.processes[0].clone();
    world.exit_pid(first.pid, Exit::SUCCESS);
    world.connect("echo.socket");
    let second = world.processes[0].clone();
    assert_ne!(first.unit, second.unit);
    // The number of the first process may be taken by the second.
    for event in [
        Event::Exited {
            unit: first.unit,
            pid: second.pid,
            exit: Exit::Status(1),
            starved: false,
        },
        Event::Empty { unit: first.unit },
        Event::Starved { unit: first.unit },
    ] {
        world.event(event);
        world.settle();
        assert_eq!(world.state(&second.name), "active (running)");
    }
    world.pass(1.0);
    assert!(world.manager.known_name(first.unit).is_none());
    assert_eq!(world.manager.deadline().map(|at| at / SEC), None);
}
