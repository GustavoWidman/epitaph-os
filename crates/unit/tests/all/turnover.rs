//! What is left of units that come and go: nothing.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

use crate::common::world::World;
use unit::config::exec::LogRate;
use unit::config::JobMode;
use unit::journal::{Entry, Journal, Origin};
use unit::manager::{Action, Device, Event, Request};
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
    world.said = Vec::new();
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

/// Runs `round` with a number of its own again and again. The units there are
/// must stay as many, and so must the bytes that the manager holds.
fn leaves_nothing(world: &mut World, mut round: impl FnMut(&mut World, usize)) {
    let mut run = |rounds: std::ops::Range<usize>| {
        for number in rounds {
            world.pass(0.02);
            round(world, number);
            forget_records(world);
        }
        (world.manager.list().len(), HELD.get())
    };
    let (units, held) = run(0..100);
    let (units_after, held_after) = run(100..3000);
    assert_eq!(units_after, units);
    let grown = held_after - held;
    assert!(grown < 64 << 10, "{grown} bytes more");
}

#[test]
fn mounts_of_others_leave_nothing_behind() {
    let mut world = World::new(&[]);
    leaves_nothing(&mut world, |world, number| {
        let layer = format!("/var/lib/layers/{number}/merged");
        world.set_mounts(&["/", &layer, &format!("{layer}/proc")]);
        world.set_mounts(&["/"]);
    });
}

#[test]
fn devices_leave_nothing_behind() {
    let mut world = World::new(&[(
        "seen@.service",
        "[Unit]\nDefaultDependencies=no\n[Service]\nType=oneshot\nExecStart=/true",
    )]);
    leaves_nothing(&mut world, |world, number| {
        let name = Name::new(&format!("sys-devices-virtual-net-veth{number}.device"));
        // Some go before udev is done with them.
        for ready in [false, number % 2 == 0] {
            let device = Device {
                ready,
                wants: vec![Name::new(&format!("seen@veth{number}.service"))],
                disk: None,
            };
            world.event(Event::Udev([(name.clone(), device)].into()));
        }
        world.pass(0.02);
        world.event(Event::Udev(Default::default()));
    });
}

#[test]
fn instances_leave_nothing_behind() {
    let mut world = World::new(&[
        (
            "job@.service",
            "[Unit]\nDefaultDependencies=no\nWants=before@%i.service\nAfter=before@%i.service\n[Service]\nExecStart=/daemon",
        ),
        (
            "before@.service",
            "[Unit]\nDefaultDependencies=no\nConditionPathExists=/before\n[Service]\nType=oneshot\nExecStart=/true",
        ),
    ]);
    leaves_nothing(&mut world, |world, number| {
        let name = format!("job@{number}.service");
        world.start(&name);
        assert_eq!(world.state(&name), "active (running)");
        world.exit(&name, Exit::SUCCESS);
        // Its condition does not hold, so it never runs.
        world.holds = false;
        world.start(&format!("before@late{number}.service"));
        world.holds = true;
    });
}

/// Each keeps the other until both have ended.
#[test]
fn two_that_want_each_other_leave_nothing_behind() {
    let unit = |other: &str| {
        format!("[Unit]\nDefaultDependencies=no\nWants={other}@%i.service\n[Service]\nExecStart=/daemon")
    };
    let (left, right) = (unit("right"), unit("left"));
    let mut world = World::new(&[("left@.service", &left), ("right@.service", &right)]);
    leaves_nothing(&mut world, |world, number| {
        world.start(&format!("left@{number}.service"));
        for side in ["left", "right"] {
            let name = format!("{side}@{number}.service");
            assert_eq!(world.state(&name), "active (running)");
            world.exit(&name, Exit::SUCCESS);
            world.pass(1.0);
        }
    });
}

#[test]
fn requests_for_what_is_not_there_leave_nothing_behind() {
    let mut world = World::new(&[]);
    leaves_nothing(&mut world, |world, number| {
        let name = format!("nobody{number}.service");
        for request in [Request::Start, Request::Stop, Request::TryRestart] {
            world.request(request, &name, JobMode::Replace);
        }
        world.event(Event::ResetFailed(vec![Name::new(&name)]));
        world.event(Event::Tick);
    });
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
                    holds: Some("/x".to_string()),
                    changed: Some("/x".to_string()),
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
fn a_unit_stays_while_a_process_it_left_runs() {
    for mode in ["none", "process"] {
        let text = format!(
            "[Unit]\nDefaultDependencies=no\n[Service]\nType=forking\nKillMode={mode}\nExecStart=/fork 2"
        );
        let mut world = World::new(&[("job@.service", &text)]);
        let name = "job@1.service";
        world.start(name);
        world.pass(1.0);
        assert!(world.state(name).starts_with("active"));
        world.stop(name);
        assert!(world.manager.find(&Name::new(name)).is_some());
        assert_eq!(world.state(name), "inactive (dead)");
        let left: Vec<_> = world.processes.iter().map(|process| process.pid).collect();
        assert!(!left.is_empty());
        for pid in left {
            world.exit_pid(pid, Exit::SUCCESS);
        }
        assert_eq!(world.manager.find(&Name::new(name)), None);
    }
}

/// A failed unit is there to look at until somebody resets it.
#[test]
fn failed_instances_stay_until_they_are_reset() {
    let mut world = World::new(&[(
        "job@.service",
        "[Unit]\nDefaultDependencies=no\n[Service]\nExecStart=/false",
    )]);
    world.start("job@1.service");
    world.pass(1.0);
    assert_eq!(world.state("job@1.service"), "failed (failed)");
    world.event(Event::ResetFailed(Vec::new()));
    assert_eq!(world.manager.find(&Name::new("job@1.service")), None);
}

#[test]
fn connections_without_a_service_leave_nothing_behind() {
    let mut world = World::new(&[
        (
            "echo.socket",
            "[Unit]\nDefaultDependencies=no\n[Socket]\nListenStream=7\nAccept=yes\nTriggerLimitBurst=0",
        ),
        ("echo@.service", "[Unit]\nDefaultDependencies=no\nRequires=missing.service\n[Service]\nExecStart=/daemon"),
    ]);
    world.start("echo.socket");
    leaves_nothing(&mut world, |world, _| {
        world.connect("echo.socket");
        assert!(world.open_connections.is_empty());
    });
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

/// Units that ended may have had log rates of their own.
#[test]
fn log_fields_stay_as_they_were_when_the_unit_started() {
    let unit = |team: &str| {
        format!(
            "[Unit]\nDefaultDependencies=no\n[Service]\nExecStart=/daemon\n\
             LogExtraFields=TEAM={team} KIND=test"
        )
    };
    let mut world = World::new(&[("a.service", &unit("web"))]);
    let fields = |world: &World| world.manager.log_fields(world.id("a.service")).join(" ");
    world.start("a.service");
    assert_eq!(fields(&world), "TEAM=web KIND=test");
    world.tree.unit("a.service", &unit("db"));
    world.event(Event::DaemonReload);
    assert_eq!(fields(&world), "TEAM=web KIND=test");
    assert_eq!(
        world.property("a.service", "LogExtraFields"),
        "TEAM=db KIND=test"
    );
    world.stop("a.service");
    world.start("a.service");
    assert_eq!(fields(&world), "TEAM=db KIND=test");
}

#[test]
fn log_rates_go_with_their_units() {
    let mut journal = Journal::new(1 << 10);
    let mut log = |units: std::ops::Range<u64>| {
        for number in units {
            let name = format!("run-{number}.service");
            let rate = LogRate {
                interval: SEC,
                burst: 5,
            };
            journal.set_rate(&name, rate);
            let mut entry = Entry {
                unit: Some(name.as_str().into()),
                origin: Origin::Unknown,
                ..Entry::default()
            };
            // Hundreds within the interval, then none for a while.
            entry.clock.monotonic = (number / 700) * 10 * SEC + number;
            entry.clock.realtime = 1_800_000_000 * SEC;
            // Not every unit has something to say.
            if number % 3 > 0 {
                journal.submit(entry.into(), |_, _| {});
            }
            journal.stopped(&name);
        }
        HELD.get()
    };
    let held = log(0..3000);
    let grown = log(3000..30_000) - held;
    assert!(grown < 256 << 10, "{grown} bytes more for 27000 units");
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
