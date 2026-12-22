//! Whatever happens to a set of units, no job is left over: every request
//! gets its answer, and the manager always knows when it has to act next.

mod common;

use std::collections::BTreeMap;

use common::world::World;
use unit::config::JobMode;
use unit::manager::{Active, Event, JobInfo, Request};
use unit::name::Name;
use unit::value::Exit;

/// splitmix64.
struct Random(u64);

impl Random {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mixed = (self.0 ^ self.0 >> 30).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        let mixed = (mixed ^ mixed >> 27).wrapping_mul(0x94d0_49bb_1331_11eb);
        mixed ^ mixed >> 31
    }

    fn below(&mut self, limit: usize) -> usize {
        (self.next() % limit as u64) as usize
    }

    fn one_in(&mut self, chance: usize) -> bool {
        self.below(chance) == 0
    }

    fn pick<'a, T>(&mut self, from: &'a [T]) -> &'a T {
        &from[self.below(from.len())]
    }
}

const COMMANDS: [&str; 9] = [
    "/true",
    "/false",
    "/sleep 2",
    "/daemon",
    "/stubborn",
    "/fork",
    "/absent",
    "-/false",
    "/exit 7",
];

fn name(index: usize) -> String {
    match index {
        6 => "u6.target".to_string(),
        7 => "u7.target".to_string(),
        8 => "u0.socket".to_string(),
        9 => "u1.timer".to_string(),
        10 => "srv.mount".to_string(),
        11 => "u2.path".to_string(),
        12 => "dev-x.device".to_string(),
        index => format!("u{index}.service"),
    }
}

const NAMES: usize = 13;

fn unit_text(random: &mut Random, index: usize) -> String {
    let mut text = "[Unit]\nDefaultDependencies=no\nAllowIsolate=yes\n".to_string();
    for dep in [
        "Wants",
        "Requires",
        "Requisite",
        "BindsTo",
        "PartOf",
        "Upholds",
        "Conflicts",
        "Before",
        "After",
        "After",
        "OnFailure",
        "OnSuccess",
        "PropagatesStopTo",
    ] {
        if random.one_in(4) {
            text += &format!("{dep}={}\n", name(random.below(NAMES)));
        }
    }
    if random.one_in(5) {
        text += "StopWhenUnneeded=yes\n";
    }
    if random.one_in(5) {
        text += "JobTimeoutSec=20\n";
    }
    if random.one_in(5) {
        text += "ConditionPathExists=/x\n";
    }
    match name(index).rsplit_once('.').expect("it has a type").1 {
        "service" => {
            let kinds = [
                "simple",
                "exec",
                "forking",
                "oneshot",
                "notify",
                "notify-reload",
                "idle",
            ];
            let kind = random.pick(&kinds);
            text += &format!("[Service]\nType={kind}\nTimeoutSec=3\nRestartSec=1\n");
            let restart = ["no", "no", "always", "on-failure", "on-watchdog"];
            text += &format!("Restart={}\n", random.pick(&restart));
            let mode = ["control-group", "control-group", "mixed", "process", "none"];
            text += &format!("KillMode={}\n", random.pick(&mode));
            let policy = ["stop", "stop", "kill", "continue"];
            text += &format!("OOMPolicy={}\n", random.pick(&policy));
            text += &format!("ExecStart={}\n", random.pick(&COMMANDS));
            for key in [
                "ExecCondition",
                "ExecStartPre",
                "ExecStartPost",
                "ExecReload",
                "ExecStop",
                "ExecStopPost",
            ] {
                if random.one_in(4) {
                    text += &format!("{key}={}\n", random.pick(&COMMANDS));
                }
            }
            for line in ["RemainAfterExit=yes", "WatchdogSec=4", "RuntimeMaxSec=9"] {
                if random.one_in(5) {
                    text += &format!("{line}\n");
                }
            }
        }
        "socket" => {
            text += "[Socket]\nListenStream=/run/x\nTimeoutSec=3\n";
            if random.one_in(3) {
                text += &format!("ExecStartPre={}\n", random.pick(&COMMANDS));
            }
            if random.one_in(3) {
                text += &format!("ExecStopPost={}\n", random.pick(&COMMANDS));
            }
        }
        "timer" => text += "[Timer]\nOnActiveSec=3\nOnUnitInactiveSec=5\n",
        "mount" => text += "[Mount]\nWhat=tmpfs\nWhere=/srv\nType=tmpfs\nTimeoutSec=3\n",
        "path" => text += "[Path]\nPathExists=/run/y\n",
        _ => {}
    }
    text
}

fn random_event(world: &mut World, random: &mut Random) {
    let target = Name::new(&name(random.below(NAMES)));
    match random.below(14) {
        0..=3 => {
            let request = *random.pick(&[
                Request::Start,
                Request::Start,
                Request::Stop,
                Request::Restart,
                Request::Reload,
                Request::TryRestart,
                Request::ReloadOrRestart,
                Request::VerifyActive,
            ]);
            let mode = *random.pick(&[
                JobMode::Replace,
                JobMode::Replace,
                JobMode::Fail,
                JobMode::Isolate,
                JobMode::IgnoreDependencies,
                JobMode::ReplaceIrreversibly,
            ]);
            world.event(Event::Request {
                client: Some(random.next()),
                request,
                units: vec![target],
                mode,
            });
        }
        4 | 5 => {
            if !world.processes.is_empty() {
                let pid = random.pick(&world.processes).pid;
                let exit = *random.pick(&[
                    Exit::SUCCESS,
                    Exit::Status(1),
                    Exit::Signal {
                        signal: 9,
                        core: false,
                    },
                ]);
                world.exit_pid(pid, exit);
            }
        }
        6 | 7 => {
            if !world.processes.is_empty() {
                let process = random.pick(&world.processes);
                let (unit, pid) = (process.unit, process.pid);
                let messages = [
                    "READY=1",
                    "RELOADING=1",
                    "STOPPING=1",
                    "WATCHDOG=1",
                    "WATCHDOG=trigger",
                    "MAINPID=77",
                    "EXTEND_TIMEOUT_USEC=2000000",
                ];
                let message: &&str = random.pick(&messages);
                let message = unit::manager::Notification::parse(message);
                world.event(Event::Notified { unit, pid, message });
            }
        }
        8 => {
            if !world.watched.is_empty() {
                world.connect("u0.socket");
            }
        }
        9 => world.event(Event::ResetFailed(vec![])),
        10 => {
            let mounts: &[&str] = if random.one_in(2) {
                &["/", "/srv"]
            } else {
                &["/"]
            };
            world.set_mounts(mounts);
        }
        11 => {
            let index = random.below(NAMES - 1);
            let text = unit_text(random, index);
            world.tree.unit(&name(index), &text);
            world.event(Event::DaemonReload);
        }
        12 => {
            if !world.processes.is_empty() {
                let process = random.pick(&world.processes);
                let (unit, pid) = (process.unit, process.pid);
                match random.one_in(2) {
                    true => world.starve(pid),
                    false => world.event(Event::Starved { unit }),
                }
            }
        }
        _ => {
            world.holds = random.one_in(2);
            world.path_holds = random.one_in(2);
            world.devices = match random.one_in(2) {
                true => vec!["/dev/x".to_string()],
                false => Vec::new(),
            };
        }
    }
    if random.one_in(2) {
        let seconds = random.below(40) as f64 / 10.0;
        world.pass(seconds);
    }
}

/// What keeps a job where it is, if that is nothing that will pass: a waiting
/// job has to wait for others, and in the end for one that runs or a unit
/// that is on its way.
fn stuck(world: &World) -> Option<String> {
    let jobs = world.manager.jobs();
    let moves = |job: &JobInfo| {
        let active = world.active(job.unit.as_str());
        job.running
            || matches!(
                active,
                Active::Activating | Active::Reloading | Active::Deactivating
            )
    };
    let mut live: Vec<u32> = jobs
        .iter()
        .filter(|job| moves(job))
        .map(|job| job.id)
        .collect();
    loop {
        let more = jobs.iter().find(|job| {
            !live.contains(&job.id) && job.waits_for.iter().any(|other| live.contains(other))
        });
        match more {
            Some(job) => live.push(job.id),
            None => break,
        }
    }
    jobs.iter().find(|job| !live.contains(&job.id)).map(|job| {
        let states: Vec<_> = jobs
            .iter()
            .map(|job| world.state(job.unit.as_str()))
            .collect();
        format!("{job:?} of {jobs:#?} in {states:?}")
    })
}

#[test]
fn no_sequence_of_events_leaves_a_job() {
    // `SEED` picks one of the sequences, to look into a failure.
    let only = std::env::var("SEED")
        .ok()
        .and_then(|seed| seed.parse().ok());
    for seed in only.map_or(0..1500, |seed| seed..seed + 1) {
        let mut random = Random(seed);
        let mut world = World::new(&[]);
        for index in 0..NAMES - 1 {
            let text = unit_text(&mut random, index);
            world.tree.unit(&name(index), &text);
        }
        if random.one_in(4) {
            world.unkillable.push(name(random.below(6)));
        }
        for _ in 0..30 {
            random_event(&mut world, &mut random);
            world.settle();
            if let Some(stuck) = stuck(&world) {
                explain(&world);
                panic!("seed {seed}: {stuck}");
            }
        }
        // Units may restart and trigger each other for ever. Without the
        // settings that let them, every job comes to an end.
        calm(&mut world);
        world.pass(400.0);
        if let Some(job) = world.manager.jobs().first() {
            explain(&world);
            panic!("seed {seed}: {job:?} is left");
        }
        let mut live = BTreeMap::new();
        for (id, unit, result) in world.job_events {
            if let Some(result) = result {
                assert_ne!(result, unit::manager::JobResult::Again, "seed {seed}");
                assert_eq!(live.remove(&id), Some(unit), "seed {seed}, removed {id}");
            } else {
                assert_ne!(id, 0, "seed {seed}");
                assert_eq!(live.insert(id, unit), None, "seed {seed}, installed {id}");
            }
        }
        assert!(
            live.is_empty(),
            "seed {seed}: missing removals for {live:?}"
        );
    }
}

/// Takes away what starts units by itself.
fn calm(world: &mut World) {
    const RESTLESS: [&str; 6] = [
        "Restart=",
        "OnFailure=",
        "OnSuccess=",
        "Upholds=",
        "OnUnitInactiveSec=",
        "Type=idle",
    ];
    for index in 0..NAMES - 1 {
        let path = format!("/etc/systemd/system/{}", name(index));
        let text = unit::load::Files::read(&world.tree, &path).unwrap_or_default();
        let kept = text
            .lines()
            .filter(|line| !RESTLESS.iter().any(|key| line.starts_with(key)));
        world.tree.file(&path, &kept.collect::<Vec<_>>().join("\n"));
    }
    world.path_holds = false;
    world.event(Event::DaemonReload);
}

fn explain(world: &World) {
    for index in 0..NAMES - 1 {
        let path = format!("/etc/systemd/system/{}", name(index));
        let text = unit::load::Files::read(&world.tree, &path).unwrap_or_default();
        eprintln!("# {}\n{text}", name(index));
    }
    let from = world.log.len().saturating_sub(40);
    eprintln!("{:#?}", &world.log[from..]);
}
