//! A system for the manager to run, with processes that do what their
//! command line says.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::rc::Rc;

use unit::config::exec::Exec;
use unit::config::resources::Resources;
use unit::config::{Condition, JobMode};
use unit::journal::{Entry, Journal};
use unit::manager::{
    Action, Active, Clock, Disk, Event, JobId, JobResult, Line, Manager, Notification, Pid,
    Request, Role, Spawn, Task, UnitId, Whom,
};
use unit::mount_table::Table;
use unit::name::Name;
use unit::value::{Exit, Usec, SEC, SIGHUP, SIGKILL, SIGTERM};

use super::Tree;

#[derive(Clone)]
pub struct Process {
    pub pid: Pid,
    pub unit: UnitId,
    pub name: String,
    pub role: Role,
    pub command: String,
    pub environment: Vec<(String, String)>,
    pub sockets: Vec<Name>,
    pub exec: Rc<Exec>,
    ends: Option<(Usec, Exit)>,
}

/// What processes do, by the first word of their command:
///
/// - `/true` and `/false` end at once, with status 0 and 1;
/// - `/exit N` ends at once with that status, `/sleep N` after N seconds;
/// - `/daemon` runs until a signal ends it, `/stubborn` until `SIGKILL`;
/// - `/fork` leaves a `/daemon` behind and ends, `/fork N` leaves N;
/// - `/absent` cannot be started.
pub struct World {
    pub tree: Tree,
    pub manager: Manager<Tree>,
    pub clock: Clock,
    pub processes: Vec<Process>,
    /// Units whose processes outlive even `SIGKILL`.
    pub unkillable: Vec<String>,
    /// Commands in the order they were started, as `unit: command`.
    pub started: Vec<String>,
    pub log: Vec<String>,
    /// The same with what the journal gets beside the text.
    pub said: Vec<Line>,
    pub journal: Journal,
    /// Status lines with systemd.show_status on ttyAMA0.
    pub console: Vec<String>,
    pub job_events: Vec<(JobId, UnitId, Option<JobResult>)>,
    pub finished: Vec<(u64, String, JobResult)>,
    /// Whether each tested path, and everything else a condition asks of,
    /// holds.
    pub holds: bool,
    pub devices: Vec<String>,
    /// The disks that are gone from the machine.
    pub pulled: Vec<Disk>,
    pub device_watches: BTreeMap<UnitId, String>,
    /// The path units whose paths are watched.
    path_watches: BTreeSet<UnitId>,
    pub pid_files: BTreeMap<String, Pid>,
    /// The terminals that services gave back.
    pub terminals: Vec<String>,
    pub bus_names: BTreeMap<UnitId, String>,
    pub mounts: Vec<String>,
    /// The kernel's table of them as the manager last heard of it.
    table: Table,
    pub listening: Vec<String>,
    pub watched: Vec<String>,
    pub peer: unit::manager::Peer,
    pub open_connections: Vec<u64>,
    /// Sockets whose waiting connections were turned away.
    pub flushed: Vec<String>,
    pub path_holds: bool,
    /// Whether paths cannot be watched.
    pub path_fails: bool,
    pub unmount_fails: bool,
    /// Whether none can be set up.
    pub automount_fails: bool,
    pub automounts: Vec<String>,
    /// How the requests at them were answered, by their tokens.
    pub answers: BTreeMap<u32, Result<(), abi::Errno>>,
    /// How often each was looked at for being idle.
    pub looks: BTreeMap<String, usize>,
    pub stamps: BTreeMap<String, Usec>,
    pub system: Vec<String>,
    /// Units whose limits were set apart from starting a process.
    pub limited: Vec<(String, Resources)>,
    pub released: Vec<String>,
    /// Units that are over with processes in their cgroups.
    left: Vec<UnitId>,
    /// Directories removed with them.
    pub removed: Vec<String>,
    /// Units whose stored descriptors were closed.
    pub forgotten: Vec<String>,
    /// Encoded `io.systemd.ManagedOOM` update frames emitted by the manager.
    pub managed_oom_updates: Vec<Vec<u8>>,
    /// What the bus was told when the system had started.
    pub startup: Vec<dbus::Message>,
    pub signals: Vec<(String, i32)>,
    /// The signals queued for a process, with their values.
    pub queued: Vec<(Pid, i32, i32)>,
    /// Groups that were written to freeze or thaw.
    pub frozen: Vec<(String, bool)>,
    /// Whether the kernel takes its time over that, so that the test says
    /// when it is done.
    pub freezes_wait: bool,
    pub pidfds: Vec<Pid>,
    pub adopted: Vec<(Pid, Option<String>)>,
    /// Events handled since time last moved.
    events: usize,
    next_pid: Pid,
    next_connection: u64,
    next_token: u32,
    external: VecDeque<Event>,
}

impl World {
    pub fn new(units: &[(&str, &str)]) -> World {
        World::on(Tree::units(units))
    }

    pub fn on(tree: Tree) -> World {
        let clock = Clock {
            monotonic: 10 * SEC,
            realtime: 1_800_000_000 * SEC,
        };
        World {
            manager: Manager::new(tree.loader(), clock, 7),
            tree,
            clock,
            processes: Vec::new(),
            unkillable: Vec::new(),
            started: Vec::new(),
            log: Vec::new(),
            said: Vec::new(),
            journal: Journal::new(1 << 20),
            console: Vec::new(),
            job_events: Vec::new(),
            finished: Vec::new(),
            holds: true,
            devices: Vec::new(),
            pulled: Vec::new(),
            device_watches: BTreeMap::new(),
            path_watches: BTreeSet::new(),
            pid_files: BTreeMap::new(),
            terminals: Vec::new(),
            bus_names: BTreeMap::new(),
            mounts: Vec::new(),
            table: Table::default(),
            listening: Vec::new(),
            watched: Vec::new(),
            peer: unit::manager::Peer::User(0),
            open_connections: Vec::new(),
            flushed: Vec::new(),
            path_holds: false,
            path_fails: false,
            unmount_fails: false,
            automount_fails: false,
            automounts: Vec::new(),
            answers: BTreeMap::new(),
            looks: BTreeMap::new(),
            stamps: BTreeMap::new(),
            system: Vec::new(),
            limited: Vec::new(),
            released: Vec::new(),
            left: Vec::new(),
            removed: Vec::new(),
            forgotten: Vec::new(),
            managed_oom_updates: Vec::new(),
            startup: Vec::new(),
            signals: Vec::new(),
            queued: Vec::new(),
            frozen: Vec::new(),
            freezes_wait: false,
            pidfds: Vec::new(),
            adopted: Vec::new(),
            events: 0,
            next_pid: 100,
            next_connection: 1,
            next_token: 1,
            external: VecDeque::new(),
        }
    }

    /// Hands the manager an event, performs what it asks for, and goes on
    /// until nothing is left to do at this time.
    pub fn event(&mut self, event: Event) {
        self.observe(event, |_, _| {});
    }

    /// Observe each action at the point a real supervisor would perform it.
    pub fn observe(&mut self, event: Event, mut observe: impl FnMut(&Manager<Tree>, &Action)) {
        self.external.push_back(event);
        while let Some(event) = self.external.pop_front() {
            self.events += 1;
            if self.events > 20_000 {
                let from = self.log.len().saturating_sub(30);
                panic!("it goes on for ever: {event:?}\n{:#?}", &self.log[from..]);
            }
            let mut actions = VecDeque::from(self.manager.handle(self.clock, event));
            while let Some(action) = actions.pop_front() {
                observe(&self.manager, &action);
                if let Some(answer) = self.perform(action) {
                    self.events += 1;
                    assert!(
                        self.events < 20_000,
                        "{answer:?} again and again: {:#?}",
                        self.log
                    );
                    actions.extend(self.manager.handle(self.clock, answer));
                }
            }
        }
    }

    fn perform(&mut self, action: Action) -> Option<Event> {
        match action {
            Action::JobNew { id, unit } => self.job_events.push((id, unit, None)),
            Action::JobRemoved {
                id, unit, result, ..
            } => self.job_events.push((id, unit, Some(result))),
            Action::JobReply { .. } | Action::Reply { .. } => {}
            Action::UnitNew(_)
            | Action::UnitRemoved(_)
            | Action::UnitChanged(_)
            | Action::Reloading(_)
            | Action::UnitFilesChanged
            | Action::RequestStop { .. } => {}
            Action::StartupFinished => self.startup.extend(self.manager.bus_signals(&action)),
            Action::ReadMounts => return Some(Event::Mounts(self.table.whole())),
            Action::ManagedOomUpdate(unit) => {
                if let Some(frame) = self.manager.managed_oom_update_message(unit) {
                    self.managed_oom_updates.push(frame);
                }
            }
            Action::WriteUnit(file) => self.tree.file(&file.path, &file.text),
            Action::RemoveTransient(name) => {
                use unit::load::{Files, TRANSIENT};
                let path = format!("{TRANSIENT}/{name}");
                self.tree.remove(&path);
                for file in self.tree.list(&format!("{path}.d")) {
                    self.tree.remove(&format!("{path}.d/{file}"));
                }
            }
            Action::Adopt {
                unit,
                client,
                processes,
                subgroup,
            } => {
                let name = self.manager.name_of(unit).to_string();
                let mut any = false;
                for member in processes {
                    if let Some(process) = self.processes.iter_mut().find(|p| p.pid == member.pid) {
                        process.unit = unit;
                        process.name.clone_from(&name);
                        self.adopted.push((member.pid, subgroup.clone()));
                        any = true;
                    }
                }
                let result = if any || client.is_some() {
                    Ok(())
                } else {
                    Err(unit::manager::Refusal::AttachFailed(
                        "No processes left".into(),
                    ))
                };
                return Some(Event::Adopted {
                    unit,
                    client,
                    result,
                });
            }
            Action::Spawn(spawn) => return Some(self.spawn(*spawn)),
            Action::Signal {
                unit,
                name,
                whom,
                request,
                signal,
                ..
            } => {
                self.signals.push((name.to_string(), signal));
                let any = self.signal(unit, &whom, signal);
                return Some(match request {
                    Some(request) => Event::KillResult { request, any },
                    None => Event::Signalled { unit, any },
                });
            }
            Action::Queue {
                processes,
                signal,
                value,
                request,
                ..
            } => {
                let alive = |pid: &Pid| self.processes.iter().any(|it| it.pid == *pid);
                let any = processes.iter().any(alive);
                let queued = processes.into_iter().map(|pid| (pid, signal, value));
                self.queued.extend(queued);
                return Some(Event::KillResult { request, any });
            }
            Action::Check {
                unit,
                conditions,
                asserts,
            } => {
                let holds = |condition: &Condition| Some(self.holds != condition.negated);
                let conditions = Condition::test_all(&conditions, holds);
                let asserts = conditions
                    .unmet
                    .is_none()
                    .then(|| Condition::test_all(&asserts, holds));
                return Some(Event::Checked {
                    unit,
                    conditions,
                    asserts,
                });
            }
            Action::Freeze {
                unit,
                group,
                frozen,
            } => {
                self.frozen.push((group.name.to_string(), frozen));
                return (!self.freezes_wait).then_some(Event::Froze {
                    unit,
                    frozen,
                    result: Ok(()),
                });
            }
            Action::Limit(group) => self.limited.push((group.name.to_string(), group.resources)),
            Action::Release {
                unit,
                name,
                directories,
            } => {
                self.released.push(name.to_string());
                let paths = directories.into_iter().map(|(_, path)| path.to_string());
                self.removed.extend(paths);
                if self.processes.iter().any(|process| process.unit == unit) {
                    self.left.push(unit);
                } else {
                    return Some(Event::Released { unit });
                }
            }
            Action::Listen { unit, name, .. } => {
                self.listening.push(name.to_string());
                return Some(Event::Listening {
                    unit,
                    result: Ok(()),
                });
            }
            Action::WatchSocket { name, on, .. } => {
                self.watched.retain(|watched| *watched != name.as_str());
                if on {
                    self.watched.push(name.to_string());
                }
            }
            Action::FlushSocket { name } => self.flushed.push(name.to_string()),
            Action::Accept { unit, identify, .. } => {
                let connection = self.next_connection;
                self.next_connection += 1;
                self.open_connections.push(connection);
                return Some(Event::Accepted {
                    unit,
                    connection,
                    peer: identify.then_some(self.peer),
                });
            }
            Action::CloseSocket { name, .. } => {
                self.listening.retain(|open| *open != name.as_str());
            }
            Action::CloseConnection(connection) => {
                self.open_connections.retain(|open| *open != connection);
            }
            Action::WatchPaths { unit, .. } if self.path_fails => {
                let problem = "no such call".to_string();
                return Some(Event::Unwatched { unit, problem });
            }
            Action::WatchPaths { unit, paths }
                if self.manager.name_of(unit).kind() == unit::name::Kind::Device =>
            {
                let path = paths[0].1.clone();
                let holds = self.devices.contains(&path).then(|| path.clone());
                self.device_watches.insert(unit, path);
                return Some(Event::PathChanged {
                    unit,
                    holds,
                    changed: None,
                });
            }
            Action::WatchPaths { unit, paths } => {
                self.path_watches.insert(unit);
                return Some(Event::PathChanged {
                    unit,
                    holds: self.path_holds.then(|| paths[0].1.clone()),
                    changed: None,
                });
            }
            Action::FindDevice { unit, path } => {
                return Some(Event::Device {
                    unit,
                    present: self.devices.contains(&path),
                })
            }
            Action::FindDisk { unit, disk } => {
                return Some(Event::Disk {
                    unit,
                    present: !self.pulled.contains(&disk),
                })
            }
            Action::ReadStamp { unit, name } => {
                return Some(Event::Stamp {
                    unit,
                    realtime: self.stamps.get(name.as_str()).copied(),
                })
            }
            Action::WriteStamp { name } => {
                self.stamps.insert(name.to_string(), self.clock.realtime);
            }
            Action::WatchBusName { unit, name } => match name {
                Some(name) => {
                    self.bus_names.insert(unit, name);
                }
                None => {
                    self.bus_names.remove(&unit);
                }
            },
            Action::BusNamePid { unit, owner } => {
                let pid = owner.strip_prefix(":1.")?.parse().ok()?;
                return Some(Event::BusNamePid { unit, pid });
            }
            Action::ReadPidFile { unit, path } => {
                return Some(Event::PidFile {
                    unit,
                    pid: self.pid_files.get(&path).copied(),
                })
            }
            Action::GuessMain { unit } => {
                let pids: Vec<Pid> = (self.processes.iter())
                    .filter(|it| it.unit == unit)
                    .map(|it| it.pid)
                    .collect();
                let pid = match pids[..] {
                    [pid] => Some(pid),
                    _ => None,
                };
                return Some(Event::MainGuessed { unit, pid });
            }
            Action::RemovePidFile { path } => drop(self.pid_files.remove(&path)),
            Action::TakeTerminal { path, .. } => self.terminals.push(path),
            Action::Log(said) => {
                let line = said.text.clone();
                let unit = said.unit.as_ref().map(|unit| unit.as_str().into());
                let mut entry = Entry::manager(unit, said.priority, line.clone());
                entry.clock = self.clock;
                let status = if said.status { 6 } else { 0 };
                let busy = || self.manager.uses_console(Some("ttyAMA0"));
                self.journal.submit(entry.into(), |_, record| {
                    if record.entry.show_on_console(status, false, busy) {
                        self.console.push(line.clone());
                    }
                });
                self.said.push(said);
                self.log.push(line);
            }
            Action::Refused {
                client,
                name,
                problem,
            } => {
                self.log.push(format!("{name}: {problem}"));
                self.finished
                    .push((client, name.to_string(), JobResult::Failed));
            }
            Action::Finished { client, results } => {
                for (name, result) in results {
                    self.finished.push((client, name.to_string(), result));
                }
            }
            Action::System(action) => self.system.push(format!("{action:?}")),
            Action::ForgetDescriptors { name } => self.forgotten.push(name.to_string()),
            Action::UnwatchPaths { unit } => {
                self.device_watches.remove(&unit);
                self.path_watches.remove(&unit);
            }
            Action::MakeDirectory { .. } => {}
            Action::Automount { unit, .. } => {
                let result = match self.automount_fails {
                    true => Err("no such filesystem".to_string()),
                    false => Ok(()),
                };
                if result.is_ok() {
                    self.automounts.push(self.manager.name_of(unit).to_string());
                }
                return Some(Event::Automounted { unit, result });
            }
            Action::AnswerAutomount { tokens, result, .. } => {
                self.answers
                    .extend(tokens.into_iter().map(|token| (token, result)));
            }
            Action::ExpireAutomount { unit } => {
                let name = self.manager.name_of(unit).to_string();
                *self.looks.entry(name).or_default() += 1;
            }
            Action::Unautomount { unit } => {
                let name = self.manager.name_of(unit).as_str();
                self.automounts.retain(|up| up != name);
            }
        }
        None
    }

    fn spawn(&mut self, spawn: Spawn) -> Event {
        let command = match &spawn.task {
            Task::Run(command) => command.arguments.join(" "),
            Task::Swapon { what, flags } => format!("swapon {what} {flags:#x}"),
            Task::Swapoff { what } => format!("swapoff {what}"),
            Task::Remove { paths } => format!("remove {}", paths.join(" ")),
            Task::Mount {
                options,
                remount: true,
                ..
            } => format!("{} remount", options),
            Task::Mount { place, .. } => {
                self.mounts.push(place.clone());
                "/true".to_string()
            }
            Task::Unmount { .. } if self.unmount_fails => "/false".to_string(),
            Task::Unmount { place } => {
                self.mounts.retain(|mount| mount != place);
                "/true".to_string()
            }
        };
        if command.split_whitespace().next() == Some("/absent") {
            return Event::Spawned {
                unit: spawn.unit,
                role: spawn.role,
                pid: Err("no such program".to_string()),
            };
        }
        let pid = self.next_pid;
        self.next_pid += 1;
        self.processes.push(Process {
            pid,
            unit: spawn.unit,
            name: spawn.group.name.to_string(),
            role: spawn.role,
            command,
            environment: spawn.environment,
            sockets: spawn.sockets,
            exec: spawn.exec,
            ends: None,
        });
        self.execute(self.processes.len() - 1);
        if spawn.report_exec {
            self.external.push_back(Event::Executed {
                unit: spawn.unit,
                pid,
            });
        }
        Event::Spawned {
            unit: spawn.unit,
            role: spawn.role,
            pid: Ok(pid),
        }
    }

    fn execute(&mut self, index: usize) {
        let now = self.clock.monotonic;
        let process = &mut self.processes[index];
        let command = process.command.as_str();
        self.started.push(format!("{}: {command}", process.name));
        let (program, argument) = command.split_once(' ').unwrap_or((command, ""));
        let number = argument
            .split(' ')
            .next()
            .and_then(|it| it.parse::<i32>().ok());
        let number = number.unwrap_or(0);
        process.ends = match program {
            "/true" | "/fork" => Some((now, Exit::SUCCESS)),
            "/false" => Some((now, Exit::Status(1))),
            "/exit" => Some((now, Exit::Status(number))),
            "/sleep" => Some((now + number as u64 * SEC, Exit::SUCCESS)),
            _ => None,
        };
        let left = if program == "/fork" { number.max(1) } else { 0 };
        let daemon = Process {
            command: "/daemon".to_string(),
            ends: None,
            ..process.clone()
        };
        for _ in 0..left {
            let pid = self.next_pid;
            self.next_pid += 1;
            self.processes.push(Process {
                pid,
                ..daemon.clone()
            });
        }
    }

    fn signal(&mut self, unit: UnitId, whom: &Whom, signal: i32) -> bool {
        let now = self.clock.monotonic;
        let mut any = false;
        for process in self.processes.iter_mut().filter(|it| it.unit == unit) {
            let meant = match whom {
                Whom::Process(pid) => process.pid == *pid,
                Whom::These(pids) => pids.contains(&process.pid),
                Whom::All => true,
                Whom::Others(but) => !but.contains(&process.pid),
            };
            if !meant {
                continue;
            }
            any = true;
            let resists = match signal {
                SIGKILL => self.unkillable.contains(&process.name),
                SIGTERM => process.command.starts_with("/stubborn"),
                // Zero only asks who is there.
                0 | SIGHUP => true,
                _ => false,
            };
            if !resists {
                process.ends = Some((
                    now,
                    Exit::Signal {
                        signal,
                        core: false,
                    },
                ));
            }
        }
        any
    }

    /// Lets every process end whose time has come.
    fn reap(&mut self) -> bool {
        let now = self.clock.monotonic;
        let due = |process: &Process| process.ends.is_some_and(|(at, _)| at <= now);
        let Some(at) = self.processes.iter().position(due) else {
            return false;
        };
        let process = self.processes.remove(at);
        let (_, exit) = process.ends.expect("it is due");
        self.gone(process, exit, false);
        true
    }

    /// Ends a process for lack of memory, as the kernel does.
    pub fn starve(&mut self, pid: Pid) {
        let at = self.processes.iter().position(|it| it.pid == pid);
        let process = self.processes.remove(at.expect("it runs"));
        let exit = Exit::Signal {
            signal: SIGKILL,
            core: false,
        };
        self.gone(process, exit, true);
        self.settle();
    }

    fn gone(&mut self, process: Process, exit: Exit, starved: bool) {
        let unit = process.unit;
        self.event(Event::Exited {
            unit,
            pid: process.pid,
            exit,
            starved,
        });
        if !self.processes.iter().any(|other| other.unit == unit) {
            self.event(Event::Empty { unit });
            if let Some(at) = self.left.iter().position(|left| *left == unit) {
                self.left.remove(at);
                self.event(Event::Released { unit });
            }
        }
    }

    /// Runs until nothing more happens at this time.
    pub fn settle(&mut self) {
        for (unit, path) in self.device_watches.clone() {
            if self.devices.contains(&path) {
                self.event(Event::PathChanged {
                    unit,
                    holds: Some(path),
                    changed: None,
                });
            }
        }
        while self.reap() {}
    }

    /// Lets `seconds` pass, with everything that is due on the way.
    pub fn pass(&mut self, seconds: f64) {
        let end = self.clock.monotonic + (seconds * SEC as f64) as Usec;
        self.settle();
        loop {
            let ends = self.processes.iter().filter_map(|it| it.ends);
            let next = ends
                .map(|(at, _)| at)
                .chain(self.manager.deadline())
                .min()
                .filter(|at| *at <= end);
            let Some(next) = next else {
                break;
            };
            self.advance(next.max(self.clock.monotonic));
            self.event(Event::Tick);
            self.settle();
        }
        self.advance(end);
        self.event(Event::Tick);
        self.settle();
    }

    /// Lets `seconds` pass in which nobody runs, the manager neither.
    pub fn stand_still(&mut self, seconds: f64) {
        self.advance(self.clock.monotonic + (seconds * SEC as f64) as Usec);
        self.event(Event::Tick);
        self.settle();
    }

    fn advance(&mut self, to: Usec) {
        if to > self.clock.monotonic {
            self.events = 0;
        }
        self.clock.realtime += to - self.clock.monotonic;
        self.clock.monotonic = to;
    }

    pub fn request(&mut self, request: Request, name: &str, mode: JobMode) {
        self.event(Event::Request {
            client: Some(0),
            request,
            units: vec![Name::new(name)],
            mode,
        });
        self.settle();
    }

    /// The simulated bus gives process N the unique name :1.N.
    pub fn bus_owner(&mut self, name: &str, pid: Option<Pid>, from_signal: bool) {
        let (&unit, _) = self
            .bus_names
            .iter()
            .find(|(_, n)| *n == name)
            .expect("watched name");
        self.event(Event::BusName {
            unit,
            owner: pid.map(|pid| format!(":1.{pid}")),
            from_signal,
        });
        self.settle();
    }

    pub fn reconnect_bus(&mut self) {
        self.bus_names = self
            .manager
            .bus_names()
            .map(|(id, name)| (id, name.into()))
            .collect();
    }

    pub fn start(&mut self, name: &str) {
        self.request(Request::Start, name, JobMode::Replace);
    }

    pub fn stop(&mut self, name: &str) {
        self.request(Request::Stop, name, JobMode::Replace);
    }

    /// Whether the paths of a path unit are watched.
    pub fn is_watched(&self, name: &str) -> bool {
        self.path_watches.contains(&self.id(name))
    }

    pub fn id(&self, name: &str) -> UnitId {
        self.manager
            .find(&Name::new(name))
            .unwrap_or_else(|| panic!("{name} is not loaded"))
    }

    pub fn active(&self, name: &str) -> Active {
        self.manager.state(self.id(name))
    }

    /// The unit's state as `systemctl` shows it, such as `active (running)`.
    /// That of a unit the manager let go of is what it would be loaded with.
    pub fn state(&self, name: &str) -> String {
        if self.manager.find(&Name::new(name)).is_none() {
            return "inactive (dead)".to_string();
        }
        let info = self.manager.info(self.id(name));
        format!("{} ({})", info.active.as_str(), info.sub)
    }

    pub fn property(&self, name: &str, property: &str) -> String {
        self.manager
            .properties(self.id(name))
            .into_iter()
            .find(|(key, _)| *key == property)
            .map(|(_, value)| value)
            .unwrap_or_else(|| panic!("{name} has no {property}"))
    }

    pub fn result(&self, name: &str) -> String {
        self.property(name, "Result")
    }

    /// The running processes of a unit.
    pub fn running(&self, name: &str) -> Vec<&Process> {
        self.processes.iter().filter(|it| it.name == name).collect()
    }

    pub fn main_pid(&self, name: &str) -> Pid {
        let pid = self.property(name, "MainPID").parse().expect("a number");
        assert_ne!(pid, 0, "{name} has no main process");
        pid
    }

    /// Ends the unit's main process.
    pub fn exit(&mut self, name: &str, exit: Exit) {
        let pid = self.main_pid(name);
        self.exit_pid(pid, exit);
    }

    pub fn exit_pid(&mut self, pid: Pid, exit: Exit) {
        let at = self.processes.iter().position(|it| it.pid == pid);
        let process = self.processes.remove(at.expect("no such process"));
        self.gone(process, exit, false);
        self.settle();
    }

    /// Says `message` from the unit's main process.
    pub fn notify(&mut self, name: &str, message: &str) {
        let pid = self.main_pid(name);
        self.notify_from(name, pid, message);
    }

    pub fn notify_from(&mut self, name: &str, pid: Pid, message: &str) {
        self.event(Event::Notified {
            unit: self.id(name),
            pid,
            message: Notification::parse(message),
        });
        self.settle();
    }

    pub fn connect(&mut self, name: &str) {
        if self.watched.iter().any(|watched| watched == name) {
            self.event(Event::Ready {
                unit: self.id(name),
            });
            self.settle();
        }
    }

    /// Somebody comes to an automount, or it is idle. Returns the token.
    pub fn ask(&mut self, name: &str, is_idle: bool) -> u32 {
        let token = self.next_token;
        self.next_token += 1;
        self.event(Event::AutomountAsked {
            unit: self.id(name),
            token,
            is_idle,
        });
        token
    }

    pub fn set_mounts(&mut self, places: &[&str]) {
        self.mounts = places.iter().map(ToString::to_string).collect();
        let read = |text: &mut Vec<u8>| {
            for place in places {
                text.extend(format!("1 0 0:1 / {place} rw - tmpfs none rw\n").as_bytes());
            }
            Ok(())
        };
        let changes = self.table.update(read).unwrap();
        self.event(Event::Mounts(changes));
        self.settle();
    }

    /// Has each device, whose number comes first, mounted at a place.
    pub fn set_mounted(&mut self, mounts: &[(&str, &str, &str)]) {
        self.mounts = mounts.iter().map(|(_, _, place)| (*place).into()).collect();
        let read = |text: &mut Vec<u8>| {
            for (number, what, place) in mounts {
                text.extend(format!("1 0 {number} / {place} rw - ext4 {what} rw\n").as_bytes());
            }
            Ok(())
        };
        let changes = self.table.update(read).unwrap();
        self.event(Event::Mounts(changes));
        self.settle();
    }

    /// Where `what` stands among the commands that were started.
    pub fn position(&self, what: &str) -> usize {
        self.started
            .iter()
            .position(|started| started == what)
            .unwrap_or_else(|| panic!("{what} was not started, but {:?} were", self.started))
    }

    pub fn logged(&self, what: &str) -> bool {
        self.log.iter().any(|line| line.contains(what))
    }

    #[track_caller]
    pub fn assert_idle(&self) {
        let jobs = self.manager.jobs();
        assert!(jobs.is_empty(), "jobs are left: {jobs:?}\n{:#?}", self.log);
    }

    #[track_caller]
    pub fn assert_order(&self, commands: &[&str]) {
        let at: Vec<usize> = commands.iter().map(|it| self.position(it)).collect();
        assert!(at.is_sorted(), "{commands:?} ran as {:?}", self.started);
    }

    pub fn last_result(&self) -> Option<JobResult> {
        self.finished.last().map(|(_, _, result)| *result)
    }
}
