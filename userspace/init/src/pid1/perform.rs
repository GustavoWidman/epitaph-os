//! Performing the manager's actions.

use super::*;

impl Init {
    /// Does what the manager asks for. Returns the answer, if it waits for
    /// one.
    pub(super) fn perform(&mut self, action: Action) -> Option<Event> {
        match action {
            Action::Spawn(spawn) => {
                let (unit, role) = (spawn.unit, spawn.role);
                let pid = self.spawn(&spawn).map_err(|error| error.to_string());
                return Some(Event::Spawned { unit, role, pid });
            }
            Action::Signal {
                unit,
                name,
                whom,
                signal,
                then,
            } => {
                let signals: Vec<i32> = [signal].into_iter().chain(then).collect();
                let any = self.signal(unit, &name, &whom, &signals);
                return Some(Event::Signalled { unit, any });
            }
            Action::Check {
                unit,
                conditions,
                asserts,
            } => return Some(self.check(unit, &conditions, &asserts)),
            Action::Limit(group) => {
                if group.name.kind() == Kind::Slice || self.cgroups.contains(&group.name) {
                    if let Err(error) = self.limit(&group) {
                        let text = format!("cannot make its cgroup: {error}");
                        self.log.say(Some(&group.name), 4, text);
                    }
                }
            }
            Action::Release { name, directories } => self.release(&name, &directories),
            Action::Listen {
                unit, name, socket, ..
            } => {
                let result = match sockets::listen(name.as_str(), &socket) {
                    Ok(open) => {
                        let tokens = Vec::new();
                        self.sockets.insert(name, Listening { open, tokens });
                        Ok(())
                    }
                    Err(error) => Err(error.to_string()),
                };
                return Some(Event::Listening { unit, result });
            }
            Action::WatchSocket { unit, name, on } => self.watch_socket(unit, &name, on),
            Action::Accept { unit, name } => {
                let connection = self.sockets.get(&name).and_then(|listening| {
                    let mut open = listening.open.iter();
                    open.find_map(|(fd, _)| sys::accept(fd, 0).ok())
                })?;
                self.last_connection += 1;
                let id = self.last_connection;
                self.connections.insert(id, connection);
                return Some(Event::Accepted {
                    unit,
                    connection: id,
                });
            }
            Action::CloseSocket { name, remove } => {
                self.unwatch_socket(&name);
                self.sockets.remove(&name);
                for path in remove {
                    let _ = fs::remove_file(path);
                }
            }
            Action::CloseConnection(id) => drop(self.connections.remove(&id)),
            Action::WatchPaths { unit, paths } => {
                let paths = match Paths::new(paths) {
                    Ok(paths) => paths,
                    Err(error) => {
                        let problem = error.to_string();
                        return Some(Event::Unwatched { unit, problem });
                    }
                };
                let holds = paths.holds();
                let token = self.add_or_say(Source::Paths(unit, Box::new(paths)))?;
                if let Some(old) = self.paths.insert(unit, token) {
                    self.sources.remove(&old);
                }
                return Some(Event::PathChanged {
                    unit,
                    holds,
                    changed: false,
                });
            }
            Action::UnwatchPaths { unit } => {
                if let Some(token) = self.paths.remove(&unit) {
                    self.sources.remove(&token);
                }
            }
            Action::MakeDirectory { path, mode } => {
                let made = fs::DirBuilder::new()
                    .recursive(true)
                    .mode(mode)
                    .create(&path);
                if let Err(error) = made {
                    let text = format!("cannot make {path}: {error}");
                    self.log.say(None, 4, text);
                }
            }
            Action::FindDevice { unit, path } => {
                let present = Path::new(&path).exists();
                return Some(Event::Device { unit, present });
            }
            Action::ReadStamp { unit, name } => {
                let modified = fs::metadata(stamp(&name)).and_then(|found| found.modified());
                let since = modified
                    .ok()
                    .and_then(|time| time.duration_since(SystemTime::UNIX_EPOCH).ok());
                return Some(Event::Stamp {
                    unit,
                    realtime: since.map(|since| since.as_micros() as Usec),
                });
            }
            Action::WriteStamp { name } => {
                let written = child::make_directories(STAMPS)
                    .and_then(|()| File::create(stamp(&name)))
                    .and_then(|file| file.set_modified(SystemTime::now()));
                if let Err(error) = written {
                    let text = format!("cannot keep when it elapsed: {error}");
                    self.log.say(Some(&name), 4, text);
                }
            }
            Action::ReadPidFile { unit, path } => {
                let pid = self.pid_file(unit, &path);
                return Some(Event::PidFile { unit, pid });
            }
            Action::ForgetDescriptors { name } => drop(self.stored.remove(&name)),
            Action::Log {
                unit,
                priority,
                text,
            } => self.log.say(unit.as_ref(), priority, text),
            Action::Refused {
                client,
                name,
                problem,
            } => self.tell(client, |problems, _| {
                problems.push(format!("Failed to change {name}: {problem}"));
            }),
            Action::Finished { client, results } => {
                self.tell(client, |_, all| all.extend(results));
            }
            Action::System(action) => match action {
                EmergencyAction::None => {}
                EmergencyAction::Poweroff => {
                    self.start_unit("poweroff.target", JobMode::ReplaceIrreversibly);
                }
                EmergencyAction::Reboot => {
                    self.start_unit("reboot.target", JobMode::ReplaceIrreversibly);
                }
                EmergencyAction::Halt => {
                    self.start_unit("halt.target", JobMode::ReplaceIrreversibly)
                }
                action => self.end = Some(action),
            },
        }
        None
    }

    fn check(&mut self, unit: UnitId, conditions: &[Condition], asserts: &[Condition]) -> Event {
        let checks = Checks {
            host: &self.host,
            command_line: &self.command_line,
            first_boot: self.first_boot,
        };
        let mut holds = [true; 2];
        for (holds, (list, what, priority)) in holds
            .iter_mut()
            .zip([(conditions, "Condition", 6), (asserts, "Assert", 3)])
        {
            if let Some(condition) = unmet(&checks, list) {
                *holds = false;
                let name = self.manager.name_of(unit);
                let text = format!(
                    "skipped, unmet {what}{}={}{}",
                    condition.test,
                    if condition.negated { "!" } else { "" },
                    condition.argument
                );
                self.log.say(Some(name), priority, text);
            }
        }
        let [conditions, asserts] = holds;
        Event::Checked {
            unit,
            conditions,
            asserts,
        }
    }

    fn signal(&mut self, unit: UnitId, name: &Name, whom: &Whom, signals: &[i32]) -> bool {
        match whom {
            Whom::Process(pid) => signals
                .iter()
                .fold(false, |any, signal| any | sys::kill(*pid, *signal).is_ok()),
            Whom::All | Whom::Others(_) => {
                let spared: &[Pid] = match whom {
                    Whom::Others(spared) => spared,
                    _ => &[],
                };
                let mut any = self.cgroups.signal(name, signals, spared);
                // Those that are on their way into the group, and those of
                // units that have none.
                let held = self.cgroups.processes(name);
                for (pid, owner) in &self.children {
                    if *owner == unit && !spared.contains(pid) && !held.contains(pid) {
                        for signal in signals {
                            any |= sys::kill(*pid, *signal).is_ok();
                        }
                    }
                }
                any
            }
        }
    }

    fn release(&mut self, name: &Name, directories: &[(DirectoryKind, String)]) {
        if let Some(token) = self.groups.remove(name) {
            self.sources.remove(&token);
            self.account(name);
        }
        self.cgroups.remove(name);
        let _ = fs::remove_dir_all(child::credentials_directory(name.as_str()));
        for (kind, directory) in directories {
            let _ = fs::remove_dir_all(format!("{}/{directory}", kind.root()));
        }
    }

    fn watch_socket(&mut self, unit: UnitId, name: &Name, on: bool) {
        self.unwatch_socket(name);
        if !on {
            return;
        }
        let count = self.sockets.get(name).map_or(0, |socket| socket.open.len());
        for index in 0..count {
            let Some(token) = self.add_or_say(Source::Socket(unit)) else {
                continue;
            };
            let listening = self.sockets.get_mut(name).expect("counted above");
            listening.tokens.push(token);
            let fd = &listening.open[index].0;
            if let Err(error) = self.epoll.add(fd, libc::EPOLLIN, token) {
                let text = format!("cannot wait for connections: {error}");
                self.log.say(Some(name), 3, text);
            }
        }
    }

    fn unwatch_socket(&mut self, name: &Name) {
        let Some(listening) = self.sockets.get_mut(name) else {
            return;
        };
        for token in listening.tokens.drain(..) {
            self.sources.remove(&token);
        }
        for (fd, _) in &listening.open {
            self.epoll.remove(fd);
        }
    }

    /// The process a daemon wrote to its PID file. One that is not of the
    /// unit could be anybody's, so it does not count.
    fn pid_file(&self, unit: UnitId, path: &str) -> Option<Pid> {
        let text = fs::read_to_string(path).ok()?;
        let pid: Pid = text.trim().parse().ok().filter(|pid| *pid > 1)?;
        let name = self.manager.name_of(unit);
        (cgroups::unit_of(pid).as_ref() == Some(name)).then_some(pid)
    }

    /// Starts a process for a unit.
    fn spawn(&mut self, spawn: &Spawn) -> io::Result<Pid> {
        let is_program = matches!(spawn.task, Task::Run(_));
        let cgroup = match is_program {
            true => Some(self.join(spawn)?),
            false => None,
        };
        let mut descriptors: Vec<(RawFd, String)> = Vec::new();
        for socket in &spawn.sockets {
            let open = self.sockets.get(socket).map(|socket| &socket.open);
            let open = open.into_iter().flatten();
            descriptors.extend(open.map(|(fd, name)| (fd.as_raw_fd(), name.clone())));
        }
        let sockets = descriptors.len();
        let is_main = spawn.role == unit::manager::Role::Main;
        if let Some(stored) = self.stored.get(&spawn.group.name).filter(|_| is_main) {
            descriptors.extend(
                stored
                    .iter()
                    .map(|(fd, name)| (fd.as_raw_fd(), name.clone())),
            );
        }
        let mut environment = self.environment.clone();
        for name in &spawn.exec.pass_environment {
            if let Ok(value) = std::env::var(name) {
                environment.insert(name.clone(), value);
            }
        }
        if spawn.notify {
            environment.insert("NOTIFY_SOCKET".to_string(), NOTIFY.to_string());
        }
        let wants_journal = [&spawn.exec.stdout, &spawn.exec.stderr]
            .iter()
            .any(|stream| matches!(stream, Output::Journal | Output::Kmsg | Output::Console));
        let (ours, theirs) = match is_program && wants_journal {
            true => {
                let (ours, theirs) = sys::socket_pair(libc::SOCK_STREAM)?;
                sys::set_option(&ours, libc::SOL_SOCKET, libc::SO_PASSCRED, 1)?;
                (Some(ours), Some(theirs))
            }
            false => (None, None),
        };
        let (executed, report) = match spawn.report_exec {
            true => {
                let (read, write) = sys::pipe()?;
                (Some(read), Some(write))
            }
            false => (None, None),
        };
        let handed = child::Handed {
            cgroup,
            journal: theirs,
            descriptors,
            sockets,
            non_blocking: spawn.non_blocking,
            connection: spawn
                .connection
                .and_then(|connection| self.connections.remove(&connection)),
            environment,
        };

        // SAFETY: this process has one thread, so the child may do anything.
        let pid = sys::check(unsafe { libc::fork() })?;
        if pid == 0 {
            let failure = child::run(spawn, handed, &self.programs);
            if failure.status != 0 {
                let text = format!("{}\n{}", spawn.group.name, failure.problem);
                let _ = sys::write_all(self.complain.as_raw_fd(), text.as_bytes());
                if let Some(report) = &report {
                    let _ = sys::write_all(report.as_raw_fd(), b"!");
                }
            }
            // SAFETY: ends this process without running what its parent
            // registered.
            unsafe { libc::_exit(failure.status) };
        }
        drop(handed);
        drop(report);
        self.children.insert(pid, spawn.unit);
        if let Some(pipe) = executed {
            let unit = spawn.unit;
            self.add_or_say(Source::Executed { unit, pid, pipe });
        }
        if let (Some(ours), Task::Run(command)) = (ours, &spawn.task) {
            let rate = spawn.exec.log_rate;
            self.log.journal.set_rate(spawn.group.name.as_str(), rate);
            let program = command.program.rsplit('/').next().unwrap_or_default();
            let identifier = spawn.exec.syslog_identifier.as_deref().unwrap_or(program);
            let mut stream = Stream::of_unit(ours, &spawn.group.name, identifier, &spawn.exec);
            stream.pid = Some(pid);
            self.add_or_say(Source::Stream(Box::new(stream)));
        }
        Ok(pid)
    }

    /// Makes the unit's group and says how a process joins it.
    fn join(&mut self, spawn: &Spawn) -> io::Result<child::Membership> {
        let (name, resources) = (&spawn.group.name, &spawn.group.resources);
        if !self.groups.contains_key(name) {
            let token = self.add(Source::Group(spawn.unit))?;
            self.groups.insert(name.clone(), token);
        }
        self.limit(&spawn.group)?;
        let below = resources.subgroup(spawn.role == unit::manager::Role::Main);
        let door = self.cgroups.door(name, below)?;
        let path = self
            .cgroups
            .path(name)
            .filter(|_| resources.delegate.is_some());
        let below = path
            .zip(below)
            .map(|(path, below)| format!("{path}/{below}"));
        let delegated = path.map(str::to_string).into_iter().chain(below).collect();
        Ok(child::Membership { door, delegated })
    }

    /// Makes a unit's group if it has none, and sets its limits.
    fn limit(&mut self, group: &Group) -> io::Result<()> {
        let made = self.cgroups.make(group)?;
        for problem in made.problems {
            self.log.say(Some(&group.name), 4, problem);
        }
        // Nothing follows from what happens to a slice.
        if let Some(token) = self.groups.get(&group.name) {
            for file in made.watch {
                self.epoll.add(&file, libc::EPOLLPRI, *token)?;
            }
        }
        Ok(())
    }

    /// Says what a unit has used, if that is worth a line in the log.
    fn account(&mut self, name: &Name) {
        let usage = self.cgroups.usage(name);
        let (cpu, peak) = (usage.cpu.unwrap_or(0), usage.memory_peak.unwrap_or(0));
        if cpu < SEC && peak < 64 << 20 {
            return;
        }
        let cpu = format_span(cpu / MSEC * MSEC);
        let text = format!(
            "used {cpu} of CPU time and up to {} of memory",
            format_size(peak)
        );
        self.log.say(Some(name), 6, text);
    }
}

fn stamp(name: &Name) -> String {
    format!("{STAMPS}/stamp-{name}")
}
