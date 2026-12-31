//! Performing the manager's actions.

use std::rc::Rc;

use unit::config::exec::Exec;
use unit::config::resources::DevicePolicy;
use unit::config::sandbox::Namespace;
use unit::config::socket::Socket;
use unit::config::Body;

use super::cgroups::Headroom;
use super::privileges::Identity;
use super::shared::Shared;
use super::*;
use crate::namespaces as ns;

impl Init {
    /// Does what the manager asks for. Returns the answer, if it waits for
    /// one.
    pub(super) fn perform(
        &mut self,
        action: Action,
        anchor: Option<(unit::manager::JobId, u64)>,
    ) -> Option<Event> {
        match action {
            Action::JobNew { id, .. } => {
                self.broadcast(&action, anchor.filter(|a| a.0 == id).map(|a| a.1))
            }
            Action::JobRemoved { unit, .. } => {
                // A skipped or cancelled boot job must also retire the plan.
                self.homes.remove(self.manager.name_of(unit).as_str());
                if self.sysctl.is_some()
                    && self.manager.name_of(unit).as_str() == activation::SYSCTL
                {
                    self.sysctl = None;
                }
                self.broadcast(&action, None);
            }
            Action::UnitRemoved(ref name) => {
                self.stored.remove(name);
                self.broadcast(&action, None);
            }
            Action::UnitNew(_)
            | Action::UnitChanged(_)
            | Action::Reloading(_)
            | Action::UnitFilesChanged
            | Action::StartupFinished => self.broadcast(&action, None),
            Action::RequestStop { .. } => self.tell_controller(&action),
            Action::ManagedOomUpdate(unit) => self.notify_managed_oom(unit),
            Action::ReadMounts => self.events.push_back(Event::Mounts(self.mounts.whole())),
            Action::WriteUnit(file) => {
                if let Err(error) = unit_files::write(&file) {
                    self.say(None, 3, format!("cannot write {}: {error}", file.path));
                }
            }
            Action::RemoveTransient(name) => {
                if let Err(error) = unit_files::remove(&name) {
                    self.say(
                        Some(&name),
                        4,
                        format!("cannot remove transient files: {error}"),
                    );
                }
            }
            Action::JobReply { client, result } => self.bus_reply(client, result.map(Some)),
            Action::Reply { client, result } => self.bus_reply(client, result.map(|()| None)),
            Action::Adopt {
                unit,
                processes,
                subgroup,
                client,
            } => {
                let group = self.manager.group(unit);
                let result = self
                    .prepare_group(unit, &group)
                    .and_then(|()| {
                        self.cgroups
                            .adopt(&group.name, subgroup.as_deref(), &processes)
                    })
                    .and_then(|count| {
                        if count == 0 && client.is_none() {
                            Err(io::Error::other(
                                "No PIDs left to attach to the scope's control group, refusing.",
                            ))
                        } else {
                            Ok(())
                        }
                    })
                    .map_err(|error| unit::manager::Refusal::AttachFailed(error.to_string()));
                return Some(Event::Adopted {
                    unit,
                    client,
                    result,
                });
            }
            Action::Spawn(mut spawn) => {
                #[cfg(feature = "activation-test")]
                super::activation_watch::before_spawn();
                if let Some(done) = self
                    .boot_home(&mut spawn)
                    .or_else(|| self.boot_sysctl(&spawn))
                {
                    return Some(done);
                }
                let (unit, role) = (spawn.unit, spawn.role);
                let pid = self.spawn(&spawn).map_err(|error| error.to_string());
                return Some(Event::Spawned { unit, role, pid });
            }
            Action::Signal {
                unit,
                name,
                whom,
                request,
                signal,
                then,
            } => {
                let signals: Vec<i32> = [signal].into_iter().chain(then).collect();
                let any = self.signal(unit, &name, &whom, &signals);
                return Some(match request {
                    Some(request) => Event::KillResult { request, any },
                    None => Event::Signalled {
                        unit,
                        any: any || self.exit_is_due(unit, &whom),
                    },
                });
            }
            Action::Queue {
                unit,
                processes,
                signal,
                value,
                request,
            } => {
                let mut any = false;
                for pid in processes {
                    any |= self.queue_signal(unit, pid, signal, value).is_ok();
                }
                return Some(Event::KillResult { request, any });
            }
            Action::Check {
                unit,
                conditions,
                asserts,
            } => return Some(self.check(unit, &conditions, &asserts)),
            Action::Freeze {
                unit,
                group,
                frozen,
            } => return self.freeze(unit, &group, frozen),
            Action::Limit(group) => {
                if group.name.kind() == Kind::Slice || self.cgroups.contains(&group.name) {
                    if let Err(error) = self.limit(&group) {
                        let text = format!("cannot make its cgroup: {error}");
                        self.say(Some(&group.name), 4, text);
                    }
                }
            }
            Action::Release {
                unit,
                name,
                directories,
            } => {
                if self.release(unit, &name, &directories) {
                    return Some(Event::Released { unit });
                }
            }
            Action::Listen {
                unit,
                name,
                socket,
                joins,
            } => {
                let mut problems = Vec::new();
                let listening = self.listen(unit, &name, &socket, &joins, &mut problems);
                for problem in problems {
                    self.say(Some(&name), 4, problem);
                }
                let result = match listening {
                    Ok(open) => {
                        for (listener, listen) in open.iter().zip(&socket.listen) {
                            let fd = &listener.fd;
                            use unit::config::socket::Listen;
                            if matches!(listen, Listen::Fifo(_) | Listen::Special(_)) {
                                continue;
                            }
                            self.socket_attributes(
                                unit,
                                &name,
                                "XAttrListen",
                                fd,
                                None,
                                &socket.xattr_listen,
                            );
                            if let Some(path) = listen.path() {
                                self.socket_attributes(
                                    unit,
                                    &name,
                                    "XAttrEntryPoint",
                                    fd,
                                    Some(path),
                                    &socket.xattr_entry_point,
                                );
                            }
                        }
                        let tokens = Vec::new();
                        self.sockets.insert(name, Listening { open, tokens });
                        Ok(())
                    }
                    Err(error) => Err(error.to_string()),
                };
                return Some(Event::Listening { unit, result });
            }
            Action::WatchSocket { unit, name, on } => self.watch_socket(unit, &name, on),
            Action::FlushSocket { name } => {
                let listening = self.sockets.get(&name);
                for listener in listening.iter().flat_map(|it| &it.open) {
                    sockets::flush(&listener.fd);
                }
            }
            Action::Accept {
                unit,
                name,
                identify,
            } => {
                // An accepted connection keeps the packet filters of its
                // listener, which opened in the socket unit's group.
                let connection = self.accept_for(&name)?;
                if let unit::config::Body::Socket(socket) = &self.manager.config(unit).body {
                    let attributes = socket.xattr_accept.clone();
                    self.socket_attributes(
                        unit,
                        &name,
                        "XAttrAccept",
                        &connection,
                        None,
                        &attributes,
                    );
                }
                let peer = if identify {
                    match sockets::peer(&connection) {
                        Ok(peer) => Some(peer),
                        Err(error) => {
                            self.say(Some(&name), 4, format!("cannot identify peer: {error}"));
                            return None;
                        }
                    }
                } else {
                    None
                };
                self.last_connection += 1;
                let id = self.last_connection;
                self.connections.insert(id, connection);
                return Some(Event::Accepted {
                    unit,
                    connection: id,
                    peer,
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
                    changed: None,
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
                    self.say(None, 4, text);
                }
            }
            Action::Automount { unit, automount } => {
                return Some(self.automount(unit, &automount));
            }
            Action::Unautomount { unit } => self.unautomount(unit),
            Action::AnswerAutomount {
                unit,
                tokens,
                result,
            } => self.answer_automount(unit, &tokens, result),
            Action::ExpireAutomount { unit } => self.expire_automount(unit),
            Action::FindDevice { unit, path } => {
                let present = Path::new(&path).exists();
                return Some(Event::Device { unit, present });
            }
            Action::FindDisk { unit, disk } => {
                let present = super::udev::has_disk(disk);
                return Some(Event::Disk { unit, present });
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
                let written = directories::make_directories(STAMPS)
                    .and_then(|()| File::create(stamp(&name)))
                    .and_then(|file| file.set_modified(SystemTime::now()));
                if let Err(error) = written {
                    let text = format!("cannot keep when it elapsed: {error}");
                    self.say(Some(&name), 4, text);
                }
            }
            Action::WatchBusName { unit, name } => self.watch_bus_name(unit, name),
            Action::BusNamePid { unit, owner } => self.bus_name_pid(unit, &owner),
            Action::ReadPidFile { unit, path } => {
                let pid = self.pid_file(unit, &path);
                return Some(Event::PidFile { unit, pid });
            }
            Action::GuessMain { unit } => {
                let pid = self.only_child(unit);
                return Some(Event::MainGuessed { unit, pid });
            }
            // Most daemons do so themselves.
            Action::RemovePidFile { path } => drop(fs::remove_file(path)),
            Action::TakeTerminal { path, reset } => {
                // One on a cable may be gone.
                let taken = child::take_terminal_back(&path, reset);
                if let Err(error) = taken {
                    if error.kind() != io::ErrorKind::NotFound {
                        self.say(None, 4, format!("cannot take {path} back: {error}"));
                    }
                }
            }
            Action::ForgetDescriptors { name } => drop(self.stored.remove(&name)),
            Action::Log(line) => self.log.write(&self.manager, line),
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
                EmergencyAction::Kexec => {
                    self.start_unit("kexec.target", JobMode::ReplaceIrreversibly);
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
        let test = |list: &[Condition]| {
            Condition::test_all(list, |it| checks.test(&it.test, &it.argument))
        };
        let tested = test(conditions);
        let asserted = tested.unmet.is_none().then(|| test(asserts));
        let unmet_assert = asserted.as_ref().and_then(|asserted| asserted.unmet);
        if let Some(assert) = unmet_assert.map(|index| &asserts[index]) {
            let not = if assert.negated { "!" } else { "" };
            let text = format!("Unmet Assert{}={not}{}", assert.test, assert.argument);
            let name = self.manager.name_of(unit);
            self.log.say(&self.manager, Some(name), 5, text);
        }
        Event::Checked {
            unit,
            conditions: tested,
            asserts: asserted,
        }
    }

    fn signal(&mut self, unit: UnitId, name: &Name, whom: &Whom, signals: &[i32]) -> bool {
        match whom {
            Whom::Process(pid) => signals.iter().fold(false, |any, signal| {
                any | self.kill(unit, *pid, *signal).is_ok()
            }),
            Whom::These(pids) => pids.iter().fold(false, |any, pid| {
                any | self.signal(unit, name, &Whom::Process(*pid), signals)
            }),
            Whom::All | Whom::Others(_) => {
                let spared: &[Pid] = match whom {
                    Whom::Others(spared) => spared,
                    _ => &[],
                };
                let mut any = self.cgroups.signal(name, signals, spared);
                // Those that are on their way into the group, and those of
                // units that have none.
                let held = self.cgroups.processes(name);
                let children = self.children.iter();
                let children = children.filter_map(|(pid, owner)| (*owner == unit).then_some(*pid));
                let main = self.manager.main_pid(unit);
                let main = main.filter(|pid| self.children.get(pid) != Some(&unit));
                for pid in children.chain(main) {
                    if !spared.contains(&pid) && !held.contains(&pid) {
                        for signal in signals {
                            any |= self.kill(unit, pid, *signal).is_ok();
                        }
                    }
                }
                any
            }
        }
    }

    /// Whether the manager is still to hear that one of the processes ended.
    /// It has to wait for that, or it would be done without the exit status.
    fn exit_is_due(&self, unit: UnitId, whom: &Whom) -> bool {
        self.events.iter().any(|event| match event {
            Event::Exited { unit: of, pid, .. } | Event::Vanished { unit: of, pid }
                if *of == unit =>
            {
                match whom {
                    Whom::Process(wanted) => pid == wanted,
                    Whom::These(wanted) => wanted.contains(pid),
                    Whom::Others(spared) => !spared.contains(pid),
                    Whom::All => true,
                }
            }
            _ => false,
        })
    }

    /// Gives back what a unit had while it ran. Returns whether its group is
    /// gone too.
    fn release(
        &mut self,
        unit: UnitId,
        name: &Name,
        directories: &[(DirectoryKind, String)],
    ) -> bool {
        self.log.attribution.stopped(name);
        self.log.journal.stopped(name.as_str());
        if let Some(token) = self.groups.remove(name) {
            if let Some(Source::Group(_)) = self.sources.remove(&token) {
                self.account(name);
            }
        }
        self.cgroups.unwatch(name, &self.epoll);
        let gone = self.cgroups.remove(name, &self.epoll) || !self.watch_leftover(unit, name);
        self.credential_readers.remove(name);
        let _ = fs::remove_dir_all(directories::credentials_directory(name.as_str()));
        for (kind, directory) in directories {
            directories::remove(*kind, directory);
        }
        if let Some(shared) = self.shared.remove(name).and_then(Rc::into_inner) {
            leftovers::remove_directories(&shared.into_inner().leftovers());
        }
        if let Some(claims) = self.owners.remove(name) {
            self.disown(claims);
        }
        self.dynamic_users.release(name);
        gone
    }

    /// Waits for the last process that a unit left behind, as `KillMode=process`
    /// lets it, to remove its group then. Returns whether there is one to wait
    /// for.
    fn watch_leftover(&mut self, unit: UnitId, name: &Name) -> bool {
        self.forget_leftover(name);
        let Some(events) = self.cgroups.watch(name) else {
            return false;
        };
        let Ok(token) = self.add(Source::Leftover(unit, name.clone())) else {
            return false;
        };
        self.groups.insert(name.clone(), token);
        let watched = self.epoll.add(&events, libc::EPOLLPRI, token);
        // It may have ended before there was somebody to tell.
        let is_over = watched.is_err() || self.clear_leftover(name);
        if is_over {
            self.sources.remove(&token);
            self.groups.remove(name);
        }
        !is_over
    }

    /// Ends such a watch.
    fn forget_leftover(&mut self, name: &Name) {
        let Some(&token) = self.groups.get(name) else {
            return;
        };
        if let Some(Source::Leftover(..)) = self.sources.get(&token) {
            self.sources.remove(&token);
            self.groups.remove(name);
            self.cgroups.unwatch(name, &self.epoll);
        }
    }

    /// Removes the group of a unit that ended once it is empty. Returns whether
    /// it is gone. That of a slice may be in use again by now.
    pub(super) fn clear_leftover(&mut self, name: &Name) -> bool {
        // The look at the file is what ends the event, so it comes first.
        if !self.cgroups.is_empty(name) {
            return false;
        }
        let unit = self
            .manager
            .find(name)
            .filter(|_| name.kind() == Kind::Slice);
        let is_over = unit.is_none_or(|unit| self.manager.state(unit).is_down());
        is_over && self.cgroups.remove(name, &self.epoll)
    }

    /// Removes the IPC objects of a user and a group, if one of the units
    /// that ran as them wants that and none runs any more.
    fn disown(&mut self, claims: [Option<Claim>; 2]) {
        let mut gone = [None; 2];
        for (kind, claim) in claims.into_iter().enumerate() {
            let Some((id, true)) = claim.filter(|(id, _)| *id != 0) else {
                continue;
            };
            let mut is_last = true;
            for (other, removes) in self.owners.values_mut().filter_map(|it| it[kind].as_mut()) {
                if *other == id {
                    (*removes, is_last) = (true, false);
                }
            }
            gone[kind] = is_last.then_some(id);
        }
        if let [None, None] = gone {
            return;
        }
        let [uid, gid] = gone;
        Owner { uid, gid }.remove_ipc();
    }

    fn socket_attributes(
        &mut self,
        unit: UnitId,
        name: &Name,
        key: &'static str,
        fd: &OwnedFd,
        path: Option<&str>,
        attributes: &[(String, String)],
    ) {
        for (attr, value) in attributes {
            let attr = sys::c_string(attr);
            // SAFETY: names are NUL-terminated and value has the given byte length.
            let result = unsafe {
                match path {
                    Some(path) => libc::lsetxattr(
                        sys::c_string(path).as_ptr(),
                        attr.as_ptr(),
                        value.as_ptr().cast(),
                        value.len(),
                        0,
                    ),
                    None => libc::fsetxattr(
                        fd.as_raw_fd(),
                        attr.as_ptr(),
                        value.as_ptr().cast(),
                        value.len(),
                        0,
                    ),
                }
            };
            if result < 0 && self.manager.refused(unit, key) {
                let error = io::Error::last_os_error();
                self.say(
                    Some(name),
                    5,
                    format!("settings not applied: {key} ({error})"),
                );
            }
        }
    }

    /// Opens the sockets of a unit, in its network namespace if it has one.
    fn listen(
        &mut self,
        unit: UnitId,
        name: &Name,
        socket: &Socket,
        joins: &[Name],
        problems: &mut Vec<String>,
    ) -> io::Result<Vec<sockets::Listener>> {
        if socket
            .listen
            .iter()
            .any(unit::config::socket::Listen::is_ip)
        {
            self.limit(&self.manager.group(unit))?;
        }
        let shared = self.share(name, &socket.exec, joins)?;
        let group = self.cgroups.path(name);
        let shared = shared.as_ref().map(|shared| shared.borrow());
        let own = shared.as_ref().and_then(|shared| shared.network());
        let path = socket.exec.sandbox.network_namespace.as_ref();
        match shared::namespace(path, own)? {
            Some(network) => ns::within(&network, libc::CLONE_NEWNET, "net", || {
                sockets::listen(name.as_str(), socket, group, problems)
            })?,
            None => sockets::listen(name.as_str(), socket, group, problems),
        }
    }

    /// What the processes of a unit share, with what `exec` asks for in it:
    /// that of the unit itself, or of one it joins.
    fn share(
        &mut self,
        name: &Name,
        exec: &Exec,
        joins: &[Name],
    ) -> io::Result<Option<shared::Handle>> {
        if !Shared::is_wanted(exec) {
            return Ok(None);
        }
        let mut names = [name].into_iter().chain(joins);
        let shared = names.find_map(|name| self.shared.get(name)).cloned();
        let shared = shared.unwrap_or_default();
        self.shared.insert(name.clone(), shared.clone());
        let missing = shared
            .borrow_mut()
            .fill(name.as_str(), &self.host.boot_id, exec)?;
        for text in missing {
            self.say(Some(name), 4, text);
        }
        Ok(Some(shared))
    }

    /// Takes a connection to one of the sockets of a unit.
    fn accept_for(&mut self, name: &Name) -> Option<OwnedFd> {
        let mut exhausted = Vec::new();
        let listening = self.sockets.get(name)?;
        let mut open = listening.open.iter().enumerate();
        let connection = open.find_map(|(index, listener)| match sys::accept(&listener.fd, 0) {
            Ok(connection) => Some(connection),
            Err(error) => {
                let token = listening.tokens.get(index);
                if let Some(token) = token.filter(|_| sys::is_exhausted(&error)) {
                    exhausted.push((*token, listener.fd.as_raw_fd(), error));
                }
                None
            }
        });
        for (token, listener, error) in exhausted {
            self.rest(token, listener, &error);
        }
        connection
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
            let fd = &listening.open[index].fd;
            if let Err(error) = self.epoll.add(fd, libc::EPOLLIN, token) {
                let text = format!("cannot wait for connections: {error}");
                self.say(Some(name), 3, text);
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
        for listener in &listening.open {
            self.epoll.remove(&listener.fd);
        }
    }

    fn pid_file(&self, unit: UnitId, path: &str) -> Option<Pid> {
        // The service may have made it anything, such as a pipe that nobody
        // writes to or a device without an end.
        let file = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY)
            .open(path)
            .ok()?;
        if !file.metadata().ok()?.is_file() {
            return None;
        }
        let mut text = String::new();
        file.take(64).read_to_string(&mut text).ok()?;
        self.daemon_pid(unit, text.trim().parse().ok()?)
    }

    /// A PID from a file or a bus name could be anybody's. Only take a
    /// process that belongs to this unit.
    pub(super) fn daemon_pid(&self, unit: UnitId, pid: Pid) -> Option<Pid> {
        if pid <= 1 {
            return None;
        }
        let name = self.manager.name_of(unit);
        if cgroups::unit_of(pid).as_ref() != Some(name) {
            return None;
        }
        Some(pid)
    }

    /// Starts a process for a unit.
    fn spawn(&mut self, spawn: &Spawn) -> io::Result<Pid> {
        let mounts = child::mount_command(&spawn.task, &self.programs);
        let command = match &spawn.task {
            Task::Run(command) => Some(command),
            _ => mounts.as_ref(),
        };
        let is_program = command.is_some();
        // Only a unit that has all of its files is started at all.
        let mut files = spawn.exec.environment_files.iter();
        if let Some((pattern, _)) = files
            .find(|(pattern, optional)| is_program && !optional && sys::glob(pattern).is_empty())
        {
            let problem = format!("there is no environment file {pattern}");
            return Err(io::Error::other(problem));
        }
        let cgroup = match is_program {
            true => Some(self.join(spawn)?),
            false => None,
        };
        let mut descriptors: Vec<(RawFd, String)> = Vec::new();
        for socket in &spawn.sockets {
            let open = self.sockets.get(socket).map(|socket| &socket.open);
            let open = open.into_iter().flatten();
            descriptors
                .extend(open.map(|listener| (listener.fd.as_raw_fd(), listener.name.clone())));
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
        let mut environment = self.manager.service_environment(&self.environment);
        for name in &spawn.exec.pass_environment {
            if let Ok(value) = std::env::var(name) {
                environment.insert(name.clone(), value);
            }
        }
        let wants_journal = [&spawn.exec.stdout, &spawn.exec.stderr]
            .iter()
            .zip(&spawn.streams[1..])
            .any(|(stream, passed)| {
                passed.is_none()
                    && matches!(stream, Output::Journal | Output::Kmsg | Output::Console)
            });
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
        let name = &spawn.group.name;
        let mut identity = None;
        let mut shared = None;
        if is_program {
            shared = self.share(name, &spawn.exec, &spawn.joins)?;
            let found = Identity::find(name, &spawn.exec, &mut self.dynamic_users);
            if let Ok(found) = &found {
                let removes = spawn.exec.sandbox.remove_ipc;
                let claims = [found.uid(), found.gid].map(|id| Some((id?, removes)));
                self.owners.insert(name.clone(), claims);
            }
            identity = Some(found);
        }
        // Type=simple and idle can run a control command before the main
        // process has even reached credential setup. Only that child waits.
        let credential_pipe = if spawn.exec.credentials.is_empty() {
            None
        } else if spawn.fresh_credentials && is_main && !spawn.report_exec {
            let (read, write) = sys::pipe()?;
            self.credential_readers.insert(name.clone(), read);
            Some(write)
        } else {
            self.credential_readers.remove(name)
        };
        // The first process of a PID namespace is made into it, and the
        // manager's next one is not.
        let sandbox = &spawn.exec.sandbox;
        let home = match is_program && is_main && sandbox.private_pids {
            true => {
                let home = ns::own("pid")?;
                ns::unshare(libc::CLONE_NEWPID)?;
                Some(home)
            }
            false => None,
        };
        let handed = child::Handed {
            credential_pipe,
            cgroup,
            journal: theirs,
            descriptors,
            sockets,
            non_blocking: spawn.non_blocking,
            connection: spawn
                .connection
                .and_then(|connection| self.connections.remove(&connection)),
            environment,
            identity,
            shared,
            notify: spawn.notify.then_some(NOTIFY),
        };

        // SAFETY: this process has one thread, so the child may do anything.
        let forked = sys::check(unsafe { libc::fork() });
        if let (Some(home), false) = (&home, matches!(forked, Ok(0))) {
            ns::enter(home, libc::CLONE_NEWPID)?;
        }
        let pid = forked?;
        if pid == 0 {
            let report_fd = report.as_ref().map(AsRawFd::as_raw_fd);
            let failure = child::run(
                spawn,
                command,
                handed,
                &self.programs,
                self.complain.as_raw_fd(),
                report_fd,
            );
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
        if let Some(id) = spawn.exec.utmp_id.filter(|_| is_program) {
            self.utmp.insert(pid, id);
        }
        if let Some(pipe) = executed {
            let unit = spawn.unit;
            self.add_or_say(Source::Executed { unit, pid, pipe });
        }
        if let (Some(ours), Some(command)) = (ours, command) {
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
        self.prepare_group(spawn.unit, &spawn.group)?;
        let below = resources.subgroup(spawn.role == unit::manager::Role::Main);
        // A cgroup namespace begins at the unit's own group.
        let protect = spawn.exec.sandbox.protect_control_groups;
        let (door, inner) = match below.filter(|_| protect.needs_namespace()) {
            Some(below) => (None, Some(self.cgroups.door(name, Some(below))?)),
            None => (below, None),
        };
        let door = self.cgroups.door(name, door)?;
        let path = self
            .cgroups
            .path(name)
            .filter(|_| resources.delegate.is_some());
        let below = path
            .zip(below)
            .map(|(path, below)| format!("{path}/{below}"));
        let delegated = path.map(str::to_string).into_iter().chain(below).collect();
        Ok(child::Membership {
            path: self.cgroups.path(name).expect("prepared group").to_string(),
            door,
            inner,
            delegated,
        })
    }

    /// Answers once the unit's group is frozen or thawed, at once if it has
    /// none or the kernel is done already.
    fn freeze(&mut self, unit: UnitId, group: &Group, frozen: bool) -> Option<Event> {
        let name = &group.name;
        // What an earlier request waits for may never come now.
        if let Some(token) = self.freezing.remove(name) {
            self.sources.remove(&token);
        }
        // A slice may have only the directories that the units in it made.
        let made = match frozen && name.kind() == Kind::Slice {
            true => self.prepare_group(unit, group),
            false => Ok(()),
        };
        let done = made
            .and_then(|()| self.cgroups.freeze(name, frozen))
            .and_then(|events| {
                let Some(events) = events else {
                    return Ok(true);
                };
                let token = self.add(Source::Freezer {
                    unit,
                    events,
                    frozen,
                })?;
                self.freezing.insert(name.clone(), token);
                Ok(false)
            });
        let result = match done {
            Ok(false) => return None,
            Ok(true) => Ok(()),
            Err(error) => Err(error.to_string()),
        };
        Some(Event::Froze {
            unit,
            frozen,
            result,
        })
    }

    fn prepare_group(&mut self, unit: UnitId, group: &Group) -> io::Result<()> {
        let name = &group.name;
        self.forget_leftover(name);
        if name.kind() != Kind::Slice && !self.groups.contains_key(name) {
            let token = self.add(Source::Group(unit))?;
            self.groups.insert(name.clone(), token);
        }
        self.limit(group)
    }

    /// A process of the unit has no namespace of `kind`, for which `error` is
    /// the reason.
    pub(super) fn without(&mut self, name: &Name, kind: Namespace, error: &io::Error) {
        let Some(id) = self.manager.find(name) else {
            return;
        };
        let settings = match &self.manager.config(id).body {
            Body::Service(service) => kind.settings(&service.exec.sandbox),
            Body::Socket(socket) => kind.settings(&socket.exec.sandbox),
            _ => Vec::new(),
        };
        self.refused(name, settings, error);
    }

    /// The kernel does not do what `settings` of the unit ask for. Each is
    /// said once for a start of the unit, whose processes all go without it.
    fn refused(&mut self, name: &Name, mut settings: Vec<&'static str>, error: &io::Error) {
        if let Some(id) = self.manager.find(name) {
            settings.retain(|setting| self.manager.refused(id, setting));
        }
        if settings.is_empty() {
            return;
        }
        let settings = settings.join(", ");
        let text = format!("settings not applied: {settings} ({error})");
        self.say(Some(name), 4, text);
    }

    /// Makes a unit's group if it has none, and sets its limits.
    fn limit(&mut self, group: &Group) -> io::Result<()> {
        let made = self.cgroups.make(group)?;
        if let Some(error) = made.firewall_error {
            if let Some(id) = self.manager.find(&group.name) {
                self.manager.refused(id, "IPAddressDeny");
                if !group.resources.ip.allow.is_empty() {
                    self.manager.refused(id, "IPAddressAllow");
                }
            }
            self.say(
                Some(&group.name),
                4,
                format!("settings not applied: IPAddressDeny ({error})"),
            );
        }
        if let Some(error) = made.devices_error {
            let mut refused = Vec::new();
            if let Some(id) = self.manager.find(&group.name) {
                if group.resources.devices.policy != DevicePolicy::Auto {
                    self.manager.refused(id, "DevicePolicy");
                    refused.push("DevicePolicy");
                }
                if !group.resources.devices.allow.is_empty() {
                    self.manager.refused(id, "DeviceAllow");
                    refused.push("DeviceAllow");
                }
            }
            if !refused.is_empty() {
                self.say(
                    Some(&group.name),
                    4,
                    format!("settings not applied: {} ({error})", refused.join(", ")),
                );
            }
        }
        if let Some(error) = made.binds_error {
            let binds = &group.resources.binds;
            let lists = [
                ("SocketBindAllow", &binds.allow),
                ("SocketBindDeny", &binds.deny),
            ];
            let set = lists.into_iter().filter(|(_, list)| !list.is_empty());
            self.refused(&group.name, set.map(|(key, _)| key).collect(), &error);
        }
        if let Some(error) = made.interfaces_error {
            self.refused(&group.name, vec!["RestrictNetworkInterfaces"], &error);
        }
        for name in made.missing_interfaces {
            let text = format!("RestrictNetworkInterfaces names no interface there is: {name}");
            self.say(Some(&group.name), 4, text);
        }
        for problem in made.problems {
            self.say(Some(&group.name), 4, problem);
        }
        // Nothing follows from what happens to a slice, or to a unit that ended.
        let Some(token) = self.groups.get(&group.name) else {
            return Ok(());
        };
        if let Some(Source::Leftover(..)) = self.sources.get(token) {
            return Ok(());
        }
        for file in made.watch {
            self.epoll.add(&file, libc::EPOLLPRI, *token)?;
        }
        Ok(())
    }

    /// Says what a unit has used, if that is worth a line in the log.
    fn account(&mut self, name: &Name) {
        let usage = self.cgroups.usage(name, &mut Headroom::default());
        let (cpu, peak) = (usage.cpu.unwrap_or(0), usage.memory_peak.unwrap_or(0));
        let disks = usage.disks.unwrap_or_default();
        let (read, written) = (disks.read_bytes, disks.written_bytes);
        if cpu < SEC && peak < 64 << 20 && read.max(written) < 1 << 20 {
            return;
        }
        let cpu = format_span(cpu / MSEC * MSEC);
        let mut text = format!(
            "used {cpu} of CPU time and up to {} of memory",
            format_size(peak)
        );
        if (read, written) != (0, 0) {
            let [read, written] = [read, written].map(format_size);
            text += &format!(", read {read} from disks and wrote {written}");
        }
        self.say(Some(name), 6, text);
    }
}

fn stamp(name: &Name) -> String {
    format!("{STAMPS}/stamp-{name}")
}
