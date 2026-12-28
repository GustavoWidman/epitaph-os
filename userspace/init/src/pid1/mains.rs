//! The main processes that services name: in `MAINPID=` or `MAINPIDFD=1`, in
//! a PID file, or by owning a bus name. PID 1 did not start them, and often
//! they are not its children, so nothing would tell of their end.

use super::*;

/// A main process that is the child of another, until it ends.
pub(super) struct Watched {
    pid: Pid,
    /// Its place in the event loop, as [`Source::Main`].
    token: u64,
}

/// The process that a message of `uid` to the unit `name` calls its main one,
/// or what is wrong with it. Takes the descriptor of `MAINPIDFD=1`.
pub(super) fn named(
    message: &Notification,
    descriptors: &mut Vec<OwnedFd>,
    name: &Name,
    uid: u32,
) -> Result<Option<Pid>, String> {
    let (pid, process) = if message.main_pidfd {
        let process = match descriptors.len() {
            1 => descriptors.pop(),
            _ => None,
        };
        let process = process.ok_or("MAINPIDFD=1 needs one descriptor")?;
        let pid = cgroups::pid_of(&process).filter(|pid| *pid > 1);
        let pid = pid.ok_or("the descriptor of MAINPIDFD=1 is of no process")?;
        (pid, Some(process))
    } else {
        let Some(pid) = message.main_pid else {
            return Ok(None);
        };
        match sys::pidfd_open(pid) {
            Ok(process) => (pid, Some(process)),
            Err(error) if matches!(error.raw_os_error(), Some(libc::ESRCH | libc::EINVAL)) => {
                return Err(format!("there is no process {pid} to be the main one"));
            }
            // Without a descriptor to spare it is taken at its word.
            Err(_) => (pid, None),
        }
    };
    let is_own = cgroups::unit_of(pid).as_ref() == Some(name);
    // It is alive still, so all this was about it and not about another that
    // has its number since.
    if process.as_ref().is_some_and(sys::has_ended) {
        return Err(format!("process {pid} ended before it became the main one"));
    }
    // Only root gives a service a main process from elsewhere, which the
    // manager would signal in its place.
    if !is_own && uid != 0 {
        return Err(format!(
            "process {pid} is not the unit's to be its main one"
        ));
    }
    Ok(Some(pid))
}

impl Init {
    /// Passes an event to the manager. If it makes a process the main one of
    /// its unit, sees to it that the manager hears of its end.
    pub(super) fn inform(&mut self, event: Event) -> Vec<Action> {
        let named = match &event {
            Event::Notified { unit, message, .. } => message.main_pid.map(|pid| (*unit, pid)),
            Event::PidFile { unit, pid } | Event::MainGuessed { unit, pid } => {
                pid.map(|pid| (*unit, pid))
            }
            Event::BusNamePid { unit, pid } => Some((*unit, *pid)),
            _ => None,
        };
        let actions = self.manager.handle(sys::clock(), event);
        if let Some((unit, pid)) = named {
            if self.manager.main_pid(unit) == Some(pid) {
                self.follow(unit, pid);
            }
        }
        actions
    }

    /// The process of the unit that is a child of PID 1, as a daemon is whose
    /// parent has ended. Nobody can tell which it is if there are several.
    pub(super) fn only_child(&self, unit: UnitId) -> Option<Pid> {
        let name = self.manager.known_name(unit)?;
        let is_child = |pid: &Pid| sys::pidfd_open(*pid).is_ok_and(|it| sys::is_child(&it));
        let mut children = self.cgroups.own_processes(name).into_iter();
        let child = children.find(is_child)?;
        (!children.any(|pid| is_child(&pid))).then_some(child)
    }

    fn follow(&mut self, unit: UnitId, pid: Pid) {
        if self.watched.get(&unit).is_some_and(|main| main.pid == pid) {
            return;
        }
        if let Some(former) = self.watched.remove(&unit) {
            self.sources.remove(&former.token);
        }
        if self.children.get(&pid) == Some(&unit) {
            return;
        }
        match sys::pidfd_open(pid) {
            Ok(process) if self.is_ours(unit, pid, &process) => {}
            Ok(process) => {
                if let Some(token) = self.add_or_say(Source::Main { unit, pid, process }) {
                    self.watched.insert(unit, Watched { pid, token });
                }
            }
            Err(error) if error.raw_os_error() == Some(libc::ESRCH) => self.vanished(unit, pid),
            Err(error) => {
                let name = self.manager.known_name(unit).cloned();
                let text = format!("cannot watch the main process {pid}: {error}");
                self.say(name.as_ref(), 4, text);
            }
        }
    }

    /// Whether the process is a child to reap, which then tells of its end.
    fn is_ours(&mut self, unit: UnitId, pid: Pid, process: &OwnedFd) -> bool {
        sys::is_child(process) && *self.children.entry(pid).or_insert(unit) == unit
    }

    /// The descriptor of a watched main process became readable: it ended.
    pub(super) fn main_ended(&mut self, unit: UnitId, pid: Pid, process: &OwnedFd) {
        if self.watched.get(&unit).is_some_and(|main| main.pid == pid) {
            self.watched.remove(&unit);
        }
        // Its parent may have ended before it.
        if !self.is_ours(unit, pid, process) {
            self.vanished(unit, pid);
        }
    }

    fn vanished(&mut self, unit: UnitId, pid: Pid) {
        self.events.push_back(Event::Vanished { unit, pid });
        // The manager still waited for this one when the group told.
        let name = self.manager.known_name(unit);
        if name.is_some_and(|name| self.cgroups.is_empty(name)) {
            self.events.push_back(Event::Empty { unit });
        }
    }

    /// The unit whose main process an adopted child was.
    pub(super) fn led_by(&self, pid: Pid) -> Option<UnitId> {
        let named = self.events.iter().find_map(|event| match event {
            Event::Notified { unit, message, .. } if message.main_pid == Some(pid) => Some(*unit),
            _ => None,
        });
        named.or_else(|| self.manager.owner(pid))
    }

    /// Sends a signal to a process of a unit. One that is not a child may end
    /// and leave its number to another at any time.
    pub(super) fn kill(&self, unit: UnitId, pid: Pid, signal: i32) -> io::Result<()> {
        let main = self.watched.get(&unit).filter(|main| main.pid == pid);
        match main.and_then(|main| self.sources.get(&main.token)) {
            Some(Source::Main { process, .. }) => sys::signal_process(process, signal),
            _ => sys::kill(pid, signal),
        }
    }

    /// Queues `signal` with `value` for a process of the unit.
    pub(super) fn queue_signal(
        &self,
        unit: UnitId,
        pid: Pid,
        signal: i32,
        value: i32,
    ) -> io::Result<()> {
        let main = self.watched.get(&unit).filter(|main| main.pid == pid);
        match main.and_then(|main| self.sources.get(&main.token)) {
            Some(Source::Main { process, .. }) => sys::queue_to_process(process, signal, value),
            _ => sys::queue(pid, signal, value),
        }
    }
}
