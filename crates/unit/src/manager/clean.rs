//! What a unit that is down left behind, removed on request: its directories
//! and the descriptors the manager holds for it.

use std::rc::Rc;

use super::{Action, Active, Manager, Refusal, Role, SpawnWith, Task, UnitId};
use crate::config::exec::{DirectoryKind, Exec};
use crate::config::{Body, Load};
use crate::load::Files;
use crate::name::Name;

/// Something of a unit's that outlives its processes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Resource {
    Directories(DirectoryKind),
    /// The descriptors of `FileDescriptorStoreMax=`.
    Descriptors,
}

impl Resource {
    pub fn as_str(self) -> &'static str {
        match self {
            Resource::Directories(DirectoryKind::Runtime) => "runtime",
            Resource::Directories(DirectoryKind::State) => "state",
            Resource::Directories(DirectoryKind::Cache) => "cache",
            Resource::Directories(DirectoryKind::Logs) => "logs",
            Resource::Directories(DirectoryKind::Configuration) => "configuration",
            Resource::Descriptors => "fdstore",
        }
    }

    fn all() -> impl Iterator<Item = Resource> {
        let directories = DirectoryKind::ALL.into_iter().map(Resource::Directories);
        directories.chain([Resource::Descriptors])
    }

    /// What a word of `CleanUnit` stands for, if it is one.
    pub fn parse(word: &str) -> Option<Vec<Resource>> {
        let named = |resource: &Resource| word == "all" || word == resource.as_str();
        let found: Vec<Resource> = Resource::all().filter(named).collect();
        (!found.is_empty()).then_some(found)
    }
}

/// Every path at which the directories of `kind` may be, with their links.
fn paths(exec: &Exec, kind: DirectoryKind) -> Vec<String> {
    let root = kind.root();
    let mut paths = Vec::new();
    for directory in &exec.directories[kind as usize].list {
        paths.push(format!("{root}/{}", directory.path));
        // Where a service with a dynamic user has them.
        if kind != DirectoryKind::Configuration {
            paths.push(format!("{root}/private/{}", directory.path));
        }
        paths.extend(directory.links.iter().map(|link| format!("{root}/{link}")));
    }
    paths
}

impl<F: Files> Manager<F> {
    /// What `CleanUnit` can remove for the unit.
    pub(super) fn cleanable(&self, unit: UnitId) -> Vec<Resource> {
        let config = &self.units[unit].unit;
        let (exec, stores) = match &config.body {
            _ if config.load != Load::Loaded => return Vec::new(),
            Body::Service(service) => (&service.exec, service.fd_store_max > 0),
            Body::Socket(socket) => (&socket.exec, false),
            _ => return Vec::new(),
        };
        let has = |resource: &Resource| match resource {
            Resource::Directories(kind) => !exec.directories[*kind as usize].list.is_empty(),
            Resource::Descriptors => stores,
        };
        Resource::all().filter(has).collect()
    }

    pub(super) fn clean_unit(&mut self, name: &Name, what: &[Resource]) -> Result<(), Refusal> {
        let unit = self.ask(name);
        self.validate_load(unit, true)?;
        let body = &self.units[unit].unit.body;
        if !matches!(
            body,
            Body::Service(_) | Body::Socket(_) | Body::Mount(_) | Body::Swap(_)
        ) {
            return Err(Refusal::CannotClean(name.clone()));
        }
        if what.is_empty() {
            return Err(Refusal::NothingToClean);
        }
        if self.units[unit].job.is_some() || self.active(unit) != Active::Inactive {
            return Err(Refusal::UnitBusy);
        }
        let found = self.cleanable(unit);
        let wanted = |resource: &Resource| found.contains(resource) && what.contains(resource);
        if !Resource::all().any(|resource| wanted(&resource)) {
            return Err(Refusal::NothingToClean);
        }
        if wanted(&Resource::Descriptors) {
            let name = self.name(unit);
            self.actions.push(Action::ForgetDescriptors { name });
        }
        let exec = match &self.units[unit].unit.body {
            Body::Service(service) => &service.exec,
            Body::Socket(socket) => &socket.exec,
            _ => return Ok(()),
        };
        let paths: Vec<String> = DirectoryKind::ALL
            .into_iter()
            .filter(|kind| wanted(&Resource::Directories(*kind)))
            .flat_map(|kind| paths(exec, kind))
            .collect();
        if paths.is_empty() {
            return Ok(());
        }
        match &self.units[unit].unit.body {
            Body::Service(_) => self.service_clean(unit),
            _ => self.socket_clean(unit),
        }
        // There may be a lot to remove, which PID 1 does not wait for.
        let exec = Rc::new(Exec::default());
        let task = Task::Remove { paths };
        self.spawn(unit, Role::Control, task, exec, SpawnWith::default());
        Ok(())
    }
}
