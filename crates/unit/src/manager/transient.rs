//! Loading pending unit files, client references and the lifetime of
//! transient units. The supervisor owns the files after each event.

use std::collections::{BTreeSet, HashSet};

use super::bus::{Settings, Transient};
use super::{Action, Active, Event, JobId, Manager, Refusal, Request, State};
use crate::config::{Body, JobMode, Load, Unit};
use crate::load::Files;
use crate::name::Name;

impl<F: Files> Manager<F> {
    pub(super) fn start_transient(
        &mut self,
        client: u64,
        units: Vec<Transient>,
        mode: JobMode,
    ) -> Result<JobId, Refusal> {
        let main = units
            .last()
            .ok_or(Refusal::InvalidArgs("Missing main unit."))?
            .name
            .clone();
        self.loader.refresh();
        let mut names = HashSet::new();
        for unit in &units {
            let name = &unit.name;
            // A missing dependency or a slice without a file can already
            // have an entry. Keep its identity and the edges pointing at it.
            if !names.insert(name)
                || self.loader.exists(name)
                || self.find(name).is_some_and(|id| {
                    let entry = &self.units[id];
                    entry.job.is_some()
                        || entry.nop_job.is_some()
                        || entry.unit.source.is_some()
                        || self.active(id) != Active::Inactive
                        || entry.unit.name != *name
                        || !matches!(entry.unit.load, Load::Loaded | Load::NotFound)
                })
            {
                return Err(Refusal::Exists(name.clone()));
            }
        }
        let mut load = Vec::new();
        let mut files = Vec::new();
        for unit in units {
            load.push((unit.name, unit.add_ref, unit.processes, unit.streams));
            files.push(unit.file);
        }
        self.loader.stage(files);
        // Register all the auxiliaries before following edges. An earlier
        // auxiliary can itself depend on a later one or on the main unit.
        let mut existing = Vec::new();
        let mut pending = Vec::new();
        for (name, add_ref, processes, streams) in load {
            let new = self.fresh.len();
            let id = self.add(&name);
            pending.push((id, processes, streams));
            if self.fresh.len() == new {
                existing.push(id);
            }
            if add_ref {
                let count = self.references.entry((id, client)).or_default();
                *count = count.saturating_add(1);
            }
        }
        for id in existing {
            self.retry_load(id);
        }
        for (id, processes, streams) in pending {
            match &mut self.units[id].state {
                State::Scope(scope) => scope.pending = processes,
                State::Service(service) => service.streams = streams,
                _ => {}
            }
        }
        self.link_new();
        self.write_staged();
        self.queue_job(client, Request::Start, &main, mode)
    }

    fn write_staged(&mut self) {
        self.actions.extend(
            self.loader
                .stage(Vec::new())
                .into_iter()
                .map(Action::WriteUnit),
        );
    }

    pub(super) fn apply_settings(&mut self, settings: Settings) -> Result<(), Refusal> {
        let id = self.unit(&settings.name);
        self.validate_load(id, true)?;
        if settings.files.is_empty() {
            return Ok(());
        }
        self.loader.stage(settings.files);
        let fresh = self.read(&settings.name);
        if fresh.load != Load::Loaded {
            self.loader.stage(Vec::new());
            return Err(Refusal::LoadFailed(format!(
                "Cannot reload {}.",
                settings.name
            )));
        }
        self.write_staged();
        // Do not switch the running service's command list or dependencies
        // because someone also edited the fragment on disk.
        let unit = &mut self.units[id].unit;
        unit.resources = fresh.resources;
        unit.drop_ins = fresh.drop_ins;
        unit.notices = fresh.notices;
        self.unit_changed(id);
        self.actions.push(Action::Limit(Box::new(self.group(id))));
        if !self.active(id).is_down() && self.units[id].unit.can_set_managed_oom() {
            self.actions.push(Action::ManagedOomUpdate(id));
        }
        Ok(())
    }

    pub(super) fn reference(&mut self, client: u64, name: &Name, add: bool) -> Result<(), Refusal> {
        let id = self.unit(name);
        self.validate_load(id, true)?;
        let key = (id, client);
        if add {
            let count = self.references.entry(key).or_default();
            *count = count
                .checked_add(1)
                .ok_or(Refusal::InvalidArgs("Too many references."))?;
        } else {
            let count = self
                .references
                .get_mut(&key)
                .ok_or(Refusal::NotReferenced)?;
            *count -= 1;
            if *count == 0 {
                self.references.remove(&key);
            }
        }
        Ok(())
    }

    pub(super) fn collect_transient(&mut self) {
        if self.transient.is_empty() {
            return;
        }
        let mut dead = BTreeSet::new();
        for &id in &self.transient {
            let active = self.active(id);
            let entry = &mut self.units[id];
            if entry.job.is_some() || entry.nop_job.is_some() || !active.is_down() {
                continue;
            }
            // An automatic restart is still activating, and an explicit
            // restart still has a job. A reference can keep the final
            // status readable without keeping the client's pipes open.
            if let State::Service(service) = &mut entry.state {
                service.streams = Default::default();
            }
            if active == Active::Inactive || entry.unit.collect_failed {
                dead.insert(id);
            }
        }
        for &(id, _) in self.references.keys() {
            dead.remove(&id);
        }
        if dead.is_empty() {
            return;
        }

        // Follow the dependencies that were declared, not their inverse
        // edges. A cycle of dead auxiliary units cannot keep itself alive.
        let mut live: Vec<_> = self
            .names
            .values()
            .copied()
            .filter(|id| !dead.contains(id))
            .collect();
        while let Some(id) = live.pop() {
            for dep in self.config(id).deps.values().flatten() {
                if let Some(other) = self.find(dep) {
                    if dead.remove(&other) {
                        live.push(other);
                    }
                }
            }
        }
        for id in dead {
            self.transient.remove(&id);
            self.actions.push(Action::RemoveTransient(self.name(id)));
            self.forget(id);
        }
    }

    /// Keep the final state through delivery of this turn's signals. A late
    /// process or cgroup event must never address a new unit of the same name.
    pub(super) fn clear_retired(&mut self, event: &Event) {
        // An event from outside comes after all that the last one asked for
        // is done, so nothing needs even the name any more.
        if !event.is_answer() {
            for id in self.retired.drain(..) {
                self.units.remove(id);
            }
        }
        for &id in &self.retired {
            let entry = &mut self.units[id];
            entry.unit = Unit::failed(entry.unit.name.clone(), Load::NotFound);
            entry.unit.body = Body::Plain;
            entry.state = State::Plain { up: false };
            entry.doubt_at = None;
            entry.invocation.clear();
        }
    }
}
