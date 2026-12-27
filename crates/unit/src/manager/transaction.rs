//! Transactions: the jobs one request needs, made consistent before any is
//! put in place.
//!
//! The steps and the choices they make are systemd's. A request's own job is
//! the anchor; a job matters to it if it got there through dependencies that
//! must hold. Only jobs that do not matter may be dropped, to break an
//! ordering cycle or a conflict.

use std::collections::{BTreeMap, HashMap};

use super::job::{order, JobId, JobKind, JobResult, JobState, Order};
use super::{Manager, Refusal, UnitId};
use crate::config::{Dep, JobMode, Load};
use crate::load::Files;

/// A job that may come to be.
struct Planned {
    id: JobId,
    unit: UnitId,
    kind: JobKind,
    gone: bool,
    matters: bool,
    links: Vec<Link>,
}

/// Why a job is there: another one asked for it.
struct Link {
    from: usize,
    matters: bool,
    conflict: bool,
}

#[derive(Default)]
struct Plan {
    jobs: Vec<Planned>,
    of_unit: BTreeMap<UnitId, Vec<usize>>,
}

impl Plan {
    fn jobs_of(&self, unit: UnitId) -> impl Iterator<Item = usize> + '_ {
        self.of_unit
            .get(&unit)
            .into_iter()
            .flatten()
            .copied()
            .filter(|job| !self.jobs[*job].gone)
    }

    fn live(&self) -> impl Iterator<Item = usize> + '_ {
        (0..self.jobs.len()).filter(|job| !self.jobs[*job].gone)
    }

    /// Marks the jobs the anchor, the first one, depends on.
    fn mark_matters(&mut self) {
        for job in &mut self.jobs {
            job.matters = false;
        }
        let mut reached = vec![0];
        self.jobs[0].matters = true;
        while let Some(from) = reached.pop() {
            for job in 0..self.jobs.len() {
                let planned = &self.jobs[job];
                let pulled = !planned.gone
                    && !planned.matters
                    && planned
                        .links
                        .iter()
                        .any(|link| link.from == from && link.matters);
                if pulled {
                    self.jobs[job].matters = true;
                    reached.push(job);
                }
            }
        }
    }

    /// Drops a job, and those that cannot do without it.
    fn drop_job(&mut self, job: usize) {
        let mut doomed = vec![job];
        while let Some(job) = doomed.pop() {
            if std::mem::replace(&mut self.jobs[job].gone, true) {
                continue;
            }
            let links = std::mem::take(&mut self.jobs[job].links);
            doomed.extend(
                links
                    .iter()
                    .filter(|link| link.matters)
                    .map(|link| link.from),
            );
        }
    }

    fn drop_unit(&mut self, unit: UnitId) {
        for job in self.jobs_of(unit).collect::<Vec<_>>() {
            self.drop_job(job);
        }
    }

    /// Drops the jobs that the anchor does not lead to any more, those that
    /// ask for each other included.
    fn collect_garbage(&mut self) {
        let mut asks = vec![Vec::new(); self.jobs.len()];
        for job in self.live() {
            for link in &self.jobs[job].links {
                asks[link.from].push(job);
            }
        }
        let mut kept = vec![false; self.jobs.len()];
        let mut reached = vec![0];
        while let Some(job) = reached.pop() {
            if !self.jobs[job].gone && !std::mem::replace(&mut kept[job], true) {
                reached.append(&mut asks[job]);
            }
        }
        for (job, kept) in self.jobs.iter_mut().zip(kept) {
            job.gone |= !kept;
        }
    }
}

impl<F: Files> Manager<F> {
    /// Plans `kind` for `unit` with everything it entails, and puts the jobs
    /// in place. A merge returns the ID of the job already installed.
    pub(super) fn plan(
        &mut self,
        unit: UnitId,
        kind: JobKind,
        mode: JobMode,
    ) -> Result<JobId, Refusal> {
        self.try_plan(unit, kind, mode, false)
    }

    /// A lenient transaction refuses even to stop a running unit.
    /// Cycles and bad dependencies remain errors even for deferred sockets.
    pub(super) fn try_plan(
        &mut self,
        unit: UnitId,
        kind: JobKind,
        mode: JobMode,
        lenient: bool,
    ) -> Result<JobId, Refusal> {
        let mut plan = Plan::default();
        let alone = matches!(
            mode,
            JobMode::IgnoreDependencies | JobMode::IgnoreRequirements
        );
        self.pull(&mut plan, unit, kind, None, alone)?;
        if mode == JobMode::RestartDependencies && kind == JobKind::Start {
            self.stop_dependents(&mut plan, 0)?;
        }
        if !alone {
            self.pass_on_stops(&mut plan)?;
        }
        if mode == JobMode::Isolate {
            self.isolate(&mut plan);
        }
        plan.mark_matters();
        if lenient || mode == JobMode::Fail {
            for index in 0..plan.jobs.len() {
                let job = &plan.jobs[index];
                if job.gone || job.matters && !lenient {
                    continue;
                }
                let active = self.active(job.unit);
                let stops = job.kind == JobKind::Stop
                    && (active.is_up() || active == super::Active::Activating);
                let clashes = self.units[job.unit]
                    .job
                    .is_some_and(|old| self.jobs[&old].kind.merge(job.kind).is_none());
                if stops || clashes {
                    if job.matters {
                        return Err(Refusal::Destructive(self.name(job.unit), job.kind));
                    }
                    plan.drop_job(index);
                    plan.collect_garbage();
                }
            }
        }
        self.drop_redundant(&mut plan);
        self.break_cycles(&mut plan, mode)?;
        self.merge(&mut plan)?;
        // With one job left for each unit the order may differ.
        self.break_cycles(&mut plan, mode)?;
        self.drop_redundant(&mut plan);
        if plan.jobs[0].gone {
            return Err(Refusal::JobsConflicting("its requirements conflict".into()));
        }
        self.check_installed(&plan, mode)?;

        if matches!(mode, JobMode::Isolate | JobMode::Flush) {
            let stale: Vec<JobId> = self
                .jobs
                .iter()
                .filter(|(_, job)| plan.jobs_of(job.unit).next().is_none())
                .filter(|(_, job)| !self.units[job.unit].unit.ignore_on_isolate)
                .map(|(id, _)| *id)
                .collect();
            for job in stale {
                self.finish_job_alone(job, JobResult::Canceled);
            }
        }
        let irreversible = mode == JobMode::ReplaceIrreversibly;
        let ignore_order = mode == JobMode::IgnoreDependencies;
        // The first job is the anchor. It survives both redundancy
        // passes and takes precedence when several jobs merge.
        let mut install = |index: usize| {
            let job = &plan.jobs[index];
            self.install(job.id, job.unit, job.kind, irreversible, ignore_order)
        };
        let anchor = install(0);
        for job in plan.live().skip(1) {
            install(job);
        }
        Ok(anchor)
    }

    /// Adds a job and, recursively, what it entails.
    fn pull(
        &mut self,
        plan: &mut Plan,
        unit: UnitId,
        kind: JobKind,
        by: Option<Link>,
        alone: bool,
    ) -> Result<(), Refusal> {
        if !matches!(kind, JobKind::Stop | JobKind::Nothing) {
            self.validate_load(unit, by.is_none())?;
        }
        if kind == JobKind::Reload && !self.can_reload(unit) {
            return match by {
                None => Err(Refusal::NotApplicable(self.name(unit), kind)),
                Some(_) => Ok(()),
            };
        }
        let same = plan.jobs_of(unit).find(|job| plan.jobs[*job].kind == kind);
        if let Some(job) = same {
            plan.jobs[job].links.extend(by);
            return Ok(());
        }
        let job = plan.jobs.len();
        plan.jobs.push(Planned {
            id: self.next_job_id(),
            unit,
            kind,
            gone: false,
            matters: false,
            links: by.into_iter().collect(),
        });
        plan.of_unit.entry(unit).or_default().push(job);
        if alone || kind == JobKind::Nothing {
            return Ok(());
        }

        let link = |matters, conflict| {
            Some(Link {
                from: job,
                matters,
                conflict,
            })
        };
        if matches!(kind, JobKind::Start | JobKind::Restart) {
            for other in self.related(unit, &[Dep::Requires, Dep::BindsTo]) {
                let pulled = self.pull(plan, other, JobKind::Start, link(true, false), false);
                pulled.inspect_err(|_| plan.drop_job(job))?;
            }
            for other in self.related(unit, &[Dep::Wants, Dep::Upholds]) {
                if let Err(problem) =
                    self.pull(plan, other, JobKind::Start, link(false, false), false)
                {
                    // It is nobody's problem that a wanted unit is not there,
                    // on purpose or not.
                    if !matches!(self.units[other].unit.load, Load::NotFound | Load::Masked) {
                        self.log_unit(unit, 6, format!("doing without: {problem}"));
                    }
                }
            }
            for other in self.related(unit, &[Dep::Requisite]) {
                let verify = JobKind::VerifyActive;
                let pulled = self.pull(plan, other, verify, link(true, false), false);
                pulled.inspect_err(|_| plan.drop_job(job))?;
            }
            for other in self.related(unit, &[Dep::Conflicts]) {
                let pulled = self.pull(plan, other, JobKind::Stop, link(true, true), false);
                pulled.inspect_err(|_| plan.drop_job(job))?;
            }
            for other in self.related(unit, &[Dep::ConflictedBy]) {
                self.pull(plan, other, JobKind::Stop, link(false, false), false)?;
            }
        }
        if kind.is_stop() {
            self.stop_dependents(plan, job)?;
        }
        if kind == JobKind::Reload {
            for other in self.related(unit, &[Dep::PropagatesReloadTo]) {
                if self.active(other).is_up() {
                    let pulled = self.pull(plan, other, JobKind::Reload, link(false, false), false);
                    if let Err(problem) = pulled {
                        self.log_unit(unit, 4, problem.to_string());
                    }
                }
            }
        }
        Ok(())
    }

    /// Stops what cannot be without the unit of `job`, or restarts it unless
    /// the unit stops for good.
    fn stop_dependents(&mut self, plan: &mut Plan, job: usize) -> Result<(), Refusal> {
        let deps = [
            Dep::RequiredBy,
            Dep::RequisiteOf,
            Dep::BoundBy,
            Dep::ConsistsOf,
        ];
        let Planned { unit, kind, .. } = plan.jobs[job];
        for other in self.related(unit, &deps) {
            let active = self.active(other);
            let ends = active.is_down() || active == super::Active::Deactivating;
            // Restarting leaves alone what is down or on its way there.
            let kind = match kind {
                JobKind::Stop => JobKind::Stop,
                _ if ends => continue,
                _ => JobKind::Restart,
            };
            let link = Link {
                from: job,
                matters: true,
                conflict: false,
            };
            self.pull(plan, other, kind, Some(link), false)?;
        }
        Ok(())
    }

    /// Follows `PropagatesStopTo=` from every unit that is to stop or restart.
    /// A restart does not start the other unit again, unless something in the
    /// plan starts it, so the rest of the plan has to be there first.
    fn pass_on_stops(&mut self, plan: &mut Plan) -> Result<(), Refusal> {
        let mut from = 0;
        while let Some(job) = plan.jobs.get(from) {
            let stops = !job.gone && job.kind.is_stop();
            let others = match stops {
                true => self.related(job.unit, &[Dep::PropagatesStopTo]),
                false => Vec::new(),
            };
            for other in others {
                let has = |test: fn(JobKind) -> bool| {
                    plan.jobs_of(other).any(|job| test(plan.jobs[job].kind))
                };
                let kind = if has(JobKind::is_stop) {
                    continue;
                } else if has(|kind| kind == JobKind::Start) {
                    JobKind::Restart
                } else {
                    JobKind::Stop
                };
                let link = Link {
                    from,
                    matters: true,
                    conflict: false,
                };
                self.pull(plan, other, kind, Some(link), false)?;
            }
            from += 1;
        }
        Ok(())
    }

    pub(super) fn validate_load(&mut self, unit: UnitId, by_name: bool) -> Result<(), Refusal> {
        // Asked for by name: a file that has appeared since counts.
        if by_name && self.units[unit].unit.load == Load::NotFound {
            self.retry_load(unit);
        }
        match &self.units[unit].unit.load {
            Load::Loaded => Ok(()),
            Load::NotFound => Err(Refusal::NoSuchUnit(self.name(unit))),
            Load::Masked => Err(Refusal::Masked(self.name(unit))),
            Load::Bad(problem) => Err(Refusal::BadUnitSetting(self.name(unit), problem.clone())),
        }
    }

    /// Looks for a unit's files again, without disturbing the others.
    pub(super) fn retry_load(&mut self, unit: UnitId) {
        self.loader.rescan();
        let name = self.units[unit].unit.name.clone();
        if !self.loader.exists(&name) {
            return;
        }
        let fresh = self.read(&name);
        self.units[unit].state = super::State::initial(&fresh);
        self.units[unit].unit = fresh;
        self.report_load(unit);
        self.link_existing(unit);
    }

    /// Adds a stop for every unit the plan does not mention. What a socket,
    /// timer or path that stays has started stays too.
    fn isolate(&mut self, plan: &mut Plan) {
        let stays = |unit: UnitId| {
            self.units[unit].unit.ignore_on_isolate || plan.jobs_of(unit).next().is_some()
        };
        let mut stopped = self.units.ids();
        stopped.retain(|&unit| {
            let idle = self.active(unit).is_down() && self.units[unit].job.is_none();
            let triggers = self.related(unit, &[Dep::TriggeredBy]);
            !idle && !stays(unit) && !triggers.into_iter().any(stays)
        });
        for unit in stopped {
            let job = plan.jobs.len();
            plan.jobs.push(Planned {
                id: self.next_job_id(),
                unit,
                kind: JobKind::Stop,
                gone: false,
                matters: false,
                links: vec![Link {
                    from: 0,
                    matters: false,
                    conflict: false,
                }],
            });
            plan.of_unit.entry(unit).or_default().push(job);
        }
    }

    /// Drops the jobs whose units are already where they lead, unless another
    /// job is about to change that.
    fn drop_redundant(&self, plan: &mut Plan) {
        let units: Vec<UnitId> = plan.of_unit.keys().copied().collect();
        for unit in units {
            let redundant = plan.jobs_of(unit).all(|job| {
                let kind = plan.jobs[job].kind;
                job != 0
                    && kind.is_redundant(self.active(unit))
                    && self.units[unit]
                        .job
                        .is_none_or(|old| self.jobs[&old].kind.merge(kind).is_some())
            });
            if redundant {
                for job in plan.jobs_of(unit).collect::<Vec<_>>() {
                    plan.jobs[job].gone = true;
                }
            }
        }
    }

    /// Finds cycles in the order the jobs would run in, and drops a job that
    /// does not matter from each.
    fn break_cycles(&mut self, plan: &mut Plan, mode: JobMode) -> Result<(), Refusal> {
        if mode == JobMode::IgnoreDependencies {
            return Ok(());
        }
        loop {
            plan.collect_garbage();
            let roots = plan.live().map(|job| plan.jobs[job].unit).collect();
            let Some(cycle) = self.find_cycle(plan, roots) else {
                return Ok(());
            };
            let path = self.describe(&cycle);
            let victim = cycle.iter().copied().find(|unit| {
                let mut jobs = plan.jobs_of(*unit).peekable();
                jobs.peek().is_some() && jobs.all(|job| !plan.jobs[job].matters)
            });
            let Some(victim) = victim else {
                return Err(Refusal::OrderIsCyclic(path));
            };
            self.log_unit(
                victim,
                3,
                format!("dropped to break an ordering cycle: {path}"),
            );
            plan.drop_unit(victim);
        }
    }

    /// Drops jobs in place that wait for each other, as they may once the
    /// units' files have changed.
    pub(super) fn untangle(&mut self) {
        loop {
            let roots = self.jobs.values().map(|job| job.unit).collect();
            let Some(cycle) = self.find_cycle(&Plan::default(), roots) else {
                return;
            };
            let waiting = cycle.iter().find_map(|unit| {
                let id = self.units[*unit].job?;
                (self.jobs[&id].state == JobState::Waiting).then_some((*unit, id))
            });
            let Some((unit, id)) = waiting else {
                return;
            };
            let path = self.describe(&cycle);
            self.log_unit(
                unit,
                3,
                format!("dropped to break an ordering cycle: {path}"),
            );
            self.finish_job(id, JobResult::Canceled);
        }
    }

    fn describe(&self, units: &[UnitId]) -> String {
        let names = units
            .iter()
            .map(|unit| self.units[*unit].unit.name.as_str());
        names.collect::<Vec<_>>().join(", ")
    }

    /// The units of one cycle that a unit of `roots` leads to, from its end
    /// back to its start.
    fn find_cycle(&self, plan: &Plan, roots: Vec<UnitId>) -> Option<Vec<UnitId>> {
        #[derive(Clone, Copy, PartialEq)]
        enum Mark {
            OnPath,
            Done,
        }
        let mut marks: HashMap<UnitId, Mark> = HashMap::new();
        for root in roots {
            if marks.contains_key(&root) {
                continue;
            }
            // The path, with the jobs left to follow from each unit on it.
            let mut path = vec![(root, self.jobs_after(plan, root))];
            marks.insert(root, Mark::OnPath);
            while let Some((unit, next)) = path.last_mut() {
                let Some(other) = next.pop() else {
                    marks.insert(*unit, Mark::Done);
                    path.pop();
                    continue;
                };
                match marks.get(&other) {
                    Some(Mark::Done) => {}
                    Some(Mark::OnPath) => {
                        let mut cycle: Vec<UnitId> =
                            path.iter().rev().map(|(unit, _)| *unit).collect();
                        let start = cycle.iter().position(|unit| *unit == other)?;
                        cycle.truncate(start + 1);
                        return Some(cycle);
                    }
                    None => {
                        marks.insert(other, Mark::OnPath);
                        let after = self.jobs_after(plan, other);
                        path.push((other, after));
                    }
                }
            }
        }
        None
    }

    /// The units whose jobs, planned or in place, wait for that of `unit`.
    fn jobs_after(&self, plan: &Plan, unit: UnitId) -> Vec<UnitId> {
        let kind_of = |unit: UnitId| {
            plan.jobs_of(unit)
                .next()
                .map(|job| plan.jobs[job].kind)
                .or_else(|| self.units[unit].job.map(|job| self.jobs[&job].kind))
        };
        let Some(kind) = kind_of(unit) else {
            return Vec::new();
        };
        [Dep::Before, Dep::After]
            .into_iter()
            .flat_map(|dep| self.edges(unit, dep).iter().map(move |other| (dep, *other)))
            .filter(|(dep, other)| {
                kind_of(*other).is_some_and(|other| order(kind, other, *dep) == Order::First)
            })
            .map(|(_, other)| other)
            .collect()
    }

    /// Leaves one job for each unit.
    fn merge(&mut self, plan: &mut Plan) -> Result<(), Refusal> {
        loop {
            let conflict = plan.of_unit.keys().find_map(|&unit| {
                let jobs: Vec<usize> = plan.jobs_of(unit).collect();
                jobs.iter().enumerate().find_map(|(index, &a)| {
                    let clashes =
                        |&&b: &&usize| plan.jobs[a].kind.merge(plan.jobs[b].kind).is_none();
                    jobs[index + 1..].iter().find(clashes).map(|&b| (a, b))
                })
            });
            let Some((a, b)) = conflict else {
                break;
            };
            let loser = match (plan.jobs[a].matters, plan.jobs[b].matters) {
                (true, false) => b,
                (false, true) => a,
                (false, false) => {
                    // A stop that a conflict asks for wins over a start that
                    // is only wanted.
                    let stops = |job: usize| {
                        plan.jobs[job].kind == JobKind::Stop
                            && plan.jobs[job].links.iter().any(|link| link.conflict)
                    };
                    if stops(a) {
                        b
                    } else {
                        a
                    }
                }
                (true, true) => {
                    let name = &self.units[plan.jobs[a].unit].unit.name;
                    return Err(Refusal::JobsConflicting(format!(
                        "{name} would have to start and stop"
                    )));
                }
            };
            let unit = plan.jobs[loser].unit;
            let kind = plan.jobs[loser].kind.as_str();
            self.log_unit(
                unit,
                6,
                format!("{kind} dropped, it conflicts with another job"),
            );
            plan.drop_job(loser);
            plan.collect_garbage();
        }
        // The job that each one went into.
        let mut heirs: Vec<usize> = (0..plan.jobs.len()).collect();
        let groups: Vec<Vec<usize>> = plan.of_unit.values().cloned().collect();
        for jobs in groups {
            let live: Vec<usize> = jobs
                .into_iter()
                .filter(|job| !plan.jobs[*job].gone)
                .collect();
            let Some((first, rest)) = live.split_first() else {
                continue;
            };
            for job in rest {
                let merged = plan.jobs[*first]
                    .kind
                    .merge(plan.jobs[*job].kind)
                    .ok_or_else(|| Refusal::JobsConflicting("its requirements conflict".into()))?;
                let other = &mut plan.jobs[*job];
                other.gone = true;
                let (matters, links) = (other.matters, std::mem::take(&mut other.links));
                let heir = &mut plan.jobs[*first];
                heir.kind = merged;
                heir.matters |= matters;
                heir.links.extend(links);
                heirs[*job] = *first;
            }
        }
        // What a job asked for is still asked for.
        for link in plan.jobs.iter_mut().flat_map(|job| &mut job.links) {
            link.from = heirs[link.from];
        }
        Ok(())
    }

    /// Refuses a plan that would replace a job that must run.
    fn check_installed(&self, plan: &Plan, mode: JobMode) -> Result<(), Refusal> {
        for job in plan.live() {
            let planned = &plan.jobs[job];
            if planned.kind == JobKind::Nothing {
                continue;
            }
            let Some(old) = self.units[planned.unit].job.map(|old| &self.jobs[&old]) else {
                continue;
            };
            let clashes = old.kind.merge(planned.kind).is_none();
            if clashes && (mode == JobMode::Fail || old.irreversible) {
                let name = &self.units[planned.unit].unit.name;
                return Err(Refusal::Destructive(name.clone(), old.kind));
            }
        }
        Ok(())
    }
}
