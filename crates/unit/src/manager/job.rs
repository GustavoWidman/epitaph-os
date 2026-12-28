//! Jobs: one change of one unit's state each, run when their ordering lets
//! them.

use super::{Action, Active, Manager, Refusal, State, UnitId};
use crate::config::{Dep, EmergencyAction, JobMode, Load};
use crate::load::Files;
use crate::name::{Kind, Name};
use crate::value::{Usec, INFINITY};

pub type JobId = u32;

/// What a job does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JobKind {
    Start,
    /// Waits for the unit to be active, and fails if nothing makes it.
    VerifyActive,
    Stop,
    Reload,
    /// Reloads the unit if it is active, starts it if not.
    ReloadOrStart,
    /// Stops, then turns into `Start`.
    Restart,
    Nothing,
}

impl JobKind {
    pub fn as_str(self) -> &'static str {
        match self {
            JobKind::Start => "start",
            JobKind::VerifyActive => "verify-active",
            JobKind::Stop => "stop",
            JobKind::Reload => "reload",
            JobKind::ReloadOrStart => "reload-or-start",
            JobKind::Restart => "restart",
            JobKind::Nothing => "nop",
        }
    }

    /// The one job that does what both do, if there is one.
    pub(super) fn merge(self, other: JobKind) -> Option<JobKind> {
        use JobKind::{Reload, ReloadOrStart, Restart, Start, Stop, VerifyActive};
        Some(match (self, other) {
            (a, b) if a == b => a,
            (Stop | JobKind::Nothing, _) | (_, Stop | JobKind::Nothing) => return None,
            (Restart, _) | (_, Restart) => Restart,
            (ReloadOrStart, _) | (_, ReloadOrStart) => ReloadOrStart,
            (Start, Reload) | (Reload, Start) => ReloadOrStart,
            (Start, _) | (_, Start) => Start,
            (Reload, VerifyActive) | (VerifyActive, Reload) => Reload,
            (a, _) => a,
        })
    }

    /// Whether the unit's state already is what the job makes it.
    pub(super) fn is_redundant(self, active: Active) -> bool {
        match self {
            JobKind::Start | JobKind::VerifyActive => active.is_up(),
            JobKind::Stop => active.is_down(),
            JobKind::Nothing => true,
            JobKind::Reload | JobKind::Restart | JobKind::ReloadOrStart => false,
        }
    }

    pub(super) fn is_stop(self) -> bool {
        matches!(self, JobKind::Stop | JobKind::Restart)
    }
}

/// What somebody asks for. The last three depend on where the unit stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Request {
    Start,
    Stop,
    Restart,
    Reload,
    VerifyActive,
    /// Restarts a unit that is up, and leaves one that is down.
    TryRestart,
    /// Reloads a unit that can and restarts one that cannot.
    ReloadOrRestart,
    /// Reloads or restarts a unit that is up, and leaves one that is down.
    ReloadOrTryRestart,
}

/// How a job ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JobResult {
    Done,
    /// Withdrawn explicitly or replaced by another job.
    Canceled,
    Timeout,
    Failed,
    /// A unit it needs did not start.
    Dependency,
    /// The unit cannot do this.
    Skipped,
    Invalid,
    Assert,
    Unsupported,
    Collected,
    Once,
    Frozen,
    Concurrency,
    /// Not an end: the job has to wait some more.
    Again,
}

impl JobResult {
    pub fn as_str(self) -> &'static str {
        match self {
            JobResult::Done => "done",
            JobResult::Canceled => "canceled",
            JobResult::Timeout => "timeout",
            JobResult::Failed => "failed",
            JobResult::Dependency => "dependency",
            JobResult::Skipped => "skipped",
            JobResult::Invalid => "invalid",
            JobResult::Assert => "assert",
            JobResult::Unsupported => "unsupported",
            JobResult::Collected => "collected",
            JobResult::Once => "once",
            JobResult::Frozen => "frozen",
            JobResult::Concurrency => "concurrency",
            JobResult::Again => "waiting",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum JobState {
    Waiting,
    Running,
}

pub(super) struct Job {
    pub unit: UnitId,
    pub kind: JobKind,
    pub state: JobState,
    pub irreversible: bool,
    pub ignore_order: bool,
    /// The log says that it is under way.
    pub announced: bool,
    pub deadline: Option<Usec>,
    /// The clients that wait for it.
    pub clients: Vec<u64>,
    /// Clients that received this job's ID, separate from local waiters.
    pub requesters: Vec<u64>,
    /// What a service that it starts is told of the timer or path that asked
    /// for it.
    pub trigger: Option<Vec<(String, String)>>,
}

impl<F: Files> Manager<F> {
    pub(super) fn request(
        &mut self,
        client: Option<u64>,
        request: Request,
        names: &[Name],
        mode: JobMode,
    ) {
        let mut waiting = false;
        for name in names {
            let before = self.actions.len();
            let unit = self.unit(name);
            let planned = match client {
                Some(_) => self.allow(unit, request, mode),
                None => Ok(()),
            }
            .and_then(|()| self.plan(unit, self.kind_for(unit, request), mode));
            match planned {
                Ok(id) => {
                    if let Some(client) = client {
                        if let Some(job) = self.jobs.get_mut(&id) {
                            job.clients.push(client);
                            waiting = true;
                        }
                    }
                }
                Err(problem) => {
                    self.log_unit(unit, 4, format!("cannot {request:?}: {problem}"));
                    if let Some(client) = client {
                        self.actions.push(Action::Refused {
                            client,
                            name: name.clone(),
                            problem: problem.to_string(),
                        });
                    }
                    self.suspect_new(before);
                }
            }
        }
        if let (Some(client), false) = (client, waiting) {
            self.actions.push(Action::Finished {
                client,
                results: Vec::new(),
            });
        }
    }

    pub(super) fn queue_job(
        &mut self,
        client: u64,
        request: Request,
        name: &Name,
        mode: JobMode,
    ) -> Result<JobId, Refusal> {
        if name.is_template() {
            return Err(Refusal::InvalidArgs(
                "Unit name is missing the instance name.",
            ));
        }
        let unit = self.unit(name);
        // A running unit can still be stopped after its file disappears.
        if request == Request::Stop
            && self.active(unit) == Active::Inactive
            && matches!(self.units[unit].unit.load, Load::NotFound | Load::Bad(_))
        {
            return Err(Refusal::NotLoaded(name.clone()));
        }
        if mode == JobMode::Isolate && request != Request::Start {
            return Err(Refusal::InvalidArgs("Isolate is only valid for start."));
        }
        if mode == JobMode::RestartDependencies && request != Request::Start {
            let text = "--job-mode=restart-dependencies is only valid for start.";
            return Err(Refusal::InvalidArgs(text));
        }
        let kind = self.kind_for(unit, request);
        // Reload-or-restart on a reloadable unit never stops it. Only
        // the start half of reload-or-start needs manual start permission.
        let manual = match (request, kind) {
            (Request::ReloadOrRestart | Request::ReloadOrTryRestart, JobKind::Reload) => {
                Request::Reload
            }
            (Request::ReloadOrRestart, JobKind::Start) => Request::Start,
            _ => request,
        };
        self.allow(unit, manual, mode)?;
        // The bus validates even a no-op. The local try-restart command
        // has always left an absent unit alone.
        if kind == JobKind::Nothing {
            self.validate_load(unit, true)?;
        }
        let canonical = self.name_of(unit);
        // A start can wait for an external device, but the manager has
        // no way to restart one or to stop a perpetual unit.
        if kind.is_stop() && canonical.is_perpetual()
            || kind == JobKind::Restart && canonical.kind() == Kind::Device
        {
            return Err(Refusal::NotApplicable(canonical.clone(), kind));
        }
        let id = self.plan(unit, kind, mode)?;
        let job = self.jobs.get_mut(&id).ok_or(Refusal::NoSuchJob(id))?;
        if !job.requesters.contains(&client) {
            job.requesters.push(client);
        }
        Ok(id)
    }

    /// Whether somebody outside may ask this of a unit.
    fn allow(&self, unit: UnitId, request: Request, mode: JobMode) -> Result<(), Refusal> {
        let config = &self.units[unit].unit;
        let starts = matches!(
            request,
            Request::Start
                | Request::Restart
                | Request::TryRestart
                | Request::ReloadOrRestart
                | Request::ReloadOrTryRestart
        );
        let stops = matches!(
            request,
            Request::Stop
                | Request::Restart
                | Request::TryRestart
                | Request::ReloadOrRestart
                | Request::ReloadOrTryRestart
        );
        if starts && config.refuse_manual_start || stops && config.refuse_manual_stop {
            return Err(Refusal::OnlyByDependency);
        }
        if mode == JobMode::Isolate && !config.allow_isolate {
            return Err(Refusal::NoIsolation);
        }
        Ok(())
    }

    /// Whether any job of `client` is left.
    pub fn is_waiting(&self, client: u64) -> bool {
        self.jobs.values().any(|job| job.clients.contains(&client))
    }

    fn kind_for(&self, unit: UnitId, request: Request) -> JobKind {
        let active = self.active(unit);
        match request {
            Request::Start => JobKind::Start,
            Request::Stop => JobKind::Stop,
            Request::Restart => JobKind::Restart,
            Request::Reload => JobKind::Reload,
            Request::VerifyActive => JobKind::VerifyActive,
            Request::TryRestart | Request::ReloadOrTryRestart
                if active.is_down()
                    || matches!(active, Active::Deactivating | Active::Maintenance) =>
            {
                JobKind::Nothing
            }
            Request::TryRestart => JobKind::Restart,
            Request::ReloadOrRestart if self.can_reload(unit) => {
                if active.is_up() {
                    JobKind::Reload
                } else {
                    JobKind::Start
                }
            }
            Request::ReloadOrTryRestart if self.can_reload(unit) => {
                if active.is_up() {
                    JobKind::Reload
                } else {
                    JobKind::Nothing
                }
            }
            Request::ReloadOrRestart | Request::ReloadOrTryRestart => JobKind::Restart,
        }
    }

    /// Plans a job the manager itself wants, and logs if it cannot be.
    pub(super) fn enqueue(&mut self, unit: UnitId, request: Request, mode: JobMode) -> bool {
        match self.plan(unit, self.kind_for(unit, request), mode) {
            Ok(_) => true,
            Err(problem) => {
                self.log_unit(unit, 4, format!("cannot {request:?}: {problem}"));
                false
            }
        }
    }

    /// Starts a unit that did not come up at the first try. The job that
    /// started it is still there if it was to wait for that, and runs again.
    pub(super) fn start_again(&mut self, unit: UnitId) -> bool {
        let queued = self.enqueue(unit, Request::Start, JobMode::Replace);
        if let Some(id) = self.units[unit].job.filter(|_| queued) {
            self.jobs.get_mut(&id).expect("installed").state = JobState::Waiting;
            self.queue.push_back(id);
        }
        queued
    }

    /// Jobs get numbers when planned, even those later dropped or merged.
    /// Zero means no job in the unit's Job property.
    pub(super) fn next_job_id(&mut self) -> JobId {
        loop {
            self.last_job = self.last_job.wrapping_add(1).max(1);
            if !self.jobs.contains_key(&self.last_job) {
                return self.last_job;
            }
        }
    }

    /// Puts a planned job in place, merging it with the one its unit has.
    pub(super) fn install(
        &mut self,
        id: JobId,
        unit: UnitId,
        kind: JobKind,
        irreversible: bool,
        ignore_order: bool,
    ) -> JobId {
        // A nop (try-restart of an inactive unit) coexists with the
        // ordinary job, even when that job is waiting to start it.
        if kind == JobKind::Nothing {
            if let Some(old) = self.units[unit].nop_job {
                return old;
            }
            self.units[unit].nop_job = Some(id);
        } else if let Some(old) = self.units[unit].job {
            match self.jobs[&old].kind.merge(kind) {
                Some(merged) => {
                    let job = self.jobs.get_mut(&old).expect("installed");
                    let changed = merged != job.kind;
                    // A reload already running may have read the old files.
                    // Run it again under the same job number.
                    if changed || kind == JobKind::Reload {
                        job.kind = merged;
                        job.state = JobState::Waiting;
                        job.announced = false;
                    }
                    job.irreversible |= irreversible;
                    job.ignore_order |= ignore_order;
                    if changed {
                        // What waited for a start need not wait for a restart.
                        self.queue_neighbours(unit);
                    }
                    self.queue.push_back(old);
                    return old;
                }
                None => self.finish_job_alone(old, JobResult::Canceled),
            }
        }
        let config = &self.units[unit].unit;
        let deadline = match config.job_timeout {
            INFINITY => None,
            timeout => Some(self.clock.monotonic.saturating_add(timeout)),
        };
        self.jobs.insert(
            id,
            Job {
                unit,
                kind,
                state: JobState::Waiting,
                irreversible,
                ignore_order,
                announced: false,
                deadline,
                clients: Vec::new(),
                requesters: Vec::new(),
                trigger: None,
            },
        );
        if kind != JobKind::Nothing {
            self.units[unit].job = Some(id);
        }
        self.unit_changed(unit);
        self.actions.push(Action::JobNew { id, unit });
        self.queue.push_back(id);
        id
    }

    pub(super) fn run_jobs(&mut self) {
        self.thaw_for_shutdown();
        while let Some(id) = self.next_job() {
            self.run_job(id);
        }
    }

    /// The next job to look at. Services start once every socket that starts
    /// at the same time is open: whatever they do may send something there,
    /// such as an event of the kernel for udev, which nobody sends again.
    fn next_job(&mut self) -> Option<JobId> {
        while let Some(id) = self.queue.pop_front() {
            if !self.starts_service(id) {
                return Some(id);
            }
            self.held.push_back(id);
        }
        if self.held.is_empty() || self.has_sockets_to_open() {
            return None;
        }
        self.held.pop_front()
    }

    fn starts_service(&self, id: JobId) -> bool {
        self.jobs.get(&id).is_some_and(|job| {
            job.kind == JobKind::Start && matches!(self.units[job.unit].state, State::Service(_))
        })
    }

    /// Whether a socket is about to open. That takes the manager alone, so it
    /// is over soon. One that waits for something else, such as a command of
    /// its own, is not about to.
    fn has_sockets_to_open(&mut self) -> bool {
        let units = &self.units;
        self.opening.retain(|&unit| {
            units.get(unit).is_some_and(|entry| match &entry.state {
                State::Socket(socket) => entry.checking || socket.is_opening(),
                _ => false,
            })
        });
        !self.opening.is_empty()
    }

    fn run_job(&mut self, id: JobId) {
        let Some(job) = self.jobs.get(&id) else {
            return;
        };
        if job.state == JobState::Running || self.blockers(job).next().is_some() {
            return;
        }
        let unit = job.unit;
        let config = &self.units[unit].unit;
        let limit = config.job_running_timeout.unwrap_or(config.job_timeout);
        let now = self.clock.monotonic;
        let job = self.jobs.get_mut(&id).expect("looked up above");
        job.state = JobState::Running;
        if limit != INFINITY {
            let at = now.saturating_add(limit);
            job.deadline = Some(job.deadline.map_or(at, |deadline| deadline.min(at)));
        }
        if job.kind == JobKind::ReloadOrStart {
            let up = self.active(unit).is_up();
            let job = self.jobs.get_mut(&id).expect("looked up above");
            job.kind = if up { JobKind::Reload } else { JobKind::Start };
        }
        let kind = self.jobs[&id].kind;
        let is_socket = matches!(self.units[unit].state, State::Socket(_));
        if kind == JobKind::Start && is_socket && !self.opening.contains(&unit) {
            self.opening.push(unit);
        }
        let result = match kind {
            _ if self.held_by_freezer(unit, kind) => Err(JobResult::Frozen),
            JobKind::Start => self.start(unit),
            JobKind::VerifyActive => match self.active(unit) {
                active if active.is_up() => Err(JobResult::Done),
                Active::Activating => Err(JobResult::Again),
                _ => Err(JobResult::Skipped),
            },
            JobKind::Stop | JobKind::Restart => self.stop(unit),
            JobKind::Reload => self.reload(unit),
            JobKind::ReloadOrStart | JobKind::Nothing => Err(JobResult::Done),
        };
        match result {
            Ok(()) => {}
            Err(JobResult::Again) => {
                // Running it may have ended or replaced it already.
                if let Some(job) = self.jobs.get_mut(&id) {
                    job.state = JobState::Waiting;
                }
            }
            // The unit is where the job was to bring it.
            Err(JobResult::Done) => self.end_job(id, JobResult::Done, true),
            Err(result) => self.finish_job(id, result),
        }
    }

    /// Whether the job would have to run or end processes of a frozen unit,
    /// or start some where a slice keeps them from running.
    fn held_by_freezer(&self, unit: UnitId, kind: JobKind) -> bool {
        let active = self.active(unit);
        let acts = match kind {
            JobKind::Start => !active.is_up(),
            JobKind::Stop | JobKind::Restart => !active.is_down(),
            JobKind::Reload => active.is_up(),
            _ => false,
        };
        acts && self.is_frozen(unit)
    }

    /// The jobs this one is ordered after.
    pub(super) fn blockers<'a>(&'a self, job: &'a Job) -> impl Iterator<Item = JobId> + 'a {
        let ordered = !job.ignore_order && job.kind != JobKind::Nothing;
        let deps: &[Dep] = if ordered {
            &[Dep::After, Dep::Before]
        } else {
            &[]
        };
        deps.iter().flat_map(move |dep| {
            let others = self.edges(job.unit, *dep).iter();
            others.filter_map(move |other| {
                let id = self.units[*other].job?;
                let order = order(job.kind, self.jobs[&id].kind, *dep);
                (order == Order::Second).then_some(id)
            })
        })
    }

    /// Ends a job that a unit's new state settles. Returns whether the change
    /// came without a job that wanted it.
    pub(super) fn job_follows(&mut self, unit: UnitId, after: Active, reloaded: bool) -> bool {
        let Some(id) = self.units[unit].job else {
            return true;
        };
        let job = &self.jobs[&id];
        let failed = match after {
            Active::Failed => JobResult::Failed,
            _ => JobResult::Done,
        };
        if job.state != JobState::Running {
            // It may now be runnable, as one that waits for the unit to end.
            self.queue.push_back(id);
            return match job.kind {
                JobKind::Start | JobKind::VerifyActive => after.is_down(),
                JobKind::Stop => !after.is_down(),
                _ => false,
            };
        }
        match job.kind {
            JobKind::Start | JobKind::VerifyActive => {
                if after.is_up() {
                    self.finish_job(id, JobResult::Done);
                } else if after != Active::Activating {
                    if after.is_down() {
                        self.finish_job(id, failed);
                    }
                    return true;
                }
            }
            JobKind::Reload | JobKind::ReloadOrStart => {
                if after == Active::Active {
                    let result = if reloaded {
                        JobResult::Done
                    } else {
                        JobResult::Failed
                    };
                    self.finish_job(id, result);
                } else if !matches!(after, Active::Activating | Active::Reloading) {
                    if after.is_down() {
                        self.finish_job(id, failed);
                    }
                    return true;
                }
            }
            JobKind::Stop | JobKind::Restart => {
                if after.is_down() {
                    self.finish_job(id, JobResult::Done);
                } else if after != Active::Deactivating {
                    self.finish_job(id, JobResult::Failed);
                    return true;
                }
            }
            JobKind::Nothing => {}
        }
        false
    }

    /// Ends a job, and fails those that needed it to succeed.
    pub(super) fn finish_job(&mut self, id: JobId, result: JobResult) {
        self.end_job(id, result, false);
    }

    /// Ends a job. The log has nothing about one that did `nothing`.
    fn end_job(&mut self, id: JobId, result: JobResult, nothing: bool) {
        let Some(job) = self.jobs.get(&id) else {
            return;
        };
        let unit = job.unit;
        let kind = job.kind;
        if !nothing {
            self.log_job_end(unit, id, kind, result);
        }
        let job = self.jobs.get_mut(&id).expect("looked up above");
        if kind == JobKind::Restart && result == JobResult::Done {
            job.kind = JobKind::Start;
            job.state = JobState::Waiting;
            job.announced = false;
            self.queue_neighbours(unit);
            // Its place in the order was that of a stop.
            self.untangle();
            return;
        }
        self.finish_job_alone(id, result);
        if result == JobResult::Done {
            // Its condition may not have held, or it ran and is over. That is
            // no failure, but `Requisite=` asks for a unit that is up.
            let was_to_be_up = matches!(kind, JobKind::Start | JobKind::Reload);
            if was_to_be_up && !self.active(unit).is_up() {
                self.fail_starts(unit, &[Dep::RequisiteOf]);
            }
        } else {
            match kind {
                JobKind::Start | JobKind::VerifyActive => {
                    self.fail_starts(unit, &[Dep::RequiredBy, Dep::RequisiteOf, Dep::BoundBy]);
                }
                JobKind::Stop => self.fail_starts(unit, &[Dep::ConflictedBy]),
                _ => {}
            }
            if matches!(result, JobResult::Dependency | JobResult::Timeout) {
                self.log_job_failure(unit, kind, result);
                if kind == JobKind::Start && self.active(unit).is_down() {
                    self.start_related(unit, Dep::OnFailure);
                }
            }
        }
    }

    /// Ends the starts of the units that `deps` relate to `unit`.
    fn fail_starts(&mut self, unit: UnitId, deps: &[Dep]) {
        for other in self.related(unit, deps) {
            let starts = |job: &JobId| {
                let kind = self.jobs[job].kind;
                matches!(kind, JobKind::Start | JobKind::VerifyActive)
            };
            if let Some(job) = self.units[other].job.filter(starts) {
                self.finish_job(job, JobResult::Dependency);
            }
        }
    }

    pub(super) fn finish_job_alone(&mut self, id: JobId, result: JobResult) {
        let Some(job) = self.jobs.remove(&id) else {
            return;
        };
        let unit = job.unit;
        if job.kind == JobKind::Nothing {
            self.units[unit].nop_job = None;
        } else {
            self.units[unit].job = None;
            self.units[unit].checking = false;
            self.unwatch_device(unit);
        }
        self.unit_changed(unit);
        self.suspect(unit);
        self.actions.push(Action::JobRemoved {
            id,
            unit,
            result,
            requesters: job.requesters,
        });
        self.reconsider_deferred = true;
        let name = self.name(unit);
        for client in job.clients {
            self.actions.push(Action::Finished {
                client,
                results: vec![(
                    name.clone(),
                    match result {
                        // The local protocol reports an inactive reload as a failure.
                        JobResult::Invalid => JobResult::Failed,
                        other => other,
                    },
                )],
            });
        }
        self.doubts.push_back(unit);
        // Not at once: a job that takes the place of this one is yet to come.
        self.settled.push_back(unit);
        self.queue_neighbours(unit);
    }

    /// Looks again at the jobs that may have waited for this unit's.
    pub(super) fn queue_neighbours(&mut self, unit: UnitId) {
        for other in self.related(unit, &[Dep::Before, Dep::After]) {
            if let Some(job) = self.units[other].job {
                self.queue.push_back(job);
            }
        }
        if let Some(job) = self.units[unit].job {
            self.queue.push_back(job);
        }
    }

    pub(super) fn job_timeout(&mut self, id: JobId) {
        let Some(job) = self.jobs.get(&id) else {
            return;
        };
        let unit = job.unit;
        let action = self.units[unit].unit.job_timeout_action;
        let kind = job.kind.as_str();
        let text = format!("Job {}/{kind} timed out.", self.name_of(unit));
        self.log_unit(unit, 4, text);
        self.finish_job(id, JobResult::Timeout);
        if action != EmergencyAction::None {
            self.emergency(unit, action, "had a job that took too long");
        }
    }
}

/// Which of two jobs goes first.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Order {
    First,
    Second,
    None,
}

/// Where a job of `kind` stands against one of `other`, whose unit is related
/// to its own by `dep`, which is [`Dep::After`] or [`Dep::Before`]. A unit
/// that stops always goes before one that starts; otherwise starting follows
/// the ordering and stopping reverses it.
pub(super) fn order(kind: JobKind, other: JobKind, dep: Dep) -> Order {
    if kind == JobKind::Nothing || other == JobKind::Nothing {
        return Order::None;
    }
    let other_first = match dep {
        // The later unit of the two is this job's.
        Dep::After => !kind.is_stop(),
        _ => other.is_stop(),
    };
    if other_first {
        Order::Second
    } else {
        Order::First
    }
}
