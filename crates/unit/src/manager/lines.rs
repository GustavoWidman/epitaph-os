//! What the log says of units and their jobs: systemd's own words, at its
//! priorities and with the fields that tools filter by.

use super::{JobKind, JobResult, Manager, UnitId};
use crate::config::service::Type;
use crate::config::{Body, Condition};
use crate::load::Files;
use crate::name::{Kind, Name};
use crate::value::{boolean, exit_name, Exit};

/// A line of the manager's own.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Line {
    pub unit: Option<Name>,
    pub priority: u8,
    /// With the name of the unit before it, unless it is about a job.
    pub text: String,
    /// The console gets it with `ShowStatus=`.
    pub status: bool,
    /// What the journal has beside the text.
    pub fields: Vec<(&'static str, String)>,
}

impl Line {
    pub fn new(unit: Option<Name>, priority: u8, text: impl Into<String>) -> Line {
        let text = match &unit {
            Some(unit) => format!("{unit}: {}", text.into()),
            None => text.into(),
        };
        Line {
            unit,
            priority,
            text,
            status: true,
            fields: Vec::new(),
        }
    }
}

/// The least important priority of the lines that the console gets, from
/// `ShowStatus=` of `system.conf`, which `systemd.show_status` on the
/// kernel's command line overrides. Without either only errors are for it.
pub fn show_status(system_conf: &str, command_line: &str) -> u8 {
    let (assignments, _) = crate::file::parse(system_conf);
    let configured = assignments
        .iter()
        .filter(|setting| setting.section == "Manager" && setting.key == "ShowStatus")
        .map(|setting| setting.value.as_str());
    let forced = command_line
        .split_whitespace()
        .filter_map(|word| word.strip_prefix("systemd.show_status"))
        .filter_map(|rest| match rest {
            "" => Some("yes"),
            _ => rest.strip_prefix('='),
        });
    let level = |value: &str| match value {
        "error" | "auto" => Some(ERROR),
        _ => boolean(value).map(|on| if on { INFO } else { 0 }),
    };
    configured
        .chain(forced)
        .filter_map(level)
        .next_back()
        .unwrap_or(ERROR)
}

/// `MESSAGE_ID=` of each kind of line, from `sd-messages.h`.
mod id {
    pub const STARTING: &str = "7d4958e842da4a758f6c1cdc7b36dcc5";
    pub const STARTED: &str = "39f53479d3a045ac8e11786248231fbf";
    pub const FAILED: &str = "be02cf6855d2428ba40df7e9d022f03d";
    pub const STOPPING: &str = "de5b426a63be47a7b6ac3eaac82e2f6f";
    pub const STOPPED: &str = "9d1aaa27d60140bd96365438aad20286";
    pub const RELOADING: &str = "d34d037fff1847e6ae669a370e694725";
    pub const RELOADED: &str = "7b05ebc668384222baa8881179cfda54";
    pub const RESTART: &str = "5eb03494b6584870a536b337290809b3";
    pub const SUCCESS: &str = "7ad2d189f7e94e70a38c781354912448";
    pub const SKIPPED: &str = "0e4284a0caca4bfc81c0bb6786972673";
    pub const FAILURE: &str = "d9b373ed55a64feb8242e02dbe79a49c";
    pub const EXITED: &str = "98e322203f7a4ed290d09fe03c09fe15";
}

const ERROR: u8 = 3;
const WARNING: u8 = 4;
const NOTICE: u8 = 5;
const INFO: u8 = 6;
const DEBUG: u8 = 7;

/// The line for a job that is under way. `{}` is the unit's description.
fn beginning(kind: Kind, job: JobKind) -> &'static str {
    match (job, kind) {
        (JobKind::Reload, _) => "Reloading {}...",
        (JobKind::Stop | JobKind::Restart, Kind::Mount) => "Unmounting {}...",
        (JobKind::Stop | JobKind::Restart, Kind::Swap) => "Deactivating swap {}...",
        (JobKind::Stop | JobKind::Restart, _) => "Stopping {}...",
        (_, Kind::Device) => "Expecting device {}...",
        (_, Kind::Mount) => "Mounting {}...",
        (_, Kind::Swap) => "Activating swap {}...",
        _ => "Starting {}...",
    }
}

/// The line for a job that ended, if that is worth one.
fn end(kind: Kind, oneshot: bool, job: JobKind, result: JobResult) -> Option<&'static str> {
    use JobResult::{
        Assert, Collected, Concurrency, Dependency, Done, Failed, Frozen, Once, Skipped, Timeout,
        Unsupported,
    };
    Some(match job {
        JobKind::Start => match (result, kind) {
            (Done, Kind::Service) if oneshot => "Finished {}.",
            (Done, Kind::Mount) => "Mounted {}.",
            (Failed, Kind::Mount) => "Failed to mount {}.",
            (Timeout, Kind::Mount) => "Timed out mounting {}.",
            (Done, Kind::Swap) => "Activated swap {}.",
            (Failed, Kind::Swap) => "Failed to activate swap {}.",
            (Timeout, Kind::Swap) => "Timed out activating swap {}.",
            (Done, Kind::Socket) => "Listening on {}.",
            (Failed, Kind::Socket) => "Failed to listen on {}.",
            (Done, Kind::Device) => "Found device {}.",
            (Timeout, Kind::Device) => "Timed out waiting for device {}.",
            (Done, Kind::Target) => "Reached target {}.",
            (Done, Kind::Slice) => "Created slice {}.",
            (Done, _) => "Started {}.",
            (Timeout, _) => "Timed out starting {}.",
            (Failed, _) => "Failed to start {}.",
            (Dependency, _) => "Dependency failed for {}.",
            (Assert, _) => "Assertion failed for {}.",
            (Unsupported, _) => "Starting of {} unsupported.",
            (Collected, _) => "Unnecessary job was removed for {}.",
            (Once, _) => "Unit {} has been started before and cannot be started again.",
            (Frozen, _) => "Cannot start frozen unit {}.",
            (Concurrency, _) => "Hard concurrency limit hit for slice of unit {}.",
            _ => return None,
        },
        JobKind::Stop | JobKind::Restart => match (result, kind) {
            (Done, Kind::Mount) => "Unmounted {}.",
            (Failed, Kind::Mount) => "Failed unmounting {}.",
            (Timeout, Kind::Mount) => "Timed out unmounting {}.",
            (Done, Kind::Swap) => "Deactivated swap {}.",
            (Failed, Kind::Swap) => "Failed deactivating swap {}.",
            (Timeout, Kind::Swap) => "Timed out deactivating swap {}.",
            (Done, Kind::Socket) => "Closed {}.",
            (Failed, Kind::Socket) => "Failed stopping {}.",
            (Done, Kind::Target) => "Stopped target {}.",
            (Done, Kind::Slice) => "Removed slice {}.",
            (Done, _) => "Stopped {}.",
            (Failed, _) => "Stopped {} with error.",
            (Timeout, _) => "Timed out stopping {}.",
            (Frozen, _) => "Cannot stop frozen unit {}.",
            _ => return None,
        },
        JobKind::Reload => match result {
            Done => "Reloaded {}.",
            Failed => "Reload failed for {}.",
            Timeout => "Timed out reloading {}.",
            Frozen => "Cannot reload frozen unit {}.",
            _ => return None,
        },
        JobKind::VerifyActive if result == Skipped => "{} is inactive.",
        _ => return None,
    })
}

fn priority(result: JobResult) -> u8 {
    match result {
        JobResult::Timeout
        | JobResult::Failed
        | JobResult::Once
        | JobResult::Frozen
        | JobResult::Concurrency => ERROR,
        JobResult::Dependency | JobResult::Assert | JobResult::Unsupported => WARNING,
        JobResult::Skipped => NOTICE,
        _ => INFO,
    }
}

impl<F: Files> Manager<F> {
    pub(super) fn say(&mut self, line: Line) {
        self.actions.push(super::Action::Log(line));
    }

    pub(super) fn log(&mut self, unit: Option<Name>, priority: u8, text: impl Into<String>) {
        self.say(Line::new(unit, priority, text));
    }

    pub(super) fn log_unit(&mut self, unit: UnitId, priority: u8, text: impl Into<String>) {
        let line = Line::new(Some(self.name(unit)), priority, text);
        self.say(self.of_run(unit, line));
    }

    /// Adds which run of the unit a line is about.
    fn of_run(&self, unit: UnitId, mut line: Line) -> Line {
        let run = &self.units[unit].invocation;
        if !run.is_empty() {
            line.fields.push(("INVOCATION_ID", run.clone()));
        }
        line
    }

    /// Says how a run of a unit ended, or a part of it. Only what goes wrong
    /// is for the console.
    fn log_result(
        &mut self,
        unit: UnitId,
        priority: u8,
        text: String,
        fields: Vec<(&'static str, String)>,
    ) {
        let mut line = Line::new(Some(self.name(unit)), priority, text);
        line.status = priority < INFO;
        line.fields = fields;
        self.say(self.of_run(unit, line));
    }

    fn log_job(
        &mut self,
        unit: UnitId,
        priority: u8,
        text: String,
        status: bool,
        fields: Vec<(&'static str, String)>,
    ) {
        let line = Line {
            unit: Some(self.name(unit)),
            priority,
            text,
            status,
            fields,
        };
        self.say(self.of_run(unit, line));
    }

    /// Says that the job of a unit is under way, once something runs for it.
    /// One that is over by then only gets the line for its end.
    pub(super) fn announce_job(&mut self, unit: UnitId) {
        let Some(id) = self.units.get(unit).and_then(|entry| entry.job) else {
            return;
        };
        let job = self.jobs.get_mut(&id).expect("a unit's job exists");
        if job.announced || job.state != super::job::JobState::Running {
            return;
        }
        let (kind, message) = match job.kind {
            JobKind::Start => (JobKind::Start, id::STARTING),
            JobKind::Stop | JobKind::Restart => (JobKind::Stop, id::STOPPING),
            JobKind::Reload => (JobKind::Reload, id::RELOADING),
            JobKind::VerifyActive | JobKind::ReloadOrStart | JobKind::Nothing => return,
        };
        job.announced = true;
        let text = beginning(self.name_of(unit).kind(), kind);
        let text = text.replacen("{}", &self.units[unit].unit.description, 1);
        let fields = vec![
            ("JOB_ID", id.to_string()),
            ("JOB_TYPE", kind.as_str().to_string()),
            ("MESSAGE_ID", message.to_string()),
        ];
        self.log_job(unit, INFO, text, kind != JobKind::Reload, fields);
    }

    /// Says how a job ended.
    pub(super) fn log_job_end(
        &mut self,
        unit: UnitId,
        id: super::JobId,
        job: JobKind,
        result: JobResult,
    ) {
        let entry = &self.units[unit];
        // With systemd nothing has to start a unit that is always there, nor
        // stop a service that waits to be started again by itself.
        let unseen = match &entry.state {
            super::State::Service(service) => job == JobKind::Restart && service.will_restart(),
            _ => entry.unit.name.is_perpetual() && result == JobResult::Done,
        };
        if unseen {
            return;
        }
        let description = &entry.unit.description;
        let started = job == JobKind::Start && result == JobResult::Done;
        let skips = started && entry.conditions == Some(false);
        let unmet = entry.unmet.as_ref().filter(|_| skips);
        let oneshot =
            matches!(&entry.unit.body, Body::Service(service) if service.kind == Type::Oneshot);
        let text = match (unmet, end(entry.unit.name.kind(), oneshot, job, result)) {
            (Some(condition), _) => skipped(description, condition),
            // A command of ExecCondition= said no.
            _ if skips => format!("Condition check resulted in {description} being skipped."),
            (None, Some(text)) => text.replacen("{}", description, 1),
            (None, None) => return,
        };
        let status = !skips && job != JobKind::Reload;
        let message = match job {
            JobKind::Start if result == JobResult::Done => Some(id::STARTED),
            JobKind::Start => Some(id::FAILED),
            JobKind::Reload => Some(id::RELOADED),
            JobKind::Stop | JobKind::Restart => Some(id::STOPPED),
            _ => None,
        };
        let mut fields = vec![
            ("JOB_ID", id.to_string()),
            ("JOB_TYPE", job.as_str().to_string()),
            ("JOB_RESULT", result.as_str().to_string()),
        ];
        fields.extend(message.map(|message| ("MESSAGE_ID", message.to_string())));
        self.log_job(unit, priority(result), text, status, fields);
    }

    /// Says that what needs a unit is let down by the end of its job.
    pub(super) fn log_job_failure(&mut self, unit: UnitId, job: JobKind, result: JobResult) {
        let name = self.name(unit);
        let (job, result) = (job.as_str(), result.as_str());
        let text = format!("Job {name}/{job} failed with result '{result}'.");
        let fields = vec![
            ("JOB_TYPE", job.to_string()),
            ("JOB_RESULT", result.to_string()),
        ];
        self.log_result(unit, NOTICE, text, fields);
    }

    /// Says what became of a unit that is down. `result` is that of its
    /// `Result` property.
    pub(super) fn log_end(&mut self, unit: UnitId, result: &'static str) {
        let (priority, text, message) = match result {
            "success" => (INFO, "Deactivated successfully.".to_string(), id::SUCCESS),
            "exec-condition" => (INFO, format!("Skipped due to '{result}'."), id::SKIPPED),
            _ => (
                WARNING,
                format!("Failed with result '{result}'."),
                id::FAILURE,
            ),
        };
        let mut fields = vec![("MESSAGE_ID", message.to_string())];
        if result != "success" {
            fields.push(("UNIT_RESULT", result.to_string()));
        }
        self.log_result(unit, priority, text, fields);
    }

    /// Says how a process of a unit ended. `command` is the setting that it
    /// came from.
    pub(super) fn log_exit(
        &mut self,
        unit: UnitId,
        process: &str,
        command: &'static str,
        exit: Exit,
        good: bool,
    ) {
        let priority = match exit {
            _ if good => DEBUG,
            Exit::Status(_) => NOTICE,
            Exit::Signal { .. } => WARNING,
        };
        // That is every process that ends well.
        if !self.logs(priority) && good {
            return;
        }
        let (number, name) = match exit {
            Exit::Status(status) => (status, exit_name(status).unwrap_or("n/a").to_string()),
            Exit::Signal { signal, .. } => (signal, exit.status()),
        };
        let code = exit.code();
        let success = if good { " (success)" } else { "" };
        let text = format!("{process} exited, code={code}, status={number}/{name}{success}");
        let fields = vec![
            ("MESSAGE_ID", id::EXITED.to_string()),
            ("EXIT_CODE", code.to_string()),
            ("EXIT_STATUS", number.to_string()),
            ("COMMAND", command.to_string()),
        ];
        self.log_result(unit, priority, text, fields);
    }

    pub(super) fn log_restart(&mut self, unit: UnitId, count: u32) {
        let text = format!("Scheduled restart job, restart counter is at {count}.");
        let fields = vec![
            ("MESSAGE_ID", id::RESTART.to_string()),
            ("N_RESTARTS", count.to_string()),
        ];
        self.log_result(unit, INFO, text, fields);
    }
}

/// Why a unit was not started after all.
fn skipped(description: &str, condition: &Condition) -> String {
    if condition.triggering {
        return format!("{description} skipped, no trigger condition checks were met.");
    }
    let Condition { test, argument, .. } = condition;
    let not = if condition.negated { "!" } else { "" };
    format!("{description} skipped, unmet condition check Condition{test}={not}{argument}")
}
