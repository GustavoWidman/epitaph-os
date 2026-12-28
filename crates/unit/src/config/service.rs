//! `[Service]`: `systemd.service(5)` and the killing of `systemd.kill(5)`.

use super::exec::{commands, Command, Exec, Preserve};
use super::{flag, number, span, timeout, EmergencyAction, Outcome, Scope};
use crate::name::{Kind, Name};
use crate::value::{self, ExitSet, Usec, INFINITY, MSEC, SEC, SIGABRT, SIGHUP, SIGKILL, SIGTERM};
use crate::words::{self, Syntax};

/// `DefaultTimeoutStartSec=` and `DefaultTimeoutStopSec=`.
pub const DEFAULT_TIMEOUT: Usec = 90 * SEC;

/// When a service counts as started.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Type {
    /// As soon as it is forked.
    #[default]
    Simple,
    /// Once its program runs.
    Exec,
    /// When the first process exits and leaves a daemon behind.
    Forking,
    /// When its processes have ended.
    Oneshot,
    /// When its name on the system bus has an owner.
    Dbus,
    /// When it says `READY=1`.
    Notify,
    /// Like `Notify`, and it reloads on a signal it answers with
    /// `RELOADING=1` and `READY=1`.
    NotifyReload,
    /// Like `Simple`, and it waits for other jobs to finish first.
    Idle,
}

impl Type {
    pub fn as_str(self) -> &'static str {
        match self {
            Type::Simple => "simple",
            Type::Exec => "exec",
            Type::Forking => "forking",
            Type::Oneshot => "oneshot",
            Type::Dbus => "dbus",
            Type::Notify => "notify",
            Type::NotifyReload => "notify-reload",
            Type::Idle => "idle",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Restart {
    #[default]
    No,
    Always,
    OnSuccess,
    OnFailure,
    OnAbnormal,
    OnAbort,
    OnWatchdog,
}

impl Restart {
    pub fn as_str(self) -> &'static str {
        match self {
            Restart::No => "no",
            Restart::Always => "always",
            Restart::OnSuccess => "on-success",
            Restart::OnFailure => "on-failure",
            Restart::OnAbnormal => "on-abnormal",
            Restart::OnAbort => "on-abort",
            Restart::OnWatchdog => "on-watchdog",
        }
    }
}

/// What the units that depend on a service see of its automatic restart.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum RestartMode {
    /// It ends, or fails, and starts again.
    #[default]
    Normal,
    /// It goes from one run to the next, so what waits for it goes on waiting.
    Direct,
    /// Like `Normal`, with more in the log from then on, which is not applied.
    Debug,
}

impl RestartMode {
    pub fn as_str(self) -> &'static str {
        match self {
            RestartMode::Normal => "normal",
            RestartMode::Direct => "direct",
            RestartMode::Debug => "debug",
        }
    }
}

/// Who may talk to the notification socket.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum NotifyAccess {
    #[default]
    None,
    Main,
    /// The main process and the control ones.
    Exec,
    All,
}

impl NotifyAccess {
    pub fn as_str(self) -> &'static str {
        match self {
            NotifyAccess::None => "none",
            NotifyAccess::Main => "main",
            NotifyAccess::Exec => "exec",
            NotifyAccess::All => "all",
        }
    }

    pub(crate) fn parse(value: &str) -> Option<NotifyAccess> {
        use NotifyAccess::{All, Exec, Main, None as Nobody};
        [Nobody, Main, Exec, All]
            .into_iter()
            .find(|access| access.as_str() == value)
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum KillMode {
    /// Every process of the unit gets every signal.
    #[default]
    ControlGroup,
    /// The main process gets the first, all others only `SIGKILL`.
    Mixed,
    /// The main process alone is signalled.
    Process,
    None,
}

impl KillMode {
    pub fn as_str(self) -> &'static str {
        match self {
            KillMode::ControlGroup => "control-group",
            KillMode::Mixed => "mixed",
            KillMode::Process => "process",
            KillMode::None => "none",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Kill {
    pub mode: KillMode,
    pub signal: i32,
    pub restart_signal: Option<i32>,
    pub final_signal: i32,
    pub watchdog_signal: i32,
    pub send_sighup: bool,
    pub send_sigkill: bool,
}

impl Default for Kill {
    fn default() -> Self {
        Kill {
            mode: KillMode::ControlGroup,
            signal: SIGTERM,
            restart_signal: None,
            final_signal: SIGKILL,
            watchdog_signal: SIGABRT,
            send_sighup: false,
            send_sigkill: true,
        }
    }
}

impl Kill {
    pub(super) fn set(&mut self, key: &str, value: &str) -> Result<Outcome, String> {
        let signal = || value::signal(value).ok_or_else(|| "not a signal".to_string());
        match key {
            "KillMode" => {
                self.mode = match value {
                    "control-group" => KillMode::ControlGroup,
                    "mixed" => KillMode::Mixed,
                    "process" => KillMode::Process,
                    "none" => KillMode::None,
                    _ => return Err("not a kill mode".to_string()),
                };
            }
            "KillSignal" => self.signal = signal()?,
            "RestartKillSignal" => self.restart_signal = Some(signal()?),
            "FinalKillSignal" => self.final_signal = signal()?,
            "WatchdogSignal" => self.watchdog_signal = signal()?,
            "SendSIGHUP" => self.send_sighup = flag(value)?,
            "SendSIGKILL" => self.send_sigkill = flag(value)?,
            _ => return Ok(Outcome::Unknown),
        }
        Ok(Outcome::Applied)
    }
}

#[derive(Clone, Debug)]
pub struct Service {
    pub kind: Type,
    kind_given: bool,
    pub remain_after_exit: bool,
    pub pid_file: Option<String>,
    /// Without a PID file, take for the main process the only one that can
    /// be it.
    pub guess_main_pid: bool,
    pub condition: Vec<Command>,
    pub start_pre: Vec<Command>,
    pub start: Vec<Command>,
    pub start_post: Vec<Command>,
    pub reload: Vec<Command>,
    pub stop: Vec<Command>,
    pub stop_post: Vec<Command>,
    pub restart: Restart,
    pub restart_mode: RestartMode,
    pub restart_delay: Usec,
    /// `RestartSteps=` and `RestartMaxDelaySec=`: how many restarts the delay
    /// takes to grow to the longest.
    pub restart_steps: u32,
    pub restart_max_delay: Usec,
    pub restart_prevent: ExitSet,
    pub restart_force: ExitSet,
    pub success: ExitSet,
    pub start_timeout: Option<Usec>,
    /// The manager's `DefaultTimeoutStartSec=`, which counts without a time
    /// of the unit's own unless the service is `oneshot`.
    pub default_start_timeout: Usec,
    pub stop_timeout: Usec,
    pub abort_timeout: Option<Usec>,
    pub runtime_max: Usec,
    pub watchdog: Usec,
    notify_access: Option<NotifyAccess>,
    pub reload_signal: i32,
    /// Socket units whose descriptors it gets besides its own socket's.
    pub sockets: Vec<String>,
    /// Leave the sockets it is passed non-blocking.
    pub non_blocking: bool,
    pub fd_store_max: u32,
    pub fd_store_preserve: Preserve,
    pub bus_name: Option<String>,
    pub kill: Kill,
    pub exec: Exec,
}

impl Default for Service {
    fn default() -> Self {
        Service {
            kind: Type::Simple,
            kind_given: false,
            remain_after_exit: false,
            pid_file: None,
            guess_main_pid: true,
            condition: Vec::new(),
            start_pre: Vec::new(),
            start: Vec::new(),
            start_post: Vec::new(),
            reload: Vec::new(),
            stop: Vec::new(),
            stop_post: Vec::new(),
            restart: Restart::No,
            restart_mode: RestartMode::Normal,
            restart_delay: 100 * MSEC,
            restart_steps: 0,
            restart_max_delay: INFINITY,
            restart_prevent: ExitSet::default(),
            restart_force: ExitSet::default(),
            success: ExitSet::default(),
            start_timeout: None,
            default_start_timeout: DEFAULT_TIMEOUT,
            stop_timeout: DEFAULT_TIMEOUT,
            abort_timeout: None,
            runtime_max: INFINITY,
            watchdog: 0,
            notify_access: None,
            reload_signal: SIGHUP,
            sockets: Vec::new(),
            non_blocking: false,
            fd_store_max: 0,
            fd_store_preserve: Preserve::Restart,
            bus_name: None,
            kill: Kill::default(),
            exec: Exec::default(),
        }
    }
}

impl Service {
    pub(super) fn commands(&mut self, key: &str) -> Option<&mut Vec<Command>> {
        Some(match key {
            "ExecCondition" => &mut self.condition,
            "ExecStartPre" => &mut self.start_pre,
            "ExecStart" => &mut self.start,
            "ExecStartPost" => &mut self.start_post,
            "ExecReload" => &mut self.reload,
            "ExecStop" => &mut self.stop,
            "ExecStopPost" => &mut self.stop_post,
            _ => return None,
        })
    }

    pub(super) fn set(
        &mut self,
        key: &str,
        value: &str,
        scope: &Scope<'_>,
    ) -> Result<Outcome, String> {
        if let Some(list) = self.commands(key) {
            return commands(list, value, scope);
        }
        let exits = |set: &mut ExitSet| match set.assign(value).as_slice() {
            [] => Ok(Outcome::Applied),
            unknown => Err(format!("not an exit status: {}", unknown.join(" "))),
        };
        match key {
            "Type" => {
                self.kind = match value {
                    "simple" => Type::Simple,
                    "exec" => Type::Exec,
                    "forking" => Type::Forking,
                    "oneshot" => Type::Oneshot,
                    "notify" => Type::Notify,
                    "notify-reload" => Type::NotifyReload,
                    "idle" => Type::Idle,
                    "dbus" => Type::Dbus,
                    _ => return Err("not a service type".to_string()),
                };
                self.kind_given = true;
            }
            "RemainAfterExit" => self.remain_after_exit = flag(value)?,
            "FileDescriptorStorePreserve" => self.fd_store_preserve = Preserve::parse(value)?,
            "GuessMainPID" => self.guess_main_pid = flag(value)?,
            "ExitType" if value != "main" => return Ok(Outcome::NotApplied),
            "ExitType" => {}
            "PIDFile" => {
                let path = scope.expand(value)?;
                self.pid_file = match path.as_str() {
                    "" => None,
                    path if path.starts_with('/') => Some(path.to_string()),
                    path => Some(format!("/run/{path}")),
                };
            }
            "BusName" => {
                let name = scope.expand(value)?;
                if !dbus::valid_bus_name(&name) {
                    return Err("not a bus name".to_string());
                }
                self.bus_name = Some(name);
            }
            "Restart" => {
                self.restart = match value {
                    "no" => Restart::No,
                    "always" => Restart::Always,
                    "on-success" => Restart::OnSuccess,
                    "on-failure" => Restart::OnFailure,
                    "on-abnormal" => Restart::OnAbnormal,
                    "on-abort" => Restart::OnAbort,
                    "on-watchdog" => Restart::OnWatchdog,
                    _ => return Err("not a restart setting".to_string()),
                };
            }
            "RestartSec" => self.restart_delay = span(value)?,
            "RestartSteps" => self.restart_steps = number(value, 0, i32::MAX)? as u32,
            "RestartMaxDelaySec" => self.restart_max_delay = timeout(value)?,
            "RestartMode" => {
                self.restart_mode = match value {
                    "normal" => RestartMode::Normal,
                    "direct" => RestartMode::Direct,
                    "debug" => RestartMode::Debug,
                    _ => return Err("not a restart mode".to_string()),
                };
                if self.restart_mode == RestartMode::Debug {
                    return Ok(Outcome::NotApplied);
                }
            }
            "RestartPreventExitStatus" => return exits(&mut self.restart_prevent),
            "RestartForceExitStatus" => return exits(&mut self.restart_force),
            "SuccessExitStatus" => return exits(&mut self.success),
            "TimeoutStartSec" => self.start_timeout = Some(timeout(value)?),
            "TimeoutStopSec" => self.stop_timeout = timeout(value)?,
            "TimeoutSec" => {
                self.start_timeout = Some(timeout(value)?);
                self.stop_timeout = timeout(value)?;
            }
            "TimeoutAbortSec" => {
                self.abort_timeout = match value {
                    "" => None,
                    _ => Some(timeout(value)?),
                };
            }
            "TimeoutStartFailureMode" | "TimeoutStopFailureMode" => {
                if value != "terminate" {
                    return Ok(Outcome::NotApplied);
                }
            }
            "RuntimeMaxSec" => self.runtime_max = timeout(value)?,
            "RuntimeRandomizedExtraSec"
            | "ExecReloadPost"
            | "LUOSession"
            | "OpenFile"
            | "RefreshOnReload"
            | "RestartRandomizedDelaySec"
            | "USBFunctionDescriptors"
            | "USBFunctionStrings"
            | "ReloadLimitBurst"
            | "ReloadLimitIntervalSec" => {
                return Ok(Outcome::NotApplied);
            }
            "WatchdogSec" => {
                self.watchdog = match span(value)? {
                    INFINITY => 0,
                    span => span,
                };
            }
            "NotifyAccess" => {
                let access = NotifyAccess::parse(value).ok_or("not a notify access")?;
                self.notify_access = Some(access);
            }
            "ReloadSignal" => {
                self.reload_signal = value::signal(value).ok_or("not a signal")?;
            }
            "Sockets" => {
                let mut invalid = Vec::new();
                for word in
                    words::split_with(value, Syntax::Backslash).map_err(|e| e.to_string())?
                {
                    match scope.unit_name(&word) {
                        Ok(name) if name.kind() == Kind::Socket => {
                            self.sockets.push(name.to_string())
                        }
                        _ => invalid.push(word),
                    }
                }
                if !invalid.is_empty() {
                    return Ok(Outcome::Partly(format!(
                        "invalid socket units: {}",
                        invalid.join(" ")
                    )));
                }
            }
            "FileDescriptorStoreMax" => {
                self.fd_store_max = number(value, 0, i32::MAX)? as u32;
            }
            "NonBlocking" => self.non_blocking = flag(value)?,
            "RootDirectoryStartOnly" => self.exec.sandbox.root_start_only = flag(value)?,
            "PermissionsStartOnly" => {
                if flag(value)? {
                    return Ok(Outcome::NotApplied);
                }
            }
            _ => {
                return match self.kill.set(key, value)? {
                    Outcome::Unknown => self.exec.set(key, value, scope),
                    outcome => Ok(outcome),
                }
            }
        }
        Ok(Outcome::Applied)
    }

    pub(super) fn check(&mut self, success_action: EmergencyAction) -> Option<String> {
        if !self.kind_given {
            if self.bus_name.is_some() {
                self.kind = Type::Dbus;
            } else if !self.exec.credentials.is_empty() {
                // A credential that is not there then fails the start.
                self.kind = Type::Exec;
            } else if self.start.is_empty() {
                self.kind = Type::Oneshot;
            }
        }
        self.restart_delay = self.restart_delay.min(self.restart_max_delay);
        if self.kind == Type::Dbus && self.bus_name.is_none() {
            return Some("Type=dbus needs BusName=".to_string());
        }
        if self.start.is_empty() && self.stop.is_empty() && success_action == EmergencyAction::None
        {
            return Some("no ExecStart=, ExecStop= or SuccessAction=".to_string());
        }
        if self.start.is_empty()
            && !self.remain_after_exit
            && success_action == EmergencyAction::None
        {
            return Some("no ExecStart=, which only RemainAfterExit=yes allows".to_string());
        }
        // These settings can follow the command in the fragment. Decide
        // only after parsing the complete service, including its type.
        let needs_image = self.exec.bounding.is_some()
            || self.exec.ambient != 0
            || self.exec.sandbox.secure_bits != 0
            || self.exec.sandbox.has_root()
            || self.exec.pam_name.is_some();
        for (commands, main) in [
            (&mut self.condition, false),
            (&mut self.start_pre, false),
            (&mut self.start, true),
            (&mut self.start_post, false),
            (&mut self.reload, false),
            (&mut self.stop, false),
            (&mut self.stop_post, false),
        ] {
            for command in commands {
                if command.script.as_ref().is_some_and(|s| {
                    needs_image || (main && self.kind != Type::Oneshot && s.may_wait())
                }) {
                    command.standalone = command.script.take();
                }
            }
        }
        if self.kind != Type::Oneshot {
            if self.start.is_empty() {
                return Some("no ExecStart=".to_string());
            }
            if self.start.len() > 1 {
                return Some(
                    "more than one ExecStart=, which only Type=oneshot allows".to_string(),
                );
            }
        }
        if self.kind == Type::Forking && self.exec.sandbox.private_pids {
            // The main process would not be the first of the namespace.
            return Some("Type=forking with PrivatePIDs=".to_string());
        }
        if self.kind == Type::Oneshot
            && matches!(self.restart, Restart::Always | Restart::OnSuccess)
        {
            return Some(format!(
                "Type=oneshot with Restart={}",
                self.restart.as_str()
            ));
        }
        None
    }

    /// How long starting may take. A `oneshot` service may take for ever
    /// unless told otherwise.
    pub fn start_timeout(&self) -> Usec {
        self.start_timeout.unwrap_or(match self.kind {
            Type::Oneshot => INFINITY,
            _ => self.default_start_timeout,
        })
    }

    pub fn notify_access(&self) -> NotifyAccess {
        let needed = matches!(self.kind, Type::Notify | Type::NotifyReload)
            || self.watchdog > 0
            || self.fd_store_max > 0;
        match self.notify_access {
            None | Some(NotifyAccess::None) if needed => NotifyAccess::Main,
            access => access.unwrap_or_default(),
        }
    }

    /// The delay before restart number `restarts`, from 0.
    pub fn delay(&self, restarts: u32) -> Usec {
        let (from, to) = (self.restart_delay, self.restart_max_delay);
        if self.restart_steps == 0 || to == INFINITY || from >= to || restarts == 0 || from == 0 {
            return from;
        }
        if restarts >= self.restart_steps {
            return to;
        }
        // The delays form a geometric progression.
        let (low, high) = (from as f64, to as f64);
        let part = f64::from(restarts) / f64::from(self.restart_steps);
        (low * (high / low).powf(part)) as Usec
    }

    /// The socket units `Sockets=` names.
    pub fn socket_names(&self) -> impl Iterator<Item = Name> + '_ {
        self.sockets
            .iter()
            .filter_map(|name| Name::parse(name))
            .filter(|name| name.kind() == Kind::Socket)
    }
}
