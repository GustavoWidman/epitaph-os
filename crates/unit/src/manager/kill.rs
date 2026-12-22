//! Explicit signals to a unit's processes. Delivery answers the caller even
//! when a stop job is waiting for processes of the same unit to go away.

use super::{Action, Manager, Pid, Refusal, State, UnitId, Whom};
use crate::load::Files;
use crate::name::{Kind, Name};
use crate::value::{SIGRTMAX, SIGRTMIN};

/// Which processes KillUnit should signal. The fail forms also report a
/// process that disappeared between finding its PID and sending the signal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KillWhom {
    Main,
    MainFail,
    Control,
    ControlFail,
    All,
    AllFail,
}

impl KillWhom {
    pub fn parse(whom: &str) -> Result<Self, Refusal> {
        match whom {
            "main" => Ok(Self::Main),
            "main-fail" => Ok(Self::MainFail),
            "control" => Ok(Self::Control),
            "control-fail" => Ok(Self::ControlFail),
            "" | "all" => Ok(Self::All),
            "all-fail" => Ok(Self::AllFail),
            _ => Err(Refusal::InvalidArgs("Invalid whom argument.")),
        }
    }
}

/// Return this with the outcome of delivery in [`super::Event::KillResult`].
#[derive(Clone, Copy, Debug)]
pub struct KillRequest {
    client: u64,
    fail: bool,
}

impl KillRequest {
    pub(super) fn reply(self, any: bool) -> Action {
        let result = if self.fail && !any {
            Err(Refusal::NoSuchProcess("No matching processes to kill"))
        } else {
            Ok(())
        };
        Action::Reply {
            client: self.client,
            result,
        }
    }
}

impl<F: Files> Manager<F> {
    /// The main and the control process of a unit, if it has them.
    fn leading(&self, unit: UnitId) -> (Option<Pid>, Option<Pid>) {
        match &self.units[unit].state {
            State::Service(state) => (state.main, state.control),
            State::Socket(state) => (None, state.control),
            State::Mount(state) => (None, state.control),
            _ => (None, None),
        }
    }

    /// `QueueSignalUnit`: a realtime signal with a value, for the main and
    /// the control process. The rest of the group is left out, as the kernel
    /// has only so much room for what is queued.
    pub(super) fn queue_signal(
        &self,
        client: u64,
        name: &Name,
        whom: KillWhom,
        signal: i32,
        value: i32,
    ) -> Result<Action, Refusal> {
        let Action::Signal {
            unit,
            whom,
            request: Some(request),
            ..
        } = self.kill_unit(client, name, whom, signal)?
        else {
            unreachable!("KillUnit asks for a signal");
        };
        if !(SIGRTMIN..=SIGRTMAX).contains(&signal) {
            return Err(Refusal::NotRealtime(signal));
        }
        let processes = match whom {
            Whom::Process(pid) => vec![pid],
            _ => {
                let (main, control) = self.leading(unit);
                let leading = control.into_iter().chain(main);
                leading.filter(|pid| *pid > 1).collect()
            }
        };
        Ok(Action::Queue {
            unit,
            processes,
            signal,
            value,
            request,
        })
    }

    pub(super) fn kill_unit(
        &self,
        client: u64,
        name: &Name,
        whom: KillWhom,
        signal: i32,
    ) -> Result<Action, Refusal> {
        // KillUnit only looks up units already known to the manager.
        // Their files might have disappeared while they were running.
        let unit = self
            .find(name)
            .ok_or_else(|| Refusal::NoSuchUnit(name.clone()))?;
        if !(1..=SIGRTMAX).contains(&signal) {
            return Err(Refusal::InvalidArgs("Signal number out of range."));
        }
        match &self.units[unit].state {
            State::Service(_) | State::Socket(_) | State::Mount(_) | State::Scope(_) => {}
            State::Plain { .. } if self.name_of(unit).kind() == Kind::Slice => {}
            _ => return Err(Refusal::NotSupported),
        }
        let (main, control) = self.leading(unit);
        let request = KillRequest {
            client,
            fail: matches!(
                whom,
                KillWhom::MainFail | KillWhom::ControlFail | KillWhom::AllFail
            ),
        };
        // A missing individual PID is an error even without -fail. Only
        // the process supervisor knows whether the whole group is empty.
        let process = |pid: Option<Pid>, reason| {
            pid.filter(|pid| *pid > 1)
                .map(Whom::Process)
                .ok_or(Refusal::NoSuchProcess(reason))
        };
        let whom = match whom {
            KillWhom::Main | KillWhom::MainFail => process(main, "No main process to kill")?,
            KillWhom::Control | KillWhom::ControlFail => {
                process(control, "No control process to kill")?
            }
            KillWhom::All | KillWhom::AllFail => Whom::All,
        };
        Ok(Action::Signal {
            unit,
            name: self.name(unit),
            whom,
            signal,
            then: Vec::new(),
            request: Some(request),
        })
    }
}
