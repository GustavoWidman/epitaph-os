//! A failed request has a name for programs and a reason for people.

use std::fmt;

use super::{bus::Error, JobId, JobKind};
use crate::name::Name;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// It has no file.
    NoSuchUnit(Name),
    /// The manager does not know it, or it has no file and does not run.
    NotLoaded(Name),
    ScopeNotRunning(Name),
    AttachFailed(String),
    LoadFailed(String),
    BadUnitSetting(Name, String),
    Masked(Name),
    OnlyByDependency,
    NoIsolation,
    Destructive(Name, JobKind),
    JobsConflicting(String),
    OrderIsCyclic(String),
    NotApplicable(Name, JobKind),
    Exists(Name),
    NotReferenced,
    ShuttingDown,
    NoSuchJob(JobId),
    InvalidArgs(&'static str),
    NoSuchProcess(&'static str),
    NotSupported,
    CannotClean(Name),
    NothingToClean,
    UnitBusy,
}

impl Refusal {
    pub fn error(&self) -> Error {
        match self {
            Self::NoSuchUnit(_) | Self::NotLoaded(_) => Error::NoSuchUnit,
            Self::ScopeNotRunning(_) => Error::ScopeNotRunning,
            Self::AttachFailed(_) => Error::Failed,
            Self::LoadFailed(_) => Error::LoadFailed,
            Self::BadUnitSetting(..) => Error::BadUnitSetting,
            Self::Masked(_) => Error::UnitMasked,
            Self::OnlyByDependency => Error::OnlyByDependency,
            Self::NoIsolation => Error::NoIsolation,
            Self::Destructive(..) => Error::TransactionIsDestructive,
            Self::JobsConflicting(_) => Error::TransactionJobsConflicting,
            Self::OrderIsCyclic(_) => Error::TransactionOrderIsCyclic,
            Self::NotApplicable(..) => Error::JobTypeNotApplicable,
            Self::NotReferenced => Error::NotReferenced,
            Self::Exists(_) => Error::UnitExists,
            Self::ShuttingDown => Error::ShuttingDown,
            Self::NoSuchJob(_) => Error::NoSuchJob,
            Self::InvalidArgs(_) => Error::InvalidArgs,
            Self::NoSuchProcess(_) => Error::NoSuchProcess,
            Self::NotSupported | Self::CannotClean(_) => Error::NotSupported,
            Self::NothingToClean => Error::NothingToClean,
            Self::UnitBusy => Error::UnitBusy,
        }
    }
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            // Programs such as podman look for these texts of systemd's.
            Self::NoSuchUnit(name) => write!(f, "Unit {name} not found."),
            Self::NotLoaded(name) => write!(f, "Unit {name} not loaded."),
            Self::ScopeNotRunning(name) => {
                write!(f, "Scope {name} is not running, cannot abandon.")
            }
            Self::AttachFailed(text) => {
                write!(f, "Failed to attach processes to control group: {text}")
            }
            Self::BadUnitSetting(name, problem) => write!(f, "{name} cannot be used: {problem}"),
            Self::Masked(name) => write!(f, "Unit {name} is masked."),
            Self::OnlyByDependency => f.write_str("it may be requested by dependency only"),
            Self::NoIsolation => f.write_str("it may not be isolated"),
            Self::Destructive(name, kind) => {
                write!(f, "{name} has a {} job in the way", kind.as_str())
            }
            Self::LoadFailed(text) | Self::JobsConflicting(text) => f.write_str(text),
            Self::OrderIsCyclic(path) => write!(f, "the order of these units is a cycle: {path}"),
            Self::NotApplicable(name, kind) => write!(f, "{name} cannot {}", kind.as_str()),
            Self::NotReferenced => f.write_str("Unit has not been referenced yet."),
            Self::Exists(name) => {
                write!(f, "Unit {name} was already loaded or has a fragment file.")
            }
            Self::ShuttingDown => f.write_str("D-Bus is shutting down"),
            Self::NoSuchJob(id) => write!(f, "Job {id} does not exist."),
            Self::InvalidArgs(text) | Self::NoSuchProcess(text) => f.write_str(text),
            Self::NotSupported => f.write_str("Unit type does not support process killing."),
            Self::CannotClean(name) => write!(f, "Unit '{name}' does not support cleaning."),
            Self::NothingToClean => f.write_str("No matching resources found."),
            Self::UnitBusy => f.write_str("Unit is not inactive or has pending job."),
        }
    }
}
