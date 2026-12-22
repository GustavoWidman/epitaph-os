/// Error names clients use to decide whether to retry a request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    NoSuchUnit,
    UnixProcessIdUnknown,
    Failed,
    NoUnitForPID,
    LimitsExceeded,
    LoadFailed,
    BadUnitSetting,
    UnitMasked,
    NoIsolation,
    TransactionJobsConflicting,
    TransactionOrderIsCyclic,
    NoSuchProcess,
    NoSuchJob,
    JobTypeNotApplicable,
    OnlyByDependency,
    TransactionIsDestructive,
    UnitExists,
    NotReferenced,
    ScopeNotRunning,
    ShuttingDown,
    UnknownMethod,
    UnknownObject,
    UnknownInterface,
    UnknownProperty,
    PropertyReadOnly,
    InvalidArgs,
    AccessDenied,
    NotSupported,
    NothingToClean,
    UnitBusy,
}

impl Error {
    pub fn name(self) -> &'static str {
        match self {
            Self::UnixProcessIdUnknown => "org.freedesktop.DBus.Error.UnixProcessIdUnknown",
            Self::Failed => "org.freedesktop.DBus.Error.Failed",
            Self::NoUnitForPID => "org.freedesktop.systemd1.NoUnitForPID",
            Self::LimitsExceeded => "org.freedesktop.DBus.Error.LimitsExceeded",
            Self::NoSuchUnit => "org.freedesktop.systemd1.NoSuchUnit",
            Self::LoadFailed => "org.freedesktop.systemd1.LoadFailed",
            Self::BadUnitSetting => "org.freedesktop.systemd1.BadUnitSetting",
            Self::UnitMasked => "org.freedesktop.systemd1.UnitMasked",
            Self::NoIsolation => "org.freedesktop.systemd1.NoIsolation",
            Self::TransactionJobsConflicting => {
                "org.freedesktop.systemd1.TransactionJobsConflicting"
            }
            Self::TransactionOrderIsCyclic => "org.freedesktop.systemd1.TransactionOrderIsCyclic",
            Self::NoSuchProcess => "org.freedesktop.systemd1.NoSuchProcess",
            Self::NoSuchJob => "org.freedesktop.systemd1.NoSuchJob",
            Self::JobTypeNotApplicable => "org.freedesktop.systemd1.JobTypeNotApplicable",
            Self::OnlyByDependency => "org.freedesktop.systemd1.OnlyByDependency",
            Self::TransactionIsDestructive => "org.freedesktop.systemd1.TransactionIsDestructive",
            Self::NotReferenced => "org.freedesktop.systemd1.NotReferenced",
            Self::UnitExists => "org.freedesktop.systemd1.UnitExists",
            Self::ScopeNotRunning => "org.freedesktop.systemd1.ScopeNotRunning",
            Self::ShuttingDown => "org.freedesktop.systemd1.ShuttingDown",
            Self::UnknownMethod => "org.freedesktop.DBus.Error.UnknownMethod",
            Self::UnknownObject => "org.freedesktop.DBus.Error.UnknownObject",
            Self::UnknownInterface => "org.freedesktop.DBus.Error.UnknownInterface",
            Self::UnknownProperty => "org.freedesktop.DBus.Error.UnknownProperty",
            Self::PropertyReadOnly => "org.freedesktop.DBus.Error.PropertyReadOnly",
            Self::InvalidArgs => "org.freedesktop.DBus.Error.InvalidArgs",
            Self::AccessDenied => "org.freedesktop.DBus.Error.AccessDenied",
            Self::NotSupported => "org.freedesktop.DBus.Error.NotSupported",
            Self::NothingToClean => "org.freedesktop.systemd1.NothingToClean",
            Self::UnitBusy => "org.freedesktop.systemd1.UnitBusy",
        }
    }
}
