use abi::Errno;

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
    UnitGenerated,
    UnitLinked,
    UnitBadPath,
    InteractiveAuthorizationRequired,
    UnitInactive,
    FrozenByParent,
    FreezeCancelled,
    /// An error number, under the name the bus has for it.
    System(&'static str),
}

/// The names and texts of the error numbers that a filesystem gives, as
/// sd-bus and glibc have them.
const SYSTEM: [(Errno, &str, &str); 27] = {
    use Errno::*;
    [
        (
            EPERM,
            "org.freedesktop.DBus.Error.AccessDenied",
            "Operation not permitted",
        ),
        (
            ENOENT,
            "org.freedesktop.DBus.Error.FileNotFound",
            "No such file or directory",
        ),
        (EINTR, "System.Error.EINTR", "Interrupted system call"),
        (
            EIO,
            "org.freedesktop.DBus.Error.IOError",
            "Input/output error",
        ),
        (ENXIO, "System.Error.ENXIO", "No such device or address"),
        (EBADF, "System.Error.EBADF", "Bad file descriptor"),
        (
            EAGAIN,
            "System.Error.EAGAIN",
            "Resource temporarily unavailable",
        ),
        (
            ENOMEM,
            "org.freedesktop.DBus.Error.NoMemory",
            "Cannot allocate memory",
        ),
        (
            EACCES,
            "org.freedesktop.DBus.Error.AccessDenied",
            "Permission denied",
        ),
        (EBUSY, "System.Error.EBUSY", "Device or resource busy"),
        (
            EEXIST,
            "org.freedesktop.DBus.Error.FileExists",
            "File exists",
        ),
        (EXDEV, "System.Error.EXDEV", "Invalid cross-device link"),
        (ENODEV, "System.Error.ENODEV", "No such device"),
        (ENOTDIR, "System.Error.ENOTDIR", "Not a directory"),
        (EISDIR, "System.Error.EISDIR", "Is a directory"),
        (
            EINVAL,
            "org.freedesktop.DBus.Error.InvalidArgs",
            "Invalid argument",
        ),
        (
            ENFILE,
            "System.Error.ENFILE",
            "Too many open files in system",
        ),
        (EMFILE, "System.Error.EMFILE", "Too many open files"),
        (EFBIG, "System.Error.EFBIG", "File too large"),
        (ENOSPC, "System.Error.ENOSPC", "No space left on device"),
        (EROFS, "System.Error.EROFS", "Read-only file system"),
        (EMLINK, "System.Error.EMLINK", "Too many links"),
        (
            ENAMETOOLONG,
            "System.Error.ENAMETOOLONG",
            "File name too long",
        ),
        (ENOTEMPTY, "System.Error.ENOTEMPTY", "Directory not empty"),
        (ESTALE, "System.Error.ESTALE", "Stale file handle"),
        (EDQUOT, "System.Error.EDQUOT", "Disk quota exceeded"),
        (EUCLEAN, "System.Error.EUCLEAN", "Structure needs cleaning"),
    ]
};

/// How the bus names an error number, and the text for it.
pub(super) fn system(error: Errno) -> (Error, String) {
    match SYSTEM.iter().find(|entry| entry.0 == error) {
        Some(&(_, name, text)) => (Error::System(name), text.into()),
        None => (Error::Failed, format!("{error:?}")),
    }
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
            Self::UnitGenerated => "org.freedesktop.systemd1.UnitGenerated",
            Self::UnitLinked => "org.freedesktop.systemd1.UnitLinked",
            Self::UnitBadPath => "org.freedesktop.systemd1.UnitBadPath",
            Self::InteractiveAuthorizationRequired => {
                "org.freedesktop.DBus.Error.InteractiveAuthorizationRequired"
            }
            Self::UnitInactive => "org.freedesktop.systemd1.UnitInactive",
            Self::FrozenByParent => "org.freedesktop.systemd1.FrozenByParent",
            Self::FreezeCancelled => "org.freedesktop.systemd1.FreezeCancelled",
            Self::System(name) => name,
        }
    }
}
