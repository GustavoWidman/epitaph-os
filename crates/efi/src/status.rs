use abi::Errno;

/// What a service returns.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Status(pub u64);

const ERROR: u64 = 1 << 63;

impl Status {
    pub const SUCCESS: Self = Self(0);
    pub const INVALID_PARAMETER: Self = Self(ERROR | 2);
    pub const UNSUPPORTED: Self = Self(ERROR | 3);
    pub const BUFFER_TOO_SMALL: Self = Self(ERROR | 5);
    pub const DEVICE_ERROR: Self = Self(ERROR | 7);
    pub const WRITE_PROTECTED: Self = Self(ERROR | 8);
    pub const OUT_OF_RESOURCES: Self = Self(ERROR | 9);
    pub const NOT_FOUND: Self = Self(ERROR | 14);
    pub const ABORTED: Self = Self(ERROR | 21);
    pub const SECURITY_VIOLATION: Self = Self(ERROR | 26);

    /// The error that Linux gives a program for it.
    pub fn result(self) -> Result<(), Errno> {
        Err(match self {
            Self::SUCCESS => return Ok(()),
            Self::OUT_OF_RESOURCES => Errno::ENOSPC,
            Self::DEVICE_ERROR => Errno::EIO,
            Self::WRITE_PROTECTED => Errno::EROFS,
            Self::SECURITY_VIOLATION => Errno::EACCES,
            Self::NOT_FOUND => Errno::ENOENT,
            Self::ABORTED => Errno::EINTR,
            _ => Errno::EINVAL,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn results_are_linux_errors() {
        assert_eq!(Status::SUCCESS.result(), Ok(()));
        assert_eq!(Status::NOT_FOUND.result(), Err(Errno::ENOENT));
        assert_eq!(Status::OUT_OF_RESOURCES.result(), Err(Errno::ENOSPC));
        assert_eq!(Status::UNSUPPORTED.result(), Err(Errno::EINVAL));
        // A warning is no success.
        assert_eq!(Status(1).result(), Err(Errno::EINVAL));
    }
}
