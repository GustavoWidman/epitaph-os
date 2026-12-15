//! The error numbers with which Linux marks a system call that a signal
//! interrupted. No program sees them in its own registers, but a tracer
//! does, before the kernel makes `EINTR` of them or runs the call again.

/// How an interrupted call goes on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(i64)]
pub enum RestartCode {
    /// Again, unless a handler without `SA_RESTART` runs: `ERESTARTSYS`.
    Sys = 512,
    /// Again, whatever runs: `ERESTARTNOINTR`.
    NoInterrupt = 513,
    /// Again, unless a handler runs: `ERESTARTNOHAND`.
    NoHandler = 514,
    /// Through `restart_syscall`, unless a handler runs:
    /// `ERESTART_RESTARTBLOCK`.
    Block = 516,
}

impl RestartCode {
    const ALL: [RestartCode; 4] = [
        RestartCode::Sys,
        RestartCode::NoInterrupt,
        RestartCode::NoHandler,
        RestartCode::Block,
    ];

    /// What the register of the result holds.
    pub fn value(self) -> u64 {
        (-(self as i64)) as u64
    }

    pub fn from_value(value: u64) -> Option<RestartCode> {
        RestartCode::ALL
            .into_iter()
            .find(|code| code.value() == value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_read_back() {
        for code in RestartCode::ALL {
            assert_eq!(RestartCode::from_value(code.value()), Some(code));
        }
        assert_eq!(RestartCode::Sys.value() as i64, -512);
        // EINTR, and a result that is no error.
        assert_eq!(RestartCode::from_value(-4i64 as u64), None);
        assert_eq!(RestartCode::from_value(512), None);
    }
}
