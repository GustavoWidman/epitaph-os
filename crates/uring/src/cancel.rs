//! Which requests under way a cancellation means.

use abi::{uring::*, Errno};

/// What a request under way is known by.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Known {
    pub user_data: u64,
    pub op: u8,
    /// The open file it works on, as a number of the caller's that no other
    /// file has.
    pub file: Option<usize>,
}

/// What to cancel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Target {
    flags: u32,
    user_data: u64,
    op: u8,
    file: Option<usize>,
}

impl Target {
    /// What `flags` and the fields of an entry or of `io_uring_sync_cancel_reg`
    /// name. `file` looks up the descriptor, which is in the ring's table if
    /// its argument says so.
    pub fn new(
        flags: u32,
        user_data: u64,
        op: u8,
        file: impl FnOnce(bool) -> Result<usize, Errno>,
    ) -> Result<Target, Errno> {
        const KNOWN: u32 = IORING_ASYNC_CANCEL_ALL
            | IORING_ASYNC_CANCEL_FD
            | IORING_ASYNC_CANCEL_ANY
            | IORING_ASYNC_CANCEL_FD_FIXED
            | IORING_ASYNC_CANCEL_USERDATA
            | IORING_ASYNC_CANCEL_OP;
        let has = |flag: u32| flags & flag != 0;
        let others = IORING_ASYNC_CANCEL_FD | IORING_ASYNC_CANCEL_OP;
        if flags & !KNOWN != 0 || has(IORING_ASYNC_CANCEL_ANY) && flags & others != 0 {
            return Err(Errno::EINVAL);
        }
        let file = match has(IORING_ASYNC_CANCEL_FD) {
            true => Some(file(has(IORING_ASYNC_CANCEL_FD_FIXED))?),
            false => None,
        };
        Ok(Target {
            flags,
            user_data,
            op,
            file,
        })
    }

    /// The one that `user_data` names.
    pub fn named(user_data: u64) -> Target {
        Target {
            flags: 0,
            user_data,
            op: 0,
            file: None,
        }
    }

    fn has(&self, flag: u32) -> bool {
        self.flags & flag != 0
    }

    /// The user data that every request it means has, if it says so.
    pub fn user_data(&self) -> Option<u64> {
        let others = IORING_ASYNC_CANCEL_FD | IORING_ASYNC_CANCEL_OP;
        // Without any other, the user data says which.
        let by_data = self.has(IORING_ASYNC_CANCEL_USERDATA) || !self.has(others);
        (by_data && !self.has(IORING_ASYNC_CANCEL_ANY)).then_some(self.user_data)
    }

    /// Whether it means every request that fits, and not only the first.
    pub fn is_all(&self) -> bool {
        self.has(IORING_ASYNC_CANCEL_ALL | IORING_ASYNC_CANCEL_ANY)
    }

    pub fn means(&self, request: &Known) -> bool {
        if self.has(IORING_ASYNC_CANCEL_ANY) {
            return true;
        }
        let by_file = self.has(IORING_ASYNC_CANCEL_FD);
        let by_op = self.has(IORING_ASYNC_CANCEL_OP);
        let user_data = self.user_data();
        (!by_file || request.file.is_some() && request.file == self.file)
            && (!by_op || request.op == self.op)
            && user_data.is_none_or(|user_data| request.user_data == user_data)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const REQUEST: Known = Known {
        user_data: 5,
        op: 6,
        file: Some(7),
    };

    fn target(flags: u32, user_data: u64, op: u8, file: usize) -> Target {
        Target::new(flags, user_data, op, |_| Ok(file)).unwrap()
    }

    #[test]
    fn by_user_data() {
        assert!(Target::named(5).means(&REQUEST));
        assert!(!Target::named(6).means(&REQUEST));
        assert!(!Target::named(5).is_all());
        assert!(target(IORING_ASYNC_CANCEL_ALL, 5, 0, 0).is_all());
    }

    #[test]
    fn by_file_and_operation() {
        let fd = IORING_ASYNC_CANCEL_FD;
        assert!(target(fd, 0, 0, 7).means(&REQUEST));
        assert!(!target(fd, 0, 0, 8).means(&REQUEST));
        let op = IORING_ASYNC_CANCEL_OP;
        assert!(target(op, 0, 6, 0).means(&REQUEST));
        assert!(!target(fd | op, 0, 5, 7).means(&REQUEST));
        let data = IORING_ASYNC_CANCEL_USERDATA;
        assert!(!target(fd | data, 4, 0, 7).means(&REQUEST));
        assert!(target(fd | data, 5, 0, 7).means(&REQUEST));
        let without = Known {
            file: None,
            ..REQUEST
        };
        assert!(!target(fd, 0, 0, 7).means(&without));
    }

    #[test]
    fn any() {
        let any = target(IORING_ASYNC_CANCEL_ANY, 0, 0, 0);
        assert!(any.means(&REQUEST) && any.is_all());
        let flags = IORING_ASYNC_CANCEL_ANY | IORING_ASYNC_CANCEL_USERDATA;
        let any = target(flags, 0, 0, 0);
        assert!(any.means(&REQUEST) && any.user_data().is_none());
    }

    #[test]
    fn flags_that_mean_nothing() {
        let file = |_| Ok(0);
        let any_fd = IORING_ASYNC_CANCEL_ANY | IORING_ASYNC_CANCEL_FD;
        assert_eq!(Target::new(any_fd, 0, 0, file), Err(Errno::EINVAL));
        assert_eq!(Target::new(1 << 10, 0, 0, file), Err(Errno::EINVAL));
        let bad = Target::new(IORING_ASYNC_CANCEL_FD, 0, 0, |_| Err(Errno::EBADF));
        assert_eq!(bad, Err(Errno::EBADF));
    }
}
