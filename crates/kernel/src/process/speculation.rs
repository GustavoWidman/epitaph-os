//! What `PR_SET_SPECULATION_CTRL` takes and `PR_GET_SPECULATION_CTRL` answers.

/// The thread may ask for a change.
pub const PR_SPEC_PRCTL: u64 = 1 << 0;
pub const PR_SPEC_ENABLE: u64 = 1 << 1;
pub const PR_SPEC_DISABLE: u64 = 1 << 2;
pub const PR_SPEC_FORCE_DISABLE: u64 = 1 << 3;
pub const PR_SPEC_DISABLE_NOEXEC: u64 = 1 << 4;
pub const PR_SPEC_NOT_AFFECTED: u64 = 0;
