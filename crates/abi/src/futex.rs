//! Futexes: the flags and structures of the calls that wait on them.

use crate::pod::pod;

/// The size of the word, two of the flags of the `futex_*` calls.
pub const FUTEX2_SIZE_MASK: u32 = 0x03;
pub const FUTEX2_SIZE_U32: u32 = 0x02;
pub const FUTEX2_PRIVATE: u32 = 128;
/// The most futexes one `futex_waitv` takes.
pub const FUTEX_WAITV_MAX: u32 = 128;

/// What the word of a robust futex holds besides the thread that has it.
pub const FUTEX_WAITERS: u32 = 0x8000_0000;
pub const FUTEX_OWNER_DIED: u32 = 0x4000_0000;
pub const FUTEX_TID_MASK: u32 = 0x3fff_ffff;
/// The most entries of a robust list that count.
pub const ROBUST_LIST_LIMIT: u32 = 2048;

pod! {
    /// `struct futex_waitv`.
    pub struct FutexWaitv {
        pub val: u64,
        pub uaddr: u64,
        pub flags: u32,
        pub __reserved: u32,
    }
    size = 24;
}

pod! {
    /// `struct robust_list_head`.
    pub struct RobustListHead {
        /// The first entry, or the head itself; an entry begins with the
        /// next.
        pub list: u64,
        /// From an entry to its futex.
        pub futex_offset: i64,
        /// The entry the thread is about to add or take out.
        pub list_op_pending: u64,
    }
    size = 24;
}
