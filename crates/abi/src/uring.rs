//! `io_uring`, as `linux/io_uring.h` has it.

use crate::{
    consts::values,
    pod::{offsets, pod},
    Timespec,
};

pod! {
    /// One link in a chain of io_uring queries.
    pub struct QueryHeader {
        pub next_entry: u64,
        pub query_data: u64,
        pub query_op: u32,
        pub size: u32,
        pub result: i32,
        pub reserved: [u32; 3],
    }
    size = 40;
}

pod! {
    /// The opcode counts and flag masks of this implementation.
    pub struct QueryOpcodes {
        pub requests: u32,
        pub registrations: u32,
        pub features: u64,
        pub setup: u64,
        pub enter: u64,
        pub sqe: u64,
        pub queries: u32,
        pub pad: u32,
    }
    size = 48;
}

pod! {
    /// `struct io_uring_sqe`, a submission queue entry, with each union
    /// under the name of what most operations use it for.
    pub struct Sqe {
        pub opcode: u8,
        pub flags: u8,
        pub ioprio: u16,
        pub fd: i32,
        /// Also `addr2`.
        pub off: u64,
        /// Also `splice_off_in`.
        pub addr: u64,
        pub len: u32,
        /// The flags of the operation: `rw_flags`, `msg_flags` and so on.
        pub op_flags: u32,
        pub user_data: u64,
        /// Also `buf_group`.
        pub buf_index: u16,
        pub personality: u16,
        /// Also `splice_fd_in` and `addr_len`.
        pub file_index: u32,
        pub addr3: u64,
        pub pad2: u64,
    }
    size = 64;
}

offsets!(Sqe {
    fd: 4,
    off: 8,
    addr: 16,
    len: 24,
    op_flags: 28,
    user_data: 32,
    buf_index: 40,
    personality: 42,
    file_index: 44,
    addr3: 48,
});

pod! {
    /// `struct io_uring_cqe`, a completion queue entry.
    pub struct Cqe {
        pub user_data: u64,
        pub res: i32,
        pub flags: u32,
    }
    size = 16;
}

pod! {
    /// `struct io_sqring_offsets`
    pub struct SqOffsets {
        pub head: u32,
        pub tail: u32,
        pub ring_mask: u32,
        pub ring_entries: u32,
        pub flags: u32,
        pub dropped: u32,
        pub array: u32,
        pub resv1: u32,
        pub user_addr: u64,
    }
    size = 40;
}

pod! {
    /// `struct io_cqring_offsets`
    pub struct CqOffsets {
        pub head: u32,
        pub tail: u32,
        pub ring_mask: u32,
        pub ring_entries: u32,
        pub overflow: u32,
        pub cqes: u32,
        pub flags: u32,
        pub resv1: u32,
        pub user_addr: u64,
    }
    size = 40;
}

pod! {
    /// `struct io_uring_params`
    pub struct Params {
        pub sq_entries: u32,
        pub cq_entries: u32,
        pub flags: u32,
        pub sq_thread_cpu: u32,
        pub sq_thread_idle: u32,
        pub features: u32,
        pub wq_fd: u32,
        pub resv: [u32; 3],
        pub sq_off: SqOffsets,
        pub cq_off: CqOffsets,
    }
    size = 120;
}

pod! {
    /// `struct io_uring_getevents_arg`
    pub struct GeteventsArg {
        pub sigmask: u64,
        pub sigmask_sz: u32,
        pub min_wait_usec: u32,
        pub ts: u64,
    }
    size = 24;
}

pod! {
    /// `struct io_uring_files_update`, and `struct io_uring_rsrc_update`.
    pub struct RsrcUpdate {
        pub offset: u32,
        pub resv: u32,
        pub data: u64,
    }
    size = 16;
}

pod! {
    /// `struct io_uring_rsrc_update2`
    pub struct RsrcUpdate2 {
        pub offset: u32,
        pub resv: u32,
        pub data: u64,
        pub tags: u64,
        pub nr: u32,
        pub resv2: u32,
    }
    size = 32;
}

pod! {
    /// `struct io_uring_rsrc_register`
    pub struct RsrcRegister {
        pub nr: u32,
        pub flags: u32,
        pub resv2: u64,
        pub data: u64,
        pub tags: u64,
    }
    size = 32;
}

pod! {
    /// `struct io_uring_probe`, before its operations.
    pub struct Probe {
        pub last_op: u8,
        pub ops_len: u8,
        pub resv: u16,
        pub resv2: [u32; 3],
    }
    size = 16;
}

pod! {
    /// `struct io_uring_probe_op`
    pub struct ProbeOp {
        pub op: u8,
        pub resv: u8,
        pub flags: u16,
        pub resv2: u32,
    }
    size = 8;
}

pod! {
    /// `struct io_uring_restriction`
    pub struct Restriction {
        pub opcode: u16,
        /// The call, the operation or the flags it is about.
        pub what: u8,
        pub resv: u8,
        pub resv2: [u32; 3],
    }
    size = 16;
}

pod! {
    /// `struct io_uring_clock_register`
    pub struct ClockRegister {
        pub clockid: u32,
        pub resv: [u32; 3],
    }
    size = 16;
}

pod! {
    /// `struct io_uring_clone_buffers`
    pub struct CloneBuffers {
        pub src_fd: u32,
        pub flags: u32,
        pub src_off: u32,
        pub dst_off: u32,
        pub nr: u32,
        pub pad: [u32; 3],
    }
    size = 32;
}

pod! {
    /// `struct io_uring_buf`, an entry of a provided buffer ring. The
    /// `resv` of the first is the ring's tail.
    pub struct Buf {
        pub addr: u64,
        pub len: u32,
        pub bid: u16,
        pub resv: u16,
    }
    size = 16;
}

pod! {
    /// `struct io_uring_buf_reg`
    pub struct BufReg {
        pub ring_addr: u64,
        pub ring_entries: u32,
        pub bgid: u16,
        pub flags: u16,
        pub min_left: u32,
        pub resv: [u32; 5],
    }
    size = 40;
}

pod! {
    /// `struct io_uring_buf_status`
    pub struct BufStatus {
        pub buf_group: u32,
        pub head: u32,
        pub resv: [u32; 8],
    }
    size = 40;
}

pod! {
    /// `struct io_uring_sync_cancel_reg`
    pub struct SyncCancelReg {
        pub addr: u64,
        pub fd: i32,
        pub flags: u32,
        pub timeout: Timespec,
        pub opcode: u8,
        pub pad: [u8; 7],
        pub pad2: [u64; 3],
    }
    size = 64;
}

pod! {
    /// `struct io_uring_file_index_range`
    pub struct FileIndexRange {
        pub off: u32,
        pub len: u32,
        pub resv: u64,
    }
    size = 16;
}

pod! {
    /// `struct io_uring_recvmsg_out`
    pub struct RecvmsgOut {
        pub namelen: u32,
        pub controllen: u32,
        pub payloadlen: u32,
        pub flags: u32,
    }
    size = 16;
}

values! {
    IORING_FILE_INDEX_ALLOC: u32 = u32::MAX;
    IORING_REGISTER_FILES_SKIP: i32 = -2;

    IOSQE_FIXED_FILE: u8 = 1 << 0;
    IOSQE_IO_DRAIN: u8 = 1 << 1;
    IOSQE_IO_LINK: u8 = 1 << 2;
    IOSQE_IO_HARDLINK: u8 = 1 << 3;
    IOSQE_ASYNC: u8 = 1 << 4;
    IOSQE_BUFFER_SELECT: u8 = 1 << 5;
    IOSQE_CQE_SKIP_SUCCESS: u8 = 1 << 6;

    IORING_SETUP_IOPOLL: u32 = 1 << 0;
    IORING_SETUP_SQPOLL: u32 = 1 << 1;
    IORING_SETUP_SQ_AFF: u32 = 1 << 2;
    IORING_SETUP_CQSIZE: u32 = 1 << 3;
    IORING_SETUP_CLAMP: u32 = 1 << 4;
    IORING_SETUP_ATTACH_WQ: u32 = 1 << 5;
    IORING_SETUP_R_DISABLED: u32 = 1 << 6;
    IORING_SETUP_SUBMIT_ALL: u32 = 1 << 7;
    IORING_SETUP_COOP_TASKRUN: u32 = 1 << 8;
    IORING_SETUP_TASKRUN_FLAG: u32 = 1 << 9;
    IORING_SETUP_SQE128: u32 = 1 << 10;
    IORING_SETUP_CQE32: u32 = 1 << 11;
    IORING_SETUP_SINGLE_ISSUER: u32 = 1 << 12;
    IORING_SETUP_DEFER_TASKRUN: u32 = 1 << 13;
    IORING_SETUP_NO_MMAP: u32 = 1 << 14;
    IORING_SETUP_REGISTERED_FD_ONLY: u32 = 1 << 15;
    IORING_SETUP_NO_SQARRAY: u32 = 1 << 16;
    IORING_SETUP_HYBRID_IOPOLL: u32 = 1 << 17;
    IORING_SETUP_CQE_MIXED: u32 = 1 << 18;
    IORING_SETUP_SQE_MIXED: u32 = 1 << 19;

    IORING_FSYNC_DATASYNC: u32 = 1 << 0;

    IORING_TIMEOUT_ABS: u32 = 1 << 0;
    IORING_TIMEOUT_UPDATE: u32 = 1 << 1;
    IORING_TIMEOUT_BOOTTIME: u32 = 1 << 2;
    IORING_TIMEOUT_REALTIME: u32 = 1 << 3;
    IORING_LINK_TIMEOUT_UPDATE: u32 = 1 << 4;
    IORING_TIMEOUT_ETIME_SUCCESS: u32 = 1 << 5;
    IORING_TIMEOUT_MULTISHOT: u32 = 1 << 6;
    IORING_TIMEOUT_IMMEDIATE_ARG: u32 = 1 << 7;

    SPLICE_F_FD_IN_FIXED: u32 = 1 << 31;

    IORING_POLL_ADD_MULTI: u32 = 1 << 0;
    IORING_POLL_UPDATE_EVENTS: u32 = 1 << 1;
    IORING_POLL_UPDATE_USER_DATA: u32 = 1 << 2;
    IORING_POLL_ADD_LEVEL: u32 = 1 << 3;

    IORING_ASYNC_CANCEL_ALL: u32 = 1 << 0;
    IORING_ASYNC_CANCEL_FD: u32 = 1 << 1;
    IORING_ASYNC_CANCEL_ANY: u32 = 1 << 2;
    IORING_ASYNC_CANCEL_FD_FIXED: u32 = 1 << 3;
    IORING_ASYNC_CANCEL_USERDATA: u32 = 1 << 4;
    IORING_ASYNC_CANCEL_OP: u32 = 1 << 5;

    IORING_RECVSEND_POLL_FIRST: u16 = 1 << 0;
    IORING_RECV_MULTISHOT: u16 = 1 << 1;
    IORING_RECVSEND_FIXED_BUF: u16 = 1 << 2;
    IORING_SEND_ZC_REPORT_USAGE: u16 = 1 << 3;
    IORING_RECVSEND_BUNDLE: u16 = 1 << 4;
    IORING_SEND_VECTORIZED: u16 = 1 << 5;
    IORING_NOTIF_USAGE_ZC_COPIED: u32 = 1 << 31;

    IORING_ACCEPT_MULTISHOT: u16 = 1 << 0;
    IORING_ACCEPT_DONTWAIT: u16 = 1 << 1;
    IORING_ACCEPT_POLL_FIRST: u16 = 1 << 2;

    IORING_MSG_DATA: u64 = 0;
    IORING_MSG_SEND_FD: u64 = 1;
    IORING_MSG_RING_CQE_SKIP: u32 = 1 << 0;
    IORING_MSG_RING_FLAGS_PASS: u32 = 1 << 1;

    IORING_FIXED_FD_NO_CLOEXEC: u32 = 1 << 0;

    SOCKET_URING_OP_SIOCINQ: u32 = 0;
    SOCKET_URING_OP_SIOCOUTQ: u32 = 1;
    SOCKET_URING_OP_GETSOCKOPT: u32 = 2;
    SOCKET_URING_OP_SETSOCKOPT: u32 = 3;
    SOCKET_URING_OP_GETSOCKNAME: u32 = 5;

    IORING_NOP_INJECT_RESULT: u32 = 1 << 0;
    IORING_NOP_FILE: u32 = 1 << 1;
    IORING_NOP_FIXED_FILE: u32 = 1 << 2;
    IORING_NOP_FIXED_BUFFER: u32 = 1 << 3;
    IORING_NOP_TW: u32 = 1 << 4;
    IORING_NOP_CQE32: u32 = 1 << 5;

    IORING_CQE_F_BUFFER: u32 = 1 << 0;
    IORING_CQE_F_MORE: u32 = 1 << 1;
    IORING_CQE_F_SOCK_NONEMPTY: u32 = 1 << 2;
    IORING_CQE_F_NOTIF: u32 = 1 << 3;
    IORING_CQE_F_BUF_MORE: u32 = 1 << 4;
    IORING_CQE_BUFFER_SHIFT: u32 = 16;

    IORING_OFF_SQ_RING: u64 = 0;
    IORING_OFF_CQ_RING: u64 = 0x800_0000;
    IORING_OFF_SQES: u64 = 0x1000_0000;
    IORING_OFF_PBUF_RING: u64 = 0x8000_0000;
    IORING_OFF_PBUF_SHIFT: u32 = 16;
    IORING_OFF_MMAP_MASK: u64 = 0xf800_0000;

    IORING_SQ_NEED_WAKEUP: u32 = 1 << 0;
    IORING_SQ_CQ_OVERFLOW: u32 = 1 << 1;
    IORING_SQ_TASKRUN: u32 = 1 << 2;
    IORING_CQ_EVENTFD_DISABLED: u32 = 1 << 0;

    IORING_ENTER_GETEVENTS: u32 = 1 << 0;
    IORING_ENTER_SQ_WAKEUP: u32 = 1 << 1;
    IORING_ENTER_SQ_WAIT: u32 = 1 << 2;
    IORING_ENTER_EXT_ARG: u32 = 1 << 3;
    IORING_ENTER_REGISTERED_RING: u32 = 1 << 4;
    IORING_ENTER_ABS_TIMER: u32 = 1 << 5;
    IORING_ENTER_EXT_ARG_REG: u32 = 1 << 6;
    IORING_ENTER_NO_IOWAIT: u32 = 1 << 7;

    IORING_FEAT_SINGLE_MMAP: u32 = 1 << 0;
    IORING_FEAT_NODROP: u32 = 1 << 1;
    IORING_FEAT_SUBMIT_STABLE: u32 = 1 << 2;
    IORING_FEAT_RW_CUR_POS: u32 = 1 << 3;
    IORING_FEAT_CUR_PERSONALITY: u32 = 1 << 4;
    IORING_FEAT_FAST_POLL: u32 = 1 << 5;
    IORING_FEAT_POLL_32BITS: u32 = 1 << 6;
    IORING_FEAT_SQPOLL_NONFIXED: u32 = 1 << 7;
    IORING_FEAT_EXT_ARG: u32 = 1 << 8;
    IORING_FEAT_NATIVE_WORKERS: u32 = 1 << 9;
    IORING_FEAT_RSRC_TAGS: u32 = 1 << 10;
    IORING_FEAT_CQE_SKIP: u32 = 1 << 11;
    IORING_FEAT_LINKED_FILE: u32 = 1 << 12;
    IORING_FEAT_REG_REG_RING: u32 = 1 << 13;
    IORING_FEAT_RECVSEND_BUNDLE: u32 = 1 << 14;
    IORING_FEAT_MIN_TIMEOUT: u32 = 1 << 15;
    IORING_FEAT_NO_IOWAIT: u32 = 1 << 17;

    IORING_REGISTER_BUFFERS: u32 = 0;
    IORING_UNREGISTER_BUFFERS: u32 = 1;
    IORING_REGISTER_FILES: u32 = 2;
    IORING_UNREGISTER_FILES: u32 = 3;
    IORING_REGISTER_EVENTFD: u32 = 4;
    IORING_UNREGISTER_EVENTFD: u32 = 5;
    IORING_REGISTER_FILES_UPDATE: u32 = 6;
    IORING_REGISTER_EVENTFD_ASYNC: u32 = 7;
    IORING_REGISTER_PROBE: u32 = 8;
    IORING_REGISTER_PERSONALITY: u32 = 9;
    IORING_UNREGISTER_PERSONALITY: u32 = 10;
    IORING_REGISTER_RESTRICTIONS: u32 = 11;
    IORING_REGISTER_ENABLE_RINGS: u32 = 12;
    IORING_REGISTER_FILES2: u32 = 13;
    IORING_REGISTER_FILES_UPDATE2: u32 = 14;
    IORING_REGISTER_BUFFERS2: u32 = 15;
    IORING_REGISTER_BUFFERS_UPDATE: u32 = 16;
    IORING_REGISTER_IOWQ_AFF: u32 = 17;
    IORING_UNREGISTER_IOWQ_AFF: u32 = 18;
    IORING_REGISTER_IOWQ_MAX_WORKERS: u32 = 19;
    IORING_REGISTER_RING_FDS: u32 = 20;
    IORING_UNREGISTER_RING_FDS: u32 = 21;
    IORING_REGISTER_PBUF_RING: u32 = 22;
    IORING_UNREGISTER_PBUF_RING: u32 = 23;
    IORING_REGISTER_SYNC_CANCEL: u32 = 24;
    IORING_REGISTER_FILE_ALLOC_RANGE: u32 = 25;
    IORING_REGISTER_PBUF_STATUS: u32 = 26;
    IORING_REGISTER_CLOCK: u32 = 29;
    IORING_REGISTER_CLONE_BUFFERS: u32 = 30;
    IORING_REGISTER_SEND_MSG_RING: u32 = 31;
    IORING_REGISTER_QUERY: u32 = 35;
    IORING_REGISTER_LAST: u32 = 38;
    IORING_REGISTER_USE_REGISTERED_RING: u32 = 1 << 31;

    IORING_RSRC_REGISTER_SPARSE: u32 = 1 << 0;
    IO_URING_OP_SUPPORTED: u16 = 1 << 0;
    IORING_REGISTER_SRC_REGISTERED: u32 = 1 << 0;
    IORING_REGISTER_DST_REPLACE: u32 = 1 << 1;

    IOU_PBUF_RING_MMAP: u16 = 1;
    IOU_PBUF_RING_INC: u16 = 2;

    IORING_RESTRICTION_REGISTER_OP: u16 = 0;
    IORING_RESTRICTION_SQE_OP: u16 = 1;
    IORING_RESTRICTION_SQE_FLAGS_ALLOWED: u16 = 2;
    IORING_RESTRICTION_SQE_FLAGS_REQUIRED: u16 = 3;
}

macro_rules! operations {
    ($($name:ident)*) => {
        /// `enum io_uring_op`, in order.
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
        #[repr(u8)]
        #[allow(non_camel_case_types, clippy::upper_case_acronyms)]
        pub enum Op { $($name),* }

        impl Op {
            /// Every operation, with its name in the header after
            /// `IORING_OP_`.
            pub const ALL: &'static [(&'static str, Op)] = &[$((stringify!($name), Op::$name)),*];

            /// The operation `raw` names.
            pub fn from_raw(raw: u8) -> Option<Op> {
                Op::ALL.get(usize::from(raw)).map(|&(_, op)| op)
            }
        }
    };
}

operations! {
    NOP READV WRITEV FSYNC READ_FIXED WRITE_FIXED POLL_ADD POLL_REMOVE SYNC_FILE_RANGE SENDMSG
    RECVMSG TIMEOUT TIMEOUT_REMOVE ACCEPT ASYNC_CANCEL LINK_TIMEOUT CONNECT FALLOCATE OPENAT CLOSE
    FILES_UPDATE STATX READ WRITE FADVISE MADVISE SEND RECV OPENAT2 EPOLL_CTL SPLICE
    PROVIDE_BUFFERS REMOVE_BUFFERS TEE SHUTDOWN RENAMEAT UNLINKAT MKDIRAT SYMLINKAT LINKAT MSG_RING
    FSETXATTR SETXATTR FGETXATTR GETXATTR SOCKET URING_CMD SEND_ZC SENDMSG_ZC READ_MULTISHOT WAITID
    FUTEX_WAIT FUTEX_WAKE FUTEX_WAITV FIXED_FD_INSTALL FTRUNCATE BIND LISTEN RECV_ZC EPOLL_WAIT
    READV_FIXED WRITEV_FIXED PIPE NOP128 URING_CMD128
}
