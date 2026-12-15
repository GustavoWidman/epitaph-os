//! Linux AIO, as `linux/aio_abi.h` has it.

use crate::{consts::values, pod::pod};

pod! {
    /// `struct iocb`
    pub struct Iocb {
        pub aio_data: u64,
        pub aio_key: u32,
        pub aio_rw_flags: u32,
        pub aio_lio_opcode: u16,
        pub aio_reqprio: i16,
        pub aio_fildes: u32,
        pub aio_buf: u64,
        pub aio_nbytes: u64,
        pub aio_offset: i64,
        pub aio_reserved2: u64,
        pub aio_flags: u32,
        pub aio_resfd: u32,
    }
    size = 64;
}

pod! {
    /// `struct io_event`
    pub struct IoEvent {
        pub data: u64,
        pub obj: u64,
        pub res: i64,
        pub res2: i64,
    }
    size = 32;
}

pod! {
    /// `struct aio_ring`, the head of the ring mapped at the address that
    /// names a context, with the events right after it. It is no part of the
    /// uapi headers, but `libaio` reads events straight from it.
    pub struct AioRing {
        pub id: u32,
        /// How many events it has room for.
        pub nr: u32,
        pub head: u32,
        pub tail: u32,
        pub magic: u32,
        pub compat_features: u32,
        pub incompat_features: u32,
        /// `sizeof(struct aio_ring)`
        pub header_length: u32,
    }
    size = 32;
}

impl AioRing {
    pub const MAGIC: u32 = 0xa10a_10a1;
    pub const COMPAT_FEATURES: u32 = 1;
}

/// What `io_submit` stores in an `iocb` it took.
pub const KIOCB_KEY: u32 = 0;

values! {
    IOCB_CMD_PREAD: u16 = 0;
    IOCB_CMD_PWRITE: u16 = 1;
    IOCB_CMD_FSYNC: u16 = 2;
    IOCB_CMD_FDSYNC: u16 = 3;
    IOCB_CMD_POLL: u16 = 5;
    IOCB_CMD_NOOP: u16 = 6;
    IOCB_CMD_PREADV: u16 = 7;
    IOCB_CMD_PWRITEV: u16 = 8;

    IOCB_FLAG_RESFD: u32 = 1 << 0;
    IOCB_FLAG_IOPRIO: u32 = 1 << 1;
}
