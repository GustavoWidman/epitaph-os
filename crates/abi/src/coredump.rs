//! What the kernel and the server of a core dump socket say to each other, as
//! `linux/coredump.h` has it.

use crate::{consts::values, pod::pod};

pod! {
    /// `struct coredump_req`: what the kernel can do.
    pub struct CoredumpReq {
        pub size: u32,
        pub size_ack: u32,
        pub mask: u64,
    }
    size = 16;
}

pod! {
    /// `struct coredump_ack`: what the server wants of it.
    pub struct CoredumpAck {
        pub size: u32,
        pub spare: u32,
        pub mask: u64,
    }
    size = 16;
}

values! {
    /// The kernel writes the core dump to the socket.
    COREDUMP_KERNEL: u64 = 1;
    /// The server makes one itself.
    COREDUMP_USERSPACE: u64 = 2;
    /// There is to be none.
    COREDUMP_REJECT: u64 = 4;
    /// The process stays until the server closes the socket.
    COREDUMP_WAIT: u64 = 8;
    COREDUMP_ACK_SIZE_VER0: u32 = 16;
    /// What the kernel makes of the answer.
    COREDUMP_MARK_REQACK: u32 = 0;
    COREDUMP_MARK_MINSIZE: u32 = 1;
    COREDUMP_MARK_MAXSIZE: u32 = 2;
    COREDUMP_MARK_UNSUPPORTED: u32 = 3;
    COREDUMP_MARK_CONFLICTING: u32 = 4;
}
