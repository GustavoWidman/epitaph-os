//! `<linux/rseq.h>`: the structures of restartable sequences.

use core::mem::offset_of;

use crate::pod::pod;

pod! {
    /// `struct rseq`, which each thread registers for itself. Who runs
    /// another version of the header may have a longer one.
    #[repr(align(32))]
    pub struct Rseq {
        /// `cpu_id`, but a valid number, 0, even for a thread that
        /// registered none.
        pub cpu_id_start: u32,
        /// The CPU the thread runs on.
        pub cpu_id: u32,
        /// The address of the [`RseqCs`] the thread is in, if any.
        pub rseq_cs: u64,
        pub flags: u32,
        /// The NUMA node of that CPU.
        pub node_id: u32,
        /// The fields from here on came with later versions of Linux.
        pub mm_cid: u32,
        pub slice_ctrl: u32,
    }
    size = 32;
}

impl Rseq {
    /// How many bytes of the structure mean something, `AT_RSEQ_FEATURE_SIZE`.
    pub const FEATURES: usize = offset_of!(Rseq, mm_cid);
    /// The alignment a structure needs, `AT_RSEQ_ALIGN`.
    pub const ALIGN: usize = align_of::<Rseq>();
}

pod! {
    /// `struct rseq_cs`: a section of code that starts over elsewhere when its
    /// thread is interrupted in it.
    #[repr(align(32))]
    pub struct RseqCs {
        pub version: u32,
        pub flags: u32,
        pub start_ip: u64,
        /// How long the section is, up to the end of its last instruction.
        pub post_commit_offset: u64,
        /// Where the thread goes on. The signature it registered comes
        /// right before.
        pub abort_ip: u64,
    }
    size = 32;
}

/// `RSEQ_FLAG_UNREGISTER`
pub const UNREGISTER: u32 = 1;
/// `RSEQ_CPU_ID_UNINITIALIZED`: what `cpu_id` says without a registration.
pub const NO_CPU: u32 = -1i32 as u32;
