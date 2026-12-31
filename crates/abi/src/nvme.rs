//! Commands that programs send to an NVMe controller through its disk.

use crate::pod::pod;

pub const NVME_IOCTL_ID: u32 = 0x4e40;
pub const NVME_IOCTL_ADMIN_CMD: u32 = 0xc048_4e41;

pod! {
    /// `struct nvme_passthru_cmd`: fields of a submission queue entry, with
    /// the memory of the program in place of the controller's.
    pub struct NvmePassthruCmd {
        pub opcode: u8,
        pub flags: u8,
        pub rsvd1: u16,
        pub nsid: u32,
        pub cdw2: u32,
        pub cdw3: u32,
        pub metadata: u64,
        pub addr: u64,
        pub metadata_len: u32,
        pub data_len: u32,
        pub cdw10: u32,
        pub cdw11: u32,
        pub cdw12: u32,
        pub cdw13: u32,
        pub cdw14: u32,
        pub cdw15: u32,
        pub timeout_ms: u32,
        pub result: u32,
    }
    size = 72;
}
