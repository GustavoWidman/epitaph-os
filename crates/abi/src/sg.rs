//! SCSI generic pass-through, disk identification and optical media.

use crate::pod::pod;

pub const SG_IO: u32 = 0x2285;
pub const SG_GET_VERSION_NUM: u32 = 0x2282;
pub const HDIO_GET_IDENTITY: u32 = 0x030d;
pub const HDIO_DRIVE_CMD: u32 = 0x031f;
pub const CDROMEJECT: u32 = 0x5309;
pub const CDROM_MEDIA_CHANGED: u32 = 0x5325;
pub const CDROM_DRIVE_STATUS: u32 = 0x5326;
pub const CDS_NO_DISC: u64 = 1;
pub const CDS_DISC_OK: u64 = 4;

pub const SG_DXFER_NONE: i32 = -1;
pub const SG_DXFER_FROM_DEV: i32 = -3;
pub const SG_INFO_CHECK: u32 = 1;
pub const CHECK_CONDITION: u8 = 1;
/// Linux sets this driver status when it returns sense data.
pub const DRIVER_SENSE: u16 = 8;

pod! {
    /// The two 64-bit personalities use the same SG_IO header.
    pub struct SgIoHdr {
        pub interface_id: i32,
        pub dxfer_direction: i32,
        pub cmd_len: u8,
        pub mx_sb_len: u8,
        pub iovec_count: u16,
        pub dxfer_len: u32,
        pub dxferp: u64,
        pub cmdp: u64,
        pub sbp: u64,
        pub timeout: u32,
        pub flags: u32,
        pub pack_id: i32,
        pub pad: u32,
        pub usr_ptr: u64,
        pub status: u8,
        pub masked_status: u8,
        pub msg_status: u8,
        pub sb_len_wr: u8,
        pub host_status: u16,
        pub driver_status: u16,
        pub resid: i32,
        pub duration: u32,
        pub info: u32,
        pub tail: u32,
    }
    size = 88;
}
