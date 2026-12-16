//! The ioctls of a loop disk and of the control device.

use crate::pod::pod;

pub const LOOP_SET_FD: u32 = 0x4c00;
pub const LOOP_CLR_FD: u32 = 0x4c01;
pub const LOOP_SET_STATUS: u32 = 0x4c02;
pub const LOOP_GET_STATUS: u32 = 0x4c03;
pub const LOOP_SET_STATUS64: u32 = 0x4c04;
pub const LOOP_GET_STATUS64: u32 = 0x4c05;
pub const LOOP_CHANGE_FD: u32 = 0x4c06;
pub const LOOP_SET_CAPACITY: u32 = 0x4c07;
pub const LOOP_SET_DIRECT_IO: u32 = 0x4c08;
pub const LOOP_SET_BLOCK_SIZE: u32 = 0x4c09;
pub const LOOP_CONFIGURE: u32 = 0x4c0a;
pub const LOOP_CTL_ADD: u32 = 0x4c80;
pub const LOOP_CTL_REMOVE: u32 = 0x4c81;
pub const LOOP_CTL_GET_FREE: u32 = 0x4c82;
pub const LO_FLAGS_READ_ONLY: u32 = 0x1;
pub const LO_FLAGS_AUTOCLEAR: u32 = 0x4;
pub const LO_FLAGS_PARTSCAN: u32 = 0x8;
pub const LO_FLAGS_DIRECT_IO: u32 = 0x10;

pub const LO_NAME_SIZE: usize = 64;
pub const LO_KEY_SIZE: usize = 32;

pod! {
    /// The status shared by both 64-bit architectures.
    pub struct LoopInfo64 {
        pub lo_device: u64,
        pub lo_inode: u64,
        pub lo_rdevice: u64,
        pub lo_offset: u64,
        pub lo_sizelimit: u64,
        pub lo_number: u32,
        pub lo_encrypt_type: u32,
        pub lo_encrypt_key_size: u32,
        pub lo_flags: u32,
        pub lo_file_name: [u8; LO_NAME_SIZE],
        pub lo_crypt_name: [u8; LO_NAME_SIZE],
        pub lo_encrypt_key: [u8; LO_KEY_SIZE],
        pub lo_init: [u64; 2],
    }
    size = 232;
}

pod! {
    /// The backing descriptor, logical block size and initial status.
    pub struct LoopConfig {
        pub fd: u32,
        pub block_size: u32,
        pub info: LoopInfo64,
        pub __reserved: [u64; 8],
    }
    size = 304;
}

pod! {
    /// Legacy loop status on x86_64, where an old device number is a u64.
    pub struct LoopInfoX86 {
        pub lo_number: i32,
        pub pad: u32,
        pub lo_device: u64,
        pub lo_inode: u64,
        pub lo_rdevice: u64,
        pub lo_offset: i32,
        pub lo_encrypt_type: i32,
        pub lo_encrypt_key_size: i32,
        pub lo_flags: i32,
        pub lo_name: [u8; LO_NAME_SIZE],
        pub lo_encrypt_key: [u8; LO_KEY_SIZE],
        pub lo_init: [u64; 2],
        pub reserved: [u8; 4],
        pub tail: u32,
    }
    size = 168;
}

pod! {
    /// Legacy loop status on aarch64, where an old device number is a u32.
    pub struct LoopInfoArm {
        pub lo_number: i32,
        pub lo_device: u32,
        pub lo_inode: u64,
        pub lo_rdevice: u32,
        pub lo_offset: i32,
        pub lo_encrypt_type: i32,
        pub lo_encrypt_key_size: i32,
        pub lo_flags: i32,
        pub lo_name: [u8; LO_NAME_SIZE],
        pub lo_encrypt_key: [u8; LO_KEY_SIZE],
        pub pad: u32,
        pub lo_init: [u64; 2],
        pub reserved: [u8; 4],
        pub tail: u32,
    }
    size = 160;
}
