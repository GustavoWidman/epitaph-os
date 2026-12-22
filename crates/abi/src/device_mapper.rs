//! The ioctls of `/dev/mapper/control`.

use crate::pod::pod;

/// The type of the ioctls, whose numbers are the commands below.
pub const DM_IOCTL: u32 = 0xfd;
pub const DM_VERSION: u32 = command(0);
pub const DM_REMOVE_ALL: u32 = command(1);
pub const DM_LIST_DEVICES: u32 = command(2);
pub const DM_DEV_CREATE: u32 = command(3);
pub const DM_DEV_REMOVE: u32 = command(4);
pub const DM_DEV_RENAME: u32 = command(5);
pub const DM_DEV_SUSPEND: u32 = command(6);
pub const DM_DEV_STATUS: u32 = command(7);
pub const DM_DEV_WAIT: u32 = command(8);
pub const DM_TABLE_LOAD: u32 = command(9);
pub const DM_TABLE_CLEAR: u32 = command(10);
pub const DM_TABLE_DEPS: u32 = command(11);
pub const DM_TABLE_STATUS: u32 = command(12);
pub const DM_LIST_VERSIONS: u32 = command(13);
pub const DM_TARGET_MSG: u32 = command(14);
pub const DM_DEV_SET_GEOMETRY: u32 = command(15);
pub const DM_DEV_ARM_POLL: u32 = command(16);
pub const DM_GET_TARGET_VERSION: u32 = command(17);

pub const DM_READONLY_FLAG: u32 = 1 << 0;
pub const DM_SUSPEND_FLAG: u32 = 1 << 1;
pub const DM_PERSISTENT_DEV_FLAG: u32 = 1 << 3;
pub const DM_STATUS_TABLE_FLAG: u32 = 1 << 4;
pub const DM_ACTIVE_PRESENT_FLAG: u32 = 1 << 5;
pub const DM_INACTIVE_PRESENT_FLAG: u32 = 1 << 6;
pub const DM_BUFFER_FULL_FLAG: u32 = 1 << 8;
pub const DM_QUERY_INACTIVE_TABLE_FLAG: u32 = 1 << 12;
pub const DM_UEVENT_GENERATED_FLAG: u32 = 1 << 13;
pub const DM_UUID_FLAG: u32 = 1 << 14;
pub const DM_SECURE_DATA_FLAG: u32 = 1 << 15;
pub const DM_DATA_OUT_FLAG: u32 = 1 << 16;
pub const DM_DEFERRED_REMOVE: u32 = 1 << 17;
pub const DM_INTERNAL_SUSPEND_FLAG: u32 = 1 << 18;
pub const DM_NAME_LIST_FLAG_HAS_UUID: u32 = 1;
pub const DM_NAME_LIST_FLAG_DOESNT_HAVE_UUID: u32 = 2;

/// The longest name and UUID of a device, each with its NUL.
pub const DM_NAME_LEN: usize = 128;
pub const DM_UUID_LEN: usize = 129;
/// The longest name of a target, with its NUL.
pub const DM_MAX_TYPE_NAME: usize = 16;

/// `_IOWR(DM_IOCTL, number, struct dm_ioctl)`.
const fn command(number: u32) -> u32 {
    3 << 30 | (size_of::<DmIoctl>() as u32) << 16 | DM_IOCTL << 8 | number
}

pod! {
    /// What every ioctl starts with. Its data begins at `data` or, in an
    /// answer, after the structure.
    pub struct DmIoctl {
        pub version: [u32; 3],
        pub data_size: u32,
        pub data_start: u32,
        pub target_count: u32,
        pub open_count: i32,
        pub flags: u32,
        pub event_nr: u32,
        pub padding: u32,
        pub dev: u64,
        pub name: [u8; DM_NAME_LEN],
        pub uuid: [u8; DM_UUID_LEN],
        pub data: [u8; 7],
    }
    size = 312;
}

pod! {
    /// One target of a table. Its parameters follow it as a string.
    pub struct DmTargetSpec {
        pub sector_start: u64,
        pub length: u64,
        pub status: i32,
        pub next: u32,
        pub target_type: [u8; DM_MAX_TYPE_NAME],
    }
    size = 40;
}
