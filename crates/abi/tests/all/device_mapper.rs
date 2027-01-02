use crate::common;

use abi::{device_mapper::*, Personality};
use common::CheckFile;

#[test]
fn the_device_mapper_abi_matches_the_headers() {
    for personality in Personality::ALL {
        let mut file = CheckFile::new(personality, &["linux/ioctl.h", "linux/dm-ioctl.h"]);
        file.value("DM_IOCTL", DM_IOCTL as i64);
        file.value("DM_VERSION", DM_VERSION as i64);
        file.value("DM_REMOVE_ALL", DM_REMOVE_ALL as i64);
        file.value("DM_LIST_DEVICES", DM_LIST_DEVICES as i64);
        file.value("DM_DEV_CREATE", DM_DEV_CREATE as i64);
        file.value("DM_DEV_REMOVE", DM_DEV_REMOVE as i64);
        file.value("DM_DEV_RENAME", DM_DEV_RENAME as i64);
        file.value("DM_DEV_SUSPEND", DM_DEV_SUSPEND as i64);
        file.value("DM_DEV_STATUS", DM_DEV_STATUS as i64);
        file.value("DM_DEV_WAIT", DM_DEV_WAIT as i64);
        file.value("DM_TABLE_LOAD", DM_TABLE_LOAD as i64);
        file.value("DM_TABLE_CLEAR", DM_TABLE_CLEAR as i64);
        file.value("DM_TABLE_DEPS", DM_TABLE_DEPS as i64);
        file.value("DM_TABLE_STATUS", DM_TABLE_STATUS as i64);
        file.value("DM_LIST_VERSIONS", DM_LIST_VERSIONS as i64);
        file.value("DM_TARGET_MSG", DM_TARGET_MSG as i64);
        file.value("DM_DEV_SET_GEOMETRY", DM_DEV_SET_GEOMETRY as i64);
        file.value("DM_DEV_ARM_POLL", DM_DEV_ARM_POLL as i64);
        file.value("DM_GET_TARGET_VERSION", DM_GET_TARGET_VERSION as i64);
        file.value("DM_READONLY_FLAG", DM_READONLY_FLAG as i64);
        file.value("DM_SUSPEND_FLAG", DM_SUSPEND_FLAG as i64);
        file.value("DM_PERSISTENT_DEV_FLAG", DM_PERSISTENT_DEV_FLAG as i64);
        file.value("DM_STATUS_TABLE_FLAG", DM_STATUS_TABLE_FLAG as i64);
        file.value("DM_ACTIVE_PRESENT_FLAG", DM_ACTIVE_PRESENT_FLAG as i64);
        file.value("DM_INACTIVE_PRESENT_FLAG", DM_INACTIVE_PRESENT_FLAG as i64);
        file.value("DM_BUFFER_FULL_FLAG", DM_BUFFER_FULL_FLAG as i64);
        file.value(
            "DM_QUERY_INACTIVE_TABLE_FLAG",
            DM_QUERY_INACTIVE_TABLE_FLAG as i64,
        );
        file.value("DM_UEVENT_GENERATED_FLAG", DM_UEVENT_GENERATED_FLAG as i64);
        file.value("DM_UUID_FLAG", DM_UUID_FLAG as i64);
        file.value("DM_SECURE_DATA_FLAG", DM_SECURE_DATA_FLAG as i64);
        file.value("DM_DATA_OUT_FLAG", DM_DATA_OUT_FLAG as i64);
        file.value("DM_DEFERRED_REMOVE", DM_DEFERRED_REMOVE as i64);
        file.value("DM_INTERNAL_SUSPEND_FLAG", DM_INTERNAL_SUSPEND_FLAG as i64);
        file.value(
            "DM_NAME_LIST_FLAG_HAS_UUID",
            DM_NAME_LIST_FLAG_HAS_UUID as i64,
        );
        file.value(
            "DM_NAME_LIST_FLAG_DOESNT_HAVE_UUID",
            DM_NAME_LIST_FLAG_DOESNT_HAVE_UUID as i64,
        );
        file.value("DM_NAME_LEN", DM_NAME_LEN as i64);
        file.value("DM_UUID_LEN", DM_UUID_LEN as i64);
        file.value("DM_MAX_TYPE_NAME", DM_MAX_TYPE_NAME as i64);
        layout!(
            file,
            "struct dm_ioctl",
            DmIoctl {
                version,
                data_size,
                data_start,
                target_count,
                open_count,
                flags,
                event_nr,
                padding,
                dev,
                name,
                uuid,
                data
            }
        );
        layout!(
            file,
            "struct dm_target_spec",
            DmTargetSpec {
                sector_start,
                length,
                status,
                next,
                target_type
            }
        );
        file.check();
    }
}
