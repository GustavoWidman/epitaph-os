use crate::common;

use abi::{sg::*, Personality};
use common::CheckFile;

#[test]
fn disk_ioctls_match_the_headers() {
    for personality in Personality::ALL {
        let mut file = CheckFile::new(
            personality,
            &["linux/hdreg.h", "linux/cdrom.h", "scsi/sg.h", "scsi/scsi.h"],
        );
        file.value("SG_IO", SG_IO.into());
        file.value("SG_GET_VERSION_NUM", SG_GET_VERSION_NUM.into());
        file.value("HDIO_GET_IDENTITY", HDIO_GET_IDENTITY.into());
        file.value("HDIO_DRIVE_CMD", HDIO_DRIVE_CMD.into());
        file.value("CDROMEJECT", CDROMEJECT.into());
        file.value("CDROM_MEDIA_CHANGED", CDROM_MEDIA_CHANGED.into());
        file.value("CDROM_DRIVE_STATUS", CDROM_DRIVE_STATUS.into());
        file.value("CDS_NO_DISC", CDS_NO_DISC as i64);
        file.value("CDS_DISC_OK", CDS_DISC_OK as i64);
        file.value("SG_DXFER_NONE", SG_DXFER_NONE.into());
        file.value("SG_DXFER_FROM_DEV", SG_DXFER_FROM_DEV.into());
        file.value("SG_INFO_CHECK", SG_INFO_CHECK.into());
        file.value("CHECK_CONDITION", CHECK_CONDITION.into());
        layout!(
            file,
            "struct sg_io_hdr",
            SgIoHdr {
                interface_id,
                dxfer_direction,
                cmd_len,
                mx_sb_len,
                iovec_count,
                dxfer_len,
                dxferp,
                cmdp,
                sbp,
                timeout,
                flags,
                pack_id,
                usr_ptr,
                status,
                masked_status,
                msg_status,
                sb_len_wr,
                host_status,
                driver_status,
                resid,
                duration,
                info
            }
        );
        file.check_with_libc();
    }
}
