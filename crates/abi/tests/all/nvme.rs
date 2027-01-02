use crate::common;

use abi::{nvme::*, Personality};
use common::CheckFile;

#[test]
fn the_nvme_abi_matches_the_headers() {
    for personality in Personality::ALL {
        let mut file = CheckFile::new(personality, &["linux/ioctl.h", "linux/nvme_ioctl.h"]);
        file.value("NVME_IOCTL_ID", NVME_IOCTL_ID.into());
        file.value("NVME_IOCTL_ADMIN_CMD", NVME_IOCTL_ADMIN_CMD.into());
        layout!(
            file,
            "struct nvme_passthru_cmd",
            NvmePassthruCmd {
                opcode,
                flags,
                rsvd1,
                nsid,
                cdw2,
                cdw3,
                metadata,
                addr,
                metadata_len,
                data_len,
                cdw10,
                cdw11,
                cdw12,
                cdw13,
                cdw14,
                cdw15,
                timeout_ms,
                result
            }
        );
        file.check();
    }
}
