use crate::common;

use abi::{loop_device::*, Personality};
use common::CheckFile;

#[test]
fn the_loop_abi_matches_the_headers() {
    for personality in Personality::ALL {
        let mut file = CheckFile::new(personality, &["linux/loop.h"]);
        file.value("LOOP_SET_FD", LOOP_SET_FD.into());
        file.value("LOOP_CLR_FD", LOOP_CLR_FD.into());
        file.value("LOOP_SET_STATUS", LOOP_SET_STATUS.into());
        file.value("LOOP_GET_STATUS", LOOP_GET_STATUS.into());
        file.value("LOOP_SET_STATUS64", LOOP_SET_STATUS64.into());
        file.value("LOOP_GET_STATUS64", LOOP_GET_STATUS64.into());
        file.value("LOOP_CHANGE_FD", LOOP_CHANGE_FD.into());
        file.value("LOOP_SET_CAPACITY", LOOP_SET_CAPACITY.into());
        file.value("LOOP_SET_DIRECT_IO", LOOP_SET_DIRECT_IO.into());
        file.value("LOOP_SET_BLOCK_SIZE", LOOP_SET_BLOCK_SIZE.into());
        file.value("LOOP_CONFIGURE", LOOP_CONFIGURE.into());
        file.value("LOOP_CTL_ADD", LOOP_CTL_ADD.into());
        file.value("LOOP_CTL_REMOVE", LOOP_CTL_REMOVE.into());
        file.value("LOOP_CTL_GET_FREE", LOOP_CTL_GET_FREE.into());
        file.value("LO_FLAGS_READ_ONLY", LO_FLAGS_READ_ONLY.into());
        file.value("LO_FLAGS_AUTOCLEAR", LO_FLAGS_AUTOCLEAR.into());
        file.value("LO_FLAGS_PARTSCAN", LO_FLAGS_PARTSCAN.into());
        file.value("LO_FLAGS_DIRECT_IO", LO_FLAGS_DIRECT_IO.into());
        layout!(
            file,
            "struct loop_config",
            LoopConfig {
                fd,
                block_size,
                info,
                __reserved
            }
        );
        layout!(
            file,
            "struct loop_info64",
            LoopInfo64 {
                lo_device,
                lo_inode,
                lo_rdevice,
                lo_offset,
                lo_sizelimit,
                lo_number,
                lo_encrypt_type,
                lo_encrypt_key_size,
                lo_flags,
                lo_file_name,
                lo_crypt_name,
                lo_encrypt_key,
                lo_init
            }
        );
        macro_rules! legacy {
            ($ty:ty) => {
                layout!(
                    file,
                    "struct loop_info",
                    $ty {
                        lo_number,
                        lo_device,
                        lo_inode,
                        lo_rdevice,
                        lo_offset,
                        lo_encrypt_type,
                        lo_encrypt_key_size,
                        lo_flags,
                        lo_name,
                        lo_encrypt_key,
                        lo_init,
                        reserved
                    }
                );
            };
        }
        match personality {
            Personality::LinuxAarch64 => {
                legacy!(LoopInfoArm);
            }
            Personality::LinuxX86_64 => {
                legacy!(LoopInfoX86);
            }
        }
        file.check();
    }
}
