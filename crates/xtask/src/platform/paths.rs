use std::path::PathBuf;

use super::Target;
use crate::commands::build::Flavor;
use crate::utils::{build_dir, workspace_root};

impl Target {
    pub(crate) fn image_path(self) -> PathBuf {
        build_dir(self).join("epitaph.img")
    }

    pub(crate) fn loader_output_path(self) -> PathBuf {
        workspace_root()
            .join("target")
            .join(self.loader_target())
            .join("release")
            .join("loader.efi")
    }

    pub(crate) fn kernel_output_path(self, flavor: Flavor) -> PathBuf {
        workspace_root()
            .join(flavor.target_dir())
            .join(self.kernel_target())
            .join(match flavor {
                Flavor::Debug | Flavor::CheckHeap => "debug",
                Flavor::Release | Flavor::Profile => "release",
            })
            .join("kernel")
    }

    pub(crate) fn initramfs_path(self) -> PathBuf {
        build_dir(self).join("initramfs.cpio")
    }

    pub(crate) fn initramfs_binary_name(self) -> String {
        format!("initramfs-{}.cpio", self.as_str())
    }

    pub(crate) fn kernel_binary_name(self) -> &'static str {
        match self {
            Self::X86_64 => "kernel-x86_64.elf",
            Self::Aarch64 => "kernel-aarch64.elf",
        }
    }
}
