use std::path::PathBuf;

use super::Target;
use crate::utils::{build_dir, workspace_root};

impl Target {
    pub(crate) fn image_path(self) -> PathBuf {
        build_dir(self).join("epitaph.img")
    }

    pub(crate) fn zombie_image_path(self) -> PathBuf {
        build_dir(self).join("epitaph-zombie.img")
    }

    pub(crate) fn gdbstub_breakpoint_image_path(self) -> PathBuf {
        build_dir(self).join("epitaph-gdbstub-breakpoint.img")
    }

    pub(crate) fn loader_output_path(self) -> PathBuf {
        workspace_root()
            .join("target")
            .join(self.loader_target())
            .join("release")
            .join("loader.efi")
    }

    pub(crate) fn kernel_output_path(self) -> PathBuf {
        workspace_root()
            .join("target")
            .join(self.kernel_target())
            .join("debug")
            .join("kernel")
    }

    pub(crate) fn kernel_binary_name(self) -> &'static str {
        match self {
            Self::X86_64 => "kernel-x86_64.elf",
            Self::Aarch64 => "kernel-aarch64.elf",
        }
    }
}
