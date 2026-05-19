use clap::ValueEnum;
use std::path::PathBuf;

use crate::util::build_dir;

#[derive(Clone, Copy, ValueEnum)]
pub(crate) enum Target {
    #[value(name = "x86_64")]
    X86_64,
    #[value(name = "aarch64")]
    Aarch64,
}

impl Target {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::X86_64 => "x86_64",
            Self::Aarch64 => "aarch64",
        }
    }

    pub(crate) fn kernel_target(self) -> &'static str {
        match self {
            Self::X86_64 => "x86_64-unknown-none",
            Self::Aarch64 => "aarch64-unknown-none",
        }
    }

    pub(crate) fn loader_target(self) -> &'static str {
        match self {
            Self::X86_64 => "x86_64-unknown-uefi",
            Self::Aarch64 => "aarch64-unknown-uefi",
        }
    }

    pub(crate) fn image_path(self) -> PathBuf {
        build_dir(self).join("epitaph.img")
    }

    pub(crate) fn loader_output_path(self) -> PathBuf {
        PathBuf::from("target")
            .join(self.loader_target())
            .join("release")
            .join("loader.efi")
    }

    pub(crate) fn loader_binary_name(self) -> &'static str {
        match self {
            Self::X86_64 => "loader-x86_64.efi",
            Self::Aarch64 => "loader-aarch64.efi",
        }
    }

    pub(crate) fn boot_binary_name(self) -> &'static str {
        match self {
            Self::X86_64 => "BOOTX64.EFI",
            Self::Aarch64 => "BOOTAA64.EFI",
        }
    }

    pub(crate) fn systemd_boot_env(self) -> &'static str {
        match self {
            Self::X86_64 => "EPITAPH_SYSTEMD_BOOT_X64",
            Self::Aarch64 => "EPITAPH_SYSTEMD_BOOT_AA64",
        }
    }

    pub(crate) fn firmware_code_env(self) -> &'static str {
        match self {
            Self::X86_64 => "EPITAPH_OVMF_CODE",
            Self::Aarch64 => "EPITAPH_AAVMF_CODE",
        }
    }

    pub(crate) fn firmware_vars_env(self) -> &'static str {
        match self {
            Self::X86_64 => "EPITAPH_OVMF_VARS",
            Self::Aarch64 => "EPITAPH_AAVMF_VARS",
        }
    }

    pub(crate) fn firmware_vars_name(self) -> &'static str {
        match self {
            Self::X86_64 => "OVMF_VARS.fd",
            Self::Aarch64 => "AAVMF_VARS.fd",
        }
    }
}
