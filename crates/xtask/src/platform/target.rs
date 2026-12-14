use clap::ValueEnum;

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
            Self::Aarch64 => "aarch64-unknown-none-softfloat",
        }
    }

    pub(crate) fn loader_target(self) -> &'static str {
        match self {
            Self::X86_64 => "x86_64-unknown-uefi",
            Self::Aarch64 => "aarch64-unknown-uefi",
        }
    }

    pub(crate) fn loader_binary_name(self) -> &'static str {
        match self {
            Self::X86_64 => "loader-x86_64.efi",
            Self::Aarch64 => "loader-aarch64.efi",
        }
    }

    pub(crate) fn busybox_env(self) -> &'static str {
        match self {
            Self::X86_64 => "EPITAPH_BUSYBOX_X86_64",
            Self::Aarch64 => "EPITAPH_BUSYBOX_AARCH64",
        }
    }

    pub(crate) fn boot_binary_name(self) -> &'static str {
        match self {
            Self::X86_64 => "BOOTX64.EFI",
            Self::Aarch64 => "BOOTAA64.EFI",
        }
    }
}
