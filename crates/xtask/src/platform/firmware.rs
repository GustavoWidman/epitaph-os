use super::Target;

impl Target {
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
