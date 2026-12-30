use clap::ValueEnum;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, ValueEnum)]
pub(crate) enum Target {
    #[value(name = "x86_64")]
    X86_64,
    #[value(name = "aarch64")]
    Aarch64,
}

impl Target {
    /// The boot entry of a machine whose console is a serial pipe.
    pub(crate) fn serial_console(self) -> &'static str {
        match self {
            Self::X86_64 => "console=ttyS0,115200",
            Self::Aarch64 => "console=ttyAMA0",
        }
    }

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

    pub(crate) fn linux_target(self) -> &'static str {
        match self {
            Self::X86_64 => "x86_64-unknown-linux-musl",
            Self::Aarch64 => "aarch64-unknown-linux-musl",
        }
    }

    pub(crate) fn linux_kernel_env(self) -> &'static str {
        match self {
            Self::X86_64 => "EPITAPH_LINUX_X86_64",
            Self::Aarch64 => "EPITAPH_LINUX_AARCH64",
        }
    }

    /// The variable naming the store path of the modules of the Linux
    /// kernel of `linux_kernel_env`.
    pub(crate) fn linux_modules_env(self) -> &'static str {
        match self {
            Self::X86_64 => "EPITAPH_LINUX_MODULES_X86_64",
            Self::Aarch64 => "EPITAPH_LINUX_MODULES_AARCH64",
        }
    }

    pub(crate) fn busybox_env(self) -> &'static str {
        match self {
            Self::X86_64 => "EPITAPH_BUSYBOX_X86_64",
            Self::Aarch64 => "EPITAPH_BUSYBOX_AARCH64",
        }
    }

    /// The variable naming the store paths of the nix image's programs.
    pub(crate) fn nix_programs_env(self) -> &'static str {
        match self {
            Self::X86_64 => "EPITAPH_NIX_X86_64",
            Self::Aarch64 => "EPITAPH_NIX_AARCH64",
        }
    }

    /// The programs of the disk tests, including the filesystem tools.
    pub(crate) fn disk_env(self) -> &'static str {
        match self {
            Self::X86_64 => "EPITAPH_DISK_X86_64",
            Self::Aarch64 => "EPITAPH_DISK_AARCH64",
        }
    }

    /// The programs that show and change a packet filter, for the disk.
    pub(crate) fn filters_env(self) -> &'static str {
        match self {
            Self::X86_64 => "EPITAPH_FILTERS_X86_64",
            Self::Aarch64 => "EPITAPH_FILTERS_AARCH64",
        }
    }

    /// The programs that run a container, for the disk.
    pub(crate) fn containers_env(self) -> &'static str {
        match self {
            Self::X86_64 => "EPITAPH_CONTAINERS_X86_64",
            Self::Aarch64 => "EPITAPH_CONTAINERS_AARCH64",
        }
    }

    /// The programs of a network of Tailscale, for the disk.
    pub(crate) fn tailnet_env(self) -> &'static str {
        match self {
            Self::X86_64 => "EPITAPH_TAILNET_X86_64",
            Self::Aarch64 => "EPITAPH_TAILNET_AARCH64",
        }
    }

    /// The programs with rings of `io_uring`, for the disk.
    pub(crate) fn databases_env(self) -> &'static str {
        match self {
            Self::X86_64 => "EPITAPH_DATABASES_X86_64",
            Self::Aarch64 => "EPITAPH_DATABASES_AARCH64",
        }
    }

    /// The programs of MariaDB, for the disk.
    pub(crate) fn mariadb_env(self) -> &'static str {
        match self {
            Self::X86_64 => "EPITAPH_MARIADB_X86_64",
            Self::Aarch64 => "EPITAPH_MARIADB_AARCH64",
        }
    }

    /// The variable that lists what the store image's disk holds.
    pub(crate) fn store_programs_env(self) -> &'static str {
        match self {
            Self::X86_64 => "EPITAPH_STORE_X86_64",
            Self::Aarch64 => "EPITAPH_STORE_AARCH64",
        }
    }

    /// The variable naming the programs of the xfstests image.
    pub(crate) fn xfstests_env(self) -> &'static str {
        match self {
            Self::X86_64 => "EPITAPH_XFSTESTS_X86_64",
            Self::Aarch64 => "EPITAPH_XFSTESTS_AARCH64",
        }
    }

    /// The variable naming the programs of the apps image.
    pub(crate) fn apps_env(self) -> &'static str {
        match self {
            Self::X86_64 => "EPITAPH_APPS_X86_64",
            Self::Aarch64 => "EPITAPH_APPS_AARCH64",
        }
    }

    /// The variable naming the proxies that `apps::bench_proxy` measures, and
    /// what it measures them with.
    pub(crate) fn proxies_env(self) -> &'static str {
        match self {
            Self::X86_64 => "EPITAPH_PROXIES_X86_64",
            Self::Aarch64 => "EPITAPH_PROXIES_AARCH64",
        }
    }

    /// The variable naming the programs of the debug image.
    pub(crate) fn debug_env(self) -> &'static str {
        match self {
            Self::X86_64 => "EPITAPH_DEBUG_X86_64",
            Self::Aarch64 => "EPITAPH_DEBUG_AARCH64",
        }
    }

    /// The variable naming the programs of the firmware image.
    pub(crate) fn firmware_env(self) -> &'static str {
        match self {
            Self::X86_64 => "EPITAPH_FIRMWARE_X86_64",
            Self::Aarch64 => "EPITAPH_FIRMWARE_AARCH64",
        }
    }

    /// The variable naming the derivation the hello image builds.
    pub(crate) fn hello_env(self) -> &'static str {
        match self {
            Self::X86_64 => "EPITAPH_HELLO_X86_64",
            Self::Aarch64 => "EPITAPH_HELLO_AARCH64",
        }
    }

    pub(crate) fn boot_binary_name(self) -> &'static str {
        match self {
            Self::X86_64 => "BOOTX64.EFI",
            Self::Aarch64 => "BOOTAA64.EFI",
        }
    }
}
